package main

// Auto-select (url-test style): periodically test every node in a slot
// through a temporary core instance (one SOCKS inbound per node, real
// HTTP echo to an IP-literal endpoint), keep the fastest alive node on
// the slot port, fail over when the current pick dies.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

var slotTesting [numSlots]bool

const (
	autoInterval = 5 * time.Minute
	// Per-node budget across echo fallbacks. 6s single-endpoint was too
	// tight for WS+TLS via CF preferred IPs from China under concurrency.
	testTimeout  = 12 * time.Second
	testParallel = 4
	maxTestNodes = 64
)

func autoLoop() {
	t := time.NewTicker(30 * time.Second)
	for range t.C {
		mu.Lock()
		var due []int
		for i, s := range state.Slots {
			if s.Auto && s.Enabled && len(s.Nodes) > 1 && !slotTesting[i] &&
				time.Since(time.Unix(s.LastTest, 0)) >= autoInterval {
				due = append(due, i)
			}
		}
		mu.Unlock()
		for _, i := range due {
			go testSlotAuto(i, "interval")
		}
	}
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// testNodes runs temp sing-box/xray instances covering nodes and returns
// latency ms per node (-1 dead, -2 h3-only skip after failed xray dial)
// plus the verbatim failure reason per dead node.
func testNodes(nodes []Node) ([]int, []string) {
	lat := make([]int, len(nodes))
	reasons := make([]string, len(nodes))
	ports := make([]int, len(nodes))
	for i := range lat {
		lat[i] = -1
	}
	type job struct{ idx, port int }
	var jobs []job
	var cmds []*exec.Cmd
	var tmpFiles []string
	defer func() {
		for _, c := range cmds {
			if c.Process != nil {
				c.Process.Kill()
				c.Wait()
			}
		}
		for _, f := range tmpFiles {
			os.Remove(f)
		}
	}()

	// sing-box temp instance
	var inb, outb, rules []interface{}
	for i, n := range nodes {
		if n.Core == "xray" || i >= maxTestNodes {
			continue
		}
		p := freePort()
		ports[i] = p
		inTag := fmt.Sprintf("tin-%d", i)
		outTag := fmt.Sprintf("tout-%d", i)
		inb = append(inb, map[string]interface{}{"type": "socks", "tag": inTag, "listen": "127.0.0.1", "listen_port": p})
		out := map[string]interface{}{}
		for k, v := range n.Outbound {
			out[k] = v
		}
		out["tag"] = outTag
		outb = append(outb, out)
		rules = append(rules, map[string]interface{}{"inbound": []string{inTag}, "outbound": outTag})
		jobs = append(jobs, job{i, p})
	}
	if len(jobs) > 0 {
		outb = append(outb, map[string]interface{}{"type": "direct", "tag": "direct"})
		cfg := map[string]interface{}{
			"log":       map[string]interface{}{"level": "error"},
			"dns":       map[string]interface{}{"servers": []interface{}{map[string]interface{}{"type": "local", "tag": "dns-local"}}, "final": "dns-local"},
			"inbounds":  inb,
			"outbounds": outb,
			"route":     map[string]interface{}{"rules": rules, "final": "direct", "default_domain_resolver": "dns-local"},
		}
		if c, f := startTemp(corePath(), []string{"run", "-c"}, cfg, "test-singbox"); c != nil {
			cmds = append(cmds, c)
			tmpFiles = append(tmpFiles, f)
		}
	}
	// xray temp instance for XHTTP nodes
	var xIn, xOut, xRules []interface{}
	xJobs := 0
	for i, n := range nodes {
		if n.Core != "xray" || i >= maxTestNodes {
			continue
		}
		p := freePort()
		ports[i] = p
		inTag := fmt.Sprintf("tin-%d", i)
		outTag := fmt.Sprintf("tout-%d", i)
		xo := map[string]interface{}{}
		for k, v := range n.Xray {
			xo[k] = v
		}
		xo["tag"] = outTag
		xOut = append(xOut, xo)
		xIn = append(xIn, map[string]interface{}{"tag": inTag, "listen": "127.0.0.1", "port": p,
			"protocol": "socks", "settings": map[string]interface{}{"udp": false}})
		xRules = append(xRules, map[string]interface{}{"type": "field", "inboundTag": []string{inTag}, "outboundTag": outTag})
		jobs = append(jobs, job{i, p})
		xJobs++
	}
	if xJobs > 0 && xrayAvailable() {
		cfg := map[string]interface{}{
			"log":       map[string]interface{}{"loglevel": "error"},
			"inbounds":  xIn,
			"outbounds": xOut,
			"routing":   map[string]interface{}{"domainStrategy": "AsIs", "rules": xRules},
		}
		if c, f := startTemp(xrayPath(), []string{"run", "-c"}, cfg, "test-xray"); c != nil {
			cmds = append(cmds, c)
			tmpFiles = append(tmpFiles, f)
		}
	}
	// wait for temp inbounds
	deadline := time.Now().Add(6 * time.Second)
	for _, j := range jobs {
		up := false
		for time.Now().Before(deadline) {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", j.port), 300*time.Millisecond)
			if err == nil {
				c.Close()
				up = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !up {
			reasons[j.idx] = fmt.Sprintf("temp test inbound 127.0.0.1:%d never listened (temp core failed to start? see [test-singbox]/[test-xray] log lines)", j.port)
			appendLog(fmt.Sprintf("auto-test node %q: %s", nodes[j.idx].Name, reasons[j.idx]))
		}
	}
	sem := make(chan struct{}, testParallel)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if reasons[j.idx] != "" {
				return // temp inbound never came up; already logged
			}
			// Same echo endpoints + fallbacks as Check-exit-IP.
			_, ms, err := probeEcho(j.port, testTimeout)
			if err == nil {
				lat[j.idx] = int(ms)
			} else {
				reasons[j.idx] = err.Error()
				appendLog(fmt.Sprintf("auto-test node %q dead: %v", nodes[j.idx].Name, err))
				if nodes[j.idx].H3Only {
					lat[j.idx] = -2 // xray h2/TCP dial failed on h3-only node
				}
			}
		}(j)
	}
	wg.Wait()
	return lat, reasons
}

func startTemp(bin string, args []string, cfg map[string]interface{}, name string) (*exec.Cmd, string) {
	b, _ := json.Marshal(cfg)
	f := filepath.Join(dir, fmt.Sprintf(".%s-%d.json", name, time.Now().UnixNano()))
	if err := os.WriteFile(f, b, 0600); err != nil {
		return nil, ""
	}
	cmd := exec.Command(bin, append(args, f)...)
	cmd.Dir = dir
	hideWindow(cmd)
	cmd.Stdout = logWriter{prefix: "[" + name + "] "}
	cmd.Stderr = logWriter{prefix: "[" + name + "] "}
	if err := cmd.Start(); err != nil {
		appendLog(fmt.Sprintf("auto-test: start %s FAILED: %v", name, err))
		os.Remove(f)
		return nil, ""
	}
	return cmd, f
}

// pickFastest: fastest alive; hysteresis keeps current pick unless it is
// dead or >20%+50ms slower than best (avoids restart flapping).
func pickFastest(lat []int, current int) int {
	best := -1
	for i, ms := range lat {
		if ms >= 0 && (best < 0 || ms < lat[best]) {
			best = i
		}
	}
	if best < 0 {
		return -1
	}
	if current >= 0 && current < len(lat) && lat[current] >= 0 &&
		lat[current] <= lat[best]*12/10+50 {
		return current
	}
	return best
}

func testSlotAuto(idx int, why string) {
	mu.Lock()
	if slotTesting[idx] || len(state.Slots[idx].Nodes) == 0 {
		mu.Unlock()
		return
	}
	slotTesting[idx] = true
	nodes := append([]Node{}, state.Slots[idx].Nodes...)
	current := state.Slots[idx].NodeIndex
	mu.Unlock()

	lat, _ := testNodes(nodes)

	mu.Lock()
	slotTesting[idx] = false
	slot := &state.Slots[idx]
	// nodes may have been replaced mid-test; only apply if same count
	if len(slot.Nodes) != len(nodes) {
		mu.Unlock()
		return
	}
	slot.Latencies = lat
	slot.Statuses = make([]string, len(lat))
	alive := 0
	for i, ms := range lat {
		switch {
		case ms >= 0:
			slot.Statuses[i] = fmt.Sprintf("%dms", ms)
			alive++
		case ms == -2:
			slot.Statuses[i] = "h3-only skip"
		default:
			slot.Statuses[i] = "dead"
		}
	}
	slot.LastTest = time.Now().Unix()
	pick := pickFastest(lat, current)
	if pick < 0 {
		// Every node failed this round: keep the current pick serving.
		// A test-harness/echo outage must never switch to a dead node.
		appendLog(fmt.Sprintf("slot %d auto (%s): WARNING all %d node(s) failed test; keeping current pick %q serving — see auto-test dead reasons above",
			idx+1, why, len(nodes), nodes[slot.NodeIndex].Name))
	}
	switched := false
	if pick >= 0 && slot.Auto && pick != slot.NodeIndex {
		appendLog(fmt.Sprintf("slot %d auto (%s): switch %q -> %q (%dms), %d/%d alive",
			idx+1, why, nodes[slot.NodeIndex].Name, nodes[pick].Name, lat[pick], alive, len(nodes)))
		slot.NodeIndex = pick
		switched = true
	} else if pick >= 0 {
		appendLog(fmt.Sprintf("slot %d auto (%s): keep %q, %d/%d alive",
			idx+1, why, nodes[slot.NodeIndex].Name, alive, len(nodes)))
	}
	saveState()
	if switched && slot.Enabled {
		applyLocked()
	}
	mu.Unlock()
}

func handleTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int `json:"index"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Index < 0 || req.Index >= numSlots {
		http.Error(w, "bad request", 400)
		return
	}
	// synchronous: UI shows "testing…" (bounded by batches x 12s)
	testSlotAuto(req.Index, "manual")
	mu.Lock()
	defer mu.Unlock()
	writeJSON(w, map[string]interface{}{"slots": views()})
}
