// All On — five local SOCKS5 ports, each bound to its own proxy node.
// One sing-box core process serves all slots. See README.md.
package main

import (
	"bufio"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

//go:embed favicon.png
var faviconPNG []byte

const numSlots = 5

type Slot struct {
	Input     string `json:"input"`
	Port      int    `json:"port"`
	Enabled   bool   `json:"enabled"`
	NodeIndex int    `json:"nodeIndex"`
	Nodes     []Node `json:"nodes,omitempty"`
	Error     string `json:"error,omitempty"`
}

type State struct {
	Slots [numSlots]Slot `json:"slots"`
}

var (
	dir      string
	state    State
	mu       sync.Mutex
	coreCmd  *exec.Cmd
	coreStop chan struct{}
	uiPort   = 19001
)

func statePath() string  { return filepath.Join(dir, "allon.json") }
func configPath() string { return filepath.Join(dir, "singbox.json") }
func corePath() string {
	name := "sing-box"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if p := os.Getenv("ALLON_CORE"); p != "" {
		return p
	}
	return filepath.Join(dir, name)
}

func loadState() {
	for i := range state.Slots {
		state.Slots[i].Port = 9001 + i
	}
	b, err := os.ReadFile(statePath())
	if err == nil {
		var s State
		if json.Unmarshal(b, &s) == nil {
			state = s
			for i := range state.Slots {
				if state.Slots[i].Port == 0 {
					state.Slots[i].Port = 9001 + i
				}
			}
		}
	}
}

func saveState() {
	b, _ := json.MarshalIndent(state, "", "  ")
	os.WriteFile(statePath(), b, 0600)
}

// buildConfig renders the sing-box config for all enabled slots with a node.
func buildConfig() (map[string]interface{}, int) {
	var inbounds, outbounds, rules, dnsServers, dnsRules []interface{}
	active := 0
	for i, slot := range state.Slots {
		if !slot.Enabled || len(slot.Nodes) == 0 {
			continue
		}
		idx := slot.NodeIndex
		if idx < 0 || idx >= len(slot.Nodes) {
			idx = 0
		}
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		dnsTag := fmt.Sprintf("dns-%d", i)
		inbounds = append(inbounds, map[string]interface{}{
			"type": "socks", "tag": inTag, "listen": "127.0.0.1", "listen_port": slot.Port,
		})
		out := map[string]interface{}{}
		for k, v := range slot.Nodes[idx].Outbound {
			out[k] = v
		}
		out["tag"] = outTag
		outbounds = append(outbounds, out)
		rules = append(rules, map[string]interface{}{"inbound": []string{inTag}, "outbound": outTag})
		// Remote DNS resolved through this slot's own outbound: no local leak.
		dnsServer := map[string]interface{}{"type": "https", "tag": dnsTag, "server": "1.1.1.1"}
		if out["type"] != "direct" {
			dnsServer["detour"] = outTag
		}
		dnsServers = append(dnsServers, dnsServer)
		dnsRules = append(dnsRules, map[string]interface{}{"inbound": []string{inTag}, "server": dnsTag})
		active++
	}
	outbounds = append(outbounds, map[string]interface{}{"type": "direct", "tag": "direct"})
	// Bootstrap resolver for node server domains only; target domains use
	// the per-slot remote DNS above.
	dnsServers = append(dnsServers, map[string]interface{}{"type": "local", "tag": "dns-local"})
	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"dns":       map[string]interface{}{"servers": dnsServers, "rules": dnsRules, "final": firstDNSTag(dnsServers)},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]interface{}{"rules": rules, "final": "direct", "default_domain_resolver": "dns-local"},
	}
	return cfg, active
}

func firstDNSTag(servers []interface{}) string {
	if len(servers) == 0 {
		return "local"
	}
	return servers[0].(map[string]interface{})["tag"].(string)
}

// applyLocked (re)starts sing-box to match current state. Caller holds mu.
func applyLocked() {
	stopCoreLocked()
	cfg, active := buildConfig()
	b, _ := json.MarshalIndent(cfg, "", "  ")
	os.WriteFile(configPath(), b, 0600)
	if active == 0 {
		log.Printf("no active slots; core stopped")
		return
	}
	stop := make(chan struct{})
	coreStop = stop
	go supervise(stop)
}

func stopCoreLocked() {
	if coreStop != nil {
		close(coreStop)
		coreStop = nil
	}
	if coreCmd != nil && coreCmd.Process != nil {
		coreCmd.Process.Kill()
		coreCmd = nil
	}
}

// supervise runs sing-box and restarts it on crash until stop closes.
func supervise(stop chan struct{}) {
	for {
		cmd := exec.Command(corePath(), "run", "-c", configPath())
		cmd.Dir = dir
		logFile, _ := os.OpenFile(filepath.Join(dir, "sing-box.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		mu.Lock()
		coreCmd = cmd
		mu.Unlock()
		err := cmd.Start()
		if err != nil {
			log.Printf("start sing-box: %v", err)
			if logFile != nil {
				logFile.Close()
			}
			return
		}
		log.Printf("sing-box started (pid %d)", cmd.Process.Pid)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-stop:
			cmd.Process.Kill()
			<-done
			if logFile != nil {
				logFile.Close()
			}
			return
		case err := <-done:
			if logFile != nil {
				logFile.Close()
			}
			log.Printf("sing-box exited (%v); restarting in 2s", err)
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// checkSlot dials api.ipify.org through the slot's SOCKS5 port.
func checkSlot(port int) (string, int64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return "", 0, fmt.Errorf("connect socks: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	// SOCKS5 greeting + CONNECT api.ipify.org:80
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return "", 0, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[0] != 5 || buf[1] != 0 {
		return "", 0, fmt.Errorf("socks greeting failed")
	}
	host := "api.ipify.org"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], 80)
	req = append(req, p[:]...)
	if _, err := conn.Write(req); err != nil {
		return "", 0, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil || head[1] != 0 {
		return "", 0, fmt.Errorf("socks connect failed (code %d)", head[1])
	}
	switch head[3] {
	case 1:
		io.CopyN(io.Discard, conn, 4+2)
	case 3:
		l := make([]byte, 1)
		io.ReadFull(conn, l)
		io.CopyN(io.Discard, conn, int64(l[0])+2)
	case 4:
		io.CopyN(io.Discard, conn, 16+2)
	}
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return "", 0, err
	}
	_ = status
	// skip headers
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	body, _ := io.ReadAll(io.LimitReader(br, 256))
	ip := string(body)
	return ip, time.Since(start).Milliseconds(), nil
}

// ---- HTTP API ----

type slotView struct {
	Index     int      `json:"index"`
	Input     string   `json:"input"`
	Port      int      `json:"port"`
	Enabled   bool     `json:"enabled"`
	NodeIndex int      `json:"nodeIndex"`
	NodeNames []string `json:"nodeNames"`
	Error     string   `json:"error,omitempty"`
}

func views() []slotView {
	var out []slotView
	for i, s := range state.Slots {
		v := slotView{Index: i, Input: s.Input, Port: s.Port, Enabled: s.Enabled,
			NodeIndex: s.NodeIndex, Error: s.Error, NodeNames: []string{}}
		for _, n := range s.Nodes {
			v.NodeNames = append(v.NodeNames, n.Name)
		}
		out = append(out, v)
	}
	return out
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func handleState(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	writeJSON(w, map[string]interface{}{"slots": views()})
}

func handleSlot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index     int    `json:"index"`
		Input     string `json:"input"`
		Port      int    `json:"port"`
		Enabled   bool   `json:"enabled"`
		NodeIndex int    `json:"nodeIndex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Index < 0 || req.Index >= numSlots {
		http.Error(w, "bad request", 400)
		return
	}
	// Resolve outside the lock (subscription fetch can be slow).
	var nodes []Node
	var resolveErr error
	if req.Input != "" {
		nodes, resolveErr = ResolveInput(req.Input)
	}
	mu.Lock()
	defer mu.Unlock()
	slot := &state.Slots[req.Index]
	slot.Input = req.Input
	if req.Port > 0 {
		slot.Port = req.Port
	}
	slot.Enabled = req.Enabled
	slot.NodeIndex = req.NodeIndex
	slot.Error = ""
	if resolveErr != nil {
		slot.Error = resolveErr.Error()
		slot.Nodes = nil
	} else {
		slot.Nodes = nodes
		if slot.NodeIndex >= len(nodes) {
			slot.NodeIndex = 0
		}
	}
	saveState()
	applyLocked()
	writeJSON(w, map[string]interface{}{"slots": views()})
}

func handleCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int `json:"index"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Index < 0 || req.Index >= numSlots {
		http.Error(w, "bad request", 400)
		return
	}
	mu.Lock()
	port := state.Slots[req.Index].Port
	mu.Unlock()
	ip, ms, err := checkSlot(port)
	if err != nil {
		writeJSON(w, map[string]interface{}{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ip": ip, "ms": ms})
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start()
}

func main() {
	noOpen := flag.Bool("no-open", false, "do not open the UI in a browser")
	flag.IntVar(&uiPort, "ui-port", 19001, "local UI port")
	flag.Parse()

	exe, err := os.Executable()
	if err == nil {
		dir = filepath.Dir(exe)
	} else {
		dir, _ = os.Getwd()
	}
	if d := os.Getenv("ALLON_DIR"); d != "" {
		dir = d
	}
	logFile, _ := os.OpenFile(filepath.Join(dir, "allon.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if logFile != nil {
		log.SetOutput(io.MultiWriter(os.Stderr, logFile))
	}
	loadState()
	mu.Lock()
	applyLocked()
	mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/favicon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(faviconPNG)
	})
	mux.HandleFunc("/api/state", handleState)
	mux.HandleFunc("/api/slot", handleSlot)
	mux.HandleFunc("/api/check", handleCheck)
	addr := fmt.Sprintf("127.0.0.1:%d", uiPort)
	url := "http://" + addr + "/"
	log.Printf("All On UI at %s (dir %s)", url, dir)
	if !*noOpen {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(url)
		}()
	}
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("UI server: %v (already running?)", err)
	}
}
