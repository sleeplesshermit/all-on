// Gatling Guns — six local SOCKS5 ports, each bound to its own proxy node.
// One Concord (Rust) core process serves all slots. See README.md.
package main

import (
	"bufio"
	"crypto/tls"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed ui.html
var uiHTML []byte

//go:embed favicon.png
var faviconPNG []byte

const version = "v1.5.3"
const numSlots = 6
const defaultBasePort = 9090

type Slot struct {
	Input     string        `json:"input"`
	Port      int           `json:"port"`
	Enabled   bool          `json:"enabled"`
	NodeIndex int           `json:"nodeIndex"`
	Nodes     []Node        `json:"nodes,omitempty"`
	Error     string        `json:"error,omitempty"`
	Auto      bool          `json:"auto,omitempty"`
	Latencies []int         `json:"latencies,omitempty"` // ms; -1 dead
	Statuses  []string      `json:"statuses,omitempty"`
	LastTest  int64         `json:"lastTest,omitempty"` // unix seconds
	Forward   ForwardConfig `json:"forward,omitempty"`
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

// ---- unified log: gatling.log next to exe, capped ~1MB ----
var logMu sync.Mutex
var logBuf []string

type logWriter struct{ prefix string }

func (w logWriter) Write(b []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			appendLog(w.prefix + line)
		}
	}
	return len(b), nil
}
func appendLog(line string) {
	stamp := time.Now().Format("2006-01-02 15:04:05")
	entry := stamp + " " + line
	logMu.Lock()
	defer logMu.Unlock()
	logBuf = append(logBuf, entry)
	if len(logBuf) > 500 {
		logBuf = logBuf[len(logBuf)-500:]
	}
	f, err := os.OpenFile(filepath.Join(dir, "gatling.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Truncate(0)
		f.Seek(0, 0)
	}
	fmt.Fprintln(f, entry)
}
func logTail(n int) []string {
	logMu.Lock()
	defer logMu.Unlock()
	// merge on-disk tail (covers pre-restart) if buffer short
	if len(logBuf) >= n {
		return append([]string{}, logBuf[len(logBuf)-n:]...)
	}
	return append([]string{}, logBuf...)
}

func statePath() string       { return filepath.Join(dir, "gatling.json") }
func legacyStatePath() string { return filepath.Join(dir, "allon.json") } // pre-v1.3 name, read-only fallback
func getenvAny(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}
func configPath() string { return filepath.Join(dir, "concord.yaml") }
func corePath() string {
	name := "concord"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if p := getenvAny("GATLING_CORE", "ALLON_CORE"); p != "" {
		return p
	}
	return filepath.Join(dir, name)
}
func coreAvailable() bool { _, err := os.Stat(corePath()); return err == nil }

// coreHome is Concord's home dir (geodata/cache), kept in a subfolder
// so the core does not scatter files next to the exe.
func coreHome() string {
	h := filepath.Join(dir, "concord-home")
	os.MkdirAll(h, 0700)
	return h
}

func loadState() {
	for i := range state.Slots {
		state.Slots[i].Port = defaultBasePort + i // fresh install: 9090-9095
	}
	b, err := os.ReadFile(statePath())
	if err != nil {
		b, err = os.ReadFile(legacyStatePath()) // migrate pre-v1.3 allon.json
		if err == nil {
			appendLog("migrating state from allon.json (kept untouched; new saves go to gatling.json)")
		}
	}
	if err == nil {
		var s State // a 5-slot file fills slots 1-5; slot 6 stays zero
		if json.Unmarshal(b, &s) == nil {
			state = s
			used := map[int]bool{}
			for _, sl := range state.Slots {
				if sl.Port != 0 {
					used[sl.Port] = true
				}
			}
			for i := range state.Slots {
				kept := state.Slots[i].Nodes[:0]
				for j := range state.Slots[i].Nodes {
					if state.Slots[i].Nodes[j].ensureProxy() {
						kept = append(kept, state.Slots[i].Nodes[j])
					}
				}
				state.Slots[i].Nodes = kept
				if state.Slots[i].NodeIndex >= len(kept) {
					state.Slots[i].NodeIndex = 0
				}
			}
			for i := range state.Slots {
				if state.Slots[i].Port == 0 {
					// first free port >= 9090 (avoids clashing with
					// migrated custom ports, e.g. an existing 9095)
					p := defaultBasePort
					for used[p] {
						p++
					}
					state.Slots[i].Port = p
					used[p] = true
				}
			}
		}
	}
}

func saveState() {
	b, _ := json.MarshalIndent(state, "", "  ")
	os.WriteFile(statePath(), b, 0600)
}

// dnsConfig builds the Concord DNS section. Proxy *server* hostnames must
// resolve through plain local DNS (AliDNS/DNSPod, same as the system
// resolver): v1.4.0 resolved them only via Cloudflare/Google DoH, which
// is blocked from mainland China, so every hostname node (incl. Argo,
// hostname-only) tested dead while IP-literal nodes stayed alive.
// Target domains still go fake-ip and resolve at the exit.
func dnsConfig(serverHosts []string) map[string]interface{} {
	dns := map[string]interface{}{
		"enable": true, "ipv6": true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
		"nameserver":              []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		"default-nameserver":      []string{"223.5.5.5", "1.1.1.1"},
		"proxy-server-nameserver": []string{"223.5.5.5", "119.29.29.29"},
	}
	if len(serverHosts) > 0 {
		dns["fake-ip-filter"] = serverHosts
	}
	return dns
}

// serverHostOf returns the dial hostname of a proxy entry, or "" for
// IP-literal servers (which need no DNS).
func serverHostOf(proxy map[string]interface{}) string {
	s, _ := proxy["server"].(string)
	if s == "" || net.ParseIP(s) != nil {
		return ""
	}
	return s
}

// buildConfig renders the Concord (Clash) profile: one proxy entry per
// enabled slot plus a SOCKS listener pinned to it. Proxy names are made
// unique per slot. DNS uses fake-ip: SOCKS domain requests are dialed
// by name through the slot outbound, so target resolution happens at
// the exit, not locally (v1.3 parity: no local DNS leak).
func buildConfig() (map[string]interface{}, int) {
	var proxies, listeners []interface{}
	var serverHosts []string
	active := 0
	for i, slot := range state.Slots {
		if !slot.Enabled || len(slot.Nodes) == 0 {
			continue
		}
		idx := slot.NodeIndex
		if idx < 0 || idx >= len(slot.Nodes) {
			idx = 0
		}
		node := slot.Nodes[idx]
		if len(node.Proxy) == 0 {
			state.Slots[i].Error = "node has no usable proxy entry — re-apply the slot input"
			continue
		}
		name := fmt.Sprintf("slot%d-%s", i+1, node.Name)
		proxy := map[string]interface{}{}
		for k, v := range node.Proxy {
			proxy[k] = v
		}
		proxy["name"] = name
		proxies = append(proxies, proxy)
		if h := serverHostOf(proxy); h != "" {
			serverHosts = append(serverHosts, h)
		}
		listeners = append(listeners, map[string]interface{}{
			"name": fmt.Sprintf("slot-%d", i+1), "type": "socks",
			"listen": "127.0.0.1", "port": slot.Port, "udp": true, "proxy": name,
		})
		active++
	}
	cfg := map[string]interface{}{
		"mixed-port":          0,
		"allow-lan":           false,
		"mode":                "rule",
		"log-level":           "info",
		"ipv6":                true,
		"unified-delay":       true,
		"tcp-concurrent":      true,
		"external-controller": "",
		"dns":                 dnsConfig(serverHosts),
		"proxies":             proxies,
		"listeners":           listeners,
		"rules":               []string{"MATCH,DIRECT"},
	}
	return cfg, active
}

// applyLocked (re)starts Concord to match current state. Caller holds mu.
func applyLocked() {
	stopCoreLocked()
	cfg, active := buildConfig()
	appendLog(fmt.Sprintf("apply: %d active slot(s), core=concord", active))
	if b, err := yaml.Marshal(cfg); err == nil {
		os.WriteFile(configPath(), b, 0600)
	} else {
		appendLog(fmt.Sprintf("config marshal FAILED: %v", err))
	}
	if active == 0 {
		appendLog("no active slots; core stopped")
		syncForwardsLocked()
		return
	}
	if !coreAvailable() {
		appendLog("concord core missing next to GatlingGuns.exe — slots cannot start")
		for i := range state.Slots {
			if state.Slots[i].Enabled {
				state.Slots[i].Error = "concord.exe missing next to GatlingGuns.exe"
			}
		}
		syncForwardsLocked()
		return
	}
	syncForwardsLocked()
	stop := make(chan struct{})
	coreStop = stop
	go supervise("concord", corePath(), []string{"run", "-c", configPath(), "-d", coreHome()}, "concord.log", stop, &coreCmd)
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

// supervise runs a core and restarts it on crash until stop closes.
func supervise(name, bin string, args []string, logName string, stop chan struct{}, slot **exec.Cmd) {
	for {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		hideWindow(cmd)
		cmd.Stdout = logWriter{prefix: "[" + name + "] "}
		cmd.Stderr = logWriter{prefix: "[" + name + "] "}
		mu.Lock()
		*slot = cmd
		mu.Unlock()
		err := cmd.Start()
		if err != nil {
			appendLog(fmt.Sprintf("start %s FAILED: %v (bin=%s)", name, err, bin))
			return
		}
		appendLog(fmt.Sprintf("%s started (pid %d)", name, cmd.Process.Pid))
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-stop:
			cmd.Process.Kill()
			<-done
			return
		case err := <-done:
			appendLog(fmt.Sprintf("%s exited (%v); restarting in 2s — see [%s] lines above for cause", name, err, name))
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// echoOverride: GATLING_ECHO= (legacy ALLON_ECHO also accepted) host:port/path (testing / self-hosted echo).
func echoOverride() (string, int, string, bool) {
	v := getenvAny("GATLING_ECHO", "ALLON_ECHO")
	if v == "" {
		return "", 0, "", false
	}
	hostport, path := v, "/"
	if i := strings.Index(v, "/"); i >= 0 {
		hostport, path = v[:i], v[i:]
	}
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", 0, "", false
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, "", false
	}
	return h, n, path, true
}

// echoEndpoint is one exit-IP echo service reached through a SOCKS port.
type echoEndpoint struct {
	host, path string
	port       int
	trace      bool
	useTLS     bool
}

// echoEndpoints: shared by Check-exit-IP and auto-test so both judge a
// node by exactly the same path. IP-literal endpoint first (bypasses DNS,
// so a DNS/DoH problem cannot mask a working node) — but over HTTPS:
// http://1.1.1.1/cdn-cgi/trace answers 301, not 200, which made v1.2.0
// auto-test mark every node dead while Check-exit-IP quietly fell back
// to ipify and succeeded.
func echoEndpoints() []echoEndpoint {
	eps := []echoEndpoint{
		{"1.1.1.1", "/cdn-cgi/trace", 443, true, true},
		{"api.ipify.org", "/", 80, false, false},
		{"ifconfig.me", "/ip", 80, false, false},
		{"checkip.amazonaws.com", "/", 80, false, false},
	}
	if h, p, path, ok := echoOverride(); ok {
		eps = []echoEndpoint{{h, path, p, false, false}}
	}
	return eps
}

// probeEcho tries echo endpoints through a SOCKS port until one answers
// or the budget runs out. Returns exit IP, elapsed ms, last error.
func probeEcho(socksPort int, budget time.Duration) (string, int64, error) {
	deadline := time.Now().Add(budget)
	var errs []string
	for _, e := range echoEndpoints() {
		remain := time.Until(deadline)
		if remain <= 0 {
			break
		}
		start := time.Now()
		ip, err := socksHTTP(socksPort, e, remain)
		if err == nil && ip != "" {
			return ip, time.Since(start).Milliseconds(), nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", e.host, err))
	}
	return "", 0, fmt.Errorf("all echo endpoints failed [%s]", strings.Join(errs, "; "))
}

func checkSlot(port int) (string, int64, error) {
	// Generous per-endpoint budget: 25s each, matching v1.1.1 behaviour.
	var errs []string
	for _, e := range echoEndpoints() {
		start := time.Now()
		ip, err := socksHTTP(port, e, 25*time.Second)
		if err == nil && ip != "" {
			return ip, time.Since(start).Milliseconds(), nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", e.host, err))
		appendLog(fmt.Sprintf("check via %s failed: %v", e.host, err))
	}
	return "", 0, fmt.Errorf("all echo endpoints failed [%s]", strings.Join(errs, "; "))
}

func socksHTTP(socksPort int, e echoEndpoint, timeout time.Duration) (string, error) {
	host, port, path, trace := e.host, e.port, e.path, e.trace
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("connect local socks 127.0.0.1:%d (core running?): %w", socksPort, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return "", fmt.Errorf("socks greeting write: %w", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", fmt.Errorf("socks greeting read: %w", err)
	}
	if buf[0] != 5 || buf[1] != 0 {
		return "", fmt.Errorf("socks greeting rejected %v", buf)
	}
	var req []byte
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append([]byte{5, 1, 0, 1}, ip.To4()...)
	} else {
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return "", fmt.Errorf("socks connect write: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("socks connect read (node/core dropped connection): %w", err)
	}
	if head[1] != 0 {
		return "", fmt.Errorf("socks connect refused by core, reply code %d", head[1])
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
	var rw net.Conn = conn
	if e.useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			return "", fmt.Errorf("TLS handshake to echo %s via node: %w", host, err)
		}
		rw = tc
	}
	fmt.Fprintf(rw, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: GatlingGuns-check\r\n\r\n", path, host)
	br := bufio.NewReader(rw)
	status, err := br.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read HTTP response via node: %w", err)
	}
	if !strings.Contains(status, " 200") {
		return "", fmt.Errorf("echo endpoint HTTP status %q", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	body, _ := io.ReadAll(io.LimitReader(br, 4096))
	text := strings.TrimSpace(string(body))
	if trace {
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "ip=") {
				return strings.TrimSpace(line[3:]), nil
			}
		}
		return "", fmt.Errorf("trace response had no ip= line")
	}
	if net.ParseIP(text) == nil {
		return "", fmt.Errorf("echo response not an IP: %.60q", text)
	}
	return text, nil
}

// ---- HTTP API ----

type slotView struct {
	Index        int           `json:"index"`
	Input        string        `json:"input"`
	Port         int           `json:"port"`
	Enabled      bool          `json:"enabled"`
	NodeIndex    int           `json:"nodeIndex"`
	NodeNames    []string      `json:"nodeNames"`
	Core         string        `json:"core"`
	Error        string        `json:"error,omitempty"`
	Auto         bool          `json:"auto"`
	Latencies    []int         `json:"latencies"`
	Statuses     []string      `json:"statuses"`
	LastTest     string        `json:"lastTest,omitempty"`
	Testing      bool          `json:"testing"`
	Forward      ForwardConfig `json:"forward"`
	ForwardError string        `json:"forwardError,omitempty"`
	ForwardOn    bool          `json:"forwardOn"`
	PortNote     string        `json:"portNote,omitempty"`
}

func views() []slotView {
	var out []slotView
	for i, s := range state.Slots {
		v := slotView{Index: i, Input: s.Input, Port: s.Port, Enabled: s.Enabled,
			NodeIndex: s.NodeIndex, Error: s.Error, NodeNames: []string{},
			Auto: s.Auto, Latencies: s.Latencies, Statuses: s.Statuses, Testing: slotTesting[i],
			Forward: s.Forward, ForwardError: forwardErrs[i], ForwardOn: forwards[i] != nil, PortNote: slotPortNote(i)}
		if s.LastTest > 0 {
			v.LastTest = time.Unix(s.LastTest, 0).Format("15:04:05")
		}
		for _, n := range s.Nodes {
			v.NodeNames = append(v.NodeNames, n.Name)
		}
		v.Core = "concord"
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
	writeJSON(w, map[string]interface{}{"slots": views(), "version": version})
}

func handleSlot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index     int           `json:"index"`
		Input     string        `json:"input"`
		Port      int           `json:"port"`
		Enabled   bool          `json:"enabled"`
		NodeIndex int           `json:"nodeIndex"`
		Auto      bool          `json:"auto"`
		Forward   ForwardConfig `json:"forward"`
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
	prevInput := slot.Input
	slot.Input = req.Input
	if req.Port > 0 {
		slot.Port = req.Port
	}
	slot.Enabled = req.Enabled
	slot.Auto = req.Auto
	slot.Forward = req.Forward
	slot.Forward.Dest = strings.TrimSpace(slot.Forward.Dest)
	// Keep last auto pick when input unchanged; manual pick arrives with Auto=false.
	if !(req.Auto && prevInput == req.Input && slot.NodeIndex < len(nodes)) {
		slot.NodeIndex = req.NodeIndex
	}
	slot.Error = ""
	if resolveErr != nil {
		slot.Error = resolveErr.Error()
		slot.Nodes = nil
	} else {
		slot.Nodes = nodes
		if slot.NodeIndex >= len(nodes) {
			slot.NodeIndex = 0
		}
		if len(slot.Latencies) != len(nodes) {
			slot.Latencies = nil
			slot.Statuses = nil
			slot.LastTest = 0
		}
	}
	if resolveErr != nil {
		appendLog(fmt.Sprintf("slot %d resolve FAILED: %v", req.Index+1, resolveErr))
	} else if len(nodes) > 0 {
		appendLog(fmt.Sprintf("slot %d resolved %d node(s), selected #%d core=concord enabled=%v port=%d", req.Index+1, len(nodes), slot.NodeIndex, slot.Enabled, slot.Port))
	}
	saveState()
	applyLocked()
	idx := req.Index
	auto := slot.Auto && slot.Enabled && len(slot.Nodes) > 1
	writeJSON(w, map[string]interface{}{"slots": views(), "version": version})
	mu.Unlock()
	if auto {
		go testSlotAuto(idx, "apply")
	}
	// handleSlot historically returned under lock via defer; emulate:
	mu.Lock()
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
		appendLog(fmt.Sprintf("slot %d check FAILED port=%d: %v", req.Index+1, port, err))
		mu.Lock()
		auto := state.Slots[req.Index].Auto && state.Slots[req.Index].Enabled
		mu.Unlock()
		if auto {
			go testSlotAuto(req.Index, "check-failed")
		}
		writeJSON(w, map[string]interface{}{"error": err.Error() + " — open Log below for core-side cause"})
		return
	}
	appendLog(fmt.Sprintf("slot %d check OK exit=%s %dms", req.Index+1, strings.TrimSpace(ip), ms))
	writeJSON(w, map[string]interface{}{"ip": ip, "ms": ms})
}

// handleQuit stops the core and exits — the clean way out, since there is
// no tray icon and closing the tab leaves the proxies running.
func handleLog(w http.ResponseWriter, r *http.Request) {
	lines := logTail(200)
	if len(lines) == 0 {
		if b, err := os.ReadFile(filepath.Join(dir, "gatling.log")); err == nil {
			all := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
			if len(all) > 200 {
				all = all[len(all)-200:]
			}
			lines = all
		}
	}
	writeJSON(w, map[string]interface{}{"lines": lines})
}

func handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	writeJSON(w, map[string]interface{}{"quitting": true})
	go func() {
		time.Sleep(250 * time.Millisecond) // let the response flush
		mu.Lock()
		stopForwardsLocked()
		stopCoreLocked()
		mu.Unlock()
		log.Printf("quit via UI; core stopped")
		os.Exit(0)
	}()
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
	if d := getenvAny("GATLING_DIR", "ALLON_DIR"); d != "" {
		dir = d
	}
	log.SetFlags(0)
	log.SetOutput(logWriter{prefix: "[app] "})
	appendLog("Gatling Guns " + version + " starting, dir=" + dir)
	loadState()
	mu.Lock()
	applyLocked() // last auto pick serves immediately; test in background
	mu.Unlock()
	go autoLoop()
	for i, s := range state.Slots {
		if s.Auto && s.Enabled && len(s.Nodes) > 1 {
			go testSlotAuto(i, "startup")
		}
	}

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
	mux.HandleFunc("/api/test", handleTest)
	mux.HandleFunc("/api/quit", handleQuit)
	mux.HandleFunc("/api/log", handleLog)
	addr := fmt.Sprintf("127.0.0.1:%d", uiPort)
	url := "http://" + addr + "/"
	log.Printf("Gatling Guns UI at %s (dir %s)", url, dir)
	if !*noOpen {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(url)
		}()
	}
	if err := http.ListenAndServe(addr, mux); err != nil {
		// Most likely a second double-click while already running:
		// just reopen the UI instead of dying silently.
		log.Printf("UI server: %v (already running? reopening UI)", err)
		openBrowser(url)
		time.Sleep(500 * time.Millisecond)
	}
}
