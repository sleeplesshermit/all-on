package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Node is one resolved proxy node: display name + a Clash/mihomo proxy
// entry, handed to the Concord core as-is. The legacy fields decode
// v1.3-and-earlier gatling.json/allon.json state (sing-box outbound /
// xray outbound) and are converted to Proxy on load, then dropped.
type Node struct {
	Name     string                 `json:"name"`
	Proxy    map[string]interface{} `json:"proxy,omitempty"`
	Core     string                 `json:"core,omitempty"`     // legacy, decode-only
	H3Only   bool                   `json:"h3Only,omitempty"`   // legacy, decode-only
	Outbound map[string]interface{} `json:"outbound,omitempty"` // legacy sing-box, decode-only
	Xray     map[string]interface{} `json:"xray,omitempty"`     // legacy xray, decode-only
}

// ensureProxy converts a legacy (pre-v1.4) node to a Clash proxy entry.
func (n *Node) ensureProxy() bool {
	if len(n.Proxy) > 0 {
		n.Core, n.H3Only, n.Outbound, n.Xray = "", false, nil, nil
		return true
	}
	var p map[string]interface{}
	if len(n.Xray) > 0 {
		p = xrayToClash(n.Xray)
	} else if len(n.Outbound) > 0 {
		p = singboxToClash(n.Outbound)
	}
	if len(p) == 0 {
		return false
	}
	n.Proxy = p
	n.Core, n.H3Only, n.Outbound, n.Xray = "", false, nil, nil
	return true
}

func asMap(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	return nil
}
func asStr(v interface{}) string {
	switch s := v.(type) {
	case string:
		return s
	case float64:
		return strconv.Itoa(int(s))
	case int:
		return strconv.Itoa(s)
	case bool:
		return strconv.FormatBool(s)
	}
	return ""
}
func asInt(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}
func asBool(v interface{}) bool { b, _ := v.(bool); return b }

// singboxToClash converts a v1.3 sing-box outbound object to Clash form.
func singboxToClash(o map[string]interface{}) map[string]interface{} {
	typ := asStr(o["type"])
	p := map[string]interface{}{"server": o["server"], "port": asInt(o["server_port"]), "udp": true}
	switch typ {
	case "vless":
		p["type"], p["uuid"] = "vless", o["uuid"]
		if f := asStr(o["flow"]); f != "" {
			p["flow"] = f
		}
	case "vmess":
		p["type"], p["uuid"] = "vmess", o["uuid"]
		p["alterId"] = asInt(o["alter_id"])
		p["cipher"] = asStr(o["security"])
		if p["cipher"] == "" {
			p["cipher"] = "auto"
		}
	case "trojan":
		p["type"], p["password"] = "trojan", o["password"]
	case "shadowsocks":
		p["type"], p["cipher"], p["password"] = "ss", o["method"], o["password"]
	case "hysteria2":
		p["type"], p["password"] = "hysteria2", o["password"]
		if ob := asMap(o["obfs"]); ob != nil {
			p["obfs"], p["obfs-password"] = ob["type"], ob["password"]
		}
	default:
		return nil
	}
	if tls := asMap(o["tls"]); tls != nil && asBool(tls["enabled"]) {
		if typ != "hysteria2" && typ != "trojan" {
			p["tls"] = true
		}
		if sni := asStr(tls["server_name"]); sni != "" {
			p["servername"] = sni
			if typ == "trojan" || typ == "hysteria2" {
				p["sni"] = sni
			}
		}
		if asBool(tls["insecure"]) {
			p["skip-cert-verify"] = true
		}
		if alpn := tls["alpn"]; alpn != nil {
			p["alpn"] = alpn
		}
		if utls := asMap(tls["utls"]); utls != nil {
			if fp := asStr(utls["fingerprint"]); fp != "" {
				p["client-fingerprint"] = fp
			}
		}
		if r := asMap(tls["reality"]); r != nil && asBool(r["enabled"]) {
			p["reality-opts"] = map[string]interface{}{
				"public-key": r["public_key"], "short-id": r["short_id"]}
		}
	}
	if tr := asMap(o["transport"]); tr != nil {
		switch asStr(tr["type"]) {
		case "ws":
			p["network"] = "ws"
			opts := map[string]interface{}{}
			if path := asStr(tr["path"]); path != "" {
				opts["path"] = path
			}
			if h := asMap(tr["headers"]); h != nil {
				opts["headers"] = h
			}
			p["ws-opts"] = opts
		case "grpc":
			p["network"] = "grpc"
			p["grpc-opts"] = map[string]interface{}{"grpc-service-name": tr["service_name"]}
		case "httpupgrade":
			p["network"] = "httpupgrade"
			p["httpupgrade-opts"] = map[string]interface{}{"path": tr["path"], "host": tr["host"]}
		}
	}
	return p
}

// xrayToClash converts a v1.3 xray VLESS+XHTTP outbound to Clash form.
// XHTTP alpn is preserved, so h3-only nodes now dial over QUIC natively.
func xrayToClash(x map[string]interface{}) map[string]interface{} {
	settings := asMap(x["settings"])
	vnext, _ := settings["vnext"].([]interface{})
	if len(vnext) == 0 {
		return nil
	}
	vn := asMap(vnext[0])
	users, _ := vn["users"].([]interface{})
	if len(users) == 0 {
		return nil
	}
	user := asMap(users[0])
	p := map[string]interface{}{
		"type": "vless", "server": vn["address"], "port": asInt(vn["port"]),
		"uuid": user["id"], "udp": true, "network": "xhttp",
	}
	if f := asStr(user["flow"]); f != "" {
		p["flow"] = f
	}
	stream := asMap(x["streamSettings"])
	if xh := asMap(stream["xhttpSettings"]); xh != nil {
		opts := map[string]interface{}{}
		for _, k := range []string{"path", "host", "mode"} {
			if v := asStr(xh[k]); v != "" {
				opts[k] = v
			}
		}
		p["xhttp-opts"] = opts
	}
	switch asStr(stream["security"]) {
	case "reality":
		p["tls"] = true
		rs := asMap(stream["realitySettings"])
		p["servername"] = rs["serverName"]
		p["client-fingerprint"] = rs["fingerprint"]
		p["reality-opts"] = map[string]interface{}{
			"public-key": rs["publicKey"], "short-id": rs["shortId"]}
	case "tls":
		p["tls"] = true
		ts := asMap(stream["tlsSettings"])
		p["servername"] = ts["serverName"]
		p["client-fingerprint"] = ts["fingerprint"]
		if asBool(ts["allowInsecure"]) {
			p["skip-cert-verify"] = true
		}
		if alpn := ts["alpn"]; alpn != nil {
			p["alpn"] = alpn
		}
	}
	return p
}

func b64decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(strings.ReplaceAll(s, "-", "+"), "_", "/")
	for len(s)%4 != 0 {
		s += "="
	}
	return base64.StdEncoding.DecodeString(s)
}

func portOf(u *url.URL, def int) int {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return def
}

func nameOf(u *url.URL, fallback string) string {
	if u.Fragment != "" {
		if n, err := url.PathUnescape(u.Fragment); err == nil && n != "" {
			return n
		}
		return u.Fragment
	}
	return fallback
}

// applySecurity fills Clash TLS/REALITY fields from share-link params.
func applySecurity(p map[string]interface{}, q url.Values, host, sniKey string) {
	sec := q.Get("security")
	if sec != "tls" && sec != "reality" {
		return
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni == "" {
		sni = host
	}
	p["tls"] = true
	p[sniKey] = sni
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		p["skip-cert-verify"] = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	p["client-fingerprint"] = fp
	if sec == "reality" {
		p["reality-opts"] = map[string]interface{}{
			"public-key": q.Get("pbk"), "short-id": q.Get("sid")}
	}
}

// applyTransport fills Clash network/*-opts from share-link params.
func applyTransport(p map[string]interface{}, q url.Values) error {
	switch q.Get("type") {
	case "", "tcp", "raw", "none":
		return nil
	case "ws":
		p["network"] = "ws"
		opts := map[string]interface{}{}
		if path := q.Get("path"); path != "" {
			opts["path"] = path
		}
		if h := q.Get("host"); h != "" {
			opts["headers"] = map[string]interface{}{"Host": h}
		}
		p["ws-opts"] = opts
	case "grpc":
		p["network"] = "grpc"
		p["grpc-opts"] = map[string]interface{}{"grpc-service-name": q.Get("serviceName")}
	case "httpupgrade":
		p["network"] = "httpupgrade"
		opts := map[string]interface{}{}
		if path := q.Get("path"); path != "" {
			opts["path"] = path
		}
		if h := q.Get("host"); h != "" {
			opts["host"] = h
		}
		p["httpupgrade-opts"] = opts
	case "xhttp", "splithttp":
		p["network"] = "xhttp"
		opts := map[string]interface{}{}
		for _, k := range []string{"path", "host", "mode"} {
			if v := q.Get(k); v != "" {
				opts[k] = v
			}
		}
		p["xhttp-opts"] = opts
	case "h2", "http":
		p["network"] = "h2"
		opts := map[string]interface{}{}
		if path := q.Get("path"); path != "" {
			opts["path"] = path
		}
		if h := q.Get("host"); h != "" {
			opts["host"] = []string{h}
		}
		p["h2-opts"] = opts
	default:
		return fmt.Errorf("unsupported transport %q", q.Get("type"))
	}
	return nil
}

func parseVLESS(u *url.URL) (Node, error) {
	q := u.Query()
	p := map[string]interface{}{
		"type": "vless", "server": u.Hostname(), "port": portOf(u, 443),
		"uuid": u.User.Username(), "udp": true,
	}
	if f := q.Get("flow"); f != "" {
		p["flow"] = f
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		p["encryption"] = enc
	}
	applySecurity(p, q, u.Hostname(), "servername")
	if err := applyTransport(p, q); err != nil {
		return Node{}, err
	}
	return Node{Name: nameOf(u, "vless "+u.Hostname()), Proxy: p}, nil
}

func parseVMess(link string) (Node, error) {
	raw, err := b64decode(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		return Node{}, fmt.Errorf("vmess base64: %w", err)
	}
	var v map[string]interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return Node{}, fmt.Errorf("vmess json: %w", err)
	}
	get := func(k string) string { return asStr(v[k]) }
	port, _ := strconv.Atoi(get("port"))
	aid, _ := strconv.Atoi(get("aid"))
	cipher := get("scy")
	if cipher == "" {
		cipher = "auto"
	}
	p := map[string]interface{}{
		"type": "vmess", "server": get("add"), "port": port,
		"uuid": get("id"), "alterId": aid, "cipher": cipher, "udp": true,
	}
	q := url.Values{}
	q.Set("security", get("tls"))
	q.Set("sni", get("sni"))
	q.Set("host", get("host"))
	q.Set("path", get("path"))
	q.Set("type", get("net"))
	q.Set("serviceName", get("path"))
	if get("alpn") != "" {
		q.Set("alpn", get("alpn"))
	}
	if get("fp") != "" {
		q.Set("fp", get("fp"))
	}
	applySecurity(p, q, get("add"), "servername")
	if err := applyTransport(p, q); err != nil {
		return Node{}, err
	}
	name := get("ps")
	if name == "" {
		name = "vmess " + get("add")
	}
	return Node{Name: name, Proxy: p}, nil
}

func parseTrojan(u *url.URL) (Node, error) {
	q := u.Query()
	pw, _ := url.PathUnescape(u.User.Username())
	p := map[string]interface{}{
		"type": "trojan", "server": u.Hostname(), "port": portOf(u, 443),
		"password": pw, "udp": true,
	}
	if q.Get("security") == "" {
		q.Set("security", "tls")
	}
	applySecurity(p, q, u.Hostname(), "sni")
	delete(p, "tls") // trojan implies TLS in Clash form
	if err := applyTransport(p, q); err != nil {
		return Node{}, err
	}
	return Node{Name: nameOf(u, "trojan "+u.Hostname()), Proxy: p}, nil
}

func parseSS(u *url.URL) (Node, error) {
	var method, password, host string
	var port int
	if u.Host != "" && u.User != nil {
		cred, err := b64decode(u.User.Username())
		if err != nil {
			method = u.User.Username()
			password, _ = u.User.Password()
		} else {
			parts := strings.SplitN(string(cred), ":", 2)
			if len(parts) != 2 {
				return Node{}, fmt.Errorf("ss credentials malformed")
			}
			method, password = parts[0], parts[1]
		}
		host, port = u.Hostname(), portOf(u, 8388)
	} else {
		raw, err := b64decode(strings.TrimPrefix(u.String(), "ss://"))
		if err != nil {
			return Node{}, fmt.Errorf("ss base64: %w", err)
		}
		inner, err := url.Parse("ss://" + string(raw))
		if err != nil || inner.User == nil {
			return Node{}, fmt.Errorf("ss link malformed")
		}
		method = inner.User.Username()
		password, _ = inner.User.Password()
		host, port = inner.Hostname(), portOf(inner, 8388)
	}
	p := map[string]interface{}{
		"type": "ss", "server": host, "port": port,
		"cipher": method, "password": password, "udp": true,
	}
	return Node{Name: nameOf(u, "ss "+host), Proxy: p}, nil
}

func parseHysteria2(u *url.URL) (Node, error) {
	q := u.Query()
	pw := u.User.Username()
	if pass, ok := u.User.Password(); ok && pass != "" {
		pw = pw + ":" + pass
	}
	if un, err := url.PathUnescape(pw); err == nil {
		pw = un
	}
	p := map[string]interface{}{
		"type": "hysteria2", "server": u.Hostname(), "port": portOf(u, 443),
		"password": pw, "udp": true,
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	p["sni"] = sni
	if q.Get("insecure") == "1" {
		p["skip-cert-verify"] = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p["obfs"] = obfs
		p["obfs-password"] = q.Get("obfs-password")
	}
	if mport := q.Get("mport"); mport != "" {
		p["ports"] = mport
	}
	return Node{Name: nameOf(u, "hysteria2 "+u.Hostname()), Proxy: p}, nil
}

// ParseLink parses one share link into a Node.
func ParseLink(link string) (Node, error) {
	link = strings.TrimSpace(link)
	switch {
	case strings.HasPrefix(link, "vmess://"):
		return parseVMess(link)
	case strings.HasPrefix(link, "vless://"), strings.HasPrefix(link, "trojan://"),
		strings.HasPrefix(link, "ss://"), strings.HasPrefix(link, "hysteria2://"),
		strings.HasPrefix(link, "hy2://"):
		u, err := url.Parse(link)
		if err != nil {
			return Node{}, err
		}
		switch u.Scheme {
		case "vless":
			return parseVLESS(u)
		case "trojan":
			return parseTrojan(u)
		case "ss":
			return parseSS(u)
		default:
			return parseHysteria2(u)
		}
	default:
		return Node{}, fmt.Errorf("unsupported link scheme")
	}
}

func parseLinkList(text string) []Node {
	var nodes []Node
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if n, err := ParseLink(line); err == nil {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

// ---- mihomo / Clash YAML: native to Concord, entries pass through ----

func parseClashYAML(text string) ([]Node, error) {
	var doc struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	var nodes []Node
	for _, p := range doc.Proxies {
		if asStr(p["type"]) == "" || asStr(p["server"]) == "" {
			continue
		}
		name := asStr(p["name"])
		if name == "" {
			name = asStr(p["type"]) + " " + asStr(p["server"])
			p["name"] = name
		}
		if _, ok := p["udp"]; !ok {
			p["udp"] = true
		}
		// Concord warns on redundant sni when servername is set (vless/vmess).
		if asStr(p["servername"]) != "" {
			if t := asStr(p["type"]); t != "trojan" && t != "hysteria2" && t != "hy2" {
				delete(p, "sni")
			}
		}
		nodes = append(nodes, Node{Name: name, Proxy: p})
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no supported proxies in YAML")
	}
	return nodes, nil
}

// ResolveInput turns a slot input (share link / sub URL / raw text) into nodes.
func ResolveInput(input string) ([]Node, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, fmt.Errorf("empty input")
	}
	if path, ok := localFilePath(input); ok {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read local file %s: %w", path, err)
		}
		return parseSubBody(string(b))
	}
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		body, err := fetchSub(input)
		if err != nil {
			return nil, err
		}
		return parseSubBody(body)
	}
	return parseSubBody(input)
}

func fetchSub(url string) (string, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "clash.meta")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("fetch subscription: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return string(b), err
}

func parseSubBody(body string) ([]Node, error) {
	body = strings.TrimSpace(body)
	if strings.Contains(body, "proxies:") {
		if nodes, err := parseClashYAML(body); err == nil {
			return nodes, nil
		}
	}
	if nodes := parseLinkList(body); len(nodes) > 0 {
		return nodes, nil
	}
	if raw, err := b64decode(body); err == nil {
		if nodes := parseLinkList(string(raw)); len(nodes) > 0 {
			return nodes, nil
		}
		if strings.Contains(string(raw), "proxies:") {
			return parseClashYAML(string(raw))
		}
	}
	if _, err := ParseLink(body); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no supported nodes found in input")
}

var winPathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// localFilePath detects a local file input: file:// URL, Windows path
// (C:\dir\file.yaml), or an existing path on disk.
func localFilePath(input string) (string, bool) {
	if strings.HasPrefix(input, "file://") {
		u, err := url.Parse(input)
		if err != nil {
			return "", false
		}
		p := u.Path
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		return p, true
	}
	if winPathRe.MatchString(input) {
		return input, true
	}
	if !strings.Contains(input, "://") && !strings.Contains(input, "\n") {
		if st, err := os.Stat(input); err == nil && !st.IsDir() {
			return input, true
		}
	}
	return "", false
}
