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

// Node is one resolved proxy node: display name + sing-box outbound object.
type Node struct {
	Name     string                 `json:"name"`
	Core     string                 `json:"core,omitempty"`   // "" or "sing-box"; "xray" for XHTTP
	H3Only   bool                   `json:"h3Only,omitempty"` // XHTTP alpn:[h3] only; xray dials h2/TCP
	Outbound map[string]interface{} `json:"outbound,omitempty"`
	Xray     map[string]interface{} `json:"xray,omitempty"`
}

func h3Only(alpn []string) bool {
	hasH3, hasOther := false, false
	for _, a := range alpn {
		if a == "h3" {
			hasH3 = true
		} else {
			hasOther = true
		}
	}
	return hasH3 && !hasOther
}

// xrayVLESS builds an xray-core outbound for a VLESS+XHTTP node.
func xrayVLESS(server string, port int, uuid, flow, security, sni, fp, pbk, sid, path, host, mode string, alpn []string, insecure bool) map[string]interface{} {
	user := map[string]interface{}{"id": uuid, "encryption": "none"}
	if flow != "" {
		user["flow"] = flow
	}
	xh := map[string]interface{}{}
	if path != "" {
		xh["path"] = path
	}
	if host != "" {
		xh["host"] = host
	}
	if mode != "" {
		xh["mode"] = mode
	}
	stream := map[string]interface{}{"network": "xhttp", "xhttpSettings": xh}
	if security == "reality" {
		stream["security"] = "reality"
		if fp == "" {
			fp = "chrome"
		}
		stream["realitySettings"] = map[string]interface{}{"serverName": sni, "fingerprint": fp, "publicKey": pbk, "shortId": sid}
	} else if security == "tls" {
		stream["security"] = "tls"
		if fp == "" {
			fp = "chrome"
		}
		tls := map[string]interface{}{"serverName": sni, "fingerprint": fp, "allowInsecure": insecure}
		// XHTTP over TLS runs on HTTP/2. Mihomo configs often list alpn:[h3]
		// (QUIC) which xray would negotiate then fail/EOF. Keep h2 only.
		var filtered []string
		for _, a := range alpn {
			if a == "h2" || a == "http/1.1" {
				filtered = append(filtered, a)
			}
		}
		if len(filtered) == 0 {
			filtered = []string{"h2", "http/1.1"}
		}
		tls["alpn"] = filtered
		stream["tlsSettings"] = tls
	}
	return map[string]interface{}{
		"protocol": "vless",
		"settings": map[string]interface{}{"vnext": []interface{}{map[string]interface{}{
			"address": server, "port": port, "users": []interface{}{user}}}},
		"streamSettings": stream,
	}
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

// tlsBlock builds a sing-box tls object from share-link query params.
func tlsBlock(q url.Values, host string) map[string]interface{} {
	sec := q.Get("security")
	if sec != "tls" && sec != "reality" {
		return nil
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni == "" {
		sni = host
	}
	tls := map[string]interface{}{"enabled": true, "server_name": sni}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		tls["insecure"] = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls["alpn"] = strings.Split(alpn, ",")
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	if sec == "reality" {
		tls["reality"] = map[string]interface{}{
			"enabled":    true,
			"public_key": q.Get("pbk"),
			"short_id":   q.Get("sid"),
		}
	}
	return tls
}

func transportBlock(q url.Values) (map[string]interface{}, error) {
	switch q.Get("type") {
	case "", "tcp", "raw", "none":
		return nil, nil
	case "ws":
		t := map[string]interface{}{"type": "ws", "path": q.Get("path")}
		if h := q.Get("host"); h != "" {
			t["headers"] = map[string]interface{}{"Host": h}
		}
		return t, nil
	case "grpc":
		return map[string]interface{}{"type": "grpc", "service_name": q.Get("serviceName")}, nil
	case "httpupgrade":
		t := map[string]interface{}{"type": "httpupgrade", "path": q.Get("path")}
		if h := q.Get("host"); h != "" {
			t["host"] = h
		}
		return t, nil
	case "xhttp", "splithttp":
		return nil, fmt.Errorf("XHTTP transport is not supported by sing-box (xray-only)")
	default:
		return nil, fmt.Errorf("unsupported transport %q", q.Get("type"))
	}
}

func parseVLESS(u *url.URL) (Node, error) {
	q := u.Query()
	out := map[string]interface{}{
		"type": "vless", "server": u.Hostname(), "server_port": portOf(u, 443),
		"uuid": u.User.Username(),
	}
	if f := q.Get("flow"); f != "" {
		out["flow"] = f
	}
	if tls := tlsBlock(q, u.Hostname()); tls != nil {
		out["tls"] = tls
	}
	if q.Get("type") == "xhttp" || q.Get("type") == "splithttp" {
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		var alpn []string
		if a := q.Get("alpn"); a != "" {
			alpn = strings.Split(a, ",")
		}
		x := xrayVLESS(u.Hostname(), portOf(u, 443), u.User.Username(), q.Get("flow"),
			q.Get("security"), sni, q.Get("fp"), q.Get("pbk"), q.Get("sid"),
			q.Get("path"), q.Get("host"), q.Get("mode"), alpn,
			q.Get("allowInsecure") == "1" || q.Get("insecure") == "1")
		return Node{Name: nameOf(u, "vless "+u.Hostname()), Core: "xray", Xray: x, H3Only: h3Only(alpn)}, nil
	}
	tr, err := transportBlock(q)
	if err != nil {
		return Node{}, err
	}
	if tr != nil {
		out["transport"] = tr
	}
	return Node{Name: nameOf(u, "vless "+u.Hostname()), Outbound: out}, nil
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
	get := func(k string) string {
		if s, ok := v[k].(string); ok {
			return s
		}
		if f, ok := v[k].(float64); ok {
			return strconv.Itoa(int(f))
		}
		return ""
	}
	port, _ := strconv.Atoi(get("port"))
	aid, _ := strconv.Atoi(get("aid"))
	out := map[string]interface{}{
		"type": "vmess", "server": get("add"), "server_port": port,
		"uuid": get("id"), "security": "auto", "alter_id": aid,
	}
	if get("scy") != "" {
		out["security"] = get("scy")
	}
	q := url.Values{}
	q.Set("security", get("tls"))
	q.Set("sni", get("sni"))
	q.Set("host", get("host"))
	q.Set("path", get("path"))
	q.Set("type", get("net"))
	q.Set("serviceName", get("path"))
	if tls := tlsBlock(q, get("add")); tls != nil {
		out["tls"] = tls
	}
	tr, err := transportBlock(q)
	if err != nil {
		return Node{}, err
	}
	if tr != nil {
		out["transport"] = tr
	}
	name := get("ps")
	if name == "" {
		name = "vmess " + get("add")
	}
	return Node{Name: name, Outbound: out}, nil
}

func parseTrojan(u *url.URL) (Node, error) {
	q := u.Query()
	out := map[string]interface{}{
		"type": "trojan", "server": u.Hostname(), "server_port": portOf(u, 443),
		"password": u.User.Username(),
	}
	if q.Get("security") == "" {
		q.Set("security", "tls")
	}
	if tls := tlsBlock(q, u.Hostname()); tls != nil {
		out["tls"] = tls
	}
	tr, err := transportBlock(q)
	if err != nil {
		return Node{}, err
	}
	if tr != nil {
		out["transport"] = tr
	}
	return Node{Name: nameOf(u, "trojan "+u.Hostname()), Outbound: out}, nil
}

func parseSS(u *url.URL) (Node, error) {
	// ss://base64(method:password)@host:port#name  OR  ss://base64(method:password@host:port)#name
	var method, password, host string
	var port int
	if u.Host != "" && u.User != nil {
		cred, err := b64decode(u.User.Username())
		if err != nil {
			// plain method:password form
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
	out := map[string]interface{}{
		"type": "shadowsocks", "server": host, "server_port": port,
		"method": method, "password": password,
	}
	return Node{Name: nameOf(u, "ss "+host), Outbound: out}, nil
}

func parseHysteria2(u *url.URL) (Node, error) {
	q := u.Query()
	out := map[string]interface{}{
		"type": "hysteria2", "server": u.Hostname(), "server_port": portOf(u, 443),
		"password": u.User.Username(),
	}
	tls := map[string]interface{}{"enabled": true, "server_name": u.Hostname(), "alpn": []string{"h3"}}
	if sni := q.Get("sni"); sni != "" {
		tls["server_name"] = sni
	}
	if q.Get("insecure") == "1" {
		tls["insecure"] = true
	}
	out["tls"] = tls
	if obfs := q.Get("obfs"); obfs != "" {
		out["obfs"] = map[string]interface{}{"type": obfs, "password": q.Get("obfs-password")}
	}
	return Node{Name: nameOf(u, "hysteria2 "+u.Hostname()), Outbound: out}, nil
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

// ---- mihomo / Clash YAML ----

type clashProxy struct {
	Name        string                 `yaml:"name"`
	Type        string                 `yaml:"type"`
	Server      string                 `yaml:"server"`
	Port        int                    `yaml:"port"`
	UUID        string                 `yaml:"uuid"`
	Password    string                 `yaml:"password"`
	Cipher      string                 `yaml:"cipher"`
	Flow        string                 `yaml:"flow"`
	TLS         bool                   `yaml:"tls"`
	SNI         string                 `yaml:"servername"`
	SNIAlt      string                 `yaml:"sni"`
	SkipVerify  bool                   `yaml:"skip-cert-verify"`
	Network     string                 `yaml:"network"`
	ALPN        []string               `yaml:"alpn"`
	AlterID     int                    `yaml:"alterId"`
	Reality     map[string]interface{} `yaml:"reality-opts"`
	WSOpts      map[string]interface{} `yaml:"ws-opts"`
	GRPCOpts    map[string]interface{} `yaml:"grpc-opts"`
	Obfs        string                 `yaml:"obfs"`
	ObfsPass    string                 `yaml:"obfs-password"`
	Fingerprint string                 `yaml:"client-fingerprint"`
	XHTTPOpts   map[string]interface{} `yaml:"xhttp-opts"`
}

func (p clashProxy) toNode() (Node, error) {
	out := map[string]interface{}{"server": p.Server, "server_port": p.Port}
	sni := p.SNI
	if sni == "" {
		sni = p.SNIAlt
	}
	if sni == "" {
		sni = p.Server
	}
	mkTLS := func() map[string]interface{} {
		tls := map[string]interface{}{"enabled": true, "server_name": sni}
		if p.SkipVerify {
			tls["insecure"] = true
		}
		if len(p.ALPN) > 0 {
			tls["alpn"] = p.ALPN
		}
		fp := p.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
		if p.Reality != nil {
			tls["reality"] = map[string]interface{}{
				"enabled":    true,
				"public_key": fmt.Sprint(p.Reality["public-key"]),
				"short_id":   fmt.Sprint(p.Reality["short-id"]),
			}
		}
		return tls
	}
	switch strings.ToLower(p.Type) {
	case "vless":
		out["type"] = "vless"
		out["uuid"] = p.UUID
		if p.Flow != "" {
			out["flow"] = p.Flow
		}
		if p.TLS || p.Reality != nil {
			out["tls"] = mkTLS()
		}
	case "vmess":
		out["type"] = "vmess"
		out["uuid"] = p.UUID
		out["security"] = "auto"
		if p.Cipher != "" && p.Cipher != "auto" {
			out["security"] = p.Cipher
		}
		out["alter_id"] = p.AlterID
		if p.TLS {
			out["tls"] = mkTLS()
		}
	case "trojan":
		out["type"] = "trojan"
		out["password"] = p.Password
		out["tls"] = mkTLS()
	case "ss", "shadowsocks":
		out["type"] = "shadowsocks"
		out["method"] = p.Cipher
		out["password"] = p.Password
	case "hysteria2", "hy2":
		out["type"] = "hysteria2"
		out["password"] = p.Password
		tls := mkTLS()
		if len(p.ALPN) == 0 {
			tls["alpn"] = []string{"h3"}
		}
		out["tls"] = tls
		if p.Obfs != "" {
			out["obfs"] = map[string]interface{}{"type": p.Obfs, "password": p.ObfsPass}
		}
	default:
		return Node{}, fmt.Errorf("unsupported clash type %q", p.Type)
	}
	// transport
	switch p.Network {
	case "", "tcp":
	case "ws":
		tr := map[string]interface{}{"type": "ws"}
		if p.WSOpts != nil {
			if path, ok := p.WSOpts["path"].(string); ok {
				tr["path"] = path
			}
			if headers, ok := p.WSOpts["headers"].(map[string]interface{}); ok {
				if h, ok := headers["Host"].(string); ok {
					tr["headers"] = map[string]interface{}{"Host": h}
				}
			}
		}
		out["transport"] = tr
	case "grpc":
		tr := map[string]interface{}{"type": "grpc"}
		if p.GRPCOpts != nil {
			if svc, ok := p.GRPCOpts["grpc-service-name"].(string); ok {
				tr["service_name"] = svc
			}
		}
		out["transport"] = tr
	case "xhttp", "splithttp":
		if strings.ToLower(p.Type) != "vless" {
			return Node{}, fmt.Errorf("XHTTP supported for vless nodes only")
		}
		get := func(k string) string {
			if p.XHTTPOpts != nil {
				if v, ok := p.XHTTPOpts[k].(string); ok {
					return v
				}
			}
			return ""
		}
		sec := ""
		var pbk, sid string
		if p.Reality != nil {
			sec = "reality"
			pbk = fmt.Sprint(p.Reality["public-key"])
			sid = fmt.Sprint(p.Reality["short-id"])
		} else if p.TLS {
			sec = "tls"
		}
		x := xrayVLESS(p.Server, p.Port, p.UUID, p.Flow, sec, sni, p.Fingerprint,
			pbk, sid, get("path"), get("host"), get("mode"), p.ALPN, p.SkipVerify)
		name := p.Name
		if name == "" {
			name = p.Type + " " + p.Server
		}
		return Node{Name: name, Core: "xray", Xray: x, H3Only: h3Only(p.ALPN)}, nil
	default:
		return Node{}, fmt.Errorf("unsupported network %q", p.Network)
	}
	name := p.Name
	if name == "" {
		name = p.Type + " " + p.Server
	}
	return Node{Name: name, Outbound: out}, nil
}

func parseClashYAML(text string) ([]Node, error) {
	var doc struct {
		Proxies []clashProxy `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	var nodes []Node
	for _, p := range doc.Proxies {
		if n, err := p.toNode(); err == nil {
			nodes = append(nodes, n)
		}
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
	// raw pasted content: yaml, base64 blob, or link list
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
	// Clash/mihomo YAML?
	if strings.Contains(body, "proxies:") {
		if nodes, err := parseClashYAML(body); err == nil {
			return nodes, nil
		}
	}
	// Plain link list?
	if nodes := parseLinkList(body); len(nodes) > 0 {
		return nodes, nil
	}
	// Base64 blob (v2ray subscription)?
	if raw, err := b64decode(body); err == nil {
		if nodes := parseLinkList(string(raw)); len(nodes) > 0 {
			return nodes, nil
		}
		if strings.Contains(string(raw), "proxies:") {
			return parseClashYAML(string(raw))
		}
	}
	// Single link with a parse error worth surfacing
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
		// file:///C:/... -> C:/... on Windows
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
