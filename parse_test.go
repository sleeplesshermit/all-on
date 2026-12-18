package main

import (
	"encoding/base64"
	"os"
	"testing"
)

const sampleVLESS = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision&type=tcp#Sample-REALITY"

const sampleYAML = `proxies:
  - name: Sample JP
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
  - name: Sample SS
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Sample JP]
rules:
  - MATCH,PROXY
`

func TestParseVLESSReality(t *testing.T) {
	n, err := ParseLink(sampleVLESS)
	if err != nil {
		t.Fatal(err)
	}
	if n.Name != "Sample-REALITY" || n.Proxy["flow"] != "xtls-rprx-vision" || n.Proxy["type"] != "vless" {
		t.Fatalf("bad node: %+v", n)
	}
	reality := n.Proxy["reality-opts"].(map[string]interface{})
	if reality["public-key"] == "" || reality["short-id"] != "abcd" {
		t.Fatalf("reality not parsed: %+v", reality)
	}
}

func TestParseClashYAML(t *testing.T) {
	nodes, err := parseClashYAML(sampleYAML)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].Name != "Sample JP" || nodes[1].Proxy["type"] != "ss" {
		t.Fatalf("bad nodes: %+v", nodes)
	}
}

func TestParseV2RaySub(t *testing.T) {
	sub := base64.StdEncoding.EncodeToString([]byte(sampleVLESS + "\n" +
		"trojan://password@trojan.example.com:443?sni=trojan.example.com#Sample-Trojan\n"))
	nodes, err := parseSubBody(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("want 2 nodes, got %d", len(nodes))
	}
}

func TestXHTTPClashNative(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=xhttp&path=%2Fsample&host=example.com&mode=auto#Sample-XHTTP"
	n, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if n.Proxy["network"] != "xhttp" {
		t.Fatalf("want xhttp network, got %+v", n.Proxy)
	}
	xh := n.Proxy["xhttp-opts"].(map[string]interface{})
	if xh["path"] != "/sample" || xh["mode"] != "auto" || xh["host"] != "example.com" {
		t.Fatalf("bad xhttp settings: %+v", xh)
	}
}

const sampleXHTTPYAML = `proxies:
  - name: Sample XHTTP
    type: vless
    server: x.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: x.example.com
    network: xhttp
    xhttp-opts:
      path: /sample
      host: x.example.com
      mode: stream-one
`

func TestParseXHTTPYAML(t *testing.T) {
	nodes, err := parseClashYAML(sampleXHTTPYAML)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Proxy["network"] != "xhttp" {
		t.Fatalf("bad: %+v", nodes)
	}
}

func TestLocalFileInput(t *testing.T) {
	f := t.TempDir() + "/cfg.yaml"
	if err := writeFile(f, sampleXHTTPYAML); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{f, "file://" + f} {
		nodes, err := ResolveInput(in)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("%s: %v %v", in, nodes, err)
		}
	}
	if _, ok := localFilePath(`C:\TDdownload\danfeng.yaml`); !ok {
		t.Fatal("windows path not detected")
	}
}

func writeFile(p, c string) error { return os.WriteFile(p, []byte(c), 0600) }

func TestMultiLineLinkList(t *testing.T) {
	in := sampleVLESS + "\n\ntrojan://password@trojan.example.com:443?sni=trojan.example.com#T2\nss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example.com:8388#S3\n"
	nodes, err := ResolveInput(in)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("want 3 nodes, got %d %v", len(nodes), err)
	}
}

func TestH3XHTTPPreserved(t *testing.T) {
	y := "proxies:\n  - name: H3\n    type: vless\n    server: x.example.com\n    port: 10123\n    uuid: 11111111-2222-3333-4444-555555555555\n    tls: true\n    servername: x.example.com\n    alpn: [h3]\n    network: xhttp\n    xhttp-opts: {path: /s, host: x.example.com, mode: stream-one}\n"
	nodes, err := parseClashYAML(y)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("bad: %+v %v", nodes, err)
	}
	alpn, _ := nodes[0].Proxy["alpn"].([]interface{})
	if len(alpn) != 1 || alpn[0] != "h3" || nodes[0].Proxy["network"] != "xhttp" {
		t.Fatalf("h3 xhttp not preserved for Concord: %+v", nodes[0].Proxy)
	}
}

func TestPickFastest(t *testing.T) {
	if got := pickFastest([]int{-1, 300, 120, -2}, 0); got != 2 {
		t.Fatalf("want 2 got %d", got)
	}
	if got := pickFastest([]int{130, 120}, 0); got != 0 { // hysteresis
		t.Fatalf("hysteresis want 0 got %d", got)
	}
	if got := pickFastest([]int{-1, -2}, 0); got != -1 {
		t.Fatalf("none alive want -1 got %d", got)
	}
	if got := pickFastest([]int{-1, 500}, 0); got != 1 { // failover from dead
		t.Fatalf("failover want 1 got %d", got)
	}
}

// v1.3 state nodes (sing-box outbound / xray outbound) convert to Clash.
func TestLegacyNodeConversion(t *testing.T) {
	sb := Node{Name: "old-reality", Outbound: map[string]interface{}{
		"type": "vless", "server": "a.example.com", "server_port": float64(443),
		"uuid": "u1", "flow": "xtls-rprx-vision",
		"tls": map[string]interface{}{"enabled": true, "server_name": "www.microsoft.com",
			"utls":    map[string]interface{}{"enabled": true, "fingerprint": "chrome"},
			"reality": map[string]interface{}{"enabled": true, "public_key": "PK", "short_id": "ab"}},
	}}
	if !sb.ensureProxy() || sb.Proxy["type"] != "vless" || sb.Proxy["port"] != 443 {
		t.Fatalf("sing-box legacy: %+v", sb)
	}
	if sb.Proxy["reality-opts"].(map[string]interface{})["public-key"] != "PK" {
		t.Fatalf("reality legacy: %+v", sb.Proxy)
	}
	xr := Node{Name: "old-xhttp", Core: "xray", H3Only: true, Xray: map[string]interface{}{
		"protocol": "vless",
		"settings": map[string]interface{}{"vnext": []interface{}{map[string]interface{}{
			"address": "x.example.com", "port": float64(10123),
			"users": []interface{}{map[string]interface{}{"id": "u2"}}}}},
		"streamSettings": map[string]interface{}{"network": "xhttp", "security": "tls",
			"xhttpSettings": map[string]interface{}{"path": "/s", "host": "x.example.com", "mode": "stream-one"},
			"tlsSettings":   map[string]interface{}{"serverName": "x.example.com", "fingerprint": "firefox", "alpn": []interface{}{"h3"}}},
	}}
	if !xr.ensureProxy() || xr.Proxy["network"] != "xhttp" || xr.Proxy["port"] != 10123 {
		t.Fatalf("xray legacy: %+v", xr)
	}
	if xr.Proxy["xhttp-opts"].(map[string]interface{})["mode"] != "stream-one" {
		t.Fatalf("xhttp legacy opts: %+v", xr.Proxy)
	}
}

// Six enabled slots -> six proxies + six pinned listeners, unique names
// even when two slots hold the same node name.
func TestBuildConfigSixSlots(t *testing.T) {
	state = State{}
	for i := 0; i < numSlots; i++ {
		n, err := ParseLink(sampleVLESS)
		if err != nil {
			t.Fatal(err)
		}
		state.Slots[i] = Slot{Enabled: true, Port: 9090 + i, Nodes: []Node{n}}
	}
	cfg, active := buildConfig()
	if active != 6 {
		t.Fatalf("active=%d want 6", active)
	}
	proxies := cfg["proxies"].([]interface{})
	listeners := cfg["listeners"].([]interface{})
	if len(proxies) != 6 || len(listeners) != 6 {
		t.Fatalf("proxies=%d listeners=%d", len(proxies), len(listeners))
	}
	seen := map[string]bool{}
	for i, l := range listeners {
		lm := l.(map[string]interface{})
		if lm["port"] != 9090+i || lm["type"] != "socks" {
			t.Fatalf("listener %d: %+v", i, lm)
		}
		name := lm["proxy"].(string)
		if seen[name] {
			t.Fatalf("duplicate proxy name %q", name)
		}
		seen[name] = true
		if proxies[i].(map[string]interface{})["name"] != name {
			t.Fatalf("listener/proxy name mismatch at %d", i)
		}
	}
}

func TestDNSConfigProxyServerNameserver(t *testing.T) {
	dns := dnsConfig([]string{"oracle-tokyo-x86.mykingslanding.com"})
	psn, _ := dns["proxy-server-nameserver"].([]string)
	if len(psn) == 0 || psn[0] != "223.5.5.5" {
		t.Fatalf("proxy-server-nameserver = %v, want plain local DNS first", dns["proxy-server-nameserver"])
	}
	f, _ := dns["fake-ip-filter"].([]string)
	if len(f) != 1 || f[0] != "oracle-tokyo-x86.mykingslanding.com" {
		t.Fatalf("fake-ip-filter = %v", dns["fake-ip-filter"])
	}
	if h := serverHostOf(map[string]interface{}{"server": "140.238.37.69"}); h != "" {
		t.Fatalf("IP server host = %q, want empty", h)
	}
}
