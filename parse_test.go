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
	if n.Name != "Sample-REALITY" || n.Outbound["flow"] != "xtls-rprx-vision" {
		t.Fatalf("bad node: %+v", n)
	}
	tls := n.Outbound["tls"].(map[string]interface{})
	reality := tls["reality"].(map[string]interface{})
	if reality["public_key"] == "" || reality["short_id"] != "abcd" {
		t.Fatalf("reality not parsed: %+v", reality)
	}
}

func TestParseClashYAML(t *testing.T) {
	nodes, err := parseClashYAML(sampleYAML)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].Name != "Sample JP" || nodes[1].Outbound["type"] != "shadowsocks" {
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

func TestXHTTPGoesToXray(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=xhttp&path=%2Fsample&host=example.com&mode=auto#Sample-XHTTP"
	n, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if n.Core != "xray" {
		t.Fatalf("want xray core, got %+v", n)
	}
	stream := n.Xray["streamSettings"].(map[string]interface{})
	xh := stream["xhttpSettings"].(map[string]interface{})
	if stream["network"] != "xhttp" || xh["path"] != "/sample" || xh["mode"] != "auto" {
		t.Fatalf("bad xhttp settings: %+v", stream)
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
	if len(nodes) != 1 || nodes[0].Core != "xray" {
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

func TestH3OnlyFlag(t *testing.T) {
	y := "proxies:\n  - name: H3\n    type: vless\n    server: x.example.com\n    port: 10123\n    uuid: 11111111-2222-3333-4444-555555555555\n    tls: true\n    servername: x.example.com\n    alpn: [h3]\n    network: xhttp\n    xhttp-opts: {path: /s, host: x.example.com, mode: stream-one}\n"
	nodes, err := parseClashYAML(y)
	if err != nil || len(nodes) != 1 || !nodes[0].H3Only || nodes[0].Core != "xray" {
		t.Fatalf("bad: %+v %v", nodes, err)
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
