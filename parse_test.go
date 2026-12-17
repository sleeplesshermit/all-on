package main

import (
	"encoding/base64"
	"strings"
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

func TestXHTTPRejected(t *testing.T) {
	link := strings.Replace(sampleVLESS, "type=tcp", "type=xhttp", 1)
	if _, err := ParseLink(link); err == nil || !strings.Contains(err.Error(), "XHTTP") {
		t.Fatalf("want XHTTP error, got %v", err)
	}
}
