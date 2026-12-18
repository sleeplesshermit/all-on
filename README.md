# Gatling Guns

(formerly All On — renamed in v1.3; six slots, default ports 9090-9095)

<img src="icon.png" width="160" alt="Gatling Guns icon">

Six local SOCKS5 ports, each bound to its own proxy node — all at once, in one
lightweight Windows app. No more running v2rayN *and* Clash Verge side by side
just to keep two exits alive.

```
socks5://127.0.0.1:9090  ->  residential exit (clean access)
socks5://127.0.0.1:9091  ->  fast CF exit
socks5://127.0.0.1:9092  ->  ...
socks5://127.0.0.1:9093
socks5://127.0.0.1:9094
socks5://127.0.0.1:9095
```

## v1.5.3 UI

Compact layout: all six slots fit one screen (1080p and 1366x768) without
scrolling. Redundant restatements removed — the toggle shows on/off, the
Forward checkbox shows forward state, the core name lives in the header
only. Errors, auto-rotate notes, latency and exit-IP results (timestamped,
cleared when you edit a slot) stay visible; an edited slot's Apply button
shows a dot until applied.

## How it works

- Single core (v1.4): one [Concord](https://github.com/concord-net/concord)
  (Rust) process owns all six SOCKS ports (default 9090-9095), one pinned
  SOCKS listener per slot. This replaces the v1.1-v1.3 sing-box + xray
  dual core: XHTTP — including `alpn: [h3]`-only nodes that xray (HTTP/2
  over TCP) could not dial — now works natively over QUIC, and mihomo YAML
  proxy entries pass through to the core unchanged.
- The app itself is a small Go program: it parses your inputs, generates
  the Concord (Clash) profile `concord.yaml`, supervises the core
  (auto-restart on crash), and serves a tiny local web UI on
  `127.0.0.1:19001` that opens in your default browser. No Electron, no
  WebView2, no installer — unzip and double-click.
- Measured memory (Linux ARM build, 4 active slots, after probes): app
  ~8-12 MB RSS + Concord ~19-23 MB RSS ≈ **~30 MB total** on that
  platform; on Windows v1.3 measured 21.7 MB (app 9.6 + sing-box 12.1),
  and v1.4 is projected similar or slightly less with one core process
  instead of two — vs ~100 MB for v2rayN (40.6 MB) + Clash Verge
  (59.2 MB) combined. Concord is young (v0.1.0); the v1.3 sing-box build
  remains the fallback if a node misbehaves.

## Use

1. Unzip `gatling-guns-windows.zip` anywhere.
2. Double-click `GatlingGuns.exe`. The UI opens in your browser.
   - The exe is unsigned, so Windows SmartScreen will warn on first run:
     **More info → Run anyway**.
   - Works on Windows 10 build 1909 and later.
3. Per slot, paste one of:
   - a node share link: `vless://`, `vmess://`, `trojan://`, `ss://`,
     `hysteria2://` (VLESS+REALITY included),
   - a v2ray subscription URL (base64 link list),
   - a mihomo/Clash YAML subscription URL,
   - a local file path or file:// URL (mihomo YAML or v2ray text/base64),
     e.g. `C:\TDdownload\config.yaml` — re-read on every Apply.
   If a subscription has many nodes, pick one from the dropdown — or paste
   several share links, one per line, into one slot.
   - **Auto** (v1.2, url-test style): tick Auto and Gatling Guns tests every node
     in the slot through a temporary core instance (real HTTP echo with the same endpoints/fallbacks
     as Check exit IP, up to 4 in parallel, 12s per node), keeps the fastest alive node on the port, re-tests every
     5 minutes and after a failed exit check, and fails over automatically
     when the current pick dies. Dropdown shows per-node latency / dead /
     dead; ★ marks the current auto pick; **Test now** forces a
     round. Picking a node manually turns Auto off. XHTTP `alpn: [h3]`
     nodes are tested and auto-picked like any other node (v1.4). If
     every node fails a
     round, the current pick keeps serving and a warning is logged
     (per-node failure reasons are in `gatling.log`).
4. Flip the slot on, click **Apply**, then **Check exit IP** to verify.
5. Point your browser/app at `socks5://127.0.0.1:9090` (etc.). For Brave:
   `--proxy-server="socks5://127.0.0.1:9090"` in the shortcut.
6. **Forward** (v1.5, per slot, optional): tick Forward, set a local port
   (e.g. `18090`) and a destination `host:port` (e.g. `100.x.x.x:18090`).
   Gatling Guns listens on `127.0.0.1:<local port>` and relays every TCP
   connection to the destination *through that slot's node* — for apps
   with no proxy setting (e.g. a media player doing WebDAV): point the
   app at `127.0.0.1:<local port>` and it rides the node's transport.
   The forward runs only while the slot is on; bind/collision errors
   show on the slot card instead of crashing. The destination must be
   the exit's tailnet/LAN/public address — **not** `127.0.0.1` /
   `localhost`: the core routes loopback direct instead of through the
   node, so it never reaches the exit (and with the same port as the
   local port it would loop into the forward itself; v1.5.1 rejects
   loopback destinations outright).
   **Socket-pileup auto-rotate** (v1.5.2): on Windows, heavy churn can
   leave a TIME_WAIT pileup against a slot's SOCKS port so forward
   dials fail with "Only one usage of each socket address" even after
   retries. After 3 such exhausted dials within a minute, Gatling Guns
   automatically moves that slot to a free nearby port (e.g.
   9095→9097), saves it, and reapplies — the slot card shows
   "port auto-rotated … (socket pileup)". At most 3 rotations per slot
   per 10 minutes; beyond that it stops and says so on the card.
   Note: apps pointed at the old SOCKS port need the new one (the
   forward's local port does not change).

State (slots, inputs, chosen nodes) lives in `gatling.json` next to the exe —
portable, delete the folder and it's gone. Logs: `gatling.log`.
Upgrading from v1.3: **Quit** the old app, drop the new `GatlingGuns.exe`
and `concord.exe` into the same folder, run it, then delete `sing-box.exe`
and `xray.exe` (and stale `singbox.json`/`xray.json`). Your `gatling.json`
is read as-is; stored v1.3 nodes are converted to the new core's format
automatically, slots/ports/Auto picks preserved.
Upgrading from All On (v1.2.x): quit the old app, drop `GatlingGuns.exe` in
the same folder and run it — your `allon.json` is read automatically (left
untouched; new saves go to `gatling.json`), all five existing slots keep
their inputs and ports, and the new sixth slot gets the first free port
from 9090 up. Delete `AllOn.exe` once Gatling Guns is running.
Closing the browser tab does not stop the proxies; use the **Quit Gatling Guns**
button in the UI to stop everything (no tray icon yet — pure-Go
cross-compile constraint). Double-clicking GatlingGuns.exe while it is already
running just reopens the UI.

DNS: fake-ip mode — SOCKS domain requests are dialed by name through each
slot's own outbound, so target resolution happens at the exit, not locally.
Node *server* domains resolve locally via plain DNS (AliDNS/DNSPod,
`proxy-server-nameserver`) — v1.4.0 resolved them only via Cloudflare/Google
DoH, which is blocked from mainland China and made every hostname node
(incl. Argo) test dead while IP-literal nodes stayed alive; fixed in v1.4.1.
SOCKS UDP is enabled.

## Limits

- Subscription groups/rules are flattened: one node per slot at a time (Auto provides url-test-style failover across the slot's nodes).
- Share-link parsing covers VLESS, VMess, Trojan, Shadowsocks, Hysteria2.
  Mihomo YAML entries pass through untouched, so YAML-only protocols the
  core supports (TUIC, AnyTLS, WireGuard, ...) also work from YAML inputs.
- If `concord.exe` is missing next to `GatlingGuns.exe`, slots show a
  clear error and don't start.

## Build

```sh
go build -o GatlingGuns.exe .          # native
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o GatlingGuns.exe .
go test ./...
```

Place `concord.exe` (Windows x86_64, from
[concord-net/concord releases](https://github.com/concord-net/concord/releases),
verify against its `SHA256SUMS`) next to `GatlingGuns.exe`.

## License

Gatling Guns source: MIT (see `LICENSE`).
The bundled `concord.exe` is **GPL-3.0-or-later** © the Concord project,
distributed unmodified as a separate binary alongside this app; its
license text ships in the release zip as `concord-LICENSE.txt`, source at
https://github.com/concord-net/concord.
