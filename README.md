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

## How it works

- Dual core (v1.1): one [sing-box](https://github.com/SagerNet/sing-box)
  process owns all six SOCKS ports (default 9090-9095). Slots whose node uses
  XHTTP/SplitHTTP transport are handed to a bundled
  [xray-core](https://github.com/XTLS/Xray-core) process (sing-box outbound =
  SOCKS to a local xray inbound on 127.0.0.1:19011+slot). xray only starts
  when an XHTTP slot is enabled, so non-XHTTP use pays no memory for it.
  Each slot card shows a sing-box/xray badge.
- The app itself is a small Go program: it parses your inputs, generates the
  sing-box config, supervises the core (auto-restart on crash), and serves a
  tiny local web UI on `127.0.0.1:19001` that opens in your default browser.
  No Electron, no WebView2, no installer — unzip and double-click.
- Measured idle memory (Linux build, 2 active slots): app ~10 MB RSS +
  sing-box 1.12 core ~34 MB RSS ≈ **44 MB total**, vs ~100 MB for
  v2rayN (40.6 MB) + Clash Verge (59.2 MB) combined. With an XHTTP slot
  active, xray-core adds ~31 MB RSS (measured, Linux) for ~75 MB total —
  still under the two-app baseline. Windows numbers will
  differ somewhat. (sing-box 1.14 idles at ~56 MB, which is why 1.12.22 is
  bundled; swap in a newer `sing-box.exe` any time.)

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
     h3-only skip; ★ marks the current auto pick; **Test now** forces a
     round. Picking a node manually turns Auto off. XHTTP nodes whose config
     is `alpn: [h3]`-only and which xray (HTTP/2 over TCP) cannot dial are
     marked "h3-only skip" and never auto-picked. If every node fails a
     round, the current pick keeps serving and a warning is logged
     (per-node failure reasons are in `gatling.log`).
4. Flip the slot on, click **Apply**, then **Check exit IP** to verify.
5. Point your browser/app at `socks5://127.0.0.1:9090` (etc.). For Brave:
   `--proxy-server="socks5://127.0.0.1:9090"` in the shortcut.

State (slots, inputs, chosen nodes) lives in `gatling.json` next to the exe —
portable, delete the folder and it's gone. Logs: `gatling.log`.
Upgrading from All On (v1.2.x): quit the old app, drop `GatlingGuns.exe` in
the same folder and run it — your `allon.json` is read automatically (left
untouched; new saves go to `gatling.json`), all five existing slots keep
their inputs and ports, and the new sixth slot gets the first free port
from 9090 up. Delete `AllOn.exe` once Gatling Guns is running.
Closing the browser tab does not stop the proxies; use the **Quit Gatling Guns**
button in the UI to stop everything (no tray icon yet — pure-Go
cross-compile constraint). Double-clicking GatlingGuns.exe while it is already
running just reopens the UI.

DNS: target domains resolve over DNS-over-HTTPS *through each slot's own
outbound*, so no local DNS leak. Node server domains resolve locally
(bootstrap only). SOCKS UDP is enabled.

## Limits

- XHTTP/SplitHTTP nodes run through the bundled xray-core (VLESS+XHTTP from
  share links or mihomo YAML `network: xhttp` + `xhttp-opts`). If `xray.exe`
  is missing next to GatlingGuns.exe, XHTTP slots show a clear error and don't start.
- Subscription groups/rules are flattened: one node per slot at a time (Auto provides url-test-style failover across the slot's nodes).
- Protocols: VLESS, VMess, Trojan, Shadowsocks, Hysteria2. (No TUIC/Naive
  parsing yet.)

## Build

```sh
go build -o GatlingGuns.exe .          # native
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o GatlingGuns.exe .
go test ./...
```

Place `sing-box.exe` (Windows amd64, from
[SagerNet/sing-box releases](https://github.com/SagerNet/sing-box/releases))
and `xray.exe` (from [XTLS/Xray-core releases](https://github.com/XTLS/Xray-core/releases))
next to `GatlingGuns.exe`.

## License

Gatling Guns source: MIT (see `LICENSE`).
The bundled `sing-box.exe` is **GPLv3** © SagerNet / nekohasekai, distributed
unmodified as a separate binary alongside this app; its license text ships in
the release zip as `sing-box-LICENSE.txt`, source at
https://github.com/SagerNet/sing-box.
The bundled `xray.exe` is **MPL-2.0** © XTLS, likewise unmodified and
separate; license ships as `xray-LICENSE.txt`, source at
https://github.com/XTLS/Xray-core.
