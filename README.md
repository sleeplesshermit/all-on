# All On

<img src="icon.png" width="160" alt="All On icon">

Five local SOCKS5 ports, each bound to its own proxy node — all at once, in one
lightweight Windows app. No more running v2rayN *and* Clash Verge side by side
just to keep two exits alive.

```
socks5://127.0.0.1:9001  ->  residential exit (clean access)
socks5://127.0.0.1:9002  ->  fast CF exit
socks5://127.0.0.1:9003  ->  ...
socks5://127.0.0.1:9004
socks5://127.0.0.1:9005
```

## How it works

- One [sing-box](https://github.com/SagerNet/sing-box) core process serves all
  five slots (5 SOCKS inbounds, each routed to its slot's outbound).
- The app itself is a small Go program: it parses your inputs, generates the
  sing-box config, supervises the core (auto-restart on crash), and serves a
  tiny local web UI on `127.0.0.1:19001` that opens in your default browser.
  No Electron, no WebView2, no installer — unzip and double-click.
- Measured idle memory (Linux build, 2 active slots): app ~10 MB RSS +
  sing-box 1.12 core ~34 MB RSS ≈ **44 MB total**, vs ~100 MB for
  v2rayN (40.6 MB) + Clash Verge (59.2 MB) combined. Windows numbers will
  differ somewhat. (sing-box 1.14 idles at ~56 MB, which is why 1.12.22 is
  bundled; swap in a newer `sing-box.exe` any time.)

## Use

1. Unzip `all-on-windows.zip` anywhere.
2. Double-click `AllOn.exe`. The UI opens in your browser.
   - The exe is unsigned, so Windows SmartScreen will warn on first run:
     **More info → Run anyway**.
   - Works on Windows 10 build 1909 and later.
3. Per slot, paste one of:
   - a node share link: `vless://`, `vmess://`, `trojan://`, `ss://`,
     `hysteria2://` (VLESS+REALITY included),
   - a v2ray subscription URL (base64 link list),
   - a mihomo/Clash YAML subscription URL.
   If a subscription has many nodes, pick one from the dropdown.
4. Flip the slot on, click **Apply**, then **Check exit IP** to verify.
5. Point your browser/app at `socks5://127.0.0.1:9001` (etc.). For Brave:
   `--proxy-server="socks5://127.0.0.1:9001"` in the shortcut.

State (slots, inputs, chosen nodes) lives in `allon.json` next to the exe —
portable, delete the folder and it's gone. Logs: `allon.log`, `sing-box.log`.
Closing the browser tab does not stop the proxies; exit via Task Manager
(`AllOn.exe`) for now — no tray icon yet (pure-Go cross-compile constraint).

DNS: target domains resolve over DNS-over-HTTPS *through each slot's own
outbound*, so no local DNS leak. Node server domains resolve locally
(bootstrap only). SOCKS UDP is enabled.

## Limits

- **XHTTP / SplitHTTP transport is not supported** — that's xray-only;
  sing-box cannot dial it. Such links are rejected with a clear error.
- Subscription groups/failover are flattened: one chosen node per slot.
- Protocols: VLESS, VMess, Trojan, Shadowsocks, Hysteria2. (No TUIC/Naive
  parsing yet.)

## Build

```sh
go build -o AllOn.exe .          # native
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o AllOn.exe .
go test ./...
```

Place a `sing-box.exe` (Windows amd64, from
[SagerNet/sing-box releases](https://github.com/SagerNet/sing-box/releases))
next to `AllOn.exe`.

## License

All On source: MIT (see `LICENSE`).
The bundled `sing-box.exe` is **GPLv3** © SagerNet / nekohasekai, distributed
unmodified as a separate binary alongside this app; its license text ships in
the release zip as `sing-box-LICENSE.txt`, source at
https://github.com/SagerNet/sing-box.
