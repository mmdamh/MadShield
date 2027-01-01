# Native engines

Nothing in this folder needs to be added by hand. The GitHub Actions workflow
(`.github/workflows/build.yml`) downloads both engines at **pinned commits**
and refuses to build if the downloaded commit differs from the pin:

| Engine | Source | Pinned commit |
|---|---|---|
| aether-core (v2.5.0 + ours) | https://github.com/mmdamh/Aether | `bb4f93cfab270d56f663ae4f1588c08af42e41cd` |
| hev-socks5-tunnel | https://github.com/heiher/hev-socks5-tunnel | `74a76b9eca60f34b72f333f8664d353a0c9adf20` (tag 2.21.0, update63), with our two patches in `hev-patches/` (update76: `source-tag` names the app socket in the SOCKS login, for app icons) |

The aether-core commit is on our fork of https://github.com/CluvexStudio/Aether:
upstream's 2.5.0 release plus two changes of our own (`--handshake-via nat64` and
`--sni-check`). To move to a newer upstream release, merge it into the fork and
bump the pin. (Fetching by SHA
replaces the old git-submodule setup, so a plain `git push` from a phone is enough.)

## Why the engine is linked with a static libc++

The Aether core contains C++ (BoringSSL / quiche). Built the default way it
needs `libc++_shared.so` at run time, which an Android APK does not carry, and
the engine dies at start with `CANNOT LINK EXECUTABLE ... library
"libc++_shared.so" not found`. The workflow therefore sets
`BORING_BSSL_RUST_CPPLIB_<target>=static:-bundle=c++` and then checks the
built file with `llvm-readelf -d`: a `libc++_shared.so` entry fails the build.
The app repeats that check on the phone before starting the engine
(`core/ElfInspector.kt`) and shows a readable message instead of an endless
"Connecting".

## Our own JNI bridge for hev

`scripts/aethertun-jni.c` + `vpn/TProxyService.kt` replace hev's bundled JNI
layer (its signatures drifted between upstream versions). CI verifies the
exported symbols of both libraries with `llvm-nm`.

## sing-box (two builds, two pins)

| Binary | Pin file | Version | Used for |
|---|---|---|---|
| `libsingbox.so` | `native/singbox.pin` | v1.15.0-beta.4 (`cabe4b23...`, update72) | the custom-link chain (protocol converter on top of the core's SOCKS port) |
| `libsingtun.so` | `native/singbox-tun.pin` | v1.15.0-beta.4 (`cabe4b23...`, update72) | EXPERIMENTAL "sing-box TUN" tunnel engine (Settings > Tunnel engine); never used unless chosen |

`libsingtun.so` exists because sing-box 1.15 ships sing-tun's own TCP/IP stack (the `stack` option is deprecated and
removed in 1.17.0, so no `stack` key is ever written). 1.15.0 is still an alpha. Since update56 (owner's request: the latest sing-box) the chain uses the same commit; the two
pin files stay separate so the two binaries can be moved independently again. Build tags: `badlinkname,tfogo_checklinkname0` (no `with_gvisor`: the new stack needs
none). Patches applied by CI, each fails the build unless its target matches exactly once
(`scripts/test-singbox-patches.sh` checks that against the pin):

- `singbox-patches/source-tag` (only `libsingtun.so`; update76): while the app's front is the SOCKS server
  (`MADSHIELD_SOURCE_TAG=1`), each SOCKS login names the app socket of the flow, for the app icons on Connections.
- `singbox-patches/no-netlink`: switches off the network-change monitor (netlink is denied to apps on Android 11+).
- `singbox-patches/tun-fd` (only `libsingtun.so`): the `tun` inbound takes the TUN fd the app already owns. The app sends the
  fd over a unix socket (SCM_RIGHTS) whose path is in the environment variable `MADSHIELD_TUN_FD_SOCKET`; sing-box
  receives it, makes it non-blocking and passes it as `tun.Options.FileDescriptor` (sing-tun then skips opening
  `/dev/net/tun` and all netlink work). Without the variable behaviour is upstream's.
- `singbox-patches/wireguard-segment` (only `libsingbox.so`, the chain; update58): a patch of the Go MODULE
  `github.com/sagernet/wireguard-go` (not of sing-box). CI copies the module out of the module cache, runs the script and
  points sing-box's `go.mod` at the copy with `go mod edit -replace`. It sets `MaxSegmentSize` (every packet buffer is that size,
  one packet at a time in sing-box) from 65535 to 1600; this app's packets are at most about 1232 bytes. The same fork uses
  1700 for iOS. Not measured on a phone: the aim is less memory and GC work on the WireGuard chain.

## Firefox VPN core (`libfxvpn.so`)

| File | Pin | What |
|---|---|---|
| `libfxvpn.so` | `native/fxvpn.pin` | Go core of an open-source Firefox VPN client (GPL-3, unofficial; origin and notice in `THIRD_PARTY_NOTICES.md`), fetched by CI from the project's own core repository named in `native/fxvpn.source`, at exactly the commit in `native/fxvpn.pin` (the job fails otherwise), and built by CI as a static ELF from its entry point `cmd/madshield-fx`. Optional: without it the APK has no "Foxy" engine. |

What CI does to it, and why (see `claude/MadShield_fx_audit.md` in the project): only Mozilla's names can be reached
(`allow.go`, tested in CI with `go test`), the connectivity checks outside the tunnel are off, no account password is kept
on disk (and one stored by an older build is removed at start, `scrub.go`), only the system CA store is trusted, and
`klauspost/compress` and `quic-go` are raised to their fixed versions (checked against the module checksum database).
Mozilla's proxies carry TCP ports 80, 443, 8080 and 8443 only; the app blocks or sends direct the rest (Routing card).

Sign-in runs in a WebView on Mozilla's own page (the core's `internal/fxa/madshield_browser.go`): Mozilla's bot check (Fastly)
answers HTTP 406 to the OAuth grant of a program that is not a browser, so the browser sends it. The core only builds the
signed grant request (`/api/ms/browser-grant`) and adds the account from the tokens it returns (`/api/ms/browser-import`).
The core can also split the TLS hello of its own connections (`MFX_HELLO_SPLIT`) for networks that filter by server name.


## Updating a pin

Change the commit in `build.yml` (both the `fetch` step and its `test`), then
re-read aether-core's `cli.rs` (flag names), `routing.rs` (rule file format) and
`socks.rs` (SOCKS5 behaviour, DNS resolver parsing): `core/EngineEnvironment.kt`,
`core/RuleFileWriter.kt` and `core/DnsConfig.kt` are written against those.

## Privacy chains (WARP -> Psiphon / Tor)

* **Tor** is built into the core: the workflow builds it with `--features tor`
  (the same command upstream's Android release job runs).
* **Psiphon** is a separate Go program. The workflow builds it with the core's own
  `psiphon-build.sh` (pinned fork and commit, CGO off => a static ELF), checks that
  it has no dynamic dependencies, and ships it as `libpsiphon.so` so Android extracts
  it next to `libaether.so`. The app passes its path to the core as `AETHER_PSIPHON_BIN`.
* With a chain on, the core's own WARP proxy moves to `127.0.0.1:1823` and the chain
  listens on the normal SOCKS port. In VPN mode hev answers DNS itself (`mapdns`) because
  Psiphon and Tor carry TCP only.

## Custom link chain (WARP -> your own vless / vmess / trojan / shadowsocks server)

* The app converts the pasted link (`core/ProxyLink.kt`) into a sing-box configuration
  (`core/SingBoxConfig.kt`) and runs the **official** sing-box as a child process, `libsingbox.so`.
  The configuration goes in on **stdin**, so the link's credential is never written to disk.
* sing-box is only a protocol converter here: one SOCKS inbound, one outbound for your server that is dialled
  *through* the Aether core's SOCKS (`detour`), no TUN, no rules, and no DNS except for WireGuard (update55), which must
  resolve names itself and does so inside its own tunnel.
* `native/singbox.pin` is the exact commit (v1.15.0-beta.4). Build: static ELF, `CGO_ENABLED=0`, tags
  `with_utls,with_wireguard,with_quic,badlinkname,tfogo_checklinkname0` (WireGuard runs on sing-tun's own stack in 1.15,
  so no `with_gvisor`; `with_quic` is for the experimental MASQUE core below), the linker flags from sing-box's own `release/LDFLAGS`. Needs Go 1.26.11 (its `go.mod`); CI uses the
  latest Go 1.27, the minor upstream releases it with.
* **Experimental MASQUE core:** a MASQUE-2 account can choose sing-box instead of `native/masque2`. Then this same
  binary runs sing-box's `masque-client` (`core/Masque2SingBox.kt`; goldens `tests/pure/golden/masque-*.json`), with the
  device certificate made by `libmasque2.so --identity`. `singbox-patches/h2-no-alpn` lets its HTTP/2 flavour carry on
  when the server names no ALPN protocol. Not yet tried against a real server.
* The job is `continue-on-error`: if it fails, the APK is built without `libsingbox.so` and the custom chain says
  so in the app. `singbox-config-check` runs the real `sing-box check` on `tests/pure/golden/*.json`
  (the files the app's builder produces; the pure tests compare them byte for byte).
* Not supported, because the official core does not have them: **XHTTP / SplitHTTP**, Hysteria2, TUIC, SSR and
  Shadowsocks plugins. The app refuses such links with a specific message instead of guessing.
* To change a golden file after editing the builder: `UPDATE_GOLDEN=1 KOTLINC=... bash scripts/run-pure-tests.sh`.
* Updating the pin: change `native/singbox.pin` and `SINGBOX_VERSION` in `build.yml`, then re-read sing-box's
  `option/` Go files for the fields `SingBoxConfig.kt` and `ProxyLink.kt` use.

### sing-box patch: no netlink monitor
Android 11+ forbids netlink sockets for ordinary apps; stock sing-box opens one at start-up
(`initialize network: subscribe netlink groups: permission denied`). `native/singbox-patches/no-netlink/apply.py`
switches off the (unused here) network-change monitor in `route/network.go`; it fails the build unless its target
matches exactly once, so a pin bump is never patched blindly.
