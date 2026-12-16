# MadShield

A from-scratch Android client (VPN mode + proxy-only mode) around
[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether), a user-space
client for Cloudflare's WARP protocol. Built for full code ownership: no
prebuilt engine binaries are trusted, no analytics, no logs written to disk.

## What this is not

This is a scaffold, not a finished, tested, store-ready app. It was written
without a live Android build environment (no SDK, no device, no network to
actually run `./gradlew assembleDebug`), so treat it as architecture you can
trust and code you should still compile-check yourself before relying on it.
Every place that's a genuine guess rather than a confirmed fact is marked
inline with a comment saying so -- search for "VERIFY" across the repo to
find all of them at once.

## Phone check (scripts/phone-check.py)

Run it in Termux on the phone while connected (`pkg install python`, then `python phone-check.py [port]`). It lists the
app's local SOCKS ports and whether they ask for a password, prints the exit address of the TCP path, and sends a DNS
question over SOCKS5 UDP ASSOCIATE to tell apart "the app refuses UDP" (reply 0x07), "the chain or server drops UDP"
(no answer) and "UDP works". It ends with the manual Kill Switch steps. It changes nothing and uses only the standard library.

## UDP Support and per-packet rules (update20)

Settings > Protection > **UDP Support** (on by default, kept across restarts).

- **On**: UDP (calls, games, QUIC) is carried. When the app's routing front runs (local DoH, rules with a chain, or UDP off),
  UDP goes through `UdpRelay`: every datagram is checked by the same rules as TCP (Block = dropped, Direct = sent from the
  app's own socket outside the VPN, Proxy = through the upstream). Names come from hev's mapped DNS, so domain rules work.
  A proxy that fails never turns into Direct: the datagram is dropped and counted. Without a front (default setup) hev talks
  UDP to the upstream itself and the core applies the rules, as before.
- **Off**: every SOCKS5 UDP ASSOCIATE is refused (0x07), no UDP socket or thread exists and nothing UDP leaves the phone.
  TCP, the VPN and the Kill Switch are unchanged. DNS is answered by hev's mapped DNS (IPv4 only) and the name travels over TCP.
  Applied at once while the front runs, otherwise at the next connect (Diagnostics says which).
- **Psiphon / Tor** carry TCP only: UDP is refused there, with either setting. A custom (sing-box) chain carries UDP if the
  server does (a VLESS server on Cloudflare Workers usually cannot carry call traffic).
- Diagnostics > UDP shows Enabled/Disabled, what is in effect, active associations and dropped packets with the reason.

## TLS look and MASQUE server name (update19)

Settings has a folded card "TLS look and server name". Both choices are off by default, and with the defaults no new
variable reaches the core.

- **MASQUE server name (`AETHER_MASQUE_SNI`)**: Default (the core's `www.cloudflare.com`), the name the WARP client sends
  (`consumer-masque.cloudflareclient.com`) or your own domain. The app validates it first (the core stops at start on
  an IP address or anything that is not a domain name). Used only by the MASQUE protocols.
- **TLS look**: Default, Chrome+ (the four extras Chrome sends) or Firefox-like. The presets are the exact values the
  core's own tests use for its October 2026 Chrome and Firefox captures (`core/TlsOptions.kt`).
- Worth trying only when MASQUE over HTTP/2 is blocked while WireGuard or HTTP/3 still work. Only the first handshake
  packet changes; there is no battery cost.

## Core v2.5.0 from our fork (update62)

The pin now points at `mmdamh/Aether`: upstream 2.5.0 plus `--handshake-via nat64` (a handshake abroad through a
public NAT64, no helper) and `--sni-check`. New in the app: handshake from abroad (`core/Handshake.kt`), the Gool
exit country, the opener, the gateway certificate check (the core does **not** check the MASQUE gateway's
certificate unless asked or with a Zero Trust team) and the SNI checker (`core/SniCheck.kt`). The default MASQUE
SNI is now the core's `auto` list, not `www.cloudflare.com`.

## Core v2.4.0 (update18)

The pinned core became Aether **v2.4.0** (`native/aether-core.pin`). The app's contract with it (the `AETHER_*`
variables, the "is ready" log lines, the SOCKS greeting used for readiness) is unchanged; CI still refuses a build
whose source no longer mentions a variable the app sets. What changes by itself: the default MASQUE SNI is
`www.cloudflare.com`, a gateway whose tunnel ends twice in under five minutes is set aside for five minutes, and the
Zero Trust certificate is checked. Upstream raised its Android API level to 29; this build still targets API 24
(`cargo ndk --platform 24`), which CI exercises on every build.

## Updated to Aether core v2.3.0

- The app now configures the core **only through `AETHER_*` environment
  variables** (no command-line flags), the same contract the AetherGUI
  reference uses with this core version. `core/EngineProcessManager.kt`
  builds that environment in one pure function.
- **Hang trap avoided:** on v2.3.0, leaving `AETHER_MASQUE_HTTP2` unset makes
  the core stop at an *interactive* "which carrier?" prompt. A background
  service has no stdin, so it would sit at "Connecting" forever. The app
  always sets it for MASQUE/Gool and closes the child's stdin so no prompt
  can ever block.
- **Protocols:** Smart (core picks), MASQUE h3, MASQUE h2, WireGuard,
  **Gool over MASQUE** (v2.3.0's default gool: WireGuard carried inside
  MASQUE, so the exit address is foreign) and Gool classic
  (WireGuard-in-WireGuard).
- **Exit country guard** (`AETHER_EXIT_LOC=!IR`): the core refuses a tunnel
  whose exit lands in Iran, checks through the finished tunnel before the
  proxy opens and again every minute, and replaces a tunnel that moves.
- **UI:** animated connection orb, uptime counter, live up/down speed
  (VPN mode), cancel-while-connecting. Ideas from AetherGUI, re-implemented
  from scratch in Compose; no code copied.
- **DoH:** the optional patch in `native/aether-core-patches/` targets
  v1.5.0 and is **not** part of this build (see its APPLY.md banner).

### What was and was not taken from the AetherGUI zip

Reviewed before borrowing anything: no analytics/telemetry SDK; dependencies
are AndroidX/Material/WorkManager only; the only third-party hosts are
GitHub (update checks and release downloads), `ipwho.is` / `ipapi.co` /
`api.country.is` (exit-IP lookups) and a Telegram link. Its release
downloads are verified against pinned SHA-256 values.
**Deliberately not taken:** its in-app self-updater (`REQUEST_INSTALL_PACKAGES`
plus downloading and installing APKs is an attack surface you asked to avoid)
and its third-party exit-IP lookups (they would tell a third party your exit
address); the core's own `AETHER_EXIT_LOC` check is used instead.
Also not taken for now: LAN sharing, Quick Settings tile.

## Source review (2026-08-03, against the actual v1.5.0 source)

You asked for a real security review before building on top of this, so
here's what was actually checked -- not a generic "looks fine" -- against
`aether/src/*.rs` (~12,700 lines) and the prebuilt `aether-android-arm64`
binary you provided:

- **Every hardcoded network endpoint in the codebase** (`grep -rn
  "https\?://"` across all 25 source files) resolves to either
  `cloudflareclient.com` or `cloudflareaccess.com` — both genuine
  Cloudflare-owned domains, matching the real WARP/Zero Trust API. No
  telemetry, analytics, or third-party server anywhere in the source.
- The shipped `aether-android-arm64` binary's embedded strings were
  cross-checked against the source: same `aether 1.5.0` version string, same
  `api.cloudflareclient.com` endpoint, and no other network host embedded
  besides two benign, expected ones (`android.googlesource.com`,
  `docs.rs` — both from crate metadata/panic messages, not runtime calls).
  The binary matches the public source.
- Cloudflare's MASQUE edge certs are **pinned** by SHA-256 SPKI hash
  (`consts.rs::MASQUE_PINS`), with a clear comment explaining why
  `SslVerifyMode::NONE` is used at the library level for those specific pins
  (Cloudflare's edge serves self-signed/SNI-dependent certs for this
  protocol) — a real anti-MITM measure, not a red flag.
- DNS responses used for ECH bootstrapping are validated against
  transaction ID, question name, and record type before being trusted
  (`dns.rs`, with tests for spoofed/mismatched replies) — basic but real
  anti-spoofing.
- **SOCKS5 has no authentication whatsoever** — confirmed in
  `socks.rs::handshake()`, which reads the client's offered auth methods and
  always replies "no auth required" regardless. This is fine as long as
  `--bind` stays on `127.0.0.1` (the default); it stops being fine the
  moment anyone binds it to `0.0.0.0` or a LAN address for "share my VPN"
  style features. If you ever add that, put your own auth layer in front of
  it rather than exposing the engine's SOCKS5 directly.
- **DNS resolver support is plain IP/`ip:port` only, in the stock engine** —
  confirmed in `socks.rs::resolver_addresses()`. DoH, DoH3, and
  DNS-over-QUIC are **not** supported out of the box; anything that isn't a
  bare address is silently dropped. This directly answers what you
  originally asked for — it was a real gap in the upstream engine, not
  something fixable from the Android app layer alone. **Update:** DoH is now
  addressed by `native/aether-core-patches/doh-support/` — real new Rust
  code (a DoH client that runs over the same tunneled netstack SOCKS5
  already uses, so queries don't leak outside the tunnel), not a workaround.
  It hasn't been compiled (no Rust toolchain in the sandbox this was written
  in) — see that folder's APPLY.md for exactly what to check before trusting
  it. DoH3/DNS-over-QUIC is a bigger job (would want to reuse the crate's
  existing QUIC/H3 stack rather than a second implementation) and wasn't
  attempted.
- Routing rules (`--routes`, used for your "Iranian sites" bypass list) are
  parsed in `routing.rs`, with real unit tests covering suffix/full/keyword/
  regex/CIDR/port matching and the block-wins-over-direct precedence rule.
  This app writes to that exact `[block]`/`[direct]` file format — see
  `core/RuleFileWriter.kt`.

Caveat, stated plainly: this was a real read of the actual source, not a
rubber stamp, but it is still one read by one reviewer (me), not a
professional security audit. For something you're trusting with real
circumvention risk, an independent second look is worth it before you rely
on this for anything where getting caught has serious consequences.

## Architecture

```
apps -> [VPN mode] Android TUN (AetherVpnService)
              -> TProxyService (our own JNI bridge, libaethertun.so)
              -> hev-socks5-tunnel (libhev-socks5-tunnel.so, native pthread)
              -> 127.0.0.1:1819 (aether core's SOCKS5, --bind)
              -> internet, via Cloudflare WARP (MASQUE/WireGuard)

apps -> [Proxy-only mode] point directly at 127.0.0.1:1819 yourself
              -> aether core -> internet
```

**Why our own JNI bridge (`scripts/aethertun-jni.c`) instead of hev's bundled
one:** hev-socks5-tunnel ships its own JNI glue, but its exact method
signatures have drifted across upstream versions in the past (e.g.
`TProxyStartService` changing from returning `void` to returning `boolean`).
A mismatch throws `UnsatisfiedLinkError` -- an `Error`, not an `Exception` --
which used to escape unguarded and crash the whole app the moment full
VPN mode tried to start, while proxy-only mode (which never touches hev)
kept working. This project's own build strips hev's bundled JNI layer out
entirely and ships a small bridge that binds only hev's *stable* public C
API (`hev_socks5_tunnel_main`/`quit`/`stats`), exports symbols this app
controls, and is verified at CI build time (`llvm-nm`) rather than assumed.
The tunnel event loop also runs on hev's own native pthread, never an
ART-attached Java thread -- doing otherwise corrupts hev-task-system's
stack-swapping coroutines and crashes with a native SIGSEGV.

- **Per-app split tunneling** happens at the Android `VpnService` layer
  (`addAllowedApplication`/`addDisallowedApplication`), never inside the
  engine — confirmed as the intended design from the v1.5.0 release notes
  themselves: "Per-application rules deliberately stay out of the core... It
  belongs in the Android client's VpnService."
- **Kill switch**: the TUN interface is established before the engine is
  confirmed healthy, so traffic is captured (and held/dropped) rather than
  ever silently falling back to the raw network. See `AetherVpnService.kt`
  for the exact sequencing.
- **Zero-log**: `util/RingLogBuffer.kt` is in-memory only, capped, and wiped
  on every disconnect. The one exception: after an unexpected engine stop a
  short tail (IPs and keys removed) stays in memory for the Diagnostics page
  until you clear it or the process ends. `android.util.Log` calls are stripped from release
  builds by ProGuard as a second, independent layer. No analytics or crash
  reporting SDK is in the dependency list at all — check
  `app/build.gradle.kts`, it's short enough to read end to end.
- **Binary integrity**: CI stamps the SHA-256 of every shipped native file
  (`libaether.so`, `libpsiphon.so`, `libhev-socks5-tunnel.so`, `libaethertun.so`, and `libsingbox.so` when present)
  into `assets/native_hashes.properties`, and a CI step proves the finished APK
  carries exactly those bytes. At the first engine start of each run,
  `core/BinaryIntegrity.kt` hashes the installed files and refuses to start the
  engine on a mismatch. This catches corruption and a native file swapped after
  the build; it does not stop someone who can re-sign a modified APK, so the
  real trust anchors are the pinned upstream commits and your signing key.
- **CI hardening**: every Action is pinned to a full commit SHA, Rust (1.98.1),
  cargo-ndk (4.1.2), CMake (4.4.4), NDK (r26d) and Gradle (8.9) are fixed
  versions, the workflow is read-only by default, and publishing the Release is
  a separate job that has write access but never sees the signing key.

- **Diagnostics**: Settings > Diagnostics explains probable causes with a
  confidence level and the evidence (DNS, TCP, handshake, stalled tunnel,
  repeated drops, CPU during real transfer versus CPU while idle). Live CPU
  sampling is a switch that is off by default; the connection tests run only
  when you press the button; the shareable report has no log lines, IPs or
  tokens unless you opt in to a redacted log tail.
- **Reconnect policy**: after the engine dies, retries wait 1, 2, 4, 8, 16, 30 s,
  then a slow waiting phase (2 min screen on, 5 min off) that never spins.
  A network change (Wi-Fi to mobile, link back) ends the wait at once.
- **Logs and polling**: appending a log line costs nothing and publishes
  nothing; the log page polls twice a second only while it is visible, and the
  traffic tiles poll every 2.5 s only while the app is in the foreground.
- **Per-app routing**: each app is labelled as going through the VPN,
  connecting directly, or not confirmable right now (disconnected, proxy mode,
  rule changed since connecting). The leak-protection card explains what the
  kill switch cannot cover and links to Android's Always-on VPN lockdown.

## Setup

Build with GitHub Actions only (no Android Studio needed):

1. Create a GitHub repository and push this folder to it (step-by-step for
   Termux on a phone is in the chat guide that came with this project).
2. The push starts the **Build MadShield APK** workflow. It fetches the two
   engines at pinned commits (see `native/README.md`), builds them with the
   NDK, builds the app and attaches the APK to a GitHub Release.
3. Signing is optional for the first build: without the secrets below the APK
   is signed with the debug key so you always get an installable file.
   For a stable signature later, add the repo secrets `SIGNING_KEY_BASE64`
   (a keystore, base64), `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`.
   Changing the signing key later needs one uninstall of the old build.

## Interface

The UI follows the look of ZedSecure (cookie-blob connect button, floating
pill navigation, rounded cards, nine colour themes, Inter + Estedad fonts,
English and Persian with RTL). It is re-implemented from scratch with
Material 3, not copied (ZedSecure is AGPL-3.0). Fonts are OFL, see
`THIRD_PARTY_FONTS.md`.

## Known gaps / next steps

- Launcher icon is a placeholder vector (`res/drawable/ic_launcher_*.xml`) —
  swap for real art whenever.
- Zero Trust settings UI only wires up `team` name + service-token secret;
  `--access-email` and `--access-id` exist in the engine but aren't exposed
  in `SettingsScreen.kt` yet — same pattern, just not built out.
- No automated tests written for the Kotlin/Compose side. The Rust engine's
  own test suite (`cargo test` inside `native/aether-core/aether`) is
  extensive and worth running on its own, independent of anything in this app.

## NAT64 handshake: Germany's stand-in and the country list (update63)

- Core `465d3e0` (our fork): "Any" tries NL, FI, GB before DE; `US` and `SI` only when named; each NAT64 is named in the
  log ("DE level66", "DE nat64.net", ...) since the app blanks IPv6 addresses.
- Germany has two public NAT64s. With `nat64:DE` the app also hands the core `libpsiphon.so`; after two failed tries the
  core makes the handshake through Psiphon in DE. Why the German NAT64s fail on the tested line is not known: no log of
  that case yet. A first connect in this mode gets 180 s on top of the normal pass.

## CPU use of the core (update64)

- With no chain, the app hands the core the block and direct lists (with a chain it does not). The core read them one
  rule at a time for every connection and datagram: about 22 ms per name with 294k rules on the build machine. Core
  `7719391` indexes them (172 ns).
- The same core takes a burst of packets per loop turn and skips idle TCP connections.
- Balanced and Light set `TOKIO_WORKER_THREADS=1` (not with Tor). Auto keeps one thread per CPU.
- All numbers come from a 2-CPU x86 build machine, not from a phone.

## WireGuard handshake from abroad, and the fake IP pool (update65)

- Core `bcf780f` (1.24.6): `--handshake-via` also works with `--wg`. The WireGuard handshake leaves through a helper
  (that is where Cloudflare reads the exit); then the SAME session goes on from the phone's own line, with no second
  handshake (WireGuard roaming), after the same obfuscation packets a handshake starts with. `AETHER_WG_MOVE`
  (`roam` default, `handshake`, `auto`) picks the way; the app does not set it. Helpers that can carry UDP: the user's
  link (the helper sing-box's SOCKS5 inbound relays UDP), a SOCKS5 proxy with UDP ASSOCIATE, and a public NAT64
  dialled straight from the phone (needs IPv6 there). Psiphon and an HTTP proxy carry TCP only, so the app does not
  offer them with WireGuard (`Handshake.viaOptions`) and a saved choice of them runs as Off.
- History, from the owner's phone logs:
  - 1.24.4 (roaming, no obfuscation packets on the new flow): five tries (VMess link, NAT64 FI/NL) handshook and
    passed the data plane through the helper, then "dataplane timeout" from this line every time. The helpers
    probably did not reach the datacenter this line reaches; this was not settled.
  - 1.24.5 (second handshake from this line): connected with NAT64 DE and, on a retry, with a German link, but
    the exit read `IR via FRA` both times, so the second handshake is read like a new one and the helper's exit is
    lost. The same link failed the first time (12 s, no answer) and worked on the retry, so a datacenter mismatch is
    not the only cause of a miss.
  - 1.24.6 goes back to roaming, for the reason above. NOT tested against Cloudflare. If it gets no answer on a
    helper that reached the same datacenter, the cause is open (the obfuscation packets, a source address check at
    the edge); `AETHER_WG_MOVE=auto` would then connect, with an exit that may be this line's.
- The helper and the phone's line must reach the SAME Cloudflare datacenter (the owner's finding, e.g. both FRA).
  Which datacenter each reaches is not known by the app. The core probes nothing from the phone first (no scan: pinned
  or default `162.159.192.1:2408`). If the session gets no answer from this line the connection fails and retries;
  it never stays on the helper.
- Fake IP pool: one definition in `core/FakeIp.kt` (198.19.0.0/16, DNS address 198.18.0.2) used by hev's `mapdns`,
  sing-box's `fakeip` server, `FrontGuard` and `UdpGuard`. It was 100.64.0.0/10, the carrier-grade NAT range: sing-box
  treats every address of its pool as fake, so a real host there (carrier service, Tailscale) gave
  "missing fakeip record". Confirmed in the pinned sing-box: `route/route.go` returns that error when the pool contains
  the address and the store has no record, and `dns/transport/fakeip/store.go` uses memory storage unless
  `experimental.cache_file.store_fakeip` is on.
- The sing-box TUN engine now writes `experimental.cache_file` (`store_fakeip`, `flush_interval 5s`) to
  `cacheDir/singtun/fakeip-cache.db`, so a restart of the engine inside a session keeps the names apps were given. The
  file holds domain names: it is deleted when the service is destroyed and, at the next start, when it is older than 30 minutes.
  The goldens in `tests/pure/golden-singtun/` carry the new pool and a new `singtun-fakeip-cache.json`; the real
  `sing-box check` in CI is what validates them (not run on the build machine: no Go toolchain access).
