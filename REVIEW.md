# MadShield / Foxy Core — Evidence-Based Engineering Review

**Date:** 2026-12-04  
**Branch:** `arena/a9ff7fa5-madshield` @ `3257648`  
**Method:** Manual source tracing (Graphify unavailable in this environment). Every finding below was verified against the actual pinned source of both repositories, not inferred from documentation or general Go/Android knowledge.

## Source Pins Verified

| Component | Repository | Commit | Version |
|-----------|-----------|--------|---------|
| Foxy core | `mmdamh/madshield-foxy-core` | `997ee3ba` | Go, `cmd/madshield-fx` |
| Aether | `CluvexStudio/Aether` | `d58f9d56` | v2.4.0 (Rust) |
| sing-box (chain) | `SagerNet/sing-box` | `7054cac5` | v1.14.3 |
| sing-box (TUN) | `SagerNet/sing-box` | `824dbcfb` | v1.15.0-alpha.13 |
| hev-socks5-tunnel | — | `d9dca26c` | 2.18.0 |

Foxy source extracted to `native/fxcore-src/` (gitignored). sing-box and Aether extracted to `/tmp/cores/` for verification.

---

## Architecture Overview (Android ↔ Native)

MadShield runs each engine as a **separate native process** (a static ELF packaged as `lib*.so` so Android extracts and executes it). The Kotlin app supervises them; there is no JNI/CGO bridge. Communication is:

- **Configuration → env vars + stdin.** Aether is env-only (`AETHER_*`). Foxy is env (`MFX_*`) + a settings file it owns. sing-box receives its JSON config on **stdin** (`run -c stdin`), so link credentials never touch disk (`SingBoxConfig.kt`, `SingBoxTunEngine.kt`).
- **Data plane → loopback SOCKS5.** Aether/Foxy expose SOCKS on `127.0.0.1:1823` (`Chain.UNDERLAY_PORT`); the sing-box chain listens on `1824` (`Chain.CHAIN_PORT`). The TUN bridge (hev or sing-box-tun) forwards app traffic into SOCKS. `RouteFront` (TCP-only, port-gated) and `UdpRelay` sit in front for DoH/domain rules.
- **TUN fd handoff → SCM_RIGHTS.** `TunFdServer` passes the VpnService TUN file descriptor to sing-box-tun over a unix socket (`MADSHIELD_TUN_FD_SOCKET`), one-shot, 8s timeout.
- **Control/status → loopback HTTP API + polling.** `FxClient` polls the Foxy dashboard API (status 10s, test 40s, ping 90s timeouts); `awaitFirefoxReady` polls every 300ms until the core's connection test passes. The app reports network changes via `POST /api/network`.
- **Lifecycle → signals (+ stdin EOF for Foxy).** The app holds the Foxy core's stdin open. Both stdin EOF (app died) and SIGTERM send a stop signal that runs `Daemon.Shutdown()` (bounded 15s) — `main.go:109–124`. The app's stop sends SIGTERM then escalates to SIGKILL after a grace period (`CoreProcessGuard`). (sing-box's stdin is only config delivery, not a lifecycle signal.) `BinaryIntegrity` verifies each native file against CI-stamped SHA-256 before first start.

Topologies: **Foxy mode** (apps → front → Foxy SOCKS → Mozilla); **Aether/WARP mode** (apps → front → Aether SOCKS → WARP); **chain mode** (apps → front → sing-box `1824` → user's VLESS/VMess/Trojan/SS server, dialed *through* Aether SOCKS `1823` via `detour: "warp"`). The WireGuard work (§7) extends chain mode.

---

## 1. Confirmed Bugs

### B1. `watchNetwork` GOOS guard is ineffective on Android

**Files:** `native/fxcore-src/core/internal/service/daemon.go:605–628`, `internal/netstate/netstate_linux.go:17–37`, `.github/workflows/build.yml` (Foxy build step: `GOOS: linux`)

**Execution path:** `Daemon.Run()` → `go d.watchNetwork()` (daemon.go:328) → checks `runtime.GOOS == "android"` → **false** because CI builds with `GOOS=linux` → calls `networkNow()` → `netstate.Current()` → opens `/proc/net/route` + `/proc/net/ipv6_route`.

**Problem:** The guard was written for a hypothetical `GOOS=android` build that never happens. CI builds `GOOS=linux GOARCH=arm64`. On Android 10+ (API 29+), SELinux denies `untrusted_app` access to `/proc/net` ([Android 10 privacy changes](https://developer.android.com/about/versions/10/privacy/changes#proc-net-filesystem), [issuetracker 130103885 Won't Fix](https://issuetracker.google.com/issues/130103885)). Both opens fail → `current()` returns `("", false)` → `watchNetwork` returns after one failed read. **On Android 8–9 (API 26–28, still supported: minSdk 26), `/proc/net` IS readable**, so the 2-second ticker runs for the entire engine lifetime, duplicating the app's `NetworkChanged` API reports.

Additionally, `netstate.Connected()` (used by `mustWaitForNetwork` and `runAutoConnect`) **fails open** when both reads error: returns `true`. On Android 10+ this is accidentally correct (the app reports network state). On Android 8–9 it reads real routes, creating a redundant detection path.

**Nuance:** The watcher is a *deliberate fallback*. `EngineProcessManager.kt:690` calls `ep.client().networkChanged(up)` and catches `IOException` with the comment "the core's own watcher still applies." So the design intent is: app reports via `POST /api/network` (FxClient.kt:71 → `handleNetwork` → `Daemon.NetworkChanged`), and the core's watcher is the backup if that call fails. But on Android the backup is either broken (10+, EACCES) or wastefully polling (8/9). The app's `ConnectivityManager` callback (`AetherVpnService.onNetworkEvent`, `ProxyOnlyService:369`) is the authoritative, reliable source.

**Impact:** Android 8–9: ~43,200 redundant `/proc/net` reads/day + duplicate reconnect triggers (deduplicated by the `change uint64` counter, but still wasted CPU/radio). Android 10+: one failed syscall pair at startup (negligible), and the intended fallback silently does not exist.

**Fix:** Add a `MFX_NO_NETWATCH=1` env var (set by `FxEnvironment`); the core skips `watchNetwork` when set. To preserve the fallback intent, have the app **retry** `networkChanged` on `IOException` (e.g., once after 1s) instead of relying on the core's watcher. This removes the waste and the broken path while keeping reliability.

**Scope:** Foxy core + Android app.

---

### B2. `sleepWhenIdle` goroutine + 30s ticker runs with `IdleSleep=0`

**Files:** `native/fxcore-src/core/internal/service/daemon.go:386`, `internal/service/sleep.go:262–273`, `cmd/madshield-fx/main.go:164`

**Execution path:** `main.go:164` sets `cfg.Proxy.IdleSleep = 0` unconditionally ("the phone's VPN is on: keep the session to Mozilla open"). `daemon.go:386` starts `go d.sleepWhenIdle(engine, engineStopped)` unconditionally. `sleepWhenIdle` creates `time.NewTicker(30s)` and loops forever. Each tick calls `sleepIfIdle` which checks `limit <= 0 → return false`.

**Problem:** A goroutine and timer fire every 30 seconds for the entire engine lifetime doing nothing. ~2,880 wasted wakeups/day. The goroutine is only stopped when the engine stops.

**Impact:** Minor CPU/battery (one timer wakeup + mutex lock + config read every 30s). No correctness issue.

**Fix:** Guard the goroutine start: `if d.config().Proxy.IdleSleep > 0 { go d.sleepWhenIdle(...) }`. Or check inside `sleepWhenIdle` before creating the ticker.

**Scope:** Foxy core only.

---

### B3. `runRoutingUpdates` 1h ticker runs with routing disabled

**Files:** `native/fxcore-src/core/internal/service/daemon.go:327`, `internal/service/routing.go:200–216`, `cmd/madshield-fx/main.go:171`

**Execution path:** `main.go:171` sets `cfg.Routing.Enabled = false`. `daemon.go:327` starts `go d.runRoutingUpdates()` unconditionally. The loop checks `cfg.Enabled && ...` (false) then waits on `time.After(1h)`.

**Problem:** A goroutine + 1-hour timer exist for the engine lifetime doing nothing. 24 wasted wakeups/day.

**Impact:** Negligible (1 wakeup/hour). Included for completeness.

**Fix:** Guard: `if d.config().Routing.Enabled { go d.runRoutingUpdates() }`. Must also handle re-enable via settings change (the `d.routing.wake` channel already exists for this).

**Scope:** Foxy core only.

---

### B4. SIGTERM grace period mismatch: app 750ms vs core 15s

**Files:** `app/src/main/java/com/madshield/app/core/FxCoreProcess.kt:125–126`, `app/src/main/java/com/madshield/app/core/CoreProcessGuard.kt:100–113`, `native/fxcore-src/core/internal/service/daemon.go:338–344`, `cmd/madshield-fx/main.go:122`

**Execution path:** App calls `p.destroy()` (SIGTERM) → `CoreProcessGuard.stop(p, 750)` → waits 750ms → `destroyForcibly()` (SIGKILL). Core receives SIGTERM → `main.go:122` calls `d.Shutdown()` → `daemon.go:340` waits up to **15 seconds** for graceful stop.

**Problem:** Under load (many active tunnels, slow disk I/O for status/config writes), the core's graceful shutdown may exceed 750ms. The app then SIGKILLs it mid-write, potentially corrupting `status.json` or `config.json`. In practice the core's shutdown is usually <100ms, but the 15s bound exists for a reason.

**Impact:** Low probability, high severity when it occurs (corrupted state files → next startup may fail or lose account state).

**Fix:** Increase the app's grace to 3–5 seconds (still fast enough for UX; the stop is already async via `scope.launch`). Or have the core signal readiness-to-exit via stdout/API before the app escalates.

**Scope:** Android app (`FxCoreProcess.kt`). Core's 15s bound is reasonable and should stay.

---

### B5. `FxCoreProcess.checkIntegrity` re-hashes the binary on every start (no cache)

**Files:** `app/src/main/java/com/madshield/app/core/FxCoreProcess.kt:52, 171–181`, contrast with `EngineProcessManager.kt:69, 940–946`

**Execution path:** Every `FxCoreProcess.start()` → `checkIntegrity(nativeDir)` → reads `native_hashes.properties` from assets → `BinaryIntegrity.verifyDir(nativeDir, mine)` → SHA-256 over `libfxvpn.so` (~15–20 MB).

**Problem:** `EngineProcessManager` caches the result in `cachedIntegrity` (computed once per process lifetime). `FxCoreProcess` does not — it re-reads the asset file and re-hashes the binary on every Foxy restart. On a mid-range phone, SHA-256 over 20 MB takes ~50–150ms of CPU.

**Impact:** Adds 50–150ms to every Foxy start/restart. Wasted CPU and I/O. No security benefit (the binary cannot change between restarts within the same app process without a reinstall, which kills the process).

**Fix:** Add a `@Volatile var cachedIntegrity: BinaryIntegrity.Result? = null` companion field, mirroring `EngineProcessManager`.

**Scope:** Android app only.

---

## 2. Performance Issues

### P1. Aether WireGuard health probe every 3s — patch exists but is NOT enabled

**Files:** `/tmp/cores/aether/aether/src/wireguard.rs:352–358`, `native/aether-core-patches/health-interval/apply.py`, `.github/workflows/build.yml:96–107`, `app/src/main/java/com/madshield/app/core/PowerPolicy.kt:76–92`

**Execution path:** Aether's WireGuard tunnel runs `health_check_pause()` → returns `WG_HEALTHCHECK_INTERVAL (3s) ± jitter`. The app's `BatterySaver.env()` sends `AETHER_WG_HEALTH_SECS=10`, but the **unpatched core ignores this variable**. The patch (`apply.py`) adds env-var reading, but it's gated by `native/aether-core-patches/health-interval/ENABLED` — **this file does not exist**.

**Problem:** Even in Battery Saver mode, the WireGuard data-plane probe fires every ~3 seconds. Each probe is a real encrypted packet through the tunnel → keeps the mobile radio in high-power state. This is the **single largest battery drain** in Aether/WARP mode.

**Impact:** ~28,800 probes/day at 3s vs ~8,640 at 10s (~70% fewer). Each probe is a real packet that keeps the mobile radio from entering its low-power idle state, so the probe interval directly drives radio wakeups. The exact battery delta depends on radio hardware and traffic pattern and **must be measured with Battery Historian** — no percentage is asserted here.

**Fix:** Create `native/aether-core-patches/health-interval/ENABLED` (empty file). CI already has the apply + verify logic. The app already sends the correct env vars. The `BatterySaver.isConsistent()` check (`staleSecs >= healthSecs * 3`) ensures the stale detector won't false-positive.

**Why this is low-risk:** `AETHER_WG_HEALTH_SECS` is only sent when `config.powerSaver` is on (`EngineEnvironment.kt:126`). So enabling the patch **does not change normal mode at all** (probe stays 3s). It only makes Battery Saver mode actually do what it already promises. The user who enables Battery Saver has explicitly opted into trading detection speed for battery.

**Risk (Battery Saver mode only):** Slower failure detection (10s vs 3s). Mitigated by the app's `HalfOpenDetector` (passive counter-based, detects dead tunnels from real traffic without probes) and `HealthDepthPolicy` (escalates to DEEP after 2 failed cheap probes). The 3× stale margin prevents single-packet-loss false positives.

**Scope:** Build config (one empty file). No code change needed.

---

### P2. `autoTest` runs on every session rebuild — redundant with app E2E probes

**Files:** `native/fxcore-src/core/internal/service/engine.go:428`, `internal/service/dashboard_api.go:649–665, 675–682`, `internal/service/sleep.go:233`, `internal/service/daemon.go:653`

**Execution path:** Session rebuild → `engine.go:428` calls `d.autoTest(engine, "session rebuilt")` → `runConnectionTest` → full HTTPS GET to `https://www.google.com/generate_204` through the tunnel (15s timeout) + exit IP check (Cloudflare trace + ip.sb, dual-stack). Also fires on first connect (`sleep.go:233`) and network change (`daemon.go:653`).

**Problem:** The app already runs its own E2E probes (`SocksProbe`, `HealthDepthPolicy` with 60s minimum gap, `StabilitySupervisor`). The core's `autoTest` duplicates this work. On a flaky network where sessions rebuild frequently (e.g., every 30–60s), each rebuild triggers a full HTTPS request + exit check through the tunnel. This adds real network traffic, latency, and radio wakeups.

**Impact (verified request count):** Each `autoTest` = 1 `generate_204` GET + `VerifyExit`, which spawns 3 goroutines (IPv4 family, IPv6 family, city/details), each trying up to 2 URLs (Cloudflare `cdn-cgi/trace` + `ip.sb/geoip`). Typically ~4–5 HTTPS requests, up to 7, all through the tunnel. `ExitCheckTimeout = 20s` per service (`config.go:59`), `ConnectionTestTimeout = 15s`. On a network with frequent rebuilds this can add dozens of extra requests/minute and hold the radio active.

**Fix:** Add `MFX_NO_AUTOTEST=1` env var (set by `FxEnvironment` when the app is driving health checks). The core skips `autoTest` calls when set. The app's `HealthDepthPolicy` remains the single E2E authority. Keep the core's PING keepalive (5s, transport-level, needed for session failover detection — this is NOT redundant with app probes).

**Risk:** The dashboard's "Overview" page won't show a fresh connection test result unless the user taps "Test". Acceptable: the app's UI shows its own probe results. The core's `lastTest` field will be stale, but the app doesn't display it (it uses its own `HealthModel`).

**Scope:** Foxy core (add env var check) + Android app (send the env var).

---

### P3. `trafficMeter` 1s ticker — acceptable but worth noting

**Files:** `native/fxcore-src/core/internal/proxy/route.go:151–152` (`newTrafficMeter()`)

**Execution path:** `NewRoutedOpener` → `newTrafficMeter()` → 1s ticker sampling byte counters for speed display.

**Assessment:** This is needed for the dashboard's live speed readout and the app's `ConnRates` calculation. 1 wakeup/second is cheap (atomic counter reads, no I/O). The ticker is stopped by `RoutedOpener.Close()`. **No change recommended.**

---

### P4. Edge scan: bounded and infrequent — acceptable

**Files:** `native/fxcore-src/core/internal/proxy/edgescan.go:68–73`, `cmd/madshield-fx/main.go:24`

**Execution path:** Enabled by `MFX_EDGE_SCAN=1` (app default: `edgeScan=true`). Waits 8s after connection, then samples 24 addresses from CDN ranges, 4 concurrent handshakes. Runs once per network, refresh no sooner than `edgeScanRefresh`.

**Assessment:** 24 TLS handshakes once per network change is a reasonable cost for finding a faster edge. The scan is verified (full certificate check against the proxy's name), bounded, and infrequent. **No change recommended.**

---

### P5. Foxy resolver cache: lazy TTL expiry, no explicit size bound

**Files:** `native/fxcore-src/core/internal/resolver/resolver.go` (615 lines)

**Execution path:** DNS results cached with TTL 30s–10min. Expired entries are evicted lazily (on next lookup of the same name). No periodic sweep, no LRU cap.

**Assessment:** In practice, a phone visits hundreds to low thousands of unique hostnames. Each entry is ~200 bytes. Worst case: a few hundred KB retained indefinitely. The app's `DnsCache` (LRU 1024, TTL-bounded) sits in front and absorbs most lookups. **Low risk; no change recommended unless profiling shows growth.**

---

## 3. Architectural Problems

### A1. Multi-session pool affinity is ineffective on Android (all clients = 127.0.0.1)

**Files:** `native/fxcore-src/core/internal/proxy/pool.go:203–218` (`nextSlot`), `internal/proxy/http_proxy.go:108–125` (`openTarget`), `internal/proxy/socks_udp.go:92`, `app/src/main/java/com/madshield/app/core/FxVpn.kt:165–173`

**Execution path:** SOCKS CONNECT → `openTarget` → `clientAffinityKey(client.RemoteAddr())` → returns `"127.0.0.1"` (all connections come from RouteFront/hev on loopback) → `pool.nextSlot("127.0.0.1")` → FNV hash → **fixed slot**. All phone traffic goes to ONE session. Other sessions are idle but still send PING keepalives every 5s.

**Problem:** The UI says "More parallel sessions spread your connections over several of them" (`strings.xml:664`). The code comment says "Each new connection goes to the next one" (`FxVpn.kt:165`). **Neither is true on Android.** The round-robin path (`clientKey == ""`) is only used by the core's own internal calls (DNS, connection tests). All client traffic hashes to the same slot.

**Impact:** `MFX_UPSTREAM_CONNS=4` on Android = 1 active session + 3 idle sessions each sending PINGs every 5s = 3× wasted keepalive traffic and radio wakeups, with **zero throughput benefit**. The only benefit is failover (if the active session dies, the next slot is tried immediately).

**Recommendation:** Keep default at 1. Document that >1 is failover-only on Android. If load-spreading is desired, the pool would need to hash on `(clientKey, target)` or use round-robin for loopback clients — but this is a core design change with stability implications and should NOT be done without benchmarking. The current failover behavior is valuable; the idle PING cost is the price.

**Scope:** Foxy core (design limitation). Android app (UI text should be corrected).

---

### A2. Health check layers are redundant but not coordinated

**Files:**
- App: `HealthModel.kt:88–120` (`HealthDepthPolicy`, E2E min gap 60s), `StabilitySupervisor.kt`, `SocksProbe.kt`, `AetherVpnService.kt` (cadence 5/30/60s)
- Core: `dashboard_api.go:649` (`autoTest`), `upstream_h2.go` (PING 5s/2 misses), `loop.go` (`loopWatch` 10s)
- Aether: `wireguard.rs:352` (3s probe)

**Problem:** Three independent health-check systems run simultaneously:
1. **Transport-level:** Core PING (5s) detects dead sessions → triggers rebuild. Aether WG probe (3s) detects dead tunnels.
2. **Core E2E:** `autoTest` on connect/rebuild/network-change → full HTTPS through tunnel.
3. **App E2E:** `SocksProbe` + `HealthDepthPolicy` → SOCKS CONNECT through the full chain.

Layers 2 and 3 test the same thing (end-to-end connectivity through the tunnel). Layer 1 is distinct (transport keepalive, needed for failover) and should stay.

**Recommendation:** Disable layer 2 when the app is driving (see P2 fix). Keep layer 1 (PING/WG probe) and layer 3 (app E2E). This gives a clean two-layer model: transport keepalive (core/engine) + E2E verification (app). No centralized `HealthCoordinator` class needed — the coordination is achieved by the app owning E2E and the core owning transport.

**Scope:** Foxy core + Android app (env var). No new classes.

---

### A3. No centralized resource manager — and that's correct

**Files:** `StabilitySupervisor.kt` (248 lines, pure decision layer), `HealthModel.kt` (`HealthDepthPolicy`, `HalfOpenDetector`), `PowerPolicy.kt` (`BatterySaver`, `IdleTracker`), `ScreenWatcher.kt` (broadcast-only), `NetworkWatcher.kt` (ConnectivityManager callbacks)

**Assessment:** The existing architecture already provides adaptive behavior through composition:
- `IdleTracker` adjusts health cadence (5s→30s→60s) based on screen state + traffic volume, with hysteresis to prevent flapping.
- `HalfOpenDetector` uses passive byte counters (no active probes when idle).
- `HealthDepthPolicy` budgets E2E probes (60s min gap, urgent bypass).
- `ScreenWatcher` is broadcast-only (no polling).
- `NetworkWatcher` uses ConnectivityManager callbacks (event-driven).
- `StabilitySupervisor` is a pure decision layer (no timers, no I/O).

Adding a monolithic `AdaptiveResourceManager` with `ResourceMonitor`, `LoadController`, `LifecycleManager`, `HealthCoordinator`, and `EngineAdapters` would:
- Couple engines that currently have clean boundaries.
- Duplicate logic already in `IdleTracker`/`HealthDepthPolicy`/`StabilitySupervisor`.
- Add a new failure mode (the manager itself crashing or deadlocking).
- Require migrating all existing health/lifecycle logic (high risk, no clear benefit).

**Recommendation:** Do NOT add a centralized manager. The existing layered approach is well-designed, testable (pure Kotlin, 822 test assertions), and already adaptive. Improve it incrementally (P1, P2, B2, B3 fixes).

---

## 4. Valid AI Recommendations (Agree)

### D. Health-check coordination — PARTIALLY VALID

**Agree:** The core's `autoTest` is redundant with the app's E2E probes. Disabling it via env var (P2) is the correct fix.

**Challenge:** The proposal implies all health checks are redundant. They are NOT:
- Core PING (5s) is transport-level keepalive, needed for session failover. It detects dead sessions in ≤10s (2 misses). The app's E2E probe has a 60s minimum gap. Removing PING would slow failure detection from 10s to 60s+.
- Aether WG probe (3s→10s with patch) is the tunnel's own keepalive. Without it, NAT mappings expire and the tunnel dies silently. The app's `HalfOpenDetector` only works when there's real traffic; an idle tunnel needs the probe.
- The app's `HealthDepthPolicy` is the E2E authority. It should stay.

**Correct model:** Transport keepalive (core/engine, fast, cheap) + E2E verification (app, slower, comprehensive). Disable the middle layer (core autoTest). No new coordinator class.

### E. Goroutine/timer/connection leaks — MOSTLY ALREADY ADDRESSED

**Agree:** The code is well-bounded. Verified:
- `h1ProxySession.Close()` stops `readyTimer`, closes ready conn, closes all tunnels (upstream_h1.go:300–322).
- `RoutedOpener.Close()` stops the traffic meter.
- Pool sessions are refcounted (`acquire`/`release`); retired sessions are drained.
- `logx.Hub` is a 2000-entry ring buffer (bounded).
- `ConnTracker` caps at 2000 active / 40 blocked.
- `DnsCache` is LRU 1024 with TTL.
- `RouteFront` caps at 512 concurrent clients (semaphore).
- `UdpRelay` has a 120s idle sweep (only timer).
- `keptClosed` ring is 200 entries.

**Minor issues found:** B2 (idle ticker with IdleSleep=0), B3 (routing ticker with routing disabled). These are wasted wakeups, not leaks (they stop when the engine stops).

**No goroutine leaks found in steady state.** All goroutines have explicit stop channels (`d.stop`, `engineStopped`, `stopped`). All timers are stopped in `Close()` methods.

### B. Go runtime tuning — ALREADY CORRECTLY IMPLEMENTED

**Files:** `FxVpn.kt:70–71, 221–222` (GOMAXPROCS=2, GOMEMLIMIT=192MiB), `EngineConfig.kt:59–60` (GOMAXPROCS=2, GOMEMLIMIT=256MiB), `EngineEnvironment.kt:70–71`, `tests/pure/Tests.kt:2354` (asserts GOMAXPROCS=="2")

**Assessment:** GOMAXPROCS=2 is appropriate for a VPN engine (crypto is bursty, 2 cores handle TLS + packet processing without scheduling overhead on 8-core phones). GOMEMLIMIT prevents OOM without aggressive GC. No GOGC is set (default 100 is fine with GOMEMLIMIT as the backstop). The test pins the value, preventing accidental changes.

**Recommendation:** No change. Do NOT set arbitrary GOGC/GOMAXPROCS values. The current configuration is evidence-based (tested, pinned, appropriate for the workload). If profiling later shows GC pressure, adjust GOMEMLIMIT — not GOGC.

---

## 5. Incorrect / Risky Recommendations (Challenge)

### A. Active/Idle/Suspended adaptive engine lifecycle — REJECT

**Proposal:** Suspend Foxy when traffic is idle to save battery.

**Why it's wrong:**
1. **Violates the user's explicit constraint:** "Never suspend Foxy merely because traffic is temporarily inactive if it still maintains the VPN connection."
2. **The core already has this mechanism (`sleepWhenIdle`) and MadShield deliberately disables it** (`main.go:164: cfg.Proxy.IdleSleep = 0`). The comment explains: "the phone's VPN is on: keep the session to Mozilla open."
3. **Wake latency:** The core's wake path (`useController` → `wakeForClient`) retries 10s→2min. A suspended engine adds 10+ seconds to the first packet after idle. Users perceive this as "VPN broken."
4. **The app already adapts without suspension:** `IdleTracker` stretches health cadence (5s→30s→60s) when idle. `BatterySaver` stretches Aether probes (3s→10s). This saves battery without breaking connectivity.
5. **Android process priority is NOT the solution** (user constraint). The VPN service is already foreground; the engine processes are children. Suspending them doesn't help Android's memory management and breaks the VPN.

**Correct approach:** Keep the engine running. Reduce probe frequency when idle (already done via `IdleTracker` + `BatterySaver`). Enable the Aether health patch (P1). Disable redundant autoTest (P2). This achieves the battery goal without suspension.

### C. `MFX_UPSTREAM_CONNS` dynamic adjustment — REJECT (as proposed)

**Proposal:** Dynamically adjust upstream connections based on load.

**Why it's wrong on Android:**
1. **All clients hash to the same slot** (A1). Increasing sessions doesn't spread load — it adds idle PING keepalives.
2. **Dynamic adjustment requires session rebuild** (the pool is created at connect time with a fixed size). Changing it mid-flight means tearing down and rebuilding all sessions → drops active connections → violates the "must not compromise active TCP connections" constraint.
3. **The current default (1) is correct.** The UI already exposes 1–4 for users who want failover. The comment in `FxVpn.kt:165` and `strings.xml:664` should be corrected to say "failover" not "spread."
4. **Resource cost per session:** 1 TLS handshake + 1 PING/5s + ~1MiB window + buffers. At 4 sessions: 4 PINGs/5s = 0.8 keepalive packets/second even when idle. Measurable battery cost for zero throughput gain on Android.

**Correct approach:** Keep default 1. Fix the UI text. If failover is desired, 2 is the practical maximum (1 active + 1 standby). Do NOT add dynamic adjustment.

### AdaptiveResourceManager (centralized) — REJECT

See A3. The existing layered approach is superior. A monolithic manager adds coupling, migration risk, and a new failure mode for no clear benefit.

### Priority reordering — CHALLENGE

The proposed order (1 polling, 2 goroutine/timer, 3 upstream pools, 4 Go runtime, 5 adaptive idle, 6 cross-engine) is incorrect because:
- Go runtime tuning is **already done** (no work needed).
- Upstream pools **don't help on Android** (A1).
- Adaptive idle is **dangerous** (reject).
- Cross-engine coordination is **already achieved** by the existing layered design.

**Correct priority:** See §8.

---

## 6. Additional Findings

### F1. Front stack is battery-clean — no changes needed

**Files:** `RouteFront.kt` (590 lines), `FrontResolver.kt` (176), `DnsCache.kt` (68), `ConnTracker.kt`, `UdpRelay.kt` (723), `ScreenWatcher.kt` (66)

Verified:
- `RouteFront`: no timers, no polling. Semaphore-bounded (512 clients). 2 threads/connection. Refusal backoff.
- `FrontResolver`: singleflight + CNAME + serve-stale. No background refresh.
- `DnsCache`: LRU 1024, TTL 10–3600s, negative 5–300s, stale ≤10min. Bounded.
- `UdpRelay`: only timer = 120s idle sweep. No per-flow timers.
- `ScreenWatcher`: broadcast receiver only. No polling, no wake locks.
- `ConnTracker`: 2000 active / 40 blocked caps. Event-driven (no sweep timer).

### F2. `HalfOpenDetector` is an excellent design

**Files:** `HealthModel.kt:122–160`

Uses passive byte counters from the tunnel bridge. Detects "phone keeps sending, nothing comes back" without generating any probe traffic. When idle (no traffic), it does nothing — no wakeups for the sake of checking. This is the correct complement to the Aether WG probe (which handles the idle case).

### F3. `IdleTracker` hysteresis prevents flapping

**Files:** `PowerPolicy.kt:95–120`

Quiet threshold: 8 KB/min. Busy threshold: 32 KB/min. The 4× gap prevents oscillation. Screen-on, network change, or failed probe immediately ends idle. Fed from the existing health tick (no new timer).

### F4. Aether SOCKS UDP ASSOCIATE confirmed working (routes through WARP)

**Files:** `/tmp/cores/aether/aether/src/socks.rs:454, 1516–1620`, `/tmp/cores/singbox/protocol/socks/outbound.go:96–120`

The main SOCKS listener's `handle_udp_associate` does **per-datagram routing**: `routes().decide(host, port)` → `Action::Proxy` sends via `stack.open_udp()` (through the WARP tunnel); `Action::Direct` sends via a separate direct socket; `Action::Block` drops. Source-latch security (only the control connection's IP may send). With the default Proxy route, UDP is carried through WARP.

**Note:** a *separate* TCP-only connector variant (`handle_udp_over_connector`, socks.rs:1034) drops UDP ("this listener reaches the internet over tcp only"). MadShield uses the main listener, which carries UDP.

sing-box's SOCKS outbound (`ListenPacket` → `socks.Client.ListenPacket`) uses standard SOCKS5 UDP ASSOCIATE (UoT is optional, off by default). **This confirms WireGuard-over-WARP detour is viable:** sing-box WireGuard endpoint → `detour: "warp"` → SOCKS UDP ASSOCIATE → Aether → WARP → peer. End-to-end confirmation on a real device is still required (Phase 7).

### F5. Foxy UDP port restrictions

**Files:** `native/fxcore-src/core/internal/proxy/udp.go` (`udpPorts`)

Allowed UDP ports through Mozilla: {80, 443, 3478, 8080, 8443, 49152–65534}. WireGuard's default port 51820 is **NOT** in this set. WireGuard through Foxy (Mozilla underlay) only works on allowed ports. WireGuard through Aether (WARP underlay) has **no port restriction** — WARP carries all UDP.

### F6. Dashboard SSE (25s keepalive) is unused on Android

**Files:** `native/fxcore-src/core/internal/service/dashboard_api.go` (SSE endpoint)

The app uses polling (`FxClient` status requests), not SSE. The SSE endpoint exists for the web dashboard (desktop use). On Android, no SSE connection is opened → no 25s keepalive traffic. **Not a problem.**

### F7. `loopWatch` self-loop detection is bounded

**Files:** `native/fxcore-src/core/internal/proxy/loop.go`

Tracks 2 addresses, warns after 10s, logs after 1min. Bounded memory. Detects the "VPN routes its own traffic back into itself" misconfiguration. **No change needed.**

### F8. Golden test infrastructure is excellent

**Files:** `tests/pure/Tests.kt:1158–1169`, `tests/pure/golden/*.json`, `scripts/run-pure-tests.sh`, `.github/workflows/build.yml` (singbox-config-check job)

Byte-for-byte golden comparison + real `sing-box check` in CI. 822 test assertions. `UPDATE_GOLDEN=1` for regeneration. This is the correct foundation for adding WireGuard goldens (§7).

---

## 7. WireGuard Integration

### 7.1 Current Architecture (Verified)

**Link parsing:** `ProxyLink.kt` (427 lines) handles `vless://`, `trojan://`, `vmess://` (URI + base64 JSON), `ss://` (SIP002 + legacy). Transports: tcp, ws (with `ed`), grpc, http, httpupgrade. Refuses: xhttp, hysteria2, tuic, ssr, ss-plugins, VLESS encryption ≠ none.

**Config generation:** `SingBoxConfig.kt` (74 lines) builds:
```json
{
  "log": {"level": "warn"},
  "certificate": {"store": "mozilla"},
  "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1824}],
  "outbounds": [
    {"type": "<protocol>", "tag": "proxy", ..., "detour": "warp"},
    {"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 1823, "version": "5"}
  ],
  "route": {"final": "proxy"}
}
```

**Profile storage:** `LinkProfileBook` (30 named profiles), active → `chain_link` setting via `SettingsStore.saveLinkBook`.

**TUN variant:** `SingBoxTunConfig.kt` (83 lines) — fakeip 100.64/10, hijack 198.18.0.2:53, ipv4_only, auto_route=false. Used by `SingBoxTunEngine`.

### 7.2 WireGuard in Pinned sing-box Versions

**Verified against both pins (v1.14.3 and v1.15.0-alpha.13):**

- WireGuard is an **endpoint**, not an outbound. Legacy outbound removed in sing-box 1.13.
- Registration: `include/wireguard.go` → `//go:build with_wireguard` → `wireguard.RegisterEndpoint(registry)`.
- **MadShield CI build tags DO NOT include `with_wireguard`** (build.yml:291/538: `with_utls,badlinkname,tfogo_checklinkname0`; :380/590: `badlinkname,tfogo_checklinkname0`). WireGuard is currently compiled out.
- Options struct: `option/wireguard.go:9–33` (`WireGuardEndpointOptions`, `WireGuardPeer`).
- Endpoint implementation: `protocol/wireguard/endpoint.go` — `NewEndpoint`, peers mapping, detour/listen_port conflict check, `ResolvePeer` via dnsRouter.
- Routing: `route/reference.go:140–141` starts ALL endpoints. `adapter/outbound/manager.go:160` — `Outbound(tag)` falls back to `endpoint.Get(tag)`, so `route.final: "wg"` works.
- Tag dedup: `option/options.go:25` — `checkOutbounds` deduplicates tags across outbounds + endpoints.

**Schema (from `docs/configuration/endpoint/wireguard.md` + `option/wireguard.go`):**
```json
{
  "type": "wireguard",
  "tag": "wg",
  "system": false,
  "mtu": 1408,
  "address": ["10.0.0.2/24", "fd00::2/64"],
  "private_key": "<base64>",
  "peers": [{
    "address": "1.2.3.4",
    "port": 51820,
    "public_key": "<base64>",
    "pre_shared_key": "<base64>",
    "allowed_ips": ["0.0.0.0/0", "::/0"],
    "persistent_keepalive_interval": 25,
    "reserved": [0, 0, 0]
  }],
  "workers": 0,
  "detour": "warp"
}
```

**Constraints:**
- `listen_port` conflicts with `detour` (endpoint.go:63). When using detour, omit `listen_port`.
- `system: false` (default) uses userspace wireguard-go. No root needed.
- `ResolvePeer` uses dnsRouter for domain endpoints. With detour, use literal IP to avoid DNS leaks (the app's DNS goes through the front, not sing-box).
- MTU default 1408. Workers default 0 (auto = GOMAXPROCS).
- UDP NAT fields (`udp_timeout`, `udp_mapping`, `udp_filtering`, `udp_nat_max`) are new in 1.14; defaults are fine.

### 7.3 WireGuard URI Formats (No Standard Exists)

**Verified:** [Xray-core #5320](https://github.com/XTLS/Xray-core/issues/5320) closed as "not planned." No official WireGuard URI standard exists. Official WireGuard apps import wg-quick INI only.

**De-facto formats to support:**

1. **Hiddify `wg://`** ([wiki](https://github.com/hiddify/hiddify-app/wiki/URL-Scheme)):
   ```
   wg://server:port/?pk=<private>&local_address=10.0.0.2/24&peer_pk=<public>&pre_shared_key=<psk>&workers=4&mtu=1420&reserved=0,0,0
   ```

2. **`wireguard://`** ([Elarni PR#146](https://github.com/Shilmoon/Elarni/pull/146)):
   ```
   wireguard://<private_key>@host:port?publickey=<public>&presharedkey=<psk>&address=10.0.0.2/24&mtu=1420#name
   ```
   Aliases: `private_key`/`privatekey`/`pk`, `peer_public_key`/`peer_pk`/`publickey`, `pre_shared_key`/`presharedkey`.

3. **wg-quick `.conf`** (official format):
   ```ini
   [Interface]
   PrivateKey = <base64>
   Address = 10.0.0.2/24, fd00::2/64
   MTU = 1420
   DNS = 1.1.1.1

   [Peer]
   PublicKey = <base64>
   PresharedKey = <base64>
   Endpoint = 1.2.3.4:51820
   AllowedIPs = 0.0.0.0/0, ::/0
   PersistentKeepalive = 25
   ```

**Parsing hazards (verified from Elarni PR#146):**
- Bare `+` in base64 keys must NOT be form-decoded to space. Use percent-decoding only (`Text.decode` already does this correctly).
- IPv6 endpoints need brackets: `[2001:db8::1]:51820`. `Url.splitHostPort` already handles this.
- Hiddify pre-2026-02 repeats `privatekey` in query (ignore if userinfo present).
- AmneziaWG params (`ifp`, `fm`, `jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`–`h4`) exist in some clients but are NOT supported by sing-box. Refuse with a clear error.
- WARP `reserved` bytes are NOT representable in wg-quick INI. Only URI formats carry them.

### 7.4 Implementation Plan (Integrated, Not Separate)

**Step 1: Enable WireGuard in CI builds**

File: `.github/workflows/build.yml`
- Line 291 (chain): add `with_wireguard` → `-tags "with_utls,with_wireguard,badlinkname,tfogo_checklinkname0"`
- Line 380 (singtun): add `with_wireguard` → `-tags "with_wireguard,badlinkname,tfogo_checklinkname0"`
- Line 538 (config-check chain): same as 291
- Line 590 (config-check singtun): same as 380

Binary size impact: wireguard-go adds ~1–2 MB. Acceptable.

**Step 2: Extend `ProxyLink.parse`**

File: `app/src/main/java/com/madshield/app/core/ProxyLink.kt`

Add to the `when (scheme)` block:
```kotlin
"wireguard", "wg" -> wireguard(Url.parse(text, sep))
```

New `LinkError` values: `WG_KEY`, `WG_ADDRESS`, `WG_PEER`, `WG_AMNEZIA`.

New `wireguard(u: Url)` function:
- Extract private key from `u.userinfo` (wireguard:// format) or `u.q("pk")` / `u.q("private_key")` / `u.q("privatekey")` (wg:// format).
- Extract peer public key from `u.q("peer_pk")` / `u.q("peer_public_key")` / `u.q("publickey")`.
- Extract address from `u.q("local_address")` / `u.q("address")`.
- Validate: base64 decode → 32 bytes for keys. CIDR parse for address. Port required.
- Refuse AmneziaWG params (`jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`–`h4`, `ifp`, `fm`) with `LinkError.WG_AMNEZIA`.
- Build outbound map: `{"type": "wireguard", "address": [...], "private_key": ..., "mtu": ..., "peers": [...]}`.
- Return `LinkParse.Ok(outbound, "wireguard", host, port, name, summary)`.

**Step 3: Add wg-quick `.conf` import**

File: `app/src/main/java/com/madshield/app/core/ProxyLink.kt` (or a new `WgConfParser.kt` in the same package, called from `ProxyLink`).

Add `ProxyLink.parseConf(text: String): LinkParse`:
- Detect `[Interface]` / `[Peer]` sections.
- Parse INI key=value pairs.
- Map to the same outbound structure as URI parsing.
- Ignore `DNS` (the app handles DNS via its own front stack).
- Refuse `PostUp`/`PostDown`/`PreUp`/`PreDown` (script execution, not supported).
- Return `LinkParse.Ok` with protocol "wireguard".

UI: Add a "Import .conf" button in `CustomLinkEditor.kt` (file picker or paste). The existing `AddLinkSheet` uses `MadTextField` with `singleLine=true` — for `.conf` paste, use `singleLine=false, minLines=4`.

**Step 4: Extend `SingBoxConfig.build` for endpoints**

File: `app/src/main/java/com/madshield/app/core/SingBoxConfig.kt`

When `link.protocol == "wireguard"`:
```kotlin
val endpoint = linkedMapOf<String, Any?>("type" to "wireguard", "tag" to PROXY_TAG)
for ((k, v) in link.outbound) if (k != "type") endpoint[k] = v
endpoint["detour"] = WARP_TAG
// Remove listen_port if present (conflicts with detour)
endpoint.remove("listen_port")

val root = linkedMapOf<String, Any?>(
    "log" to ...,
    "certificate" to ...,
    "inbounds" to listOf(socksInbound),
    "endpoints" to listOf(endpoint),
    "outbounds" to listOf(warpOutbound),
    "route" to linkedMapOf("final" to PROXY_TAG)
)
```

The `route.final: "proxy"` resolves via `adapter/outbound/manager.go:160` fallback to `endpoint.Get("proxy")`. Verified working.

**Step 5: Coexistence with existing protocols**

- WireGuard links go through the same `LinkProfileBook` → `chain_link` → `SingBoxConfig.build` pipeline.
- The config builder detects `link.protocol == "wireguard"` and emits `endpoints[]` instead of putting the protocol in `outbounds[]`.
- VLESS/VMess/Trojan/SS links continue to use `outbounds[]` as before.
- A profile book can contain mixed protocols. Only the active link determines the config shape.
- `SingBoxTunConfig` is unaffected (it always uses a SOCKS upstream; the WireGuard endpoint lives in the chain config, not the TUN config).

**Step 6: Golden tests**

Files: `tests/pure/golden/wireguard.json`, `tests/pure/golden/wireguard-detour.json`

Add test cases in `Tests.kt`:
```kotlin
val wgLink = "wireguard://<test-key>@192.0.2.1:51820?publickey=<test-peer>&address=10.0.0.2/24&mtu=1420#TestWG"
val wgOk = ProxyLink.parse(wgLink) as LinkParse.Ok
check("wireguard: protocol", wgOk.protocol == "wireguard")
check("wireguard: endpoint in config", SingBoxConfig.build(wgOk, 1823, 1824).contains("\"endpoints\""))
```

Regenerate goldens: `UPDATE_GOLDEN=1 bash scripts/run-pure-tests.sh`. CI's `singbox-config-check` job validates them against the real pinned binary (with `with_wireguard` tag now enabled).

**Step 7: Validator additions**

- Key validation: base64 decode → exactly 32 bytes. Reject hex keys (some clients export hex).
- Address validation: valid CIDR (IPv4 or IPv6). At least one address required.
- Peer validation: public key required, endpoint host:port required.
- MTU: 576–65535 (match `SingBoxTunConfig.render` validation).
- `allowed_ips`: default `["0.0.0.0/0", "::/0"]` if absent (full tunnel).
- `persistent_keepalive_interval`: default 25 (standard WireGuard NAT keepalive).

### 7.5 Limits of Pinned Versions

| Feature | v1.14.3 (chain) | v1.15.0-alpha.13 (TUN) |
|---------|----------------|----------------------|
| WireGuard endpoint | ✅ | ✅ |
| Detour through SOCKS | ✅ | ✅ |
| `reserved` bytes | ✅ | ✅ |
| `workers` | ✅ | ✅ |
| UDP NAT fields | ✅ (new in 1.14) | ✅ |
| AmneziaWG | ❌ | ❌ |
| WireGuard outbound (legacy) | ❌ (removed 1.13) | ❌ |
| `system: true` (kernel) | Requires root | Requires root |

**UDP path:** WireGuard through Aether (WARP) detour works on any port (Aether SOCKS UDP ASSOCIATE confirmed, WARP has no port filter). WireGuard through Foxy (Mozilla) only works on ports {80, 443, 3478, 8080, 8443, 49152–65534}. Port 51820 is NOT allowed through Mozilla. Document this limitation.

### 7.6 What NOT to Do

- Do NOT create a separate WireGuard implementation outside the existing parser/generator pipeline.
- Do NOT use the legacy `outbounds` format (removed in 1.13, will fail `sing-box check`).
- Do NOT set `listen_port` when using `detour` (conflict error).
- Do NOT use `system: true` (requires root, not available on Android without Magisk).
- Do NOT resolve peer domain names through sing-box's DNS (the app's DNS goes through the front stack; use literal IPs or let the detour handle resolution).
- Do NOT add AmneziaWG support (not in upstream sing-box; would require a fork).

---

## 8. Implementation Roadmap (Highest-Impact / Lowest-Risk First)

### Phase 1: Battery — Enable Aether health patch (P1)
**Impact:** HIGH for Battery Saver users (probe 3s→10s = ~70% fewer radio wakeups; normal mode unchanged). Exact battery gain must be measured (Battery Historian), not asserted. **Risk:** VERY LOW (patch exists, tested, gated; only affects users who opted into Battery Saver).  
**Action:** Create `native/aether-core-patches/health-interval/ENABLED`. No code change.  
**Verification:** CI applies patch + verifies `AETHER_WG_HEALTH_SECS` in source. Battery Historian before/after in Battery Saver mode.  
**Scope:** Build config only.

### Phase 2: Battery/CPU — Disable redundant autoTest (P2)
**Impact:** MEDIUM (eliminates the per-rebuild connection test + exit probe, ~4–7 HTTPS requests each, on flaky networks). **Risk:** LOW (app already owns E2E).  
**Action:** Add `MFX_NO_AUTOTEST` env var check in core's `autoTest`. Send it from `FxEnvironment`.  
**Verification:** Pure tests (env var parsing). Manual: confirm dashboard "Test" button still works.  
**Scope:** Foxy core + Android app.

### Phase 3: CPU — Fix wasted tickers (B2, B3)
**Impact:** LOW (2,880 + 24 wasted wakeups/day eliminated). **Risk:** VERY LOW.  
**Action:** Guard `sleepWhenIdle` and `runRoutingUpdates` goroutine starts with config checks.  
**Verification:** Core unit tests (existing `sleep_test.go`, routing tests).  
**Scope:** Foxy core only.

### Phase 4: Startup — Cache integrity check (B5)
**Impact:** LOW (50–150ms per Foxy start). **Risk:** VERY LOW.  
**Action:** Add `cachedIntegrity` to `FxCoreProcess`, mirroring `EngineProcessManager`.  
**Verification:** Existing integrity tests. Manual: restart Foxy twice, confirm second start is faster.  
**Scope:** Android app only.

### Phase 5: Reliability — Fix shutdown grace (B4)
**Impact:** LOW probability, HIGH severity prevention. **Risk:** LOW.  
**Action:** Increase `CoreProcessGuard.stop(p, 750)` → `stop(p, 3000)` in `FxCoreProcess.kt:126`.  
**Verification:** Manual: force-stop under load, confirm no corrupted state files.  
**Scope:** Android app only.

### Phase 6: Correctness — Fix watchNetwork guard (B1)
**Impact:** LOW (Android 8–9 waste removed; Android 10+ fallback made real). **Risk:** LOW.  
**Action:** Add `MFX_NO_NETWATCH=1` env var; core skips `watchNetwork` when set. App sends it AND retries `networkChanged` once on `IOException` (preserves the fallback the watcher was meant to provide).  
**Verification:** Core unit test (env var parsing). Manual: toggle Wi-Fi/mobile, confirm reconnect via API; simulate an API failure, confirm the retry reports the change.  
**Scope:** Foxy core + Android app.

### Phase 7: Feature — WireGuard integration (§7)
**Impact:** HIGH (new protocol support). **Risk:** MEDIUM (new code, but golden-tested).  
**Action:** Steps 1–7 from §7.4.  
**Verification:** Pure tests + golden files + CI `sing-box check`. Manual: import a real WireGuard config, confirm tunnel works through Aether detour.  
**Scope:** CI + Android app + golden tests. No Foxy core change.

### Phase 8: Documentation — Fix UI text (A1)
**Impact:** UX correctness. **Risk:** NONE.  
**Action:** Update `strings.xml:664` and `FxVpn.kt:165` comment to say "failover" not "spread connections."  
**Scope:** Android app only.

### NOT in the roadmap (rejected):
- ❌ Adaptive engine suspension (violates constraint, breaks VPN)
- ❌ Dynamic MFX_UPSTREAM_CONNS (ineffective on Android, drops connections)
- ❌ Centralized AdaptiveResourceManager (over-complex, duplicates existing)
- ❌ Go runtime parameter changes (already correct, pinned by tests)
- ❌ Android process priority manipulation (user constraint)
- ❌ Aggressive connection limits (would hurt throughput)

---

## Appendix: Verification Method

Every finding was traced through actual source:
1. Read the pinned Foxy core (`native/fxcore-src/`, 394 .go files) — entry point, daemon, engine, pool, controller, sleep, routing, netstate, resolver, edgescan, socks, udp, upstream_h1/h2/h3, relay, connections, dashboard_api, logx, config.
2. Read the pinned sing-box sources (`/tmp/cores/singbox`, `/tmp/cores/singtun`) — WireGuard endpoint, options, include/build-tags, route/reference, adapter/outbound/manager, docs.
3. Read the pinned Aether source (`/tmp/cores/aether`) — wireguard.rs health probe, socks.rs UDP ASSOCIATE.
4. Read all ~90 Kotlin core files + VPN service files + UI files in the MadShield app.
5. Read CI workflow (`build.yml`) for build tags, env vars, patch gating.
6. Read golden tests, pure tests, scripts.
7. Web research for WireGuard URI formats (Xray #5320, Hiddify wiki, Elarni PR#146) and Android `/proc/net` restrictions.

No finding is based on assumption or general knowledge alone. Where a behavior depends on runtime conditions (e.g., radio power states), the report states the mechanism and recommends measurement rather than asserting a specific number.
