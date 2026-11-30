import com.madshield.app.core.*

/** Tests of the stability layer (update51): classification, back-off, the recovery gate, health, score, transport, log. */
fun stabilityTests() {
    // ---------------------------------------------------------------- FailureClassifier
    fun k(s: String?) = FailureClassifier.classify(s)
    check("fail: empty and null are unknown", k(null) == FailureKind.UNKNOWN && k("") == FailureKind.UNKNOWN && k("   ") == FailureKind.UNKNOWN)
    check("fail: DNS", k("lookup proxy.example: no such host") == FailureKind.DNS && k("dial: server misbehaving") == FailureKind.DNS)
    check("fail: TCP refused / reset", k("dial tcp 1.2.3.4:443: connect: connection refused") == FailureKind.TCP && k("read: connection reset by peer") == FailureKind.TCP)
    check("fail: a dial that times out is TCP, not a silent upstream", k("dial tcp 1.2.3.4:443: i/o timeout") == FailureKind.TCP)
    check("fail: a bare deadline is an upstream timeout", k("context deadline exceeded") == FailureKind.UPSTREAM_TIMEOUT &&
        k("no answer from the engine after 30s") == FailureKind.UPSTREAM_TIMEOUT)
    check("fail: TLS handshake", k("tls: handshake failure") == FailureKind.TLS_HANDSHAKE && k("upstream TLS handshake timeout") == FailureKind.TLS_HANDSHAKE)
    check("fail: a certificate error is not a handshake error", k("x509: certificate signed by unknown authority") == FailureKind.CERTIFICATE &&
        k("tls: failed to verify certificate: x509: certificate is valid for a.example, not b.example") == FailureKind.CERTIFICATE)
    check("fail: HTTP/2 and HTTP/3", k("http2: server sent GOAWAY and closed the connection") == FailureKind.HTTP2 &&
        k("PROTOCOL_ERROR") == FailureKind.HTTP2 && k("quic: no recent network activity") == FailureKind.HTTP3_QUIC && k("HTTP/3 did not connect") == FailureKind.HTTP3_QUIC)
    check("fail: network unavailable beats everything", k("dial tcp: connect: network is unreachable") == FailureKind.NETWORK_UNAVAILABLE && k("no network") == FailureKind.NETWORK_UNAVAILABLE)
    check("fail: chain", k("psiphon: meek round trip failed") == FailureKind.INTERNAL_CHAIN && k("sing-box exited") == FailureKind.INTERNAL_CHAIN)
    check("fail: TUN", k("tun device lost") == FailureKind.TUN && k("tunnel bridge is not running") == FailureKind.TUN)
    check("fail: SOCKS", k("socks5: general SOCKS server failure") == FailureKind.SOCKS)
    check("fail: remote unavailable", k("no usable WireGuard endpoint found") == FailureKind.REMOTE_UNAVAILABLE && k("guardian answered 451") == FailureKind.REMOTE_UNAVAILABLE)
    check("fail: unrelated text is unknown", k("the weather is fine") == FailureKind.UNKNOWN)
    check("fail: the newest telling line wins", FailureClassifier.classifyRecent(listOf("no such host", "something odd", "connection refused", "noise")) == FailureKind.TCP)
    check("fail: persistence and network-wait flags", FailureKind.CERTIFICATE.persistent && FailureKind.NETWORK_UNAVAILABLE.needsNetwork && !FailureKind.DNS.persistent)
    check("fail: every kind has a label", FailureKind.entries.all { it.label.isNotBlank() })

    // ---------------------------------------------------------------- AdaptiveBackoff, StormGuard, FailureLedger
    val dns1 = AdaptiveBackoff.plan(FailureKind.DNS, 1, true)
    check("backoff: DNS has a 2s floor over the 1s base", dns1.delayMs == 2_000L && !dns1.waitForNetwork)
    check("backoff: no network does not run a timer", AdaptiveBackoff.plan(FailureKind.NETWORK_UNAVAILABLE, 3, true).waitForNetwork)
    val nc = AdaptiveBackoff.plan(FailureKind.NETWORK_CHANGED, 9, true)
    check("backoff: a network change retries at once and starts over", nc.delayMs <= 1_000L && nc.attempt == 1)
    check("backoff: a certificate error never retries within a minute", AdaptiveBackoff.plan(FailureKind.CERTIFICATE, 1, true).delayMs >= 60_000L)
    check("backoff: the same certificate error again goes slower", AdaptiveBackoff.plan(FailureKind.CERTIFICATE, 1, true, consecutiveSameKind = 2).delayMs >= 300_000L)
    check("backoff: the chain schedule is kept for chain failures", AdaptiveBackoff.plan(FailureKind.INTERNAL_CHAIN, 1, true).delayMs == ReconnectPolicy.delayMs(1, true, 0.0, true))
    check("backoff: delays never exceed the maximum", AdaptiveBackoff.plan(FailureKind.CERTIFICATE, 50, false, consecutiveSameKind = 9).delayMs <= AdaptiveBackoff.Tuning().maxDelayMs)
    check("backoff: grows with the attempt like the base policy", AdaptiveBackoff.plan(FailureKind.TCP, 4, true).delayMs > AdaptiveBackoff.plan(FailureKind.TCP, 1, true).delayMs)
    check("backoff: tuning is respected", AdaptiveBackoff.plan(FailureKind.DNS, 1, true, tuning = AdaptiveBackoff.Tuning(dnsFloorMs = 9_000L)).delayMs == 9_000L)

    val storm = StormGuard()
    check("storm: quiet at first", !storm.stormy(0))
    for (i in 0 until 4) storm.record(i * 10_000L)
    check("storm: four recoveries in two minutes is a storm", storm.stormy(40_000L))
    check("storm: the delay is raised to the cooldown", AdaptiveBackoff.plan(FailureKind.TCP, 1, true, storm = true).let { it.delayMs >= StormGuard.COOLDOWN_MS && it.storm })
    check("storm: it passes once the window has moved on", !storm.stormy(300_000L))
    storm.reset()
    check("storm: reset clears it", !storm.stormy(40_000L))
    val slow = StormGuard()
    for (i in 0 until 8) slow.record(i * 60_000L)
    check("storm: slow retries are not a storm", !slow.stormy(8 * 60_000L))

    val led = FailureLedger()
    led.record(FailureKind.TLS_HANDSHAKE); led.record(FailureKind.TLS_HANDSHAKE)
    check("ledger: counts the same kind in a row", led.consecutive(FailureKind.TLS_HANDSHAKE) == 2 && !led.isPersistent(FailureKind.TLS_HANDSHAKE))
    led.record(FailureKind.TLS_HANDSHAKE)
    check("ledger: three in a row is persistent", led.isPersistent(FailureKind.TLS_HANDSHAKE))
    led.record(FailureKind.DNS)
    check("ledger: another kind restarts the run", led.consecutive(FailureKind.TLS_HANDSHAKE) == 0 && led.consecutive(FailureKind.DNS) == 1)
    led.success()
    check("ledger: a success clears the run but the totals stay for the report", led.consecutive(FailureKind.DNS) == 0 && led.total(FailureKind.TLS_HANDSHAKE) == 3)
    led.record(FailureKind.CERTIFICATE)
    check("ledger: a certificate failure is persistent at once", led.isPersistent(FailureKind.CERTIFICATE))
    check("ledger: the final reason says certificate checks stay on", led.finalReason(FailureKind.CERTIFICATE).contains("never turned off"))
    led.networkChanged()
    check("ledger: a network change forgets the run", led.consecutive(FailureKind.CERTIFICATE) == 0)

    // ---------------------------------------------------------------- RecoveryGate
    val gate = RecoveryGate()
    val t1 = gate.tryBegin(RecoveryGate.Source.HEALTH, 1_000)
    check("gate: the first recovery is admitted", t1 != null && gate.active())
    check("gate: a second one while the first runs is refused", gate.tryBegin(RecoveryGate.Source.NETWORK, 1_100) == null)
    val fin = gate.finish(t1!!, 3_000)
    check("gate: the refused trigger is reported, not lost", fin.coalesced && fin.strongest == RecoveryGate.Source.NETWORK && !gate.active())
    check("gate: a duplicate right after the end is dropped", gate.tryBegin(RecoveryGate.Source.NETWORK, 3_500) == null)
    check("gate: the user is never dropped", gate.tryBegin(RecoveryGate.Source.USER, 3_500) != null)
    gate.reset()
    val t2 = gate.tryBegin(RecoveryGate.Source.HEALTH, 10_000)!!
    gate.cancel()
    check("gate: cancel reaches the running ticket", t2.cancelled)
    gate.finish(t2, 10_100)
    check("gate: a later recovery is allowed after the gap", gate.tryBegin(RecoveryGate.Source.HEALTH, 20_000) != null)
    val g2 = RecoveryGate()
    val a = g2.tryBegin(RecoveryGate.Source.HEALTH, 0)!!
    for (i in 1..50) g2.tryBegin(RecoveryGate.Source.SUPERVISOR, i.toLong())
    check("gate: fifty concurrent triggers run one recovery and coalesce into one report", g2.finish(a, 100).coalesced && !g2.active())
    check("gate: a stale ticket cannot end another recovery", g2.finish(a, 200).coalesced == false)

    // ---------------------------------------------------------------- Health model
    val allOk = HealthReport.of(*HealthLayer.entries.map { it to LayerState.OK }.toTypedArray())
    check("health: all fine is healthy", HealthJudge.judge(allOk).health == Health.HEALTHY)
    check("health: nothing checked is not 'bad'", HealthJudge.judge(HealthReport.of()).health == Health.HEALTHY)
    val noNet = HealthReport.of(HealthLayer.SERVICE to LayerState.OK, HealthLayer.TUN to LayerState.OK, HealthLayer.ENGINE to LayerState.OK,
        HealthLayer.SOCKS to LayerState.OK, HealthLayer.UPSTREAM to LayerState.OK, HealthLayer.END_TO_END to LayerState.FAILED)
    val vNoNet = HealthJudge.judge(noNet)
    check("health: connected but no internet is detected", vNoNet.health == Health.BAD && vNoNet.connectedButNoInternet && vNoNet.kind == FailureKind.UPSTREAM_TIMEOUT)
    check("health: with DNS also failing the cause is DNS", HealthJudge.judge(noNet.copy(layers = noNet.layers + (HealthLayer.DNS to LayerState.FAILED))).kind == FailureKind.DNS)
    val engineDead = HealthReport.of(HealthLayer.ENGINE to LayerState.FAILED, HealthLayer.SOCKS to LayerState.FAILED)
    check("health: the engine, not the SOCKS port below it, is blamed", HealthJudge.judge(engineDead).layer == HealthLayer.ENGINE)
    check("health: TUN failure maps to TUN", HealthJudge.judge(HealthReport.of(HealthLayer.TUN to LayerState.FAILED)).kind == FailureKind.TUN)
    check("health: SOCKS failure maps to SOCKS", HealthJudge.judge(HealthReport.of(HealthLayer.SOCKS to LayerState.FAILED)).kind == FailureKind.SOCKS)
    val hops = listOf(HopState("warp", LayerState.OK), HopState("psiphon", LayerState.FAILED), HopState("custom", LayerState.OK))
    val vHop = HealthJudge.judge(HealthReport.of(HealthLayer.CHAIN to LayerState.FAILED, hops = hops))
    check("health: a single failed hop is found and repairable", vHop.failedHop == 1 && vHop.hopRepairable && vHop.kind == FailureKind.INTERNAL_CHAIN)
    val vHops2 = HealthJudge.judge(HealthReport.of(HealthLayer.CHAIN to LayerState.FAILED, hops = hops.map { HopState(it.name, LayerState.FAILED) }))
    check("health: several failed hops are not a hop repair", !vHops2.hopRepairable)
    check("health: a degraded layer is only suspect", HealthJudge.judge(HealthReport.of(HealthLayer.UPSTREAM to LayerState.DEGRADED)).health == Health.SUSPECT)

    val dp = HealthDepthPolicy()
    check("health depth: healthy stays minimal", dp.depth(0, false, false) == HealthDepthPolicy.Depth.MINIMAL)
    check("health depth: one failure, half-open or a resume goes light", dp.depth(1, false, false) == HealthDepthPolicy.Depth.LIGHT &&
        dp.depth(0, true, false) == HealthDepthPolicy.Depth.LIGHT && dp.depth(0, false, true) == HealthDepthPolicy.Depth.LIGHT)
    check("health depth: two failures go deep", dp.depth(2, false, false) == HealthDepthPolicy.Depth.DEEP)
    check("health depth: one end-to-end check at a time", dp.tryBeginE2e(0) && !dp.tryBeginE2e(1_000, urgent = true))
    dp.e2eDone()
    check("health depth: not again within the minimum gap, unless urgent", !dp.tryBeginE2e(30_000) && dp.tryBeginE2e(30_000, urgent = true))
    dp.e2eDone()
    check("health depth: allowed again after the gap", dp.tryBeginE2e(200_000))

    val ho = HalfOpenDetector()
    check("half-open: the first reading is only a baseline", ho.onCounters(1_000, 1_000, 0) == HalfOpenDetector.Verdict.FINE)
    check("half-open: traffic both ways is fine", ho.onCounters(50_000, 50_000, 5_000) == HalfOpenDetector.Verdict.FINE)
    check("half-open: sending with nothing back is only suspect at first", ho.onCounters(100_000, 50_010, 10_000) == HalfOpenDetector.Verdict.FINE)
    check("half-open: ...and half-open after the suspect window", ho.onCounters(200_000, 50_020, 35_000) == HalfOpenDetector.Verdict.HALF_OPEN)
    check("half-open: an answer clears it", ho.onCounters(210_000, 90_000, 40_000) == HalfOpenDetector.Verdict.FINE)
    val idle = HalfOpenDetector()
    idle.onCounters(0, 0, 0)
    check("half-open: an idle phone is never half-open", (1..20).all { idle.onCounters(100L, 100L, it * 30_000L) == HalfOpenDetector.Verdict.FINE })
    val wake = HalfOpenDetector()
    wake.onCounters(10, 10, 0); wake.resume()
    check("half-open: after a wake the next tick asks for one verifying check", wake.onCounters(11, 11, 1_000) == HalfOpenDetector.Verdict.VERIFY_NOW &&
        wake.onCounters(12, 12, 2_000) == HalfOpenDetector.Verdict.FINE)
    val rst = HalfOpenDetector()
    rst.onCounters(5_000_000, 5_000_000, 0)
    check("half-open: a counter that restarts is a new baseline, not a verdict", rst.onCounters(10, 10, 60_000) == HalfOpenDetector.Verdict.FINE)

    // ---------------------------------------------------------------- RecoveryPlanner
    val foxy = RecoveryCaps(canRecycleUpstream = true, canSwitchTransport = true)
    val plain = RecoveryCaps()
    check("recovery: no network only waits", RecoveryPlanner.ladder(FailureKind.NETWORK_UNAVAILABLE, false, foxy) == listOf(RecoveryStep.WAIT_NETWORK))
    check("recovery: DNS is repaired first, the engine last",
        RecoveryPlanner.ladder(FailureKind.DNS, false, plain).let { it.first() == RecoveryStep.DNS_RESET && it.last() == RecoveryStep.RESTART_ENGINE })
    check("recovery: the upstream is recycled before the engine is restarted",
        RecoveryPlanner.ladder(FailureKind.TCP, false, foxy).let { it.indexOf(RecoveryStep.RECYCLE_UPSTREAM) in 0 until it.indexOf(RecoveryStep.RESTART_ENGINE) })
    check("recovery: steps the engine cannot do are left out", RecoveryStep.RECYCLE_UPSTREAM !in RecoveryPlanner.ladder(FailureKind.TCP, false, plain) &&
        RecoveryStep.SWITCH_TRANSPORT !in RecoveryPlanner.ladder(FailureKind.HTTP2, false, plain))
    check("recovery: a hop repair only when one hop failed and the engine can do it",
        RecoveryStep.REPAIR_HOP in RecoveryPlanner.ladder(FailureKind.INTERNAL_CHAIN, true, RecoveryCaps(canRepairHop = true)) &&
            RecoveryStep.REPAIR_HOP !in RecoveryPlanner.ladder(FailureKind.INTERNAL_CHAIN, false, RecoveryCaps(canRepairHop = true)) &&
            RecoveryStep.REPAIR_HOP !in RecoveryPlanner.ladder(FailureKind.INTERNAL_CHAIN, true, plain))
    check("recovery: a certificate failure never restarts the engine", RecoveryStep.RESTART_ENGINE !in RecoveryPlanner.ladder(FailureKind.CERTIFICATE, false, foxy) &&
        RecoveryPlanner.ladder(FailureKind.CERTIFICATE, false, foxy).last() == RecoveryStep.BACKOFF)
    check("recovery: a TUN failure re-attaches the bridge before a restart", RecoveryPlanner.ladder(FailureKind.TUN, false, plain) == listOf(RecoveryStep.REATTACH_BRIDGE, RecoveryStep.RESTART_ENGINE))
    check("recovery: every ladder ends in a safe place", FailureKind.entries.all { kind ->
        RecoveryPlanner.ladder(kind, true, foxy).last() in setOf(RecoveryStep.RESTART_ENGINE, RecoveryStep.BACKOFF, RecoveryStep.WAIT_NETWORK)
    })
    check("recovery: every step with work to do has a timeout", RecoveryStep.entries.filter { it != RecoveryStep.WAIT_NETWORK && it != RecoveryStep.BACKOFF }.all { it.timeoutMs > 0 })
    val ep = RecoveryEpisode(FailureKind.TCP, false, foxy)
    val seen = ArrayList<RecoveryStep>()
    while (!ep.exhausted) { seen.add(ep.next()!!); ep.failed() }
    check("recovery: a failing episode walks the ladder in order and ends on the restart",
        seen == ep.plan().dropLast(1) && ep.next() == RecoveryStep.RESTART_ENGINE)
    ep.failed(); ep.failed()
    check("recovery: it does not run past the last step (no endless loop)", ep.next() == RecoveryStep.RESTART_ENGINE)
    ep.succeeded()
    check("recovery: a recovered episode has no next step", ep.next() == null && ep.recovered)

    // ---------------------------------------------------------------- StabilityScore
    val sc = StabilityScore()
    check("score: an unknown candidate is neutral", sc.score("new", 0) == StabilityScore.NEUTRAL)
    for (i in 0 until 10) sc.record("good", StabilityScore.Outcome.SUCCESS, i * 1_000L, latencyMs = 300)
    for (i in 0 until 10) sc.record("bad", StabilityScore.Outcome.FAILURE, i * 1_000L)
    check("score: a reliable candidate beats a failing one", sc.score("good", 20_000) > sc.score("bad", 20_000))
    for (i in 0 until 10) sc.record("fastflap", StabilityScore.Outcome.SUCCESS, i * 1_000L, latencyMs = 20)
    for (i in 0 until 4) sc.recordFlap("fastflap", 10_000L + i)
    for (i in 0 until 3) sc.record("fastflap", StabilityScore.Outcome.TIMEOUT, 10_000L + i)
    check("score: a low-latency candidate that keeps flapping does not rank best", sc.rank(listOf("fastflap", "good"), 20_000).first() == "good")
    check("score: the latency weight is bounded", sc.score("good", 20_000) in 0..100)
    sc.record("old", StabilityScore.Outcome.FAILURE, 0); sc.record("old", StabilityScore.Outcome.FAILURE, 0); sc.record("old", StabilityScore.Outcome.FAILURE, 0)
    val before = sc.score("old", 0)
    check("score: old failures fade with time (decay), with no worker running", sc.score("old", 6 * 60 * 60_000L) > before)
    check("score: a clean success outweighs a single old failure", run {
        val s = StabilityScore(); s.record("x", StabilityScore.Outcome.FAILURE, 0)
        for (i in 1..5) s.record("x", StabilityScore.Outcome.SUCCESS, i * 1000L, 200); s.score("x", 6_000) > StabilityScore.NEUTRAL })
    val hy = StabilityScore()
    for (i in 0 until 6) hy.record("cur", StabilityScore.Outcome.SUCCESS, i * 1_000L, 200)
    for (i in 0 until 7) hy.record("alt", StabilityScore.Outcome.SUCCESS, i * 1_000L, 200)
    check("score: a challenger that is only slightly better does not replace the current one (no oscillation)", hy.pick(listOf("cur", "alt"), "cur", 10_000) == "cur")
    for (i in 0 until 30) hy.record("cur", StabilityScore.Outcome.FAILURE, 10_000L + i)
    check("score: a clearly better challenger does", hy.pick(listOf("cur", "alt"), "cur", 11_000) == "alt")
    check("score: pick of nothing is null, an unknown current is replaced", hy.pick(emptyList(), null, 0) == null && hy.pick(listOf("alt"), "gone", 11_000) == "alt")
    check("score: ties keep the caller's order", StabilityScore().rank(listOf("b", "a", "c"), 0) == listOf("b", "a", "c"))
    val cap = StabilityScore(maxKeys = 8)
    for (i in 0 until 100) cap.record("k$i", StabilityScore.Outcome.SUCCESS, i.toLong())
    check("score: memory is bounded", cap.size() == 8)

    // ---------------------------------------------------------------- TransportAdvisor
    val both = setOf(WireTransport.H3, WireTransport.H2)
    val adv = TransportAdvisor(both)
    check("transport: the user's choice comes first", adv.advise(WireTransport.H3, 0).let { it.transport == WireTransport.H3 && !it.isFallback })
    check("transport: DNS, TCP, certificate and no-network failures never count against a transport",
        listOf(FailureKind.DNS, FailureKind.TCP, FailureKind.CERTIFICATE, FailureKind.NETWORK_UNAVAILABLE, FailureKind.TLS_HANDSHAKE).none { kk ->
            (1..10).any { adv.onFailure(WireTransport.H3, kk, 0) } })
    check("transport: still the user's choice after those", adv.advise(WireTransport.H3, 0).transport == WireTransport.H3)
    check("transport: two QUIC failures do not demote", !adv.onFailure(WireTransport.H3, FailureKind.HTTP3_QUIC, 1) && !adv.onFailure(WireTransport.H3, FailureKind.HTTP3_QUIC, 2))
    check("transport: the third does", adv.onFailure(WireTransport.H3, FailureKind.HTTP3_QUIC, 3))
    val f1 = adv.advise(WireTransport.H3, 10)
    check("transport: H3 falls back to H2, as a detour with a way back", f1.transport == WireTransport.H2 && f1.isFallback && f1.retryUserAtMs != null)
    adv.onSuccess(WireTransport.H2, 29 * 60_000L)
    check("transport: a working fallback is kept while its dwell time runs (sticky)", adv.advise(WireTransport.H3, 30 * 60_000L + 100).let { it.transport == WireTransport.H2 && it.isFallback })
    check("transport: the user's transport is offered again after cooldown and dwell", adv.advise(WireTransport.H3, 40 * 60_000L).transport == WireTransport.H3)
    adv.onNetworkChanged()
    check("transport: a network change clears the marks", !adv.isUnsuitable(WireTransport.H3, 0) && adv.advise(WireTransport.H3, 1).transport == WireTransport.H3)
    val h2 = TransportAdvisor(both)
    for (i in 1..10) h2.onFailure(WireTransport.H2, FailureKind.UPSTREAM_TIMEOUT, i.toLong())
    check("transport: timeouts alone never push HTTP/2 off HTTP/2", h2.advise(WireTransport.H2, 100).let { it.transport == WireTransport.H2 && !it.isFallback })
    val h3t = TransportAdvisor(both)
    for (i in 1..3) h3t.onFailure(WireTransport.H3, FailureKind.UPSTREAM_TIMEOUT, i.toLong())
    check("transport: repeated QUIC timeouts (UDP filtered) do fall back to HTTP/2", h3t.advise(WireTransport.H3, 10).transport == WireTransport.H2)
    val withH1 = TransportAdvisor(setOf(WireTransport.H2, WireTransport.H1))
    for (i in 1..3) withH1.onFailure(WireTransport.H2, FailureKind.HTTP2, i.toLong())
    check("transport: an HTTP/2 protocol failure may use HTTP/1.1 where the engine supports it", withH1.advise(WireTransport.H2, 10).transport == WireTransport.H1)
    val noH1 = TransportAdvisor(both)
    for (i in 1..3) noH1.onFailure(WireTransport.H2, FailureKind.HTTP2, i.toLong())
    check("transport: without HTTP/1.1 support nothing is invented, the chosen one stays", noH1.advise(WireTransport.H2, 10).let { it.transport == WireTransport.H2 && !it.isFallback })
    val rep = TransportAdvisor(both)
    for (i in 1..3) rep.onFailure(WireTransport.H3, FailureKind.HTTP3_QUIC, i.toLong())
    val firstUntil = rep.advise(WireTransport.H3, 10).retryUserAtMs!!
    rep.onNetworkChanged()
    for (i in 1..3) rep.onFailure(WireTransport.H3, FailureKind.HTTP3_QUIC, 100L + i)
    check("transport: unsupported-only ladders keep the chosen transport", TransportAdvisor(setOf(WireTransport.H3)).advise(WireTransport.H2, 0).transport == WireTransport.H2)
    check("transport: the cooldown is finite", firstUntil <= 10 + TransportAdvisor.COOLDOWN_MS + 3)
    val flap = TransportAdvisor(both)
    var changes = 0
    var lastT = WireTransport.H3
    for (round in 0 until 20) {
        val now = round * 60_000L
        flap.onFailure(lastT, FailureKind.HTTP3_QUIC, now)
        val a2 = flap.advise(WireTransport.H3, now)
        if (a2.transport != lastT) { changes++; lastT = a2.transport }
        flap.onSuccess(lastT, now)
    }
    check("transport: a long mixed run does not flap (few changes)", changes <= 2)

    // ---------------------------------------------------------------- StabilityLog, counters, stage timer
    val out = ArrayList<String>()
    val log = StabilityLog({ out.add(it) })
    log.log(LogLevel.DEBUG, "d", "debug line", 0)
    check("log: debug is dropped by default", out.isEmpty())
    log.log(LogLevel.INFO, "a", "recovery started", 0)
    repeat(5) { log.log(LogLevel.INFO, "a", "recovery started", 1_000L + it) }
    check("log: a repeated event is written once", out.size == 1)
    log.log(LogLevel.WARN, "b", "other event", 5_000)
    check("log: the run ends with a count line before the next event", out.size == 3 && out[1].contains("repeated 5 more times") && out[2].contains("warn:"))
    val dbg = ArrayList<String>()
    StabilityLog({ dbg.add(it) }, debug = true).log(LogLevel.DEBUG, "d", "debug line", 0)
    check("log: debug appears when asked for", dbg.size == 1)
    check("log: tokens and passwords are redacted", StabilityLog.redact("auth token=abc123 and password: hunter2 ok") == "auth token=*** and password: *** ok")
    check("log: URL credentials are redacted", StabilityLog.redact("dial socks5://user:secret@host:1080").contains("***@") && !StabilityLog.redact("dial socks5://user:secret@host:1080").contains("secret"))
    check("log: bearer values and long hex are redacted", !StabilityLog.redact("Authorization: Bearer eyJhbGciOi.abc.def").contains("eyJ") &&
        !StabilityLog.redact("id ${"a1".repeat(20)}").contains("a1a1a1a1"))
    check("log: normal words are not touched", StabilityLog.redact("the session ended and we pass on this") == "the session ended and we pass on this")
    check("log: redaction is idempotent", StabilityLog.redact(StabilityLog.redact("password=x")) == "password=***")

    val cn = StabilityCounters()
    cn.failure(FailureKind.DNS); cn.step(RecoveryStep.DNS_RESET); cn.recoveriesStarted.incrementAndGet()
    check("counters: only real events show", cn.lines().size == 3 && cn.lines().any { it.contains("DNS") || it.contains("name lookup") })
    cn.reset()
    check("counters: reset", cn.lines().isEmpty())
    var clock = 0L
    val timer = StageTimer { clock }
    timer.begin("engine start"); clock = 1_500; check("timer: measures a stage", timer.end("engine start") == 1_500L)
    check("timer: an unknown stage is null, the last value stays", timer.end("nope") == null && timer.lastMs("engine start") == 1_500L)

    // ---------------------------------------------------------------- StabilitySupervisor (the whole decision path, with fakes)
    var now = 0L
    val lines = ArrayList<String>()
    fun sup(caps: RecoveryCaps = RecoveryCaps(canRecycleUpstream = true, canSwitchTransport = true)) =
        StabilitySupervisor({ now }, { lines.add(it) }, caps)

    val s1 = sup()
    check("supervisor: classifies the engine's words", s1.classify("lookup x: no such host", false, true) == FailureKind.DNS)
    check("supervisor: an alive engine with no words is a silent upstream", s1.classify(null, false, true) == FailureKind.UPSTREAM_TIMEOUT)
    check("supervisor: a stalled scan is a remote problem", s1.classify(null, true, true) == FailureKind.REMOTE_UNAVAILABLE)
    check("supervisor: a dead engine with no words is unknown", s1.classify(null, false, false) == FailureKind.UNKNOWN)
    check("supervisor: a dead custom link with no words is an internal chain failure", s1.classify(null, false, false, chainFailure = true) == FailureKind.INTERNAL_CHAIN)
    check("supervisor: the engine's words beat the chain hint", s1.classify("lookup x: no such host", false, false, chainFailure = true) == FailureKind.DNS)

    val p1 = s1.plan(FailureKind.TLS_HANDSHAKE, 1, true, 0.0)
    check("supervisor: plan applies the kind's floor and records it", p1.delayMs >= 3_000L && s1.counters.failureCount(FailureKind.TLS_HANDSHAKE) == 1L && s1.lastKind == FailureKind.TLS_HANDSHAKE)
    repeat(2) { s1.plan(FailureKind.TLS_HANDSHAKE, 2, true, 0.0); now += 1_000 }
    check("supervisor: the third identical failure is persistent and says why", s1.lastFinalReason?.contains("handshake") == true)
    now += 10 * 60_000
    s1.onStable(WireTransport.H2)
    check("supervisor: a stable minute clears the pattern and the final reason", s1.lastFinalReason == null && s1.ledger.consecutive(FailureKind.TLS_HANDSHAKE) == 0)

    val s2 = sup()
    now = 0
    var delays = ArrayList<Long>()
    for (i in 1..6) { delays.add(s2.plan(FailureKind.TCP, 1, true, 0.0).delayMs); now += 5_000 }
    check("supervisor: six quick recoveries become a storm and are slowed to the cooldown", delays.last() >= StormGuard.COOLDOWN_MS && s2.counters.stormCooldowns.get() > 0)
    s2.onNetworkChanged()
    check("supervisor: a network change ends the storm and the pattern", !s2.storm.stormy(now) && s2.ledger.consecutive(FailureKind.TCP) == 0)

    // light recovery
    val s3 = sup()
    now = 0
    val calls = ArrayList<RecoveryStep>()
    var res = s3.runLight(FailureKind.TCP, false, RecoveryGate.Source.HEALTH, { st -> calls.add(st); now += 100; st == RecoveryStep.RECYCLE_UPSTREAM }, { false })
    check("supervisor: light steps run in ladder order and stop at the first that heals", res.recovered && calls == listOf(RecoveryStep.REPROBE, RecoveryStep.RECYCLE_UPSTREAM) && res.next == null)
    check("supervisor: nothing was restarted and the heal is counted", s3.counters.recoveriesSucceeded.get() == 1L && s3.counters.stepCount(RecoveryStep.RESTART_ENGINE) == 0L)
    check("supervisor: the gate is free again afterwards", !s3.gate.active())

    now += 10_000
    calls.clear()
    res = s3.runLight(FailureKind.TCP, false, RecoveryGate.Source.HEALTH, { st -> calls.add(st); false }, { false })
    check("supervisor: when no light step helps the service is told to restart", !res.recovered && (res.next == RecoveryStep.SWITCH_TRANSPORT || res.next == RecoveryStep.RESTART_ENGINE))
    check("supervisor: the restart itself is never run by the light ladder", RecoveryStep.RESTART_ENGINE !in calls && RecoveryStep.SWITCH_TRANSPORT !in calls)

    now += 10_000
    calls.clear()
    res = s3.runLight(FailureKind.CERTIFICATE, false, RecoveryGate.Source.HEALTH, { st -> calls.add(st); false }, { false })
    check("supervisor: a certificate failure ends on the slow schedule, never a restart", res.next == RecoveryStep.BACKOFF && RecoveryStep.RESTART_ENGINE !in calls)

    now += 10_000
    calls.clear()
    res = s3.runLight(FailureKind.NETWORK_UNAVAILABLE, false, RecoveryGate.Source.NETWORK, { st -> calls.add(st); true }, { false })
    check("supervisor: with no network nothing is tried, the service waits for the event", res.next == RecoveryStep.WAIT_NETWORK && calls.isEmpty())

    now += 10_000
    calls.clear()
    res = s3.runLight(FailureKind.DNS, false, RecoveryGate.Source.HEALTH, { st -> calls.add(st); true }, { true })
    check("supervisor: a cancelled recovery runs no step", !res.recovered && calls.isEmpty())

    now += 10_000
    res = s3.runLight(FailureKind.DNS, false, RecoveryGate.Source.HEALTH, { _ -> throw IllegalStateException("boom") }, { false })
    check("supervisor: a step that throws is a failed step, not a crash", !res.recovered && res.ran.all { !it.ok })

    // concurrency: a second recovery requested while one runs is refused and remembered
    now += 10_000
    val s4 = sup()
    var inner: StabilitySupervisor.LightResult? = null
    val outer = s4.runLight(FailureKind.TCP, false, RecoveryGate.Source.HEALTH, { st ->
        if (inner == null) inner = s4.runLight(FailureKind.TCP, false, RecoveryGate.Source.NETWORK, { true }, { false })
        st == RecoveryStep.REPROBE
    }, { false })
    check("supervisor: concurrent recovery is refused while one runs", inner != null && !inner!!.recovered && inner!!.ran.isEmpty() && outer.recovered)
    check("supervisor: the refused trigger is counted as coalesced", s4.counters.coalescedTriggers.get() >= 1L)

    // half-open and the end-to-end budget
    val s5 = sup()
    now = 0
    s5.onCounters(0, 0)
    now = 5_000; s5.onCounters(50_000, 50_000)
    now = 10_000; check("supervisor: traffic both ways is fine", s5.onCounters(100_000, 100_000) == HalfOpenDetector.Verdict.FINE)
    now = 20_000; s5.onCounters(150_000, 100_010)
    now = 45_000
    check("supervisor: sending with no answer is half-open", s5.onCounters(250_000, 100_020) == HalfOpenDetector.Verdict.HALF_OPEN && s5.counters.halfOpenDetections.get() == 1L)
    check("supervisor: one end-to-end check is allowed, a second at once is not", s5.mayCheckEndToEnd(false) && !s5.mayCheckEndToEnd(true))
    s5.endToEndDone(false)
    check("supervisor: a failed end-to-end check is 'connected but no internet'", s5.lastVerdict?.connectedButNoInternet == true)
    s5.onWake()
    now += 100
    check("supervisor: a wake asks for one verifying check", s5.onCounters(260_000, 100_030) == HalfOpenDetector.Verdict.VERIFY_NOW)

    // transport
    val s6 = sup()
    now = 0
    check("supervisor: the user's transport first", s6.transportFor(WireTransport.H3).transport == WireTransport.H3)
    check("supervisor: three QUIC failures demote it", !s6.transportFailed(WireTransport.H3, FailureKind.HTTP3_QUIC) && !s6.transportFailed(WireTransport.H3, FailureKind.HTTP3_QUIC) && s6.transportFailed(WireTransport.H3, FailureKind.HTTP3_QUIC))
    val adv6 = s6.transportFor(WireTransport.H3)
    check("supervisor: the detour is H2, with a way back, and it is counted", adv6.transport == WireTransport.H2 && adv6.isFallback && adv6.retryUserAtMs != null && s6.counters.transportSwitches.get() == 1L)
    s6.onNetworkChanged()
    check("supervisor: a network change returns to the user's transport", s6.transportFor(WireTransport.H3).transport == WireTransport.H3)
    check("supervisor: the report shows real counters only", s6.report().none { it.contains("NaN") } && s6.report().isNotEmpty())
    check("supervisor: the log carries the reasons", lines.any { it.contains("[stability]") && it.contains("TLS handshake") })
    check("supervisor: no secret reaches the log", lines.none { it.contains("hunter2") })
}
