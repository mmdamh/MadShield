package com.madshield.app.ui

import android.content.Intent
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.madshield.app.BuildConfig
import com.madshield.app.R
import com.madshield.app.core.*
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.MonoFamily
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.util.LogRedactor
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/**
 * Plain-language health page. Nothing here runs by itself: the live measurement is a switch that is off
 * when the page opens, the connection tests run only when the button is pressed, and every loop stops when
 * the page is left or the app goes to the background. The shareable report has no log lines, IP addresses
 * or tokens unless the user turns the redacted log tail on, and even then it passes the redactor.
 */
@Composable
fun DiagnosticsScreen(
    config: EngineConfig, connectionState: ConnectionState, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit, onBack: () -> Unit
) {
    val ctx = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val foreground by rememberIsForeground()
    val stats by AetherController.stats.collectAsState()
    val active by AetherController.active.collectAsState()
    val lastExit by DiagnosticsHub.lastExit.collectAsState()
    val scope = rememberCoroutineScope()

    val vpnMode = config.mode == ConnectionMode.VPN
    val port = (active ?: config).socksPort
    val kind = when (connectionState) {
        ConnectionState.Idle -> StateKind.IDLE
        ConnectionState.Connecting -> StateKind.CONNECTING
        is ConnectionState.Connected -> StateKind.CONNECTED
        ConnectionState.Disconnecting -> StateKind.DISCONNECTING
        is ConnectionState.Error -> StateKind.ERROR
    }

    var live by remember { mutableStateOf(false) }
    var withTail by remember { mutableStateOf(false) }
    var rates by remember { mutableStateOf<RateSummary?>(null) }
    var engineAlive by remember { mutableStateOf<Boolean?>(null) }
    var bridgeUp by remember { mutableStateOf<Boolean?>(null) }
    var probes by remember { mutableStateOf(ProbeResults()) }
    var testing by remember { mutableStateOf(false) }
    var signals by remember { mutableStateOf(LogSignals()) }
    var udpView by remember { mutableStateOf<DiagnosticsHub.UdpView?>(null) }
    var udpTest by remember { mutableStateOf<UdpProbe.Result?>(null) }
    var udpTesting by remember { mutableStateOf(false) }
    var mtuTest by remember { mutableStateOf<MtuProbe.Result?>(null) }
    var mtuTesting by remember { mutableStateOf(false) }
    var mtuSaved by remember { mutableStateOf(false) }
    var stabilityLines by remember { mutableStateOf<List<String>>(emptyList()) }
    var runtimeLines by remember { mutableStateOf<List<String>>(emptyList()) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val window = remember { RateWindow() }

    // One cheap look when the page opens (and when the state changes), so "engine not running" is never guessed.
    LaunchedEffect(kind) {
        val snap = withContext(Dispatchers.IO) {
            Triple(
                DiagnosticsHub.engineCpuTicks?.invoke() != null,
                if (vpnMode) DiagnosticsHub.tunRunning?.invoke() else null,
                LogSignals.scanRecent(RingLogBuffer.tail(200))
            )
        }
        engineAlive = snap.first
        bridgeUp = snap.second
        signals = snap.third
        // once per opening: the core reads its memory statistics only when asked (it pauses its threads for a moment)
        runtimeLines = withContext(Dispatchers.IO) { DiagnosticsHub.foxyRuntime?.invoke()?.let { FxJson.runtimeLines(it) } ?: emptyList() }
        now = System.currentTimeMillis()
    }

    // Keeps "for 2 min" style texts fresh, only while the page is visible.
    LaunchedEffect(foreground) {
        if (!foreground) return@LaunchedEffect
        while (true) {
            udpView = withContext(Dispatchers.IO) { DiagnosticsHub.udpView?.invoke() } // a few counters, no I/O
            stabilityLines = withContext(Dispatchers.IO) { DiagnosticsHub.stabilityReport?.invoke() ?: emptyList() } // counters in memory, no I/O
            delay(2_000)
            now = System.currentTimeMillis()
        }
    }

    // Live measurement: only when switched on, only while visible, every 3 seconds.
    LaunchedEffect(live, foreground, vpnMode) {
        window.clear()
        rates = null
        if (!live || !foreground) return@LaunchedEffect
        while (true) {
            val snap = withContext(Dispatchers.IO) {
                val ticks = DiagnosticsHub.engineCpuTicks?.invoke()
                val st = if (vpnMode) DiagnosticsHub.tunStats() else null
                val up = if (vpnMode) DiagnosticsHub.tunRunning?.invoke() else null
                listOf(ticks, st, up, LogSignals.scanRecent(RingLogBuffer.tail(200)))
            }
            val ticks = snap[0] as Long?
            @Suppress("UNCHECKED_CAST")
            val st = snap[1] as LongArray?
            engineAlive = ticks != null
            bridgeUp = snap[2] as Boolean?
            signals = snap[3] as LogSignals
            val ok = st != null && st.size >= 4
            window.add(
                SystemClock.elapsedRealtime(), ticks, android.os.Process.getElapsedCpuTime(),
                if (ok) st!![1] else null, if (ok) st!![3] else null
            )
            rates = window.summary()
            now = System.currentTimeMillis()
            delay(3_000)
        }
    }

    val input = DiagInput(
        state = kind,
        engineAlive = engineAlive ?: true,
        bridgeUp = bridgeUp,
        probes = probes,
        rates = rates,
        screenOn = true,
        reconnectsLast10Min = stats.reconnectsWithin(now),
        signals = signals,
        chainOn = (active ?: config).effectiveChain != PrivacyChain.NONE
    )
    val findings = remember(input) { Diagnosis.diagnose(input) }
    // update20: UDP. Only meaningful while connected; the numbers come from the running front, if there is one.
    val udpState: UdpState? = if (kind == StateKind.CONNECTED) {
        val running = active ?: config
        UdpStatus.of(config.udpEffective, running.effectiveChain, udpView?.carried != null, udpView?.carried == true, running.udpEffective)
    } else null

    fun reportText(): String = DiagnosticsReport.render(
        appVersion = BuildConfig.VERSION_NAME,
        input = input,
        findings = findings,
        stats = stats,
        nowMs = now,
        rates = rates,
        includeLogTail = if (withTail) RingLogBuffer.tail(60) else null,
        redact = LogRedactor::redact,
        udp = UdpReport(config.udpEffective, udpState ?: if (config.udpEffective) UdpState.RELAY else UdpState.OFF, udpView?.stats)
    )

    val copiedText = stringResource(R.string.copied)
    MadScreen(
        title = stringResource(R.string.diag_title),
        onBack = onBack,
        actions = {
            MadIconButton(Icons.Rounded.ContentCopy, stringResource(R.string.action_copy), {
                clipboard.setText(AnnotatedString(reportText()))
                Toast.makeText(ctx, copiedText, Toast.LENGTH_SHORT).show()
            })
            MadIconButton(Icons.Rounded.Share, stringResource(R.string.diag_share), {
                val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, reportText())
                ctx.startActivity(Intent.createChooser(send, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            })
        }
    ) {
        // ------------------------------------------------------------ findings
        MadGroup(header = stringResource(R.string.diag_sec_findings), footer = stringResource(R.string.diag_probable_note)) {
            if (findings.isEmpty()) {
                MadPad { Note(stringResource(R.string.diag_not_connected)) }
            }
            findings.forEachIndexed { i, f ->
                if (i > 0) MadDivider()
                FindingRow(f)
            }
        }

        // ------------------------------------------------------------ overview
        MadGroup(header = stringResource(R.string.diag_sec_overview)) {
            Stats(
                listOf(
                    stringResource(R.string.diag_state) to stateLabel(kind),
                    stringResource(R.string.diag_since) to
                        (if (stats.stateSinceMs > 0) durationText(((now - stats.stateSinceMs) / 1000).coerceAtLeast(0)) else "-"),
                    stringResource(R.string.diag_retries) to "${stats.retries}",
                    stringResource(R.string.diag_errors) to "${stats.errors}",
                    stringResource(R.string.diag_reconnects10) to "${stats.reconnectsWithin(now)}",
                    stringResource(R.string.diag_integrity) to when (val r = EngineProcessManager.cachedIntegrity) {
                        null -> stringResource(R.string.diag_integrity_unchecked)
                        else -> if (r.ok) stringResource(R.string.diag_integrity_ok) else stringResource(R.string.diag_integrity_bad)
                    }
                )
            )
        }

        // ------------------------------------------------------------ tunnel engine (update24)
        MadGroup(header = stringResource(R.string.diag_sec_tunengine)) {
            val activeEngine = DiagnosticsHub.tunEngineId?.invoke()
            Stats(
                listOf(
                    stringResource(R.string.diag_tunengine_setting) to
                        stringResource(if (config.tunEngine == TunEngineId.HEV) R.string.tunengine_hev else R.string.tunengine_singbox),
                    stringResource(R.string.diag_tunengine_active) to when (activeEngine) {
                        null -> stringResource(R.string.diag_tunengine_none)
                        TunEngineId.HEV -> stringResource(R.string.tunengine_hev)
                        TunEngineId.SINGBOX_TUN -> stringResource(R.string.tunengine_singbox)
                    }
                )
            )
        }

        // ------------------------------------------------------------ UDP
        MadGroup(header = stringResource(R.string.diag_sec_udp)) {
            val rows = buildList {
                add(stringResource(R.string.diag_udp_setting) to stringResource(if (config.udpEffective) R.string.diag_udp_enabled else R.string.diag_udp_disabled))
                if (udpState != null) {
                    add(stringResource(R.string.diag_udp_effect) to stringResource(udpStateText(udpState)))
                    val u = udpView?.stats
                    if (u != null) {
                        add(stringResource(R.string.diag_udp_active) to "${u.active}")
                        add(stringResource(R.string.diag_udp_refused) to "${u.refusedAssociations}")
                        add(stringResource(R.string.diag_udp_dropped) to "${u.droppedTotal}")
                    }
                }
            }
            Stats(rows)
            val u = udpView?.stats
            when {
                udpState == null -> { MadDivider(); MadPad { Note(stringResource(R.string.diag_udp_not_connected)) } }
                u == null -> { MadDivider(); MadPad { Note(stringResource(R.string.diag_udp_no_counters)) } }
                u.droppedTotal > 0 -> {
                    MadDivider()
                    MadPad {
                        Note(
                            stringResource(
                                R.string.diag_udp_dropped_detail,
                                u.droppedBlocked, u.droppedGuard, u.droppedBadPacket, u.droppedNoUpstream + u.droppedResolve, u.droppedFull
                            )
                        )
                    }
                }
            }
            // update59: a real UDP round trip through the tunnel's port, only when tapped.
            MadDivider()
            MadPad {
                Note(stringResource(R.string.diag_udp_test_sub))
                MadButton(
                    stringResource(if (udpTesting) R.string.diag_udp_testing else R.string.diag_udp_test),
                    enabled = !udpTesting && kind == StateKind.CONNECTED, modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                    onClick = {
                        scope.launch {
                            udpTesting = true
                            val r = withContext(Dispatchers.IO) { UdpProbe.run(TunnelConfig.SOCKS_HOST, port) }
                            RingLogBuffer.append("[udp] check: " + r.line())
                            udpTest = r
                            udpTesting = false
                        }
                    }
                )
                if (udpTesting) MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
                udpTest?.let { r ->
                    Note(
                        when (r.kind) {
                            UdpProbe.Kind.OK -> stringResource(R.string.diag_udp_test_ok, r.millis, r.resolver)
                            UdpProbe.Kind.REFUSED -> stringResource(if (r.code == 7) R.string.diag_udp_test_refused7 else R.string.diag_udp_test_refused, r.code)
                            UdpProbe.Kind.NO_REPLY -> stringResource(R.string.diag_udp_test_noreply)
                            UdpProbe.Kind.ERROR -> stringResource(R.string.diag_udp_test_error)
                        }
                    )
                }
            }
            // update60: the biggest datagram the WARP tunnel carries, measured, only when tapped.
            MadDivider()
            MadPad {
                val running = active ?: config
                Note(stringResource(R.string.diag_mtu_test_sub))
                MadButton(
                    stringResource(if (mtuTesting) R.string.diag_mtu_testing else R.string.diag_mtu_test),
                    enabled = !mtuTesting && kind == StateKind.CONNECTED && ActiveCore.port > 0 && running.engineKind != EngineKind.FIREFOX,
                    modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                    onClick = {
                        scope.launch {
                            mtuTesting = true
                            mtuSaved = false
                            val tunnelMtu = running.effectiveMtu
                            val r = withContext(Dispatchers.IO) { MtuProbe.run(TunnelConfig.SOCKS_HOST, ActiveCore.port, tunnelMtu) }
                            RingLogBuffer.append("[mtu] " + r.line())
                            mtuTest = r
                            mtuTesting = false
                        }
                    }
                )
                if (mtuTesting) MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
                mtuTest?.let { r ->
                    Note(
                        when (r.kind) {
                            MtuProbe.Kind.OK ->
                                if (r.wgMtu > 0) stringResource(R.string.diag_mtu_ok, r.maxPayload, r.wgMtu)
                                else stringResource(R.string.diag_mtu_ok_low, r.maxPayload)
                            MtuProbe.Kind.REFUSED -> stringResource(R.string.diag_mtu_refused, r.code)
                            MtuProbe.Kind.NO_UDP -> stringResource(R.string.diag_mtu_no_udp)
                            MtuProbe.Kind.NOT_PADDABLE -> stringResource(R.string.diag_mtu_not_paddable)
                            MtuProbe.Kind.ERROR -> stringResource(R.string.diag_mtu_error)
                        }
                    )
                    if (r.kind == MtuProbe.Kind.OK && r.ceiling) {
                        Note(stringResource(R.string.diag_mtu_ceiling, r.tunnelMtu - 28))
                        if (running.protocol == Protocol.MASQUE_H2 && running.mtu < CoreChoices.MAX_MTU) {
                            MadButton(
                                stringResource(R.string.diag_mtu_use_warp, CoreChoices.MAX_MTU), enabled = !mtuSaved,
                                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                                onClick = { onUpdate { it.copy(mtu = CoreChoices.MAX_MTU) }; mtuSaved = true }
                            )
                        }
                    }
                    if (r.kind == MtuProbe.Kind.OK && r.wgMtu > 0 && running.effectiveChain == PrivacyChain.SINGBOX) {
                        MadButton(
                            stringResource(R.string.diag_mtu_use_wg, r.wgMtu), enabled = !mtuSaved && config.wgMtu != r.wgMtu,
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                            onClick = { onUpdate { it.copy(wgMtu = r.wgMtu) }; mtuSaved = true }
                        )
                    }
                    if (mtuSaved) Note(stringResource(R.string.diag_mtu_saved))
                }
            }
        }

        // ------------------------------------------------------------ stability
        MadGroup(header = stringResource(R.string.diag_sec_stability), footer = if (stabilityLines.isEmpty()) null else stringResource(R.string.diag_stability_note)) {
            if (stabilityLines.isEmpty()) {
                MadPad { Note(stringResource(R.string.diag_stability_none)) }
            } else {
                stabilityLines.forEachIndexed { i, line ->
                    if (i > 0) MadDivider()
                    val k = line.lastIndexOf(": ")
                    if (k > 0 && k + 2 < line.length) MadRow(line.substring(0, k), value = ltr(line.substring(k + 2)), chevron = false)
                    else MadPad { Note(line) }
                }
            }
        }

        // ------------------------------------------------------------ Foxy core runtime (only on a Foxy connection)
        if (runtimeLines.isNotEmpty()) {
            MadGroup(header = stringResource(R.string.diag_sec_runtime), footer = stringResource(R.string.diag_runtime_note)) {
                runtimeLines.forEachIndexed { i, line ->
                    if (i > 0) MadDivider()
                    val k = line.lastIndexOf(": ")
                    MadRow(line.substring(0, k), value = ltr(line.substring(k + 2)), chevron = false)
                }
            }
        }

        // ------------------------------------------------------------ live usage
        MadGroup(header = stringResource(R.string.diag_sec_usage), footer = if (rates != null) stringResource(R.string.diag_cpu_note) else null) {
            MadSwitchRow(stringResource(R.string.diag_live), live, { live = it }, subtitle = stringResource(R.string.diag_live_sub))
            val r = rates
            if (live && r == null) { MadDivider(); MadPad { Note(stringResource(R.string.diag_measuring)) } }
            if (r != null) {
                MadDivider()
                val rows = buildList {
                    add(stringResource(R.string.diag_cpu_engine) to (r.engineCpuPercent?.let { String.format(Locale.US, "%.0f%%", it) } ?: "-"))
                    add(stringResource(R.string.diag_cpu_app) to String.format(Locale.US, "%.0f%%", r.appCpuPercent ?: 0.0))
                    if (r.throughputKnown) {
                        add(stringResource(R.string.stat_download) to Diagnosis.formatRate(r.downBps))
                        add(stringResource(R.string.stat_upload) to Diagnosis.formatRate(r.upBps))
                    }
                }
                Stats(rows)
                if (!r.throughputKnown) { MadDivider(); MadPad { Note(stringResource(R.string.diag_no_throughput)) } }
            }
        }

        // ------------------------------------------------------------ on-demand tests
        MadGroup(header = stringResource(R.string.diag_sec_tests), footer = if (kind != StateKind.CONNECTED) stringResource(R.string.diag_tests_need_connection) else null) {
            MadPad {
                Note(stringResource(R.string.diag_tests_sub))
                MadButton(
                    stringResource(if (testing) R.string.diag_testing else R.string.diag_run_tests),
                    enabled = !testing && kind == StateKind.CONNECTED, modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                    onClick = {
                        scope.launch {
                            testing = true
                            val result = withContext(Dispatchers.IO) {
                                val host = TunnelConfig.SOCKS_HOST
                                ProbeResults(
                                    socksAnswers = SocksProbe.handshakeOk(host, port, 800, 1_200),
                                    tunnelByIp = SocksProbe.connectThrough(host, port, TEST_IP, 443, 6_000),
                                    tunnelByName = SocksProbe.connectThrough(host, port, TEST_NAME, 443, 6_000),
                                    directByIp = SocksProbe.directConnect(TEST_IP, 443, 4_000)
                                )
                            }
                            val snap = withContext(Dispatchers.IO) {
                                Triple(
                                    DiagnosticsHub.engineCpuTicks?.invoke() != null,
                                    if (vpnMode) DiagnosticsHub.tunRunning?.invoke() else null,
                                    LogSignals.scanRecent(RingLogBuffer.tail(200))
                                )
                            }
                            probes = result
                            engineAlive = snap.first
                            bridgeUp = snap.second
                            signals = snap.third
                            now = System.currentTimeMillis()
                            testing = false
                        }
                    }
                )
                if (testing) MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
            }
            MadDivider()
            ProbeRows(
                listOf(
                    R.string.diag_probe_socks to probes.socksAnswers,
                    R.string.diag_probe_tunnel_ip to probes.tunnelByIp,
                    R.string.diag_probe_tunnel_name to probes.tunnelByName,
                    R.string.diag_probe_direct to probes.directByIp
                )
            )
        }

        // ------------------------------------------------------------ last unexpected stop
        lastExit?.let { exit ->
            MadGroup(header = stringResource(R.string.diag_sec_last_stop), footer = stringResource(R.string.diag_last_stop_note)) {
                MadPad {
                    Text(exit.reason, style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink)
                    Text(
                        DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(exit.atMs)),
                        style = MaterialTheme.typography.bodySmall, color = Mad.colors.inkSub, modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                    )
                    exit.tail.takeLast(12).forEach {
                        Text(
                            it,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr),
                            color = Mad.colors.inkSub
                        )
                    }
                }
                MadDivider()
                MadRow(stringResource(R.string.action_clear), danger = true, chevron = false, onClick = { DiagnosticsHub.clear() })
            }
        }

        // ------------------------------------------------------------ report options
        MadGroup(header = stringResource(R.string.diag_sec_report), footer = stringResource(R.string.diag_report_note)) {
            MadSwitchRow(stringResource(R.string.diag_report_tail), withTail, { withTail = it }, subtitle = stringResource(R.string.diag_report_tail_sub))
        }
    }
}

private const val TEST_IP = "1.1.1.1"
private const val TEST_NAME = "cloudflare.com"

private fun udpStateText(s: UdpState): Int = when (s) {
    UdpState.OFF -> R.string.diag_udp_state_off
    UdpState.RELAY -> R.string.diag_udp_state_relay
    UdpState.UPSTREAM_DIRECT -> R.string.diag_udp_state_direct
    UdpState.CHAIN_REFUSES -> R.string.diag_udp_state_chain
    UdpState.PENDING_ON -> R.string.diag_udp_state_pending_on
    UdpState.PENDING_OFF -> R.string.diag_udp_state_pending_off
}

@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub)
}

/** Label on one side, value on the other, one row each. Values are read left to right whatever the app language. */
@Composable
private fun Stats(rows: List<Pair<String, String>>) {
    rows.forEachIndexed { i, (label, value) ->
        if (i > 0) MadDivider()
        MadRow(label, value = ltr(value), chevron = false)
    }
}

@Composable
private fun ProbeRows(items: List<Pair<Int, Boolean?>>) {
    items.forEachIndexed { i, (label, result) ->
        if (i > 0) MadDivider()
        MadRow(
            stringResource(label), chevron = false,
            trailing = {
                when (result) {
                    null -> MadTag(stringResource(R.string.diag_probe_not_run))
                    true -> MadTag(stringResource(R.string.diag_probe_ok), tone = MadTone.Ok)
                    false -> MadTag(stringResource(R.string.diag_probe_fail), tone = MadTone.Danger)
                }
            }
        )
    }
}

@Composable
private fun stateLabel(k: StateKind): String = stringResource(
    when (k) {
        StateKind.IDLE -> R.string.diag_state_idle
        StateKind.CONNECTING -> R.string.diag_state_connecting
        StateKind.CONNECTED -> R.string.diag_state_connected
        StateKind.DISCONNECTING -> R.string.diag_state_disconnecting
        StateKind.ERROR -> R.string.diag_state_error
    }
)

private fun durationText(totalSec: Long): String = when {
    totalSec >= 3600 -> String.format(Locale.US, "%dh %02dm", totalSec / 3600, (totalSec % 3600) / 60)
    totalSec >= 60 -> String.format(Locale.US, "%dm %02ds", totalSec / 60, totalSec % 60)
    else -> "${totalSec}s"
}

/** One finding: what is probably wrong, how sure the app is (in words), what it saw, and what it means. */
@Composable
private fun FindingRow(f: Finding) {
    val (title, body) = findingTexts(f.kind)
    val conf = stringResource(
        when (f.confidence) {
            Confidence.LOW -> R.string.diag_conf_low
            Confidence.MEDIUM -> R.string.diag_conf_medium
            Confidence.HIGH -> R.string.diag_conf_high
        }
    )
    MadPad {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(title), Modifier.weight(1f), style = MaterialTheme.typography.titleSmall.followLayout(), color = Mad.colors.ink)
            MadTag(conf, tone = if (f.kind == DiagKind.NO_PROBLEM_SEEN) MadTone.Ok else MadTone.Info)
        }
        Text(stringResource(body), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub, modifier = Modifier.padding(top = 6.dp))
        f.evidence.forEach {
            Text(
                "• $it",
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr),
                color = Mad.colors.inkSub, modifier = Modifier.padding(top = 3.dp)
            )
        }
    }
}

private fun findingTexts(k: DiagKind): Pair<Int, Int> = when (k) {
    DiagKind.ENGINE_DOWN -> R.string.diag_engine_down_t to R.string.diag_engine_down_b
    DiagKind.DNS_NOT_ANSWERING -> R.string.diag_dns_t to R.string.diag_dns_b
    DiagKind.TCP_FAILING -> R.string.diag_tcp_t to R.string.diag_tcp_b
    DiagKind.HANDSHAKE_FAILING -> R.string.diag_handshake_t to R.string.diag_handshake_b
    DiagKind.STALLED -> R.string.diag_stalled_t to R.string.diag_stalled_b
    DiagKind.FLAPPING -> R.string.diag_flapping_t to R.string.diag_flapping_b
    DiagKind.CPU_DURING_TRANSFER -> R.string.diag_cpu_transfer_t to R.string.diag_cpu_transfer_b
    DiagKind.CPU_WHILE_IDLE -> R.string.diag_cpu_idle_t to R.string.diag_cpu_idle_b
    DiagKind.CPU_HIGH_LOAD_UNKNOWN -> R.string.diag_cpu_unknown_t to R.string.diag_cpu_unknown_b
    DiagKind.NO_PROBLEM_SEEN -> R.string.diag_ok_t to R.string.diag_ok_b
}
