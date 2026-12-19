package com.madshield.app.ui

import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.Chain
import com.madshield.app.core.ConnectSize
import com.madshield.app.core.ConnectionMode
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.DiagnosticsHub
import com.madshield.app.core.DnsPresets
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineEnv
import com.madshield.app.core.EngineKind
import com.madshield.app.core.ExitIpHub
import com.madshield.app.core.ExitCheck
import com.madshield.app.core.FxRuntime
import com.madshield.app.core.HomeBlock
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.Protocol
import com.madshield.app.core.SleepTimer
import com.madshield.app.core.TunnelConfig
import com.madshield.app.ui.components.ConnectControl
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadMark
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.MadCard
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.UiPrefs
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.delay
import java.util.Locale

/**
 * Home. Everything on screen is driven by [connectionState], i.e. the real service state (health-checked), never a
 * local tap toggle: tapping Connect shows "Connecting" at once and only becomes "Connected" after the service has seen
 * a real SOCKS5 answer from the engine.
 *
 * Structure: a brand bar, then the stage (the connect control, one large status line, the timer, one hint line, the
 * exit address), then the blocks below it in the order the person chose under Appearance: live traffic, what the
 * connection is using (each row opens the tab where it is changed), and the shortcuts. A soft light fills the stage
 * once, when the connection comes up, and then stays still.
 */
@Composable
fun HomeScreen(
    config: EngineConfig,
    connectionState: ConnectionState,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenLog: () -> Unit,
    onOpenConnections: () -> Unit,
    onOpenUsage: () -> Unit,
    onOpenAdvanced: () -> Unit,
    onOpenFirefox: () -> Unit,
    onOpenRoute: () -> Unit,
    onOpenDns: () -> Unit,
    onOpenMasque2: () -> Unit,
    onOpenSetups: () -> Unit,
    prefs: UiPrefs,
    bottomClearance: Dp = NavClearance
) {
    val c = Mad.colors
    // Exit address under the connect control, and the sleep timer.
    val running by AetherController.active.collectAsState()
    val socksPort = running?.socksPort ?: config.socksPort
    var showExit by remember { mutableStateOf(false) }
    var showSleep by remember { mutableStateOf(false) }
    var showSetups by remember { mutableStateOf(false) }
    val sleepCtx = LocalContext.current
    LaunchedEffect(Unit) { SleepTimer.restore(sleepCtx) }
    val connectedSince = (connectionState as? ConnectionState.Connected)?.sinceMs
    LaunchedEffect(connectedSince, socksPort) {
        if (connectedSince == null) { ExitIpHub.clear(); return@LaunchedEffect }
        ExitIpHub.forConnection(connectedSince)
        // Once per connection (not every time this tab is shown): a short pause lets the first packets settle, then two tries.
        if (ExitIpHub.v4.value is ExitCheck.Idle) {
            delay(1_500)
            ExitIpHub.check(socksPort, ipv6 = false, tries = 2)
        }
    }
    val live = connectionState is ConnectionState.Connected
    val glow = animateFloatAsState(if (live && prefs.homeGlow) 1f else 0f, tween(if (live) 1100 else 400), label = "home-glow")

    Box(Modifier.fillMaxSize().background(c.bg)) {
        // The light of a live connection: drawn once as a layer, it only fades in; nothing here moves afterwards.
        Box(
            Modifier.fillMaxWidth().height(520.dp).graphicsLayer { alpha = glow.value }
                .background(Brush.radialGradient(listOf(c.accent.copy(alpha = if (c.dark) 0.30f else 0.17f), Color.Transparent)))
        )
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).statusBarsPadding().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(Mad.metrics.gap)
        ) {
            BrandBar(
                sleep = if (live) ({ showSleep = true }) else null,
                onOpenLog = onOpenLog
            )
            // The Setup in use: one tap opens the quick switcher.
            SetupPill(config, onClick = { showSetups = true })
            // The connection engine. WARP is always there; the others are offered when this build carries them.
            val homeCtx = LocalContext.current
            val hasFoxy = remember { FxRuntime.isInBuild(homeCtx) }
            val hasM2 = remember { java.io.File(homeCtx.applicationInfo.nativeLibraryDir, EngineEnv.MASQUE2_BIN).isFile }
            if (hasFoxy || hasM2 || config.engineKind != EngineKind.WARP) {
                val engines = buildList {
                    add(MadSeg(EngineKind.WARP, stringResource(R.string.fx_engine_warp)))
                    if (hasM2 || config.engineKind == EngineKind.MASQUE2) add(MadSeg(EngineKind.MASQUE2, stringResource(R.string.m2_title)))
                    if (hasFoxy || config.engineKind == EngineKind.FIREFOX) add(MadSeg(EngineKind.FIREFOX, stringResource(R.string.fx_engine_firefox)))
                }
                MadSegments(
                    options = engines,
                    selected = config.engineKind,
                    onSelect = { k -> onUpdate { it.copy(engineKind = k) } },
                    enabled = connectionState is ConnectionState.Idle || connectionState is ConnectionState.Error
                )
            }

            if (connectionState is ConnectionState.Error) {
                ErrorStage(connectionState.message, onRetry = onConnect, onStop = onDisconnect, onLog = onOpenLog)
            } else {
                Stage(config, connectionState, prefs, onTap = {
                    when (connectionState) {
                        is ConnectionState.Idle -> onConnect()
                        is ConnectionState.Connected, is ConnectionState.Connecting -> onDisconnect()
                        else -> {}
                    }
                }, onOpenExit = { showExit = true })
            }

            if (config.engineKind == EngineKind.FIREFOX) {
                MadGroup {
                    MadRow(
                        stringResource(R.string.fx_tile_title), subtitle = stringResource(R.string.fx_tile_sub),
                        icon = Icons.Rounded.Language, onClick = onOpenFirefox
                    )
                }
            }

            if (config.engineKind == EngineKind.MASQUE2) {
                MadGroup {
                    MadRow(
                        stringResource(R.string.m2_tile_title), subtitle = stringResource(R.string.m2_tile_sub),
                        icon = Icons.Rounded.VpnKey, onClick = onOpenMasque2
                    )
                }
            }

            for (block in prefs.homeLayout.visible) {
                when (block) {
                    HomeBlock.TRAFFIC ->
                        if (config.mode == ConnectionMode.VPN) TrafficPanel(active = live)
                        else ProxyAddress(config.socksPort, visible = live)
                    HomeBlock.DETAILS ->
                        Details(config, running, onOpenRoute, onOpenDns, onOpenAdvanced)
                    HomeBlock.SHORTCUTS ->
                        MadGroup {
                            MadRow(
                                stringResource(R.string.conn_title), subtitle = stringResource(R.string.tile_conn_sub),
                                icon = Icons.Rounded.SwapVert, onClick = onOpenConnections
                            )
                            MadDivider(withIcon = true)
                            MadRow(
                                stringResource(R.string.usage_title), subtitle = stringResource(R.string.tile_usage_sub),
                                icon = Icons.Rounded.DataUsage, onClick = onOpenUsage
                            )
                            MadDivider(withIcon = true)
                            MadRow(
                                stringResource(R.string.sec_advanced), subtitle = stringResource(R.string.tile_advanced_sub),
                                icon = Icons.Rounded.Tune, onClick = onOpenAdvanced
                            )
                        }
                }
            }
            // Room for the floating tab bar, so it never covers the last group.
            Spacer(Modifier.navigationBarsPadding().height(bottomClearance - 8.dp))
        }
    }

    if (showExit && live) {
        ExitIpSheet(socksPort, vpnMode = config.mode == ConnectionMode.VPN, onDismiss = { showExit = false })
    }
    if (showSetups) SetupSwitcherSheet(config, onDismiss = { showSetups = false }, onManage = onOpenSetups)
    if (showSleep && live) {
        SleepTimerSheet(proxyOnly = (running ?: config).mode == ConnectionMode.PROXY_ONLY, onDismiss = { showSleep = false })
    }
}

@Composable
private fun BrandBar(sleep: (() -> Unit)?, onOpenLog: () -> Unit) {
    val c = Mad.colors
    Row(Modifier.fillMaxWidth().height(52.dp), verticalAlignment = Alignment.CenterVertically) {
        Row(Modifier.weight(1f).padding(start = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            MadMark(26.dp, c.accent)
            Spacer(Modifier.width(9.dp))
            Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge, color = c.ink, maxLines = 1)
        }
        if (sleep != null) {
            SleepButton(onClick = sleep)
            Spacer(Modifier.width(4.dp))
        }
        MadIconButton(Icons.Rounded.Terminal, stringResource(R.string.log_title), onOpenLog)
    }
}

// ----------------------------------------------------------------------------------------------------- stage

private fun statusRes(s: ConnectionState): Int = when (s) {
    is ConnectionState.Idle -> R.string.status_idle
    is ConnectionState.Connecting -> R.string.status_connecting
    is ConnectionState.Connected -> R.string.status_connected
    is ConnectionState.Disconnecting -> R.string.status_disconnecting
    is ConnectionState.Error -> R.string.status_error
}

private fun sizeOf(s: ConnectSize): Dp = when (s) {
    ConnectSize.SMALL -> 176.dp
    ConnectSize.MEDIUM -> 212.dp
    ConnectSize.LARGE -> 252.dp
}

@Composable
private fun Stage(config: EngineConfig, state: ConnectionState, prefs: UiPrefs, onTap: () -> Unit, onOpenExit: () -> Unit) {
    val c = Mad.colors
    val live = state is ConnectionState.Connected
    val busy = state is ConnectionState.Connecting || state is ConnectionState.Disconnecting
    Column(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        ConnectControl(state, prefs.connectStyle, sizeOf(prefs.connectSize), onTap)
        Spacer(Modifier.height(18.dp))
        AnimatedContent(
            targetState = statusRes(state),
            transitionSpec = { fadeIn(tween(240)) togetherWith fadeOut(tween(140)) },
            label = "home-status"
        ) { res ->
            Text(
                stringResource(res), style = MaterialTheme.typography.headlineMedium, color = c.ink,
                textAlign = TextAlign.Center, maxLines = 2
            )
        }
        if (live) {
            Spacer(Modifier.height(2.dp))
            Uptime((state as ConnectionState.Connected).sinceMs)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(
                when {
                    state is ConnectionState.Disconnecting -> R.string.hint_disconnecting
                    busy -> R.string.hint_busy
                    live && config.mode == ConnectionMode.VPN -> R.string.hint_live_vpn
                    live -> R.string.hint_live_proxy
                    else -> R.string.hint_idle
                }
            ),
            style = MaterialTheme.typography.bodyMedium, color = c.inkSub, textAlign = TextAlign.Center
        )
        if (live) {
            Spacer(Modifier.height(14.dp))
            ExitIpChip(onClick = onOpenExit)
        }
        if (busy) {
            Spacer(Modifier.height(16.dp))
            MadProgress(Modifier.width(140.dp))
        }
    }
}

/** Time connected. Ticks once a second, only while the screen is showing. */
@Composable
private fun Uptime(sinceMs: Long) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val foreground by rememberIsForeground()
    LaunchedEffect(sinceMs, foreground) {
        if (!foreground) return@LaunchedEffect
        while (true) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }
    val t = ((now - sinceMs) / 1000).coerceAtLeast(0)
    Text(
        ltr(String.format(Locale.US, "%02d:%02d:%02d", t / 3600, (t % 3600) / 60, t % 60)),
        style = MaterialTheme.typography.titleMedium.tabular(), color = Mad.colors.inkSub
    )
}

@Composable
private fun ErrorStage(message: String, onRetry: () -> Unit, onStop: () -> Unit, onLog: () -> Unit) {
    val c = Mad.colors
    Column(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            Modifier.size(84.dp).clip(Mad.metrics.shape(28.dp)).background(c.danger.copy(alpha = if (c.dark) 0.20f else 0.12f)),
            contentAlignment = Alignment.Center
        ) { Icon(Icons.Rounded.ErrorOutline, null, tint = c.danger, modifier = Modifier.size(42.dp)) }
        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.status_error), style = MaterialTheme.typography.headlineSmall, color = c.ink, textAlign = TextAlign.Center)
        Spacer(Modifier.height(8.dp))
        // The real reason (engine exit reason, timeout, missing library ...), selectable so it can be copied.
        SelectionContainer {
            Text(
                ltr(message), style = MaterialTheme.typography.bodyMedium, color = c.inkSub, textAlign = TextAlign.Center,
                maxLines = 6, overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(18.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            MadButton(stringResource(R.string.action_retry), onRetry, Modifier.weight(1f))
            MadButton(stringResource(R.string.action_stop), onStop, Modifier.weight(1f), kind = MadButtonKind.Tinted)
        }
        MadButton(stringResource(R.string.action_open_log), onLog, kind = MadButtonKind.Plain)
    }
}

// --------------------------------------------------------------------------------------------------- details

/**
 * What the connection is using, one row each. The protocol shown is the one REALLY running: after a fallback
 * (Gool, then the HTTP/2 carrier, then classic Gool) it differs from the setting, and a classic Gool exit is a plain
 * WARP address. Each row opens the tab where its value is changed.
 */
@Composable
private fun Details(
    config: EngineConfig, running: EngineConfig?,
    onOpenRoute: () -> Unit, onOpenDns: () -> Unit, onOpenAdvanced: () -> Unit
) {
    val shown = running ?: config
    val dnsName = DnsPresets.matching(config.dnsResolvers)?.name
        ?: if (config.dnsResolvers.isEmpty()) stringResource(R.string.dns_default)
        else stringResource(R.string.dns_custom_count, config.dnsResolvers.size)
    val fellBack = running != null && running.protocol != config.protocol
    val exit = when (config.effectiveChain) {
        PrivacyChain.NONE -> stringResource(R.string.profile_direct)
        PrivacyChain.PSIPHON -> "Psiphon" + (Chain.normalizeRegion(config.psiphonRegion)?.let { ", ${countryName(it)}" } ?: "")
        PrivacyChain.TOR -> "Tor"
        PrivacyChain.SINGBOX -> "sing-box"
    }
    MadGroup(header = stringResource(R.string.home_conn_header)) {
        if (config.engineKind == EngineKind.FIREFOX) {
            MadRow(stringResource(R.string.home_row_engine), value = stringResource(R.string.fx_chip))
        } else if (config.engineKind == EngineKind.MASQUE2) {
            MadRow(stringResource(R.string.home_row_engine), value = stringResource(R.string.m2_title), onClick = onOpenRoute)
        } else {
            val protocol = protocolShort(shown.protocol) +
                if (running != null && shown.protocol == Protocol.GOOL && shown.masqueHttp2) ", HTTP/2" else ""
            MadRow(
                stringResource(R.string.sec_protocol), value = protocol, onClick = onOpenRoute,
                trailing = if (fellBack) ({ MadTag(stringResource(R.string.chip_fallback), tone = MadTone.Warn) }) else null
            )
        }
        MadDivider()
        MadRow(
            stringResource(R.string.home_row_exit), value = exit, onClick = onOpenRoute,
            trailing = if (config.exitLoc != null && config.engineKind == EngineKind.WARP) ({ MadTag(stringResource(R.string.chip_exit_guard)) }) else null
        )
        MadDivider()
        MadRow(stringResource(R.string.home_row_dns), value = dnsName, onClick = onOpenDns)
        if (config.mode == ConnectionMode.VPN) {
            MadDivider()
            MadRow(stringResource(R.string.home_row_mtu), value = ltr(config.effectiveMtu.toString()), onClick = onOpenAdvanced)
        }
    }
}

@Composable
private fun ProxyAddress(port: Int, visible: Boolean) {
    if (!visible) return
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val address = "${TunnelConfig.SOCKS_HOST}:$port"
    val copied = stringResource(R.string.copied)
    MadGroup {
        MadRow(
            stringResource(R.string.proxy_address_label, ltr(address)),
            onClick = {
                clipboard.setText(AnnotatedString(address))
                Toast.makeText(context, copied, Toast.LENGTH_SHORT).show()
            },
            chevron = false,
            trailing = { Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp), tint = Mad.colors.inkSub) }
        )
    }
}

// ----------------------------------------------------------------------------------------------------- stats

/** The counters are cumulative, so a slower poll only changes how often the numbers refresh, not their accuracy. */
private const val TRAFFIC_POLL_MS = 2_500L

private data class Traffic(val downBps: Long = 0, val upBps: Long = 0, val totalDown: Long = 0, val totalUp: Long = 0)

/**
 * Live throughput from hev-socks5-tunnel's own counters. Direction mapping (stats[1] = bytes uploaded by apps,
 * stats[3] = bytes downloaded) follows the reference app's field-tested fix. Polled every 2.5 s ONLY while connected
 * and on screen, so it costs nothing in the background.
 */
@Composable
private fun rememberTraffic(active: Boolean): State<Traffic> {
    val state = remember { mutableStateOf(Traffic()) }
    val foreground by rememberIsForeground()
    LaunchedEffect(active, foreground) {
        if (!active) { state.value = Traffic(); return@LaunchedEffect }
        if (!foreground) return@LaunchedEffect
        var last: LongArray? = null
        var lastAt = 0L
        while (true) {
            val s = DiagnosticsHub.tunStats()
            if (s != null && s.size >= 4) {
                val now = android.os.SystemClock.elapsedRealtime()
                val prev = last
                val secs = ((now - lastAt) / 1000.0).coerceAtLeast(0.5)
                state.value = Traffic(
                    downBps = if (prev != null) ((s[3] - prev[3]).coerceAtLeast(0) / secs).toLong() else 0,
                    upBps = if (prev != null) ((s[1] - prev[1]).coerceAtLeast(0) / secs).toLong() else 0,
                    totalDown = s[3], totalUp = s[1]
                )
                last = s
                lastAt = now
            }
            delay(TRAFFIC_POLL_MS)
        }
    }
    return state
}

/** Download and upload in one panel, split by a hairline: the rate large, the running total small under it. */
@Composable
private fun TrafficPanel(active: Boolean) {
    val traffic by rememberTraffic(active)
    val c = Mad.colors
    MadCard {
        Row(Modifier.fillMaxWidth()) {
            Stat(Icons.Rounded.ArrowDownward, stringResource(R.string.stat_download), traffic.downBps, traffic.totalDown, active, c.accent, Modifier.weight(1f))
            Box(Modifier.width(0.75.dp).height(72.dp).align(Alignment.CenterVertically).background(c.line))
            Stat(Icons.Rounded.ArrowUpward, stringResource(R.string.stat_upload), traffic.upBps, traffic.totalUp, active, c.accent2, Modifier.weight(1f))
        }
    }
}

@Composable
private fun Stat(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, bps: Long, total: Long, active: Boolean, tint: Color, modifier: Modifier) {
    val c = Mad.colors
    val (value, unit) = formatRate(if (active) bps else 0L)
    Column(modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(label, style = MaterialTheme.typography.bodySmall, color = c.inkSub, maxLines = 1)
        }
        Row(verticalAlignment = Alignment.Bottom, modifier = Modifier.padding(top = 4.dp)) {
            Text(
                ltr(value), style = MaterialTheme.typography.headlineSmall.tabular(),
                color = if (active && bps > 0) c.ink else c.inkSub
            )
            Spacer(Modifier.width(4.dp))
            Text(ltr(unit), style = MaterialTheme.typography.labelMedium, color = c.inkSub, modifier = Modifier.padding(bottom = 4.dp))
        }
        Text(ltr(formatBytes(if (active) total else 0L)), style = MaterialTheme.typography.bodySmall.tabular(), color = c.inkFaint)
    }
}

internal fun formatRate(bytesPerSec: Long): Pair<String, String> = when {
    bytesPerSec >= 1_048_576 -> String.format(Locale.US, "%.1f", bytesPerSec / 1_048_576.0) to "MB/s"
    bytesPerSec >= 1024 -> String.format(Locale.US, "%.0f", bytesPerSec / 1024.0) to "KB/s"
    else -> bytesPerSec.toString() to "B/s"
}

internal fun formatBytes(bytes: Long): String = when {
    bytes >= 1_073_741_824 -> String.format(Locale.US, "%.2f GB", bytes / 1_073_741_824.0)
    bytes >= 1_048_576 -> String.format(Locale.US, "%.1f MB", bytes / 1_048_576.0)
    bytes >= 1024 -> String.format(Locale.US, "%.0f KB", bytes / 1024.0)
    else -> "$bytes B"
}
