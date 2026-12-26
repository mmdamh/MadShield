package com.madshield.app.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AppSelectionMode
import com.madshield.app.core.ConnectionMode
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.FxPortPolicy
import com.madshield.app.core.GoolNat64
import com.madshield.app.core.Handshake
import com.madshield.app.core.HandshakeVia
import com.madshield.app.core.Protocol
import com.madshield.app.core.RuleLists
import com.madshield.app.core.RuleTarget
import com.madshield.app.core.SettingsStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadChoice
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad

/**
 * The Route tab, four groups in the order a person decides things: how the phone connects, which protocol carries it,
 * where traffic leaves, and what skips the tunnel. A group holds either a selector with one moving thumb, a list with a
 * check on the chosen row, or rows that open a page. What each choice does is unchanged: this file only draws the same
 * settings.
 */
@Composable
fun RoutingScreen(
    config: EngineConfig,
    connectionState: ConnectionState,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenBypass: () -> Unit,
    onOpenApps: () -> Unit,
    onOpenMasque2: () -> Unit,
    bottomClearance: Dp = NavClearance
) {
    // Switching the mode while a session exists would orphan it; only allowed when idle/failed.
    val idle = connectionState is ConnectionState.Idle || connectionState is ConnectionState.Error
    MadScreen(
        title = stringResource(R.string.nav_routing),
        subtitle = stringResource(R.string.routing_subtitle),
        bottomClearance = bottomClearance
    ) {
        ModeGroup(config.mode, idle) { m -> onUpdate { it.copy(mode = m) } }
        if (config.engineKind == EngineKind.MASQUE2) Masque2Group(onOpenMasque2) else ProtocolGroup(config, onUpdate)
        ExitSection(config, connectionState, onUpdate, header = stringResource(R.string.route_group_exit))
        // The handshake from abroad moves a WARP or MASQUE-2 connection; the Foxy engine has none to move.
        if (config.engineKind != EngineKind.FIREFOX) HandshakeSection(config, connectionState, onUpdate)
        TrafficGroup(config, onUpdate, onOpenBypass, onOpenApps)
    }
}

/** With the MASQUE-2 engine there is no WARP protocol to pick: the account is what matters, and it has its own page. */
@Composable
private fun Masque2Group(onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember { SettingsStore(ctx.applicationContext) }
    var name by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { name = withContext(Dispatchers.IO) { store.loadMasque2Book().active?.name ?: "" } }
    MadGroup(header = stringResource(R.string.m2_title)) {
        MadRow(
            name?.takeIf { it.isNotEmpty() } ?: stringResource(R.string.m2_no_account),
            subtitle = stringResource(R.string.m2_route_line), icon = Icons.Rounded.VpnKey,
            value = stringResource(R.string.m2_manage), onClick = onOpen
        )
    }
}

/** Proxy or VPN: one segmented control, a line that says what the chosen side means, and why it may be locked. */
@Composable
private fun ModeGroup(mode: ConnectionMode, idle: Boolean, onSelect: (ConnectionMode) -> Unit) {
    MadGroup(
        header = stringResource(R.string.sec_mode),
        footer = stringResource(if (mode == ConnectionMode.VPN) R.string.mode_vpn_line else R.string.mode_proxy_line)
    ) {
        MadPad {
            MadSegments(
                options = listOf(
                    MadSeg(ConnectionMode.PROXY_ONLY, stringResource(R.string.mode_proxy), Icons.Rounded.Link),
                    MadSeg(ConnectionMode.VPN, stringResource(R.string.mode_vpn), Icons.Rounded.Security)
                ),
                selected = mode, enabled = idle, onSelect = onSelect, label = stringResource(R.string.sec_mode)
            )
        }
        AnimatedVisibility(visible = !idle, enter = Motion.reveal, exit = Motion.conceal) {
            Column {
                MadDivider()
                MadRow(stringResource(R.string.mode_locked), icon = Icons.Rounded.Lock, chevron = false)
            }
        }
    }
}

/**
 * The WARP protocol: the list with a check on the chosen one, then what the chosen one is for. Gool alone has one more
 * switch (its outer tunnel over HTTP/2), which appears only while Gool is chosen; the longer advice sits behind
 * "More info".
 */
@Composable
private fun ProtocolGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    MadGroup(header = stringResource(R.string.sec_protocol)) {
        Protocol.entries.forEachIndexed { i, p ->
            if (i > 0) MadDivider()
            MadChoice(
                title = protocolShort(p), tag = protocolTag(p), selected = config.protocol == p,
                onClick = { onUpdate { it.copy(protocol = p) } }
            )
        }
        AnimatedVisibility(visible = config.protocol == Protocol.GOOL, enter = Motion.reveal, exit = Motion.conceal) {
            Column {
                MadDivider()
                MadSwitchRow(
                    stringResource(R.string.sw_gool_h2), config.masqueHttp2,
                    onChange = { v -> onUpdate { it.copy(masqueHttp2 = v) } },
                    subtitle = stringResource(R.string.sw_gool_h2_sub)
                )
            }
        }
        // Gool's inner hop: through a public NAT64 (a foreign exit) or straight. A handshake from abroad already decides it.
        AnimatedVisibility(
            visible = config.protocol == Protocol.GOOL && Handshake.effective(config) == HandshakeVia.OFF,
            enter = Motion.reveal, exit = Motion.conceal
        ) {
            Column {
                MadDivider()
                MadPad {
                    Text(
                        stringResource(R.string.gool_exit_title), style = MaterialTheme.typography.bodyLarge.followLayout(),
                        color = Mad.colors.ink, modifier = Modifier.padding(bottom = 10.dp)
                    )
                    val auto = stringResource(R.string.gool_exit_auto)
                    val off = stringResource(R.string.gool_exit_off)
                    MadChips(
                        GoolNat64.CHOICES.map { c ->
                            MadSeg(c, when (c) { GoolNat64.AUTO -> auto; GoolNat64.OFF -> off; else -> "${flagOf(c)} ${countryName(c)}" })
                        },
                        GoolNat64.orDefault(config.goolNat64),
                        { c -> onUpdate { it.copy(goolNat64 = c) } }
                    )
                    MadMore(stringResource(R.string.gool_exit_help), Modifier.padding(top = 4.dp))
                }
            }
        }
        MadDivider()
        MadPad(vertical = 10.dp) {
            AnimatedContent(targetState = config.protocol, transitionSpec = { Motion.crossfade }, label = "protocol-note") { p ->
                Text(protocolNote(p), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub)
            }
            MadMore(stringResource(R.string.protocol_help))
        }
    }
}

/**
 * What skips the tunnel: the bypass/block rules and the per-app choice as one list, plus (Foxy only) what to do with
 * the TCP ports Mozilla's servers refuse. In Proxy mode per-app routing does not apply, so its row carries a "VPN only"
 * tag and the note under the group says what to do instead.
 */
@Composable
private fun TrafficGroup(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenBypass: () -> Unit,
    onOpenApps: () -> Unit
) {
    val ctx = LocalContext.current
    val sources by RuleLists.get(ctx).sources.collectAsState()
    val importedDirect = sources.filter { it.enabled && it.target == RuleTarget.DIRECT }.sumOf { it.count }
    val importedBlock = sources.filter { it.enabled && it.target == RuleTarget.BLOCK }.sumOf { it.count }
    val proxyOnly = config.mode == ConnectionMode.PROXY_ONLY
    MadGroup(
        header = stringResource(R.string.sec_traffic_control),
        footer = if (proxyOnly) stringResource(R.string.routing_proxy_note) else null
    ) {
        MadRow(
            stringResource(R.string.routing_rules_title),
            subtitle = stringResource(R.string.routing_rules_sub, config.directRules.size + importedDirect, config.blockRules.size + importedBlock),
            icon = Icons.Rounded.Language, onClick = onOpenBypass
        )
        MadDivider(withIcon = true)
        MadRow(
            stringResource(R.string.routing_apps_title),
            subtitle = when (config.appSelectionMode) {
                AppSelectionMode.NONE -> stringResource(R.string.routing_apps_none)
                AppSelectionMode.EXCLUDE_SELECTED -> stringResource(R.string.routing_apps_exclude, config.selectedPackages.size)
                AppSelectionMode.INCLUDE_ONLY_SELECTED -> stringResource(R.string.routing_apps_include, config.selectedPackages.size)
            },
            icon = Icons.Rounded.Apps, onClick = onOpenApps,
            trailing = if (proxyOnly) ({ MadTag(stringResource(R.string.route_vpn_only)) }) else null
        )
        // Foxy only: what to do with the TCP ports Mozilla's servers refuse (no description here; the title says it).
        if (config.engineKind == EngineKind.FIREFOX) {
            MadDivider(withIcon = true)
            val portsTitle = stringResource(R.string.fx_ports_title)
            MadPad {
                Text(portsTitle, style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink, modifier = Modifier.padding(bottom = 10.dp))
                MadSegments(
                    options = listOf(
                        MadSeg(FxPortPolicy.BLOCK, stringResource(R.string.fx_ports_block)),
                        MadSeg(FxPortPolicy.DIRECT, stringResource(R.string.fx_ports_direct))
                    ),
                    selected = config.fxPortPolicy, label = portsTitle,
                    onSelect = { p -> onUpdate { it.copy(fxPortPolicy = p) } }
                )
            }
        }
    }
}
