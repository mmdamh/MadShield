package com.madshield.app.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AppSelectionMode
import com.madshield.app.core.ConnectionMode
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.FxPortPolicy
import com.madshield.app.core.Protocol
import com.madshield.app.core.RuleLists
import com.madshield.app.core.RuleTarget
import com.madshield.app.ui.components.CompactSegments
import com.madshield.app.ui.components.InfoHint
import com.madshield.app.ui.components.ModeSwitch
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.PageHeader
import com.madshield.app.ui.components.ProtocolList
import com.madshield.app.ui.components.ProtocolOption
import com.madshield.app.ui.components.RouteCard
import com.madshield.app.ui.components.RouteDivider
import com.madshield.app.ui.components.RouteRow
import com.madshield.app.ui.components.RouteSection
import com.madshield.app.ui.components.RouteTokens
import com.madshield.app.ui.components.RowSummary
import com.madshield.app.ui.components.SegmentOption
import com.madshield.app.ui.components.followLayout

/**
 * The Route tab, four quiet sections in the order a person decides things: how the phone connects, which protocol
 * carries it, where traffic leaves, and what skips the tunnel. Every section is one label above one card, and a card
 * holds either a selector with a single moving highlight or a list of rows (see RouteKit). What each choice does is
 * unchanged: this file only draws the same settings.
 */
@Composable
fun RoutingScreen(
    config: EngineConfig,
    connectionState: ConnectionState,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenBypass: () -> Unit,
    onOpenApps: () -> Unit,
    contentPadding: PaddingValues
) {
    // Switching the mode while a session exists would orphan it; only allowed when idle/failed.
    val idle = connectionState is ConnectionState.Idle || connectionState is ConnectionState.Error
    Column(
        Modifier
            .fillMaxSize()
            .padding(contentPadding)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(22.dp)
    ) {
        PageHeader(stringResource(R.string.nav_routing), stringResource(R.string.routing_subtitle))
        RouteSection(stringResource(R.string.sec_mode)) {
            ModeCard(config.mode, idle) { m -> onUpdate { it.copy(mode = m) } }
        }
        RouteSection(stringResource(R.string.sec_protocol)) {
            ProtocolCard(config, onUpdate)
        }
        RouteSection(stringResource(R.string.route_group_exit)) {
            ProfileCard(config, connectionState, onUpdate)
        }
        RouteSection(stringResource(R.string.sec_traffic_control)) {
            TrafficCard(config, onUpdate, onOpenBypass, onOpenApps)
        }
        Spacer(Modifier.height(NavClearance))
    }
}

/** Proxy or VPN: one slim switch, a line that says what the chosen side means, and why it may be locked. */
@Composable
private fun ModeCard(mode: ConnectionMode, idle: Boolean, onSelect: (ConnectionMode) -> Unit) {
    val cs = MaterialTheme.colorScheme
    RouteCard {
        Column(Modifier.padding(12.dp)) {
            ModeSwitch(
                options = listOf(
                    SegmentOption(ConnectionMode.PROXY_ONLY, stringResource(R.string.mode_proxy), Icons.Rounded.Link),
                    SegmentOption(ConnectionMode.VPN, stringResource(R.string.mode_vpn), Icons.Rounded.Security)
                ),
                selected = mode,
                enabled = idle,
                onSelect = onSelect
            )
            Spacer(Modifier.height(12.dp))
            AnimatedContent(targetState = mode, transitionSpec = { Motion.crossfade }, label = "mode-line") { m ->
                Text(
                    stringResource(if (m == ConnectionMode.VPN) R.string.mode_vpn_line else R.string.mode_proxy_line),
                    style = MaterialTheme.typography.bodyMedium.followLayout(),
                    color = cs.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 6.dp)
                )
            }
            AnimatedVisibility(visible = !idle, enter = Motion.reveal, exit = Motion.conceal) {
                Row(Modifier.padding(start = 6.dp, top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Lock, null, tint = cs.onSurfaceVariant, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.mode_locked), style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                }
            }
        }
    }
}

/**
 * The WARP protocol: the list, then under it what the chosen one is for. Gool alone has one more switch (its outer
 * tunnel over HTTP/2), which appears only while Gool is chosen; the longer advice sits behind the "more" line.
 */
@Composable
private fun ProtocolCard(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val cs = MaterialTheme.colorScheme
    RouteCard {
        Column(Modifier.padding(8.dp)) {
            ProtocolList(
                options = Protocol.entries.map { ProtocolOption(it, protocolShort(it), protocolTag(it)) },
                selected = config.protocol,
                onSelect = { p -> onUpdate { it.copy(protocol = p) } }
            )
        }
        RouteDivider()
        Column(Modifier.padding(horizontal = RouteTokens.Inset, vertical = 14.dp)) {
            AnimatedContent(targetState = config.protocol, transitionSpec = { Motion.crossfade }, label = "protocol-note") { p ->
                Text(protocolNote(p), style = MaterialTheme.typography.bodyMedium.followLayout(), color = cs.onSurfaceVariant)
            }
            AnimatedVisibility(visible = config.protocol == Protocol.GOOL, enter = Motion.reveal, exit = Motion.conceal) {
                // The whole row is the switch (label, explanation and thumb read as one control).
                Row(
                    Modifier
                        .padding(top = 12.dp)
                        .toggleable(
                            value = config.masqueHttp2, role = Role.Switch,
                            onValueChange = { v -> onUpdate { it.copy(masqueHttp2 = v) } }
                        ),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(R.string.sw_gool_h2), style = MaterialTheme.typography.bodyLarge.followLayout(), color = cs.onSurface)
                        Text(
                            stringResource(R.string.sw_gool_h2_sub), style = MaterialTheme.typography.bodySmall.followLayout(),
                            color = cs.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Switch(checked = config.masqueHttp2, onCheckedChange = null)
                }
            }
            InfoHint(stringResource(R.string.protocol_help))
        }
    }
}

/**
 * What skips the tunnel: the bypass/block rules and the per-app choice as one list, plus (Foxy only) what to do with the
 * TCP ports Mozilla's servers refuse. In Proxy mode per-app routing does not apply, so its row carries a "VPN only" tag and the note
 * under the card says what to do instead.
 */
@Composable
private fun TrafficCard(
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
    RouteCard {
        RouteRow(
            icon = Icons.Rounded.Language,
            title = stringResource(R.string.routing_rules_title),
            onClick = onOpenBypass
        ) {
            RowSummary(stringResource(R.string.routing_rules_sub, config.directRules.size + importedDirect, config.blockRules.size + importedBlock))
        }
        RouteDivider(inset = true)
        RouteRow(
            icon = Icons.Rounded.Apps,
            title = stringResource(R.string.routing_apps_title),
            badge = if (proxyOnly) stringResource(R.string.route_vpn_only) else null,
            onClick = onOpenApps
        ) {
            RowSummary(
                when (config.appSelectionMode) {
                    AppSelectionMode.NONE -> stringResource(R.string.routing_apps_none)
                    AppSelectionMode.EXCLUDE_SELECTED -> stringResource(R.string.routing_apps_exclude, config.selectedPackages.size)
                    AppSelectionMode.INCLUDE_ONLY_SELECTED -> stringResource(R.string.routing_apps_include, config.selectedPackages.size)
                }
            )
        }
        // Foxy only: what to do with the TCP ports Mozilla's servers refuse (no description here; the title says it).
        if (config.engineKind == EngineKind.FIREFOX) {
            RouteDivider(inset = true)
            val portsTitle = stringResource(R.string.fx_ports_title)
            RouteRow(icon = Icons.Rounded.Lock, title = portsTitle) {
                CompactSegments(
                    options = listOf(
                        stringResource(R.string.fx_ports_block) to FxPortPolicy.BLOCK,
                        stringResource(R.string.fx_ports_direct) to FxPortPolicy.DIRECT
                    ),
                    selected = config.fxPortPolicy,
                    groupLabel = portsTitle,
                    modifier = Modifier.padding(top = 6.dp),
                    onSelect = { p -> onUpdate { it.copy(fxPortPolicy = p) } }
                )
            }
        }
    }
    AnimatedVisibility(visible = proxyOnly, enter = Motion.reveal, exit = Motion.conceal) {
        Row(Modifier.padding(start = 6.dp, end = 6.dp, top = 10.dp)) {
            Icon(
                Icons.Outlined.Info, null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(16.dp).padding(top = 2.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                stringResource(R.string.routing_proxy_note),
                style = MaterialTheme.typography.bodySmall.followLayout(),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
