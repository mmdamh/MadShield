package com.madshield.app.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Security
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AppSelectionMode
import com.madshield.app.core.Protocol
import com.madshield.app.ui.components.SegmentedChoice
import com.madshield.app.core.ConnectionMode
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.FxPortPolicy
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.RouteAction
import com.madshield.app.ui.components.SegmentOption
import com.madshield.app.ui.components.SlidingSegments
import com.madshield.app.core.RuleLists
import com.madshield.app.core.RuleTarget
import com.madshield.app.ui.components.HelperText
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.NavRow
import com.madshield.app.ui.components.PageHeader
import com.madshield.app.ui.components.SectionCard
import com.madshield.app.ui.components.SwitchRow

@Composable
fun RoutingScreen(
    config: EngineConfig,
    connectionState: com.madshield.app.core.ConnectionState,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenBypass: () -> Unit,
    onOpenApps: () -> Unit,
    contentPadding: PaddingValues
) {
    val ctx = LocalContext.current
    val sources by RuleLists.get(ctx).sources.collectAsState()
    val importedDirect = sources.filter { it.enabled && it.target == RuleTarget.DIRECT }.sumOf { it.count }
    val importedBlock = sources.filter { it.enabled && it.target == RuleTarget.BLOCK }.sumOf { it.count }
    Column(
        Modifier
            .fillMaxSize()
            .padding(contentPadding)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        PageHeader(stringResource(R.string.nav_routing), stringResource(R.string.routing_subtitle))
        // The whole path at a glance, so the choices below can be read as steps of it.
        RouteGlance(config)
        GroupTitle(stringResource(R.string.route_group_connection))
        // ---------------------------------------------------------------- how the phone is connected (moved off Home)
        SectionCard(stringResource(R.string.sec_mode)) {
            val idle = connectionState is com.madshield.app.core.ConnectionState.Idle ||
                connectionState is com.madshield.app.core.ConnectionState.Error
            SlidingSegments(
                options = listOf(
                    SegmentOption(ConnectionMode.PROXY_ONLY, stringResource(R.string.mode_proxy), Icons.Rounded.Link),
                    SegmentOption(ConnectionMode.VPN, stringResource(R.string.mode_vpn), Icons.Rounded.Security)
                ),
                selected = config.mode,
                // Switching while a session exists would orphan it; only allowed when idle/failed.
                enabled = idle,
                onSelect = { m -> onUpdate { it.copy(mode = m) } }
            )
            if (!idle) HelperText(stringResource(R.string.mode_locked))
        }
        // ---------------------------------------------------------------- protocol
        SectionCard(stringResource(R.string.sec_protocol)) {
            SegmentedChoice(
                options = Protocol.entries.map { protocolLong(it) to it },
                selected = config.protocol,
                onSelect = { p -> onUpdate { it.copy(protocol = p) } }
            )
            HelperText(stringResource(R.string.protocol_help))
            if (config.protocol == Protocol.GOOL) {
                SwitchRow(
                    stringResource(R.string.sw_gool_h2), stringResource(R.string.sw_gool_h2_sub),
                    config.masqueHttp2, { v -> onUpdate { it.copy(masqueHttp2 = v) } }
                )
            }
        }

        GroupTitle(stringResource(R.string.route_group_exit))
        ProfileCard(config, connectionState, onUpdate)
        // Foxy only: what to do with the TCP ports Mozilla's servers refuse (no description here; the title says it).
        if (config.engineKind == EngineKind.FIREFOX) {
            SectionCard(stringResource(R.string.fx_ports_title)) {
                SlidingSegments(
                    options = listOf(
                        SegmentOption(FxPortPolicy.BLOCK, stringResource(R.string.fx_ports_block)),
                        SegmentOption(FxPortPolicy.DIRECT, stringResource(R.string.fx_ports_direct))
                    ),
                    selected = config.fxPortPolicy,
                    onSelect = { p -> onUpdate { it.copy(fxPortPolicy = p) } }
                )
            }
        }
        GroupTitle(stringResource(R.string.sec_traffic_control))
        NavRow(
            Icons.Rounded.Language,
            stringResource(R.string.routing_rules_title),
            stringResource(R.string.routing_rules_sub, config.directRules.size + importedDirect, config.blockRules.size + importedBlock),
            onOpenBypass
        )
        NavRow(
            Icons.Rounded.Apps,
            stringResource(R.string.routing_apps_title),
            when (config.appSelectionMode) {
                AppSelectionMode.NONE -> stringResource(R.string.routing_apps_none)
                AppSelectionMode.EXCLUDE_SELECTED ->
                    stringResource(R.string.routing_apps_exclude, config.selectedPackages.size)
                AppSelectionMode.INCLUDE_ONLY_SELECTED ->
                    stringResource(R.string.routing_apps_include, config.selectedPackages.size)
            },
            onOpenApps
        )
        if (config.mode == ConnectionMode.PROXY_ONLY) {
            HelperText(stringResource(R.string.routing_proxy_note))
        }
        Spacer(Modifier.height(NavClearance))
    }
}

/** A small heading that groups the cards under it. */
@Composable
private fun GroupTitle(text: String) {
    Text(
        text, style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp, start = 4.dp)
    )
}

/**
 * The route the chosen settings make, from the app to the internet: what is shown follows the config only (mode,
 * engine, exit profile), so it is the same words the Connections detail sheet uses for a VPN connection.
 */
@Composable
private fun RouteGlance(config: EngineConfig) {
    val cs = MaterialTheme.colorScheme
    val hops = buildList {
        add(stringResource(R.string.path_app))
        add(stringResource(if (config.mode == ConnectionMode.VPN) R.string.path_tun else R.string.path_proxy_port))
        if (config.engineKind == EngineKind.FIREFOX) {
            add(stringResource(R.string.path_firefox))
        } else {
            when (config.privacyChain) {
                PrivacyChain.PSIPHON -> add(stringResource(R.string.path_psiphon))
                PrivacyChain.TOR -> add(stringResource(R.string.path_tor))
                PrivacyChain.SINGBOX -> add(stringResource(R.string.path_singbox))
                PrivacyChain.NONE -> {}
            }
            add(stringResource(R.string.path_warp))
        }
        add(stringResource(R.string.path_internet))
    }
    Surface(shape = RoundedCornerShape(28.dp), color = cs.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 18.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(stringResource(R.string.route_glance_title), style = MaterialTheme.typography.titleSmall, color = cs.primary)
            hops.forEachIndexed { i, h ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(if (i == hops.lastIndex) 10.dp else 8.dp).clip(CircleShape)
                            .background(if (i == hops.lastIndex) com.madshield.app.ui.routeColor(RouteAction.PROXY) else cs.outline)
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(h, style = MaterialTheme.typography.bodyMedium, color = cs.onSurface, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}
