package com.madshield.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.ConnProto
import com.madshield.app.core.ConnRates
import com.madshield.app.core.ConnSnapshot
import com.madshield.app.core.ConnView
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.InsightHub
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.RouteAction
import com.madshield.app.ui.components.BackTopBar
import com.madshield.app.ui.components.HelperText
import com.madshield.app.ui.components.MonoFamily
import com.madshield.app.ui.components.SegmentOption
import com.madshield.app.ui.components.SlidingSegments
import com.madshield.app.ui.components.rememberIsForeground
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Route colours. VPN follows the theme; direct and blocked keep a fixed meaning in every theme. */
@Composable
internal fun routeColor(route: RouteAction): Color = when (route) {
    RouteAction.PROXY -> MaterialTheme.colorScheme.primary
    RouteAction.DIRECT -> Color(0xFFE8A33D)
    RouteAction.BLOCK -> MaterialTheme.colorScheme.error
}

@Composable
internal fun routeLabel(route: RouteAction): String = stringResource(
    when (route) {
        RouteAction.PROXY -> R.string.route_vpn
        RouteAction.DIRECT -> R.string.route_direct
        RouteAction.BLOCK -> R.string.route_blocked
    }
)

private enum class ConnFilter { ALL, VPN, DIRECT, BLOCKED }

private enum class ProtoFilter { ANY, TCP, UDP }

internal fun formatAge(ms: Long): String {
    val s = ms / 1000
    return when {
        s < 60 -> "${s}s"
        s < 3600 -> "${s / 60}m ${s % 60}s"
        else -> "${s / 3600}h ${(s % 3600) / 60}m"
    }
}

/**
 * The open connections, like sing-box's list. Nothing runs while the page is closed: it asks the service for a
 * snapshot every two seconds, and only while it is composed AND the app is in the foreground. Names exist only
 * in memory (see ConnTracker); nothing here is written anywhere.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionsScreen(config: EngineConfig, onBack: () -> Unit) {
    val foreground by rememberIsForeground()
    var snap by remember { mutableStateOf<ConnSnapshot?>(null) }
    var running by remember { mutableStateOf(InsightHub.connections != null) }
    var filter by remember { mutableStateOf(ConnFilter.ALL) }
    var query by remember { mutableStateOf("") }
    var detail by remember { mutableStateOf<ConnView?>(null) }
    var protoFilter by remember { mutableStateOf(ProtoFilter.ANY) }
    // Speed per row: worked out from two snapshots of this page, so nothing runs between them (see ConnRates).
    val rates = remember { ConnRates() }
    var rateMap by remember { mutableStateOf<Map<String, ConnRates.Rate>>(emptyMap()) }
    val scope = rememberCoroutineScope()
    // Closing a socket is done off the main thread; the list is refreshed right after.
    fun act(block: () -> Unit) {
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(block) }
            snap = InsightHub.connections?.invoke()
        }
    }

    LaunchedEffect(foreground) {
        if (!foreground) return@LaunchedEffect
        rates.reset() // a gap since the last snapshot would show a made-up speed
        while (true) {
            val hook = InsightHub.connections
            running = hook != null
            val now = hook?.invoke()
            snap = now
            rateMap = if (now != null) rates.update(now.active, System.nanoTime() / 1_000_000L) else emptyMap<String, ConnRates.Rate>().also { rates.reset() }
            delay(2000)
        }
    }

    Scaffold(topBar = {
        BackTopBar(stringResource(R.string.conn_title), onBack, actions = {
            val s = snap
            TextButton(
                onClick = { act { InsightHub.closeAllConnections?.invoke() } },
                enabled = s != null && s.active.isNotEmpty()
            ) { Text(stringResource(R.string.conn_close_all)) }
        })
    }) { padding ->
        Column(Modifier.padding(padding).padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            val s = snap
            if (!running || s == null) {
                Spacer(Modifier.height(24.dp))
                Text(
                    stringResource(if (running) R.string.conn_loading else R.string.conn_empty_title),
                    style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface
                )
                if (!running) HelperText(stringResource(R.string.conn_empty_body))
                return@Column
            }
            SummaryCard(s, rateMap)
            SlidingSegments(
                options = listOf(
                    SegmentOption(ProtoFilter.ANY, stringResource(R.string.conn_filter_all)),
                    SegmentOption(ProtoFilter.TCP, stringResource(R.string.conn_proto_tcp)),
                    SegmentOption(ProtoFilter.UDP, stringResource(R.string.conn_proto_udp))
                ),
                selected = protoFilter, onSelect = { protoFilter = it }
            )
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ConnFilter.entries.forEach { f ->
                    FilterChip(
                        selected = filter == f, onClick = { filter = f },
                        label = {
                            Text(
                                when (f) {
                                    ConnFilter.ALL -> stringResource(R.string.conn_filter_all)
                                    ConnFilter.VPN -> stringResource(R.string.route_vpn)
                                    ConnFilter.DIRECT -> stringResource(R.string.route_direct)
                                    ConnFilter.BLOCKED -> stringResource(R.string.route_blocked)
                                }
                            )
                        },
                        shape = RoundedCornerShape(14.dp)
                    )
                }
            }
            OutlinedTextField(
                value = query, onValueChange = { query = it }, singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text(stringResource(R.string.conn_search)) },
                leadingIcon = { Icon(Icons.Rounded.Search, null) },
                shape = RoundedCornerShape(18.dp)
            )
            val q = query.trim()
            val rows = when (filter) {
                ConnFilter.ALL -> s.active + s.blocked
                ConnFilter.VPN -> s.active.filter { it.route == RouteAction.PROXY }
                ConnFilter.DIRECT -> s.active.filter { it.route == RouteAction.DIRECT }
                ConnFilter.BLOCKED -> s.blocked
            }.filter {
                protoFilter == ProtoFilter.ANY ||
                    (protoFilter == ProtoFilter.UDP) == (it.proto == ConnProto.UDP)
            }.filter { q.isEmpty() || it.name.contains(q, ignoreCase = true) || it.port.toString() == q }
            if (rows.isEmpty()) {
                HelperText(stringResource(R.string.conn_none))
            }
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
                items(
                    rows,
                    key = { (if (it.route == RouteAction.BLOCK) "b" else "a") + ConnRates.key(it) },
                    contentType = { "connection" }
                ) { c ->
                    // animateItem: rows that open, close or change filter slide into place instead of jumping.
                    ConnRow(
                        c, config, rateMap[ConnRates.key(c)], onOpen = { detail = c },
                        onClose = { act { InsightHub.closeConnection?.invoke(c.id) } },
                        modifier = Modifier.animateItem()
                    )
                }
            }
        }
    }

    detail?.let { c ->
        ModalBottomSheet(onDismissRequest = { detail = null }) {
            DetailSheet(c, config, rateMap[ConnRates.key(c)]) {
                act { InsightHub.closeConnection?.invoke(c.id) }
                detail = null
            }
        }
    }
}

@Composable
private fun SummaryCard(s: ConnSnapshot, rates: Map<String, ConnRates.Rate>) {
    val cs = MaterialTheme.colorScheme
    Surface(shape = RoundedCornerShape(24.dp), color = cs.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Stat(s.active.size.toString(), stringResource(R.string.conn_active), cs.onSurface)
                Stat(s.vpnCount.toString(), stringResource(R.string.route_vpn), routeColor(RouteAction.PROXY))
                Stat(s.directCount.toString(), stringResource(R.string.route_direct), routeColor(RouteAction.DIRECT))
                Stat(s.blockedTotal.toString(), stringResource(R.string.route_blocked), routeColor(RouteAction.BLOCK))
            }
            HorizontalDivider()
            val up = rates.values.sumOf { it.up }
            val down = rates.values.sumOf { it.down }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.conn_speed_title), style = MaterialTheme.typography.labelLarge, color = cs.onSurfaceVariant)
                Text(
                    "↑ ${formatBytes(up)}/s    ↓ ${formatBytes(down)}/s",
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr), color = cs.onSurface
                )
            }
        }
    }
}

@Composable
private fun Stat(value: String, label: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = MaterialTheme.typography.headlineSmall, color = color)
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** The last hop a connection leaves through, in words: the exit profile for VPN traffic, "Direct" or "Blocked" otherwise. */
@Composable
private fun outboundLabel(route: RouteAction, config: EngineConfig): String = when (route) {
    RouteAction.BLOCK -> stringResource(R.string.route_blocked)
    RouteAction.DIRECT -> stringResource(R.string.route_direct)
    RouteAction.PROXY ->
        if (config.engineKind == EngineKind.FIREFOX) stringResource(R.string.path_firefox)
        else stringResource(
            when (config.privacyChain) {
                PrivacyChain.PSIPHON -> R.string.path_psiphon
                PrivacyChain.TOR -> R.string.path_tor
                PrivacyChain.SINGBOX -> R.string.path_singbox
                PrivacyChain.NONE -> R.string.path_warp
            }
        )
}

@Composable
private fun ProtoBadge(proto: ConnProto) {
    val cs = MaterialTheme.colorScheme
    val udp = proto == ConnProto.UDP
    Surface(shape = RoundedCornerShape(8.dp), color = if (udp) cs.tertiaryContainer else cs.secondaryContainer) {
        Text(
            stringResource(if (udp) R.string.conn_proto_udp else R.string.conn_proto_tcp),
            style = MaterialTheme.typography.labelSmall,
            color = if (udp) cs.onTertiaryContainer else cs.onSecondaryContainer,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun ConnRow(
    c: ConnView, config: EngineConfig, rate: ConnRates.Rate?, onOpen: () -> Unit, onClose: () -> Unit, modifier: Modifier = Modifier
) {
    val color = routeColor(c.route)
    val blocked = c.route == RouteAction.BLOCK
    val mono = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr)
    Surface(
        onClick = onOpen, shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh, modifier = modifier.fillMaxWidth()
    ) {
        Row(Modifier.padding(start = 14.dp, top = 10.dp, bottom = 10.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(color))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    c.name, style = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    maxLines = 1, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurface
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    ProtoBadge(c.proto)
                    Text(
                        ":${c.port}  ·  ${outboundLabel(c.route, config)}" +
                            (if (blocked) (if (c.repeat > 1) "  ·  × ${c.repeat}" else "") else "  ·  ${formatAge(c.ageMs)}"),
                        style = mono, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
                if (!blocked) {
                    // Speed now, then the total since the connection opened.
                    Text(
                        "↑ ${formatBytes(rate?.up ?: 0)}/s  ↓ ${formatBytes(rate?.down ?: 0)}/s  ·  Σ ↑ ${formatBytes(c.upBytes)}  ↓ ${formatBytes(c.downBytes)}",
                        style = mono, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (!blocked) {
                IconButton(onClick = onClose) {
                    Icon(Icons.Rounded.Close, contentDescription = stringResource(R.string.conn_close))
                }
            }
        }
    }
}

@Composable
private fun DetailSheet(c: ConnView, config: EngineConfig, rate: ConnRates.Rate?, onClose: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Column(Modifier.padding(horizontal = 20.dp).padding(bottom = 28.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            c.name, style = MaterialTheme.typography.titleLarge.copy(textDirection = TextDirection.Ltr), color = cs.onSurface
        )
        Text(
            stringResource(if (c.hasName) R.string.conn_kind_domain else R.string.conn_kind_ip) + "  ·  :${c.port}  ·  " +
                stringResource(if (c.proto == ConnProto.UDP) R.string.conn_proto_udp else R.string.conn_proto_tcp),
            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr),
            color = cs.onSurfaceVariant
        )
        HorizontalDivider(Modifier.padding(vertical = 4.dp))
        Text(stringResource(R.string.conn_path), style = MaterialTheme.typography.titleSmall, color = cs.primary)
        val hops = buildList {
            add(stringResource(R.string.path_app))
            add(stringResource(R.string.path_tun))
            when (c.route) {
                RouteAction.BLOCK -> add(stringResource(R.string.path_blocked))
                RouteAction.DIRECT -> add(stringResource(R.string.path_direct))
                RouteAction.PROXY -> {
                    if (config.engineKind == EngineKind.FIREFOX) {
                        // The Foxy engine is its own path: no WARP and no chain behind it.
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
            }
        }
        hops.forEachIndexed { i, h ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(8.dp).clip(CircleShape).background(if (i == hops.lastIndex) routeColor(c.route) else cs.outline))
                Spacer(Modifier.width(12.dp))
                Text(h, style = MaterialTheme.typography.bodyMedium, color = cs.onSurface)
            }
        }
        if (c.route != RouteAction.BLOCK) {
            HorizontalDivider(Modifier.padding(vertical = 4.dp))
            Text(
                stringResource(R.string.conn_outbound) + ": " + outboundLabel(c.route, config),
                style = MaterialTheme.typography.bodyMedium, color = cs.onSurface
            )
            Text(
                stringResource(R.string.conn_now) + "   ↑ ${formatBytes(rate?.up ?: 0)}/s    ↓ ${formatBytes(rate?.down ?: 0)}/s",
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr), color = cs.onSurfaceVariant
            )
            Text(
                stringResource(R.string.conn_total) + "   ↑ ${formatBytes(c.upBytes)}    ↓ ${formatBytes(c.downBytes)}    ${formatAge(c.ageMs)}",
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr), color = cs.onSurfaceVariant
            )
            Button(onClick = onClose, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.conn_close)) }
        } else if (c.repeat > 1) {
            Text("× ${c.repeat}", style = MaterialTheme.typography.bodyMedium, color = cs.onSurfaceVariant)
        }
    }
}
