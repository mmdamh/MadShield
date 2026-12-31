package com.madshield.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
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
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadCard
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadLazyScreen
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadSearchField
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MonoFamily
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Route colours: VPN follows the theme's accent; direct and blocked keep one fixed meaning in every theme. */
@Composable
internal fun routeColor(route: RouteAction): Color = when (route) {
    RouteAction.PROXY -> Mad.colors.accent
    RouteAction.DIRECT -> Mad.colors.warn
    RouteAction.BLOCK -> Mad.colors.danger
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
 * The open connections. Nothing runs while the page is closed: it asks the service for a snapshot every two seconds,
 * and only while it is composed AND the app is in the foreground. Names exist only in memory (see ConnTracker);
 * nothing here is written anywhere. Each connection is one card; the route is written in words as well as shown
 * by the colour of the dot.
 */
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
    // Which app each row belongs to (row key -> app). Asked of Android only for rows not known yet, only while the page
    // is open, and kept nowhere else.
    val pm = LocalContext.current.packageManager
    val apps = remember { mutableStateMapOf<String, AppFace>() }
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
            if (now != null) {
                val rowsNow = now.active + now.blocked
                val unknown = rowsNow.filter { (it.uid >= 0 || it.tag != null) && rowKey(it) !in apps }
                if (unknown.isNotEmpty()) {
                    val found = withContext(Dispatchers.IO) {
                        unknown.mapNotNull { c ->
                            val uid = if (c.uid >= 0) c.uid else c.tag?.let { InsightHub.ownerOf?.invoke(it) } ?: -1
                            AppFaces.ofUid(pm, uid)?.let { rowKey(c) to it }
                        }
                    }
                    apps.putAll(found.toMap())
                }
                apps.keys.retainAll(rowsNow.mapTo(HashSet()) { rowKey(it) })
            }
            snap = now
            rateMap = if (now != null) rates.update(now.active, System.nanoTime() / 1_000_000L) else emptyMap<String, ConnRates.Rate>().also { rates.reset() }
            delay(2000)
        }
    }

    val s = snap
    val q = query.trim()
    val rows = if (s == null) emptyList() else when (filter) {
        ConnFilter.ALL -> s.active + s.blocked
        ConnFilter.VPN -> s.active.filter { it.route == RouteAction.PROXY }
        ConnFilter.DIRECT -> s.active.filter { it.route == RouteAction.DIRECT }
        ConnFilter.BLOCKED -> s.blocked
    }.filter {
        protoFilter == ProtoFilter.ANY || (protoFilter == ProtoFilter.UDP) == (it.proto == ConnProto.UDP)
    }.filter {
        q.isEmpty() || it.name.contains(q, ignoreCase = true) || it.port.toString() == q ||
            apps[rowKey(it)]?.label?.contains(q, ignoreCase = true) == true
    }
    // Icons only when the tunnel says which app a socket is (hev engine, Android 10+); otherwise rows look as before.
    val withIcons = s != null && (s.active.any { it.tag != null } || s.blocked.any { it.uid >= 0 })

    MadLazyScreen(
        title = stringResource(R.string.conn_title),
        onBack = onBack,
        itemSpacing = 8.dp,
        actions = {
            MadButton(
                stringResource(R.string.conn_close_all), onClick = { act { InsightHub.closeAllConnections?.invoke() } },
                kind = MadButtonKind.Plain, compact = true, enabled = s != null && s.active.isNotEmpty()
            )
        },
        header = {
            if (!running || s == null) {
                MadGroup {
                    MadPad {
                        Text(
                            stringResource(if (running) R.string.conn_loading else R.string.conn_empty_title),
                            style = MaterialTheme.typography.titleMedium.followLayout(), color = Mad.colors.ink
                        )
                        if (!running) {
                            Text(
                                stringResource(R.string.conn_empty_body),
                                style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub,
                                modifier = Modifier.padding(top = 6.dp)
                            )
                        }
                    }
                }
            } else {
                Column(Modifier.padding(bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Summary(s, rateMap)
                    MadSegments(
                        options = listOf(
                            MadSeg(ProtoFilter.ANY, stringResource(R.string.conn_filter_all)),
                            MadSeg(ProtoFilter.TCP, stringResource(R.string.conn_proto_tcp)),
                            MadSeg(ProtoFilter.UDP, stringResource(R.string.conn_proto_udp))
                        ),
                        selected = protoFilter, onSelect = { protoFilter = it }, label = stringResource(R.string.conn_title)
                    )
                    MadChips(
                        options = ConnFilter.entries.map { f ->
                            MadSeg(
                                f, when (f) {
                                    ConnFilter.ALL -> stringResource(R.string.conn_filter_all)
                                    ConnFilter.VPN -> stringResource(R.string.route_vpn)
                                    ConnFilter.DIRECT -> stringResource(R.string.route_direct)
                                    ConnFilter.BLOCKED -> stringResource(R.string.route_blocked)
                                }
                            )
                        },
                        selected = filter, onSelect = { filter = it }
                    )
                    MadSearchField(query, { query = it }, stringResource(R.string.conn_search))
                    if (rows.isEmpty()) {
                        Text(
                            stringResource(R.string.conn_none),
                            style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub,
                            modifier = Modifier.padding(horizontal = 4.dp)
                        )
                    }
                }
            }
        }
    ) {
        items(
            rows,
            key = { rowKey(it) },
            contentType = { "connection" }
        ) { c ->
            // animateItem: rows that open, close or change filter slide into place instead of jumping.
            ConnRow(
                c, config, rateMap[ConnRates.key(c)], apps[rowKey(c)], withIcons, onOpen = { detail = c },
                onClose = { act { InsightHub.closeConnection?.invoke(c.id) } },
                modifier = Modifier.animateItem()
            )
        }
    }

    detail?.let { c ->
        MadSheet(onDismiss = { detail = null }) {
            DetailSheet(c, config, rateMap[ConnRates.key(c)], apps[rowKey(c)]) {
                act { InsightHub.closeConnection?.invoke(c.id) }
                detail = null
            }
        }
    }
}

/** One row's identity on this page: a refused request and an open connection can share a number. */
private fun rowKey(c: ConnView): String = (if (c.route == RouteAction.BLOCK) "b" else "a") + ConnRates.key(c)

@Composable
private fun Summary(s: ConnSnapshot, rates: Map<String, ConnRates.Rate>) {
    val up = rates.values.sumOf { it.up }
    val down = rates.values.sumOf { it.down }
    MadGroup {
        MadPad {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Stat(s.active.size.toString(), stringResource(R.string.conn_active), Mad.colors.ink)
                Stat(s.vpnCount.toString(), stringResource(R.string.route_vpn), routeColor(RouteAction.PROXY))
                Stat(s.directCount.toString(), stringResource(R.string.route_direct), routeColor(RouteAction.DIRECT))
                Stat(s.blockedTotal.toString(), stringResource(R.string.route_blocked), routeColor(RouteAction.BLOCK))
            }
        }
        MadDivider()
        MadPad(vertical = 12.dp) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.conn_speed_title), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub)
                Text(
                    "↑ ${formatBytes(up)}/s    ↓ ${formatBytes(down)}/s",
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr), color = Mad.colors.ink
                )
            }
        }
    }
}

@Composable
private fun Stat(value: String, label: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = MaterialTheme.typography.headlineSmall.tabular(), color = color)
        Text(label, style = MaterialTheme.typography.labelMedium, color = Mad.colors.inkSub)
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
private fun ConnRow(
    c: ConnView, config: EngineConfig, rate: ConnRates.Rate?, app: AppFace?, withIcons: Boolean,
    onOpen: () -> Unit, onClose: () -> Unit, modifier: Modifier = Modifier
) {
    val blocked = c.route == RouteAction.BLOCK
    val mono = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr)
    MadCard(modifier) {
        Row(
            Modifier.fillMaxWidth().madClick(onOpen).padding(start = 16.dp, top = 10.dp, bottom = 10.dp, end = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (withIcons) {
                // the app's icon, with the route colour as a small dot on its corner
                Box {
                    AppIcon(app)
                    Box(
                        Modifier.align(Alignment.BottomEnd).size(12.dp).clip(CircleShape)
                            .background(Mad.colors.card).padding(2.dp).clip(CircleShape).background(routeColor(c.route))
                    )
                }
            } else {
                Box(Modifier.size(10.dp).clip(CircleShape).background(routeColor(c.route)))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    c.name, style = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    maxLines = 1, overflow = TextOverflow.Ellipsis, color = Mad.colors.ink
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    MadTag(stringResource(if (c.proto == ConnProto.UDP) R.string.conn_proto_udp else R.string.conn_proto_tcp))
                    Text(
                        (app?.let { "${it.label}  ·  " } ?: "") + ":${c.port}  ·  ${outboundLabel(c.route, config)}" +
                            (if (blocked) (if (c.repeat > 1) "  ·  × ${c.repeat}" else "") else "  ·  ${formatAge(c.ageMs)}"),
                        style = mono, color = Mad.colors.inkSub, maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
                if (!blocked) {
                    // Speed now, then the total since the connection opened.
                    Text(
                        "↑ ${formatBytes(rate?.up ?: 0)}/s  ↓ ${formatBytes(rate?.down ?: 0)}/s  ·  Σ ↑ ${formatBytes(c.upBytes)}  ↓ ${formatBytes(c.downBytes)}",
                        style = mono, color = Mad.colors.inkSub, maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (!blocked) {
                MadIconButton(Icons.Rounded.Close, stringResource(R.string.conn_close), onClose)
            }
        }
    }
}

@Composable
private fun DetailSheet(c: ConnView, config: EngineConfig, rate: ConnRates.Rate?, app: AppFace?, onClose: () -> Unit) {
    val mono = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr)
    MadPad(vertical = 4.dp) {
        Text(c.name, style = MaterialTheme.typography.titleLarge.copy(textDirection = TextDirection.Ltr), color = Mad.colors.ink)
        Text(
            stringResource(if (c.hasName) R.string.conn_kind_domain else R.string.conn_kind_ip) + "  ·  :${c.port}  ·  " +
                stringResource(if (c.proto == ConnProto.UDP) R.string.conn_proto_udp else R.string.conn_proto_tcp),
            style = mono, color = Mad.colors.inkSub, modifier = Modifier.padding(top = 4.dp)
        )
        if (app != null) {
            Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                AppIcon(app, 40.dp)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(app.label, style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink)
                    Text(app.packageName, style = mono, color = Mad.colors.inkSub)
                }
            }
        }
    }
    MadGroup(header = stringResource(R.string.conn_path), modifier = Modifier.padding(top = 12.dp)) {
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
        MadPad {
            hops.forEachIndexed { i, h ->
                Row(Modifier.padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(CircleShape).background(if (i == hops.lastIndex) routeColor(c.route) else Mad.colors.inkFaint))
                    Spacer(Modifier.width(12.dp))
                    Text(h, style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.ink)
                }
            }
        }
    }
    if (c.route != RouteAction.BLOCK) {
        MadPad(vertical = 8.dp) {
            Text(
                stringResource(R.string.conn_outbound) + ": " + outboundLabel(c.route, config),
                style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.ink
            )
            Text(
                stringResource(R.string.conn_now) + "   ↑ ${formatBytes(rate?.up ?: 0)}/s    ↓ ${formatBytes(rate?.down ?: 0)}/s",
                style = mono, color = Mad.colors.inkSub, modifier = Modifier.padding(top = 6.dp)
            )
            Text(
                stringResource(R.string.conn_total) + "   ↑ ${formatBytes(c.upBytes)}    ↓ ${formatBytes(c.downBytes)}    ${formatAge(c.ageMs)}",
                style = mono, color = Mad.colors.inkSub, modifier = Modifier.padding(top = 4.dp)
            )
            MadButton(
                stringResource(R.string.conn_close), onClick = onClose, kind = MadButtonKind.Danger,
                modifier = Modifier.fillMaxWidth().padding(top = 14.dp)
            )
        }
    } else if (c.repeat > 1) {
        MadPad { Text("× ${c.repeat}", style = MaterialTheme.typography.bodyMedium, color = Mad.colors.inkSub) }
    }
}
