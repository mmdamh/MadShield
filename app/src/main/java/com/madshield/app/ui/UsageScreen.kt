package com.madshield.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.DayUsage
import com.madshield.app.core.InsightHub
import com.madshield.app.core.RouteAction
import com.madshield.app.core.UsageFile
import com.madshield.app.core.UsageLedger
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate

/**
 * Daily data use. The page reads the small usage file once when it opens (after asking a running service to write
 * its latest numbers) and never polls. Only byte totals per day exist: no domains, no DNS, no per-app figures.
 * Every colour in a chart is also written as a word beside it.
 */
@Composable
fun UsageScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    var ledger by remember { mutableStateOf<UsageLedger?>(null) }
    var range by remember { mutableStateOf(7) }
    var confirmReset by remember { mutableStateOf(false) }
    var picked by remember { mutableStateOf<String?>(null) } // the day whose bar was tapped
    var reload by remember { mutableIntStateOf(0) }

    LaunchedEffect(reload) {
        ledger = withContext(Dispatchers.IO) {
            InsightHub.flushUsage?.invoke()
            UsageFile.read(ctx.filesDir)
        }
    }

    MadScreen(title = stringResource(R.string.usage_title), onBack = onBack) {
        val l = ledger
        if (l != null) {
            val today = LocalDate.now()
            val days = (range - 1 downTo 0).map { today.minusDays(it.toLong()).toString() }
            val data = days.map { l.get(it) }
            val t = l.get(today.toString())
            val c = Mad.colors
            val vpnColor = routeColor(RouteAction.PROXY)
            val directColor = routeColor(RouteAction.DIRECT)
            val blockColor = routeColor(RouteAction.BLOCK)

            MadGroup(header = stringResource(R.string.usage_today)) {
                MadPad {
                    Text(formatBytes(t.total), style = MaterialTheme.typography.headlineLarge.tabular(), color = c.ink)
                    Legends(Modifier.padding(top = 6.dp)) {
                        Legend(c.accent, "↓ " + formatBytes(t.down))
                        Legend(c.accent2, "↑ " + formatBytes(t.up))
                    }
                    SplitBar(t.wifi, t.mobile, c.accent, c.accent2, Modifier.padding(top = 14.dp))
                    Legends(Modifier.padding(top = 8.dp)) {
                        Legend(c.accent, stringResource(R.string.usage_wifi) + "  " + formatBytes(t.wifi))
                        Legend(c.accent2, stringResource(R.string.usage_mobile) + "  " + formatBytes(t.mobile))
                    }
                }
            }

            MadGroup(header = stringResource(R.string.usage_history)) {
                MadPad {
                    MadSegments(
                        options = listOf(MadSeg(7, stringResource(R.string.usage_7d)), MadSeg(30, stringResource(R.string.usage_30d))),
                        selected = range, label = stringResource(R.string.usage_history),
                        onSelect = { range = it; picked = null }
                    )
                    val sel = data.indexOfFirst { it.day == picked }.takeIf { it >= 0 }
                    BarChart(data, sel, vpnColor, directColor, c.line, Modifier.padding(top = 16.dp)) { i ->
                        picked = if (data[i].day == picked) null else data[i].day
                    }
                    Legends(Modifier.padding(top = 10.dp)) {
                        Legend(vpnColor, stringResource(R.string.route_vpn))
                        Legend(directColor, stringResource(R.string.route_direct))
                    }
                    val d = sel?.let { data[it] }
                    if (d == null) {
                        Text(
                            stringResource(R.string.usage_tap_hint),
                            style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub,
                            modifier = Modifier.padding(top = 10.dp)
                        )
                    } else {
                        Text(
                            d.day + "   " + formatBytes(d.total),
                            style = MaterialTheme.typography.titleMedium.tabular(), color = c.ink, modifier = Modifier.padding(top = 12.dp)
                        )
                        Legends(Modifier.padding(top = 6.dp)) {
                            Legend(c.accent, "↓ " + formatBytes(d.down))
                            Legend(c.accent2, "↑ " + formatBytes(d.up))
                        }
                        Legends(Modifier.padding(top = 4.dp)) {
                            Legend(c.accent, stringResource(R.string.usage_wifi) + "  " + formatBytes(d.wifi))
                            Legend(c.accent2, stringResource(R.string.usage_mobile) + "  " + formatBytes(d.mobile))
                        }
                        Legends(Modifier.padding(top = 4.dp)) {
                            Legend(vpnColor, stringResource(R.string.route_vpn) + "  " + formatBytes(d.vpn))
                            Legend(directColor, stringResource(R.string.route_direct) + "  " + formatBytes(d.direct))
                        }
                        Legends(Modifier.padding(top = 4.dp)) { Legend(blockColor, stringResource(R.string.usage_blocked_requests, d.blocked)) }
                    }
                    Text(
                        stringResource(R.string.usage_total_range, formatBytes(data.fold(0L) { a, x -> a + x.total })),
                        style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, modifier = Modifier.padding(top = 12.dp)
                    )
                    Text(
                        stringResource(R.string.usage_blocked_range, data.fold(0L) { a, x -> a + x.blocked }),
                        style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, modifier = Modifier.padding(top = 2.dp)
                    )
                }
            }

            MadGroup(header = stringResource(R.string.usage_routes)) {
                MadPad {
                    val vpn = t.vpn
                    val direct = t.direct
                    if (vpn + direct + t.blocked == 0L) {
                        Text(stringResource(R.string.usage_routes_none), style = MaterialTheme.typography.bodyMedium.followLayout(), color = c.inkSub)
                    } else {
                        SplitBar(vpn, direct, vpnColor, directColor)
                        Legends(Modifier.padding(top = 10.dp)) { Legend(vpnColor, stringResource(R.string.route_vpn) + "  " + formatBytes(vpn)) }
                        Legends(Modifier.padding(top = 4.dp)) { Legend(directColor, stringResource(R.string.route_direct) + "  " + formatBytes(direct)) }
                        Legends(Modifier.padding(top = 4.dp)) { Legend(blockColor, stringResource(R.string.usage_blocked_requests, t.blocked)) }
                    }
                    // The monthly figure: the last 30 days, whatever range the chart above shows.
                    val month = (29 downTo 0).fold(0L) { a, i -> a + l.get(today.minusDays(i.toLong()).toString()).blocked }
                    Legends(Modifier.padding(top = 10.dp)) { Legend(blockColor, stringResource(R.string.usage_blocked_month, month)) }
                }
            }

            MadGroup(footer = stringResource(R.string.usage_privacy)) {
                MadRow(stringResource(R.string.usage_reset), danger = true, chevron = false, onClick = { confirmReset = true })
            }
        }
    }

    if (confirmReset) {
        MadDialog(
            onDismiss = { confirmReset = false },
            title = stringResource(R.string.usage_reset),
            message = stringResource(R.string.usage_reset_body),
            confirmText = stringResource(R.string.usage_reset_do),
            destructive = true,
            dismissText = stringResource(R.string.action_cancel),
            onConfirm = {
                confirmReset = false
                UsageFile.delete(ctx.filesDir)
                ledger = UsageLedger()
            }
        )
    }
}

/** Legend entries side by side; they wrap onto the next line instead of squeezing when the text is large. */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun Legends(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    androidx.compose.foundation.layout.FlowRow(
        modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(20.dp), verticalArrangement = Arrangement.spacedBy(4.dp)
    ) { content() }
}

@Composable
private fun Legend(color: Color, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(10.dp).clip(CircleShape).background(color))
        Spacer(Modifier.width(8.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.ink)
    }
}

/** A single horizontal bar split in two parts (e.g. Wi-Fi / mobile). Empty when both are zero. */
@Composable
private fun SplitBar(a: Long, b: Long, ca: Color, cb: Color, modifier: Modifier = Modifier) {
    val track = Mad.colors.fill
    Canvas(modifier.fillMaxWidth().height(10.dp)) {
        val r = CornerRadius(size.height / 2)
        drawRoundRect(track, size = size, cornerRadius = r)
        val total = (a + b).toFloat()
        if (total > 0f) {
            val wa = size.width * (a / total)
            if (a > 0) drawRoundRect(ca, size = Size(wa.coerceAtLeast(size.height), size.height), cornerRadius = r)
            if (b > 0) {
                val wb = (size.width - wa).coerceAtLeast(size.height)
                drawRoundRect(cb, topLeft = Offset(size.width - wb, 0f), size = Size(wb, size.height), cornerRadius = r)
            }
        }
    }
}

/**
 * Per-day stacked bars: what went through the VPN below, what went direct on top, and (only when the day has more
 * traffic than the routing front counted, e.g. an older day) the remainder in a neutral colour. A tap on a bar (or
 * the space above it) selects that day.
 */
@Composable
private fun BarChart(days: List<DayUsage>, selected: Int?, vpn: Color, direct: Color, rest: Color, modifier: Modifier = Modifier, onTap: (Int) -> Unit) {
    val max = (days.maxOfOrNull { maxOf(it.total, it.vpn + it.direct) } ?: 0L).coerceAtLeast(1L).toFloat()
    val baseline = Mad.colors.line
    val n = days.size
    val tap by rememberUpdatedState(onTap) // the gesture block below is not restarted, so it must not keep an old lambda
    Canvas(
        modifier.fillMaxWidth().height(120.dp).pointerInput(n) {
            detectTapGestures { pos ->
                if (n > 0) tap((pos.x / size.width * n).toInt().coerceIn(0, n - 1))
            }
        }
    ) {
        val gap = if (n > 14) 2.dp.toPx() else 6.dp.toPx()
        val w = (size.width - gap * (n - 1)) / n
        drawLine(baseline, Offset(0f, size.height), Offset(size.width, size.height), strokeWidth = 1.dp.toPx())
        days.forEachIndexed { i, d ->
            val x = i * (w + gap)
            val dim = if (selected == null || selected == i) 1f else 0.35f
            val hv = size.height * (d.vpn / max)
            val hd = size.height * (d.direct / max)
            val hr = size.height * (maxOf(d.total - d.vpn - d.direct, 0L) / max)
            var y = size.height
            if (hv > 0f) { y -= hv; drawRect(vpn.copy(alpha = dim), Offset(x, y), Size(w, hv)) }
            if (hd > 0f) { y -= hd; drawRect(direct.copy(alpha = dim), Offset(x, y), Size(w, hd)) }
            if (hr > 0f) { y -= hr; drawRect(rest.copy(alpha = dim), Offset(x, y), Size(w, hr)) }
            // A day with no data still gets a thin tick, so it can be tapped and read as "0".
            if (hv <= 0f && hd <= 0f && hr <= 0f) drawRect(baseline, Offset(x, size.height - 2.dp.toPx()), Size(w, 2.dp.toPx()))
        }
    }
}
