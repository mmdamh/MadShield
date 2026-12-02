package com.madshield.app.ui

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.ExitCheck
import com.madshield.app.core.ExitIpHub
import com.madshield.app.core.SleepTimer
import com.madshield.app.core.SleepTimerPlan
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

/*
 * The two additions on Home. (1) The exit address under the connect control: the IP the world sees through the tunnel
 * and its country; a tap opens the details (IPv4, IPv6, country, data center) with "check again". (2) The sleep
 * timer: a button in the header that opens a sheet; while a timer runs it shows the time left. Neither starts
 * anything by itself beyond ONE short request per connection and ONE alarm.
 */

// ------------------------------------------------------------------------------------------------------- exit IP

/** The line under the status: flag, address, country. Tapping it opens [ExitIpSheet]. */
@Composable
internal fun ExitIpChip(onClick: () -> Unit) {
    val c = Mad.colors
    val v4 by ExitIpHub.v4.collectAsState()
    Row(
        Modifier.widthIn(max = 340.dp).heightIn(min = 44.dp)
            .clip(CircleShape).background(c.card).border(0.75.dp, c.line, CircleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(start = 16.dp, end = 10.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        when (val r = v4) {
            is ExitCheck.Ok -> {
                val code = r.info.country
                if (code != null) {
                    Text(flagOf(code), style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    ltr(r.info.ip), style = MaterialTheme.typography.labelLarge.tabular(), color = c.ink,
                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false)
                )
                if (code != null) {
                    Spacer(Modifier.width(8.dp))
                    Text(
                        countryName(code), style = MaterialTheme.typography.bodySmall, color = c.inkSub,
                        maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
            }
            is ExitCheck.Unreachable -> Text(stringResource(R.string.exit_chip_unreachable), style = MaterialTheme.typography.labelLarge, color = c.ink)
            else -> {
                CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = c.accent)
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.exit_chip_checking), style = MaterialTheme.typography.labelLarge, color = c.inkSub)
            }
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = c.inkFaint, modifier = Modifier.size(18.dp))
    }
}

/** The details: address, IPv6 through the tunnel, country, data center. IPv6 is asked when the sheet opens. */
@Composable
internal fun ExitIpSheet(socksPort: Int, vpnMode: Boolean, onDismiss: () -> Unit) {
    val c = Mad.colors
    val v4 by ExitIpHub.v4.collectAsState()
    val v6 by ExitIpHub.v6.collectAsState()
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current
    val copied = stringResource(R.string.copied)

    LaunchedEffect(Unit) { if (ExitIpHub.v6.value is ExitCheck.Idle) ExitIpHub.check(socksPort, ipv6 = true) }

    val info = (v4 as? ExitCheck.Ok)?.info
    val code = info?.country
    MadSheet(onDismiss, title = stringResource(R.string.exit_sheet_title), fullHeight = true) {
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(Mad.metrics.gap)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 4.dp)) {
                Box(
                    Modifier.size(60.dp).clip(Mad.metrics.shape(20.dp)).background(c.accentSoft),
                    contentAlignment = Alignment.Center
                ) {
                    if (code != null) Text(flagOf(code), style = MaterialTheme.typography.headlineSmall)
                    else Icon(Icons.Rounded.Public, null, tint = c.accent, modifier = Modifier.size(28.dp))
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    SelectionContainer {
                        Text(
                            ltr(info?.ip ?: "—"), style = MaterialTheme.typography.titleLarge.tabular(), color = c.ink,
                            maxLines = 1, overflow = TextOverflow.Ellipsis
                        )
                    }
                    Text(
                        code?.let { countryName(it) } ?: stringResource(R.string.exit_unknown),
                        style = MaterialTheme.typography.bodyMedium.followLayout(), color = c.inkSub
                    )
                }
            }

            MadGroup(footer = stringResource(R.string.exit_foot)) {
                MadRow(stringResource(R.string.exit_row_address), value = when (val r = v4) {
                    is ExitCheck.Ok -> ltr(r.info.ip)
                    is ExitCheck.Unreachable -> stringResource(R.string.exit_unreachable)
                    else -> stringResource(R.string.exit_checking)
                })
                MadDivider()
                MadRow(stringResource(R.string.exit_row_ipv6), value = when (val r = v6) {
                    is ExitCheck.Ok -> ltr(r.info.ip)
                    is ExitCheck.Unreachable -> stringResource(R.string.exit_v6_none)
                    else -> stringResource(R.string.exit_checking)
                })
                MadDivider()
                MadRow(stringResource(R.string.exit_row_country), value = code?.let { "${flagOf(it)}  ${countryName(it)}" } ?: stringResource(R.string.exit_unknown))
                info?.colo?.let { colo ->
                    MadDivider()
                    MadRow(stringResource(R.string.exit_row_dc), value = ltr(colo))
                }
            }

            if (v6 is ExitCheck.Unreachable) {
                MadNotice(stringResource(if (vpnMode) R.string.exit_v6_none_note_vpn else R.string.exit_v6_none_note))
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                MadButton(
                    stringResource(R.string.exit_copy_ip),
                    onClick = {
                        info?.let {
                            clipboard.setText(AnnotatedString(it.ip))
                            Toast.makeText(ctx, copied, Toast.LENGTH_SHORT).show()
                        }
                    },
                    modifier = Modifier.weight(1f), kind = MadButtonKind.Tinted, enabled = info != null
                )
                MadButton(
                    stringResource(R.string.exit_recheck),
                    onClick = {
                        scope.launch { ExitIpHub.check(socksPort, ipv6 = false) }
                        scope.launch { ExitIpHub.check(socksPort, ipv6 = true) }
                    },
                    modifier = Modifier.weight(1f),
                    enabled = v4 !is ExitCheck.Loading && v6 !is ExitCheck.Loading
                )
            }
        }
    }
}

// ----------------------------------------------------------------------------------------------------- sleep timer

/** The current time, refreshed about every 20 s while the screen is visible and [active]; no timer runs otherwise. */
@Composable
internal fun rememberMinuteNow(active: Boolean): State<Long> {
    val now = remember { mutableStateOf(System.currentTimeMillis()) }
    val foreground by rememberIsForeground()
    LaunchedEffect(active, foreground) {
        now.value = System.currentTimeMillis()
        if (!active || !foreground) return@LaunchedEffect
        while (true) {
            delay(20_000)
            now.value = System.currentTimeMillis()
        }
    }
    return now
}

/** Header button: a moon, or the moon with the time left (h:mm) while a timer runs. */
@Composable
internal fun SleepButton(onClick: () -> Unit) {
    val c = Mad.colors
    val end by SleepTimer.endAt.collectAsState()
    val now by rememberMinuteNow(end != null)
    val e = end
    if (e == null) {
        MadIconButton(Icons.Rounded.Bedtime, stringResource(R.string.sleep_title), onClick)
    } else {
        val left = ltr(SleepTimerPlan.format(SleepTimerPlan.remainingMs(e, now)))
        Box(Modifier.heightIn(min = 48.dp).clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
            Row(
                Modifier.clip(CircleShape).background(c.accentSoft).padding(horizontal = 14.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Rounded.Bedtime, null, tint = c.accent, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(left, style = MaterialTheme.typography.labelLarge.tabular(), color = c.accent)
            }
        }
    }
}

/** Choose the time and start; or, while it runs, see the time left, add 15 minutes or cancel. */
@Composable
internal fun SleepTimerSheet(proxyOnly: Boolean, onDismiss: () -> Unit) {
    val c = Mad.colors
    val ctx = LocalContext.current
    val end by SleepTimer.endAt.collectAsState()
    val now by rememberMinuteNow(true)
    var minutes by remember { mutableIntStateOf(SleepTimerPlan.DEFAULT_MINUTES) }
    val timeFormat = remember { DateFormat.getTimeInstance(DateFormat.SHORT) }

    val e = end
    val big = if (e != null) SleepTimerPlan.format(SleepTimerPlan.remainingMs(e, now)) else SleepTimerPlan.format(minutes * 60_000L)
    val stopsAt = timeFormat.format(Date(e ?: SleepTimerPlan.endAt(now, minutes)))

    MadSheet(onDismiss, title = stringResource(R.string.sleep_title)) {
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(stringResource(R.string.sleep_sub), style = MaterialTheme.typography.bodyMedium.followLayout(), color = c.inkSub, modifier = Modifier.padding(horizontal = 4.dp))

            Column(
                Modifier.fillMaxWidth().clip(Mad.metrics.shape(24.dp)).background(c.accentSoft).padding(vertical = 22.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(ltr(big), style = MaterialTheme.typography.displayMedium.tabular(), color = c.ink)
                Text(stringResource(R.string.sleep_stops_at, ltr(stopsAt)), style = MaterialTheme.typography.bodyMedium, color = c.inkSub)
            }

            if (e == null) {
                MadChips(
                    options = SleepTimerPlan.PRESET_MINUTES.map { m ->
                        MadSeg(m, if (m < 60) stringResource(R.string.sleep_min, m) else stringResource(R.string.sleep_hour, m / 60))
                    },
                    selected = minutes,
                    onSelect = { minutes = it }
                )
                MadButton(stringResource(R.string.sleep_start), { SleepTimer.start(ctx, minutes, proxyOnly); onDismiss() }, Modifier.fillMaxWidth())
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    MadButton(stringResource(R.string.sleep_extend), { SleepTimer.extend(ctx, proxyOnly) }, Modifier.weight(1f), kind = MadButtonKind.Tinted)
                    MadButton(stringResource(R.string.sleep_cancel), { SleepTimer.cancel(ctx); onDismiss() }, Modifier.weight(1f), kind = MadButtonKind.Danger)
                }
            }
            Text(stringResource(R.string.sleep_note), style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, modifier = Modifier.padding(horizontal = 4.dp))
        }
    }
}
