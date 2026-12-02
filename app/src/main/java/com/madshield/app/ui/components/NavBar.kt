package com.madshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Route
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.TabBarStyle
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.launch

enum class Tab(val icon: ImageVector, val labelRes: Int) {
    Home(Icons.Rounded.Home, R.string.nav_home),
    Routing(Icons.Rounded.Route, R.string.nav_routing),
    Dns(Icons.Rounded.Dns, R.string.nav_dns),
    Settings(Icons.Rounded.GridView, R.string.nav_settings),
}

/**
 * The tab bar. ONE selection capsule moves between the tabs, and it stretches on the way: the edge that leads the
 * move runs on a stiff spring and the trailing edge follows on a soft one, so it extends and then settles, like a drop
 * of liquid moving along the bar. It can also be dragged. Floating (a rounded capsule above the content) or docked
 * (a bar on the bottom edge) is the person's choice; labels can be hidden, and then each tab keeps its name as its
 * accessibility description. The selection is only drawn while it moves or is pressed; at rest nothing runs.
 */
@Composable
fun MadTabBar(current: Tab, onSelect: (Tab) -> Unit, style: TabBarStyle, showLabels: Boolean) {
    val c = Mad.colors
    val m = Mad.metrics
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val tick = rememberTick()
    val n = Tab.entries.size
    val idx = current.ordinal
    val lead = remember { Animatable(idx.toFloat()) }
    val trail = remember { Animatable(idx + 1f) }
    LaunchedEffect(idx) {
        val forward = idx + 1f > trail.value
        launch { lead.animateTo(idx.toFloat(), spring(0.8f, if (forward) 240f else 640f)) }
        launch { trail.animateTo(idx + 1f, spring(0.8f, if (forward) 640f else 240f)) }
    }
    val floating = style == TabBarStyle.FLOATING
    val barHeight = if (showLabels) 64.dp else 54.dp
    val shape = m.shape(34.dp)
    val currentIdx by rememberUpdatedState(idx)

    val frame = if (floating) {
        Modifier.fillMaxWidth().navigationBarsPadding().padding(start = 16.dp, end = 16.dp, bottom = 10.dp)
    } else {
        Modifier.fillMaxWidth()
    }
    Box(frame, contentAlignment = Alignment.BottomCenter) {
        val surface = if (floating) Modifier.widthIn(max = 440.dp).fillMaxWidth().glass(shape)
        else Modifier.fillMaxWidth().background(c.glass)
        Column(surface) {
            if (!floating) Box(Modifier.fillMaxWidth().height(0.75.dp).background(c.line))
            Box(if (floating) Modifier else Modifier.navigationBarsPadding()) {
                BoxWithConstraints(
                    Modifier.fillMaxWidth().height(barHeight).padding(5.dp)
                        .pointerInput(n, rtl) {
                            detectHorizontalDragGestures { change, _ ->
                                val raw = (change.position.x / (size.width / n)).toInt().coerceIn(0, n - 1)
                                val hit = if (rtl) n - 1 - raw else raw
                                if (hit != currentIdx) { tick(); onSelect(Tab.entries[hit]) }
                            }
                        }
                ) {
                    val soft = c.accentSoft
                    Box(
                        Modifier.matchParentSize().drawBehind {
                            val w = size.width / n
                            val a = lead.value * w
                            val b = trail.value * w
                            val left = if (rtl) size.width - b else a
                            val right = if (rtl) size.width - a else b
                            val radius = m.r(28.dp).toPx().coerceAtMost(size.height / 2f)
                            drawRoundRect(soft, Offset(left, 0f), Size(right - left, size.height), CornerRadius(radius))
                        }
                    )
                    Row(Modifier.matchParentSize().selectableGroup()) {
                        Tab.entries.forEach { tab ->
                            val on = tab == current
                            val label = stringResource(tab.labelRes)
                            val tint by animateColorAsState(if (on) c.accent else c.inkSub, label = "tab-tint")
                            Column(
                                Modifier.weight(1f).fillMaxHeight()
                                    .selectable(
                                        selected = on, role = Role.Tab,
                                        interactionSource = remember { MutableInteractionSource() }, indication = null,
                                        onClick = { if (!on) { tick(); onSelect(tab) } }
                                    )
                                    .semantics { contentDescription = label },
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Center
                            ) {
                                Icon(tab.icon, null, tint = tint, modifier = Modifier.size(24.dp))
                                if (showLabels) {
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        label, style = MaterialTheme.typography.labelSmall, color = tint, maxLines = 1,
                                        overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
