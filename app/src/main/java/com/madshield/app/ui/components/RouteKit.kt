package com.madshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

/**
 * The Route tab's own small kit. One calm structure repeated everywhere: a quiet label above a hairline-bordered card;
 * inside it either a selector (one moving highlight, one accent colour) or a list of rows. Selection is drawn by ONE
 * object that moves (spring); its position is read only while drawing, so moving it does not recompose the list (the
 * colours of the two options that change are still animated in composition, which is short and bounded).
 *
 * Every option is at least 48 dp tall, grows with the system font size instead of cutting its label, exposes
 * "selected" and its role to TalkBack, and sits in a selectable group. Paragraph direction follows the layout
 * (see [followLayout]), and the highlights mirror in a right-to-left layout.
 *
 * A selector reports every tap, also on the option that is already chosen: the Route tab shows the *effective* value
 * (for example Direct while Smart is chosen even though Tor is stored), and tapping it must still be able to set it.
 */
object RouteTokens {
    val CardRadius = 24.dp
    val InnerRadius = 16.dp
    val Row = 52.dp
    const val HairlineAlpha = 0.5f
    /** Left/right inset of everything written inside a card (row icon, radio, note text, mode line). */
    val Inset = 18.dp
}

/**
 * Paragraph direction follows the layout, not the first strong letter: a Persian sentence that begins with "QUIC" or
 * a Latin protocol name must not flip to left-to-right and jump to the other side.
 */
@Composable
fun TextStyle.followLayout(): TextStyle =
    copy(textDirection = if (LocalLayoutDirection.current == LayoutDirection.Rtl) TextDirection.Rtl else TextDirection.Ltr)

/** A small label above a card. The label is a heading for screen readers. */
@Composable
fun RouteSection(title: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxWidth()) {
        Text(
            title,
            style = MaterialTheme.typography.labelLarge.followLayout(),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 6.dp, bottom = 8.dp).semantics { heading() }
        )
        content()
    }
}

/** The one container of the tab: soft surface and a hairline border. Parts inside animate their own size. */
@Composable
fun RouteCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val cs = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(RouteTokens.CardRadius),
        color = cs.surfaceContainer,
        border = BorderStroke(1.dp, cs.outlineVariant.copy(alpha = RouteTokens.HairlineAlpha)),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(content = content)
    }
}

/** A hairline between the parts of a card. [inset] lines it up with the text of a row that has a leading icon. */
@Composable
fun RouteDivider(inset: Boolean = false) {
    HorizontalDivider(
        // row inset + icon (40) + gap (14)
        modifier = Modifier.padding(start = if (inset) RouteTokens.Inset + 54.dp else 0.dp),
        thickness = 1.dp,
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = RouteTokens.HairlineAlpha)
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Connection mode: a slim two-way switch. The thumb slides; the icon and label of the chosen side take the thumb's colour.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Two (or three) sides, one thumb. With [enabled] false (a connection exists) it is dimmed and ignores taps; the caller
 * says why next to it. The thumb is drawn behind the row, so sliding it does not recompose anything. The track is at
 * least 52 dp tall and grows when a label wraps at a large font size.
 */
@Composable
fun <T> ModeSwitch(
    options: List<SegmentOption<T>>,
    selected: T,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onSelect: (T) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val tick = rememberTick()
    val index = animateFloatAsState(
        options.indexOfFirst { it.value == selected }.coerceAtLeast(0).toFloat(),
        spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMedium), label = "mode-thumb"
    )
    val track = cs.surfaceContainerHigh
    val thumb = cs.primaryContainer
    val inset = 4.dp
    Row(
        modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .graphicsLayer { alpha = if (enabled) 1f else 0.55f }
            .clip(RoundedCornerShape(14.dp))
            .background(track)
            .drawBehind {
                val insetPx = inset.toPx()
                val w = (size.width - insetPx * 2) / options.size
                var x = insetPx + index.value * w
                if (layoutDirection == LayoutDirection.Rtl) x = size.width - w - x
                drawRoundRect(
                    thumb, topLeft = Offset(x, insetPx), size = Size(w, size.height - insetPx * 2),
                    cornerRadius = CornerRadius(10.dp.toPx())
                )
            }
            .selectableGroup()
    ) {
        options.forEach { opt ->
            val on = opt.value == selected
            val fg by animateColorAsState(if (on) cs.onPrimaryContainer else cs.onSurfaceVariant, label = "mode-fg")
            Row(
                Modifier
                    .weight(1f)
                    .heightIn(min = RouteTokens.Row)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(14.dp))
                    .selectable(
                        selected = on, enabled = enabled, role = Role.RadioButton,
                        onClick = { if (!on) tick(); onSelect(opt.value) }
                    )
                    .padding(horizontal = 8.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (opt.icon != null) {
                    Icon(opt.icon, null, tint = fg, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    opt.label, style = MaterialTheme.typography.labelLarge.followLayout(), color = fg,
                    maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Protocol: one list, one highlight that glides to the chosen row, a radio mark that fills with a small spring.
// ---------------------------------------------------------------------------------------------------------------

/** One protocol: its name and a short transport tag ("QUIC · UDP", "TCP"). */
class ProtocolOption<T>(val value: T, val name: String, val tag: String)

/**
 * Rows are at least 52 dp and grow (a long name wraps onto a second line at a large font size). The highlight follows
 * the measured top and height of the chosen row; the first time it is placed it snaps, afterwards it glides.
 */
@Composable
fun <T> ProtocolList(
    options: List<ProtocolOption<T>>,
    selected: T,
    modifier: Modifier = Modifier,
    onSelect: (T) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val tick = rememberTick()
    val tops = remember { mutableStateMapOf<Int, Float>() }
    val heights = remember { mutableStateMapOf<Int, Float>() }
    val sel = options.indexOfFirst { it.value == selected }.coerceAtLeast(0)
    val measured = tops.containsKey(sel) && heights.containsKey(sel)
    var settled by remember { mutableStateOf(false) }
    LaunchedEffect(measured) { if (measured) settled = true }
    val glide: FiniteAnimationSpec<Float> =
        if (settled) spring(dampingRatio = 0.85f, stiffness = Spring.StiffnessMediumLow) else snap()
    val top = animateFloatAsState(tops[sel] ?: 0f, glide, label = "protocol-top")
    val span = animateFloatAsState(heights[sel] ?: 0f, glide, label = "protocol-span")
    val highlight = cs.primary.copy(alpha = 0.10f)
    Column(
        modifier
            .fillMaxWidth()
            .drawBehind {
                if (span.value > 0f) {
                    drawRoundRect(
                        highlight, topLeft = Offset(0f, top.value), size = Size(size.width, span.value),
                        cornerRadius = CornerRadius(RouteTokens.InnerRadius.toPx())
                    )
                }
            }
            .selectableGroup()
    ) {
        options.forEachIndexed { i, opt ->
            val on = opt.value == selected
            val nameColor by animateColorAsState(if (on) cs.onSurface else cs.onSurfaceVariant, label = "protocol-name")
            Row(
                Modifier
                    .fillMaxWidth()
                    .heightIn(min = RouteTokens.Row)
                    .onGloballyPositioned { c ->
                        tops[i] = c.positionInParent().y
                        heights[i] = c.size.height.toFloat()
                    }
                    .clip(RoundedCornerShape(RouteTokens.InnerRadius))
                    .selectable(selected = on, role = Role.RadioButton, onClick = { if (!on) tick(); onSelect(opt.value) })
                    .padding(horizontal = RouteTokens.Inset - 8.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                RadioMark(on)
                Spacer(Modifier.width(14.dp))
                Text(
                    opt.name, style = MaterialTheme.typography.titleSmall.followLayout(), color = nameColor,
                    maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                RouteTag(opt.tag, on)
            }
        }
    }
}

/** A ring with a dot that grows into it when chosen. Drawn, so the animation never recomposes. */
@Composable
private fun RadioMark(on: Boolean) {
    val cs = MaterialTheme.colorScheme
    val dot = animateFloatAsState(if (on) 1f else 0f, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessMedium), label = "radio-dot")
    val ring by animateColorAsState(if (on) cs.primary else cs.outline, label = "radio-ring")
    val fill = cs.primary
    Canvas(Modifier.size(20.dp)) {
        val stroke = 2.dp.toPx()
        drawCircle(ring, radius = size.minDimension / 2f - stroke / 2f, style = Stroke(width = stroke))
        val r = (size.minDimension / 2f - 5.dp.toPx()) * dot.value.coerceAtLeast(0f)
        if (r > 0f) drawCircle(fill, radius = r)
    }
}

/** A small pill with a short technical word ("TCP", "QUIC · UDP", "VPN only"). Kept on one line, never wider than 120 dp. */
@Composable
fun RouteTag(text: String, on: Boolean = false) {
    val cs = MaterialTheme.colorScheme
    val bg by animateColorAsState(if (on) cs.primary.copy(alpha = 0.14f) else cs.onSurface.copy(alpha = 0.06f), label = "tag-bg")
    val fg by animateColorAsState(if (on) cs.primary else cs.onSurfaceVariant, label = "tag-fg")
    Box(Modifier.widthIn(max = 120.dp).clip(RoundedCornerShape(8.dp)).background(bg).padding(horizontal = 8.dp, vertical = 3.dp)) {
        Text(text, style = MaterialTheme.typography.labelSmall, color = fg, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Exit: a dock of icons. The chosen one sits in a filled disc that lifts a little; the others stay quiet.
// ---------------------------------------------------------------------------------------------------------------

class DockOption<T>(val value: T, val label: String, val icon: ImageVector)

@Composable
fun <T> ExitDock(
    options: List<DockOption<T>>,
    selected: T,
    modifier: Modifier = Modifier,
    onSelect: (T) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val tick = rememberTick()
    Row(modifier.fillMaxWidth().selectableGroup()) {
        options.forEach { opt ->
            val on = opt.value == selected
            val disc by animateColorAsState(if (on) cs.primaryContainer else cs.surfaceContainerHigh, label = "dock-disc")
            val iconColor by animateColorAsState(if (on) cs.onPrimaryContainer else cs.onSurfaceVariant, label = "dock-icon")
            val labelColor by animateColorAsState(if (on) cs.onSurface else cs.onSurfaceVariant, label = "dock-label")
            val lift = animateFloatAsState(if (on) 1f else 0f, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessMedium), label = "dock-lift")
            Column(
                Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(RouteTokens.InnerRadius))
                    .selectable(selected = on, role = Role.RadioButton, onClick = { if (!on) tick(); onSelect(opt.value) })
                    .padding(horizontal = 2.dp, vertical = 10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    Modifier
                        .size(48.dp)
                        .graphicsLayer { val s = 1f + 0.08f * lift.value; scaleX = s; scaleY = s }
                        .clip(CircleShape)
                        .background(disc),
                    contentAlignment = Alignment.Center
                ) { Icon(opt.icon, null, tint = iconColor, modifier = Modifier.size(22.dp)) }
                Spacer(Modifier.height(6.dp))
                Text(
                    opt.label, style = MaterialTheme.typography.labelMedium, color = labelColor,
                    maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Rows and the compact two-way control.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A row of a list card: a rounded-square icon, a title and whatever [below] puts under it (a summary line, a control).
 * With [onClick] the whole row is a button and ends in a chevron (mirrored in right-to-left). [badge] is a short tag
 * before the chevron, for a row whose setting exists but applies only in some situation ("VPN only").
 */
@Composable
fun RouteRow(
    icon: ImageVector,
    title: String,
    modifier: Modifier = Modifier,
    badge: String? = null,
    onClick: (() -> Unit)? = null,
    below: (@Composable ColumnScope.() -> Unit)? = null
) {
    val cs = MaterialTheme.colorScheme
    val base = modifier.fillMaxWidth()
    val row = if (onClick != null) base.clickable(role = Role.Button, onClick = onClick) else base
    Row(row.padding(horizontal = RouteTokens.Inset, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(cs.surfaceContainerHigh),
            contentAlignment = Alignment.Center
        ) { Icon(icon, null, tint = cs.primary, modifier = Modifier.size(20.dp)) }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium.followLayout(), color = cs.onSurface)
            below?.invoke(this)
        }
        if (badge != null) {
            Spacer(Modifier.width(8.dp))
            RouteTag(badge)
        }
        if (onClick != null) {
            Spacer(Modifier.width(8.dp))
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = cs.onSurfaceVariant)
        }
    }
}

/** A short summary line under a row's title. */
@Composable
fun RowSummary(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall.followLayout(), color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/**
 * A small two-way control for a row ("Block / Direct"): a pill track with a sliding thumb. The track is 36 dp but each
 * side reserves 48 dp of touch height, and a side is at least 72 dp wide (wider when its word needs it). No ripple: the
 * thumb moving is the feedback. [groupLabel] (the row's title) is read together with the option so a screen reader
 * hears what is being set.
 */
@Composable
fun <T> CompactSegments(
    options: List<Pair<String, T>>,
    selected: T,
    groupLabel: String,
    modifier: Modifier = Modifier,
    onSelect: (T) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val tick = rememberTick()
    // The thumb follows the measured left edge and width of the chosen side (sides can differ in width at a large font).
    val lefts = remember { mutableStateMapOf<Int, Float>() }
    val widths = remember { mutableStateMapOf<Int, Float>() }
    val sel = options.indexOfFirst { it.second == selected }.coerceAtLeast(0)
    val measured = lefts.containsKey(sel) && widths.containsKey(sel)
    var settled by remember { mutableStateOf(false) }
    LaunchedEffect(measured) { if (measured) settled = true }
    val glide: FiniteAnimationSpec<Float> =
        if (settled) spring(dampingRatio = 0.8f, stiffness = Spring.StiffnessMediumLow) else snap()
    val left = animateFloatAsState(lefts[sel] ?: 0f, glide, label = "compact-left")
    val span = animateFloatAsState(widths[sel] ?: 0f, glide, label = "compact-span")
    val track = cs.surfaceContainerHigh
    val thumb = cs.primaryContainer
    Row(
        modifier
            .height(IntrinsicSize.Min)
            .drawBehind {
                val trackH = 36.dp.toPx()
                val y = (size.height - trackH) / 2f
                drawRoundRect(track, topLeft = Offset(0f, y), size = Size(size.width, trackH), cornerRadius = CornerRadius(trackH / 2f))
                if (span.value > 0f) {
                    val inset = 3.dp.toPx()
                    val h = trackH - inset * 2
                    drawRoundRect(
                        thumb, topLeft = Offset(left.value + inset, y + inset),
                        size = Size((span.value - inset * 2).coerceAtLeast(0f), h), cornerRadius = CornerRadius(h / 2f)
                    )
                }
            }
            .selectableGroup()
    ) {
        options.forEachIndexed { i, (label, value) ->
            val on = value == selected
            val fg by animateColorAsState(if (on) cs.onPrimaryContainer else cs.onSurfaceVariant, label = "compact-fg")
            Box(
                Modifier
                    .widthIn(min = 72.dp)
                    .minimumInteractiveComponentSize()
                    .fillMaxHeight()
                    .onGloballyPositioned { c ->
                        lefts[i] = c.positionInParent().x
                        widths[i] = c.size.width.toFloat()
                    }
                    .semantics { contentDescription = "$groupLabel, $label" }
                    .selectable(
                        selected = on,
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.RadioButton,
                        onClick = { if (!on) tick(); onSelect(value) }
                    )
                    .padding(horizontal = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(label, style = MaterialTheme.typography.labelMedium.followLayout(), color = fg, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}
