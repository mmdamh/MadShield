package com.madshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.ui.theme.Mad
import kotlin.math.roundToInt

// ----------------------------------------------------------------------------------------------------- switch

/**
 * The switch: a 52x32 capsule whose thumb stretches while the finger is on it and then springs to the other end.
 * Pass [onChange] to make the switch itself the target; pass null when the surrounding row is the target (see
 * [MadSwitchRow]), then it only draws the state.
 */
@Composable
fun MadSwitch(checked: Boolean, onChange: ((Boolean) -> Unit)?, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val c = Mad.colors
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val tick = rememberTick()
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val frac = animateFloatAsState(if (checked) 1f else 0f, spring(dampingRatio = 0.78f, stiffness = 520f), label = "switch")
    val thumbW = animateDpAsState(if (pressed) 33.dp else 27.dp, spring(stiffness = 700f), label = "switch-thumb")
    val track by animateColorAsState(if (checked) c.accent else c.inkFaint.copy(alpha = 0.34f), label = "switch-track")
    val base = if (onChange != null) {
        modifier.toggleable(
            value = checked, enabled = enabled, role = Role.Switch, interactionSource = source, indication = null,
            onValueChange = { tick(); onChange(it) }
        )
    } else modifier
    Box(
        base.size(52.dp, 32.dp).graphicsLayer { alpha = if (enabled) 1f else 0.45f }.clip(CircleShape).background(track),
        contentAlignment = Alignment.CenterStart
    ) {
        Box(
            Modifier
                .offset {
                    val travel = 52.dp.toPx() - 4.dp.toPx() - thumbW.value.toPx()
                    // Modifier.offset already mirrors in right-to-left layouts, so no extra flip here.
                    IntOffset((2.dp.toPx() + travel * frac.value).roundToInt(), 0)
                }
                .size(thumbW.value, 28.dp)
                .shadow(2.dp, CircleShape)
                .clip(CircleShape)
                .background(Color.White)
        )
    }
}

/** A row that is one switch: label, an optional line under it, and the whole row toggles. */
@Composable
fun MadSwitchRow(
    title: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    enabled: Boolean = true
) {
    val tick = rememberTick()
    Box(
        modifier.toggleable(
            value = checked, enabled = enabled, role = Role.Switch,
            onValueChange = { tick(); onChange(it) }
        )
    ) {
        MadRow(title, subtitle = subtitle, icon = icon, enabled = enabled, trailing = { MadSwitch(checked, null, enabled = enabled) })
    }
}

// ------------------------------------------------------------------------------------------------- segments

class MadSeg<T>(val value: T, val label: String, val icon: ImageVector? = null)

/**
 * A segmented control with ONE thumb that glides (spring) to the chosen segment and can be dragged across them.
 * Every tap is reported, also on the segment that is already chosen: some pages show an effective value, and a tap
 * on it must still be able to set it. Segments are equal, at least 48 dp tall, and grow with the font size.
 */
@Composable
fun <T> MadSegments(
    options: List<MadSeg<T>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    label: String? = null
) {
    val c = Mad.colors
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val tick = rememberTick()
    val index = options.indexOfFirst { it.value == selected }.coerceAtLeast(0)
    val pos = animateFloatAsState(index.toFloat(), spring(dampingRatio = 0.82f, stiffness = 520f), label = "seg")
    val shape = Mad.metrics.shape(24.dp)
    val thumbShape = Mad.metrics.shape(21.dp)
    val thumbColor = if (c.dark) lerp(c.fill, Color.White, 0.16f) else Color.White
    val current by rememberUpdatedState(selected)
    BoxWithConstraints(
        modifier.fillMaxWidth().graphicsLayer { alpha = if (enabled) 1f else 0.5f }
            .clip(shape).background(c.fill)
            .pointerInput(options.size, enabled, rtl) {
                if (!enabled) return@pointerInput
                detectHorizontalDragGestures { change, _ ->
                    val w = size.width.toFloat()
                    val raw = (((change.position.x - 3.dp.toPx()) / ((w - 6.dp.toPx()) / options.size))).toInt()
                        .coerceIn(0, options.lastIndex)
                    val hit = if (rtl) options.lastIndex - raw else raw
                    if (options[hit].value != current) { tick(); onSelect(options[hit].value) }
                }
            }
    ) {
        val segW = (maxWidth - 6.dp) / options.size
        Box(Modifier.matchParentSize().padding(3.dp)) {
            Box(
                Modifier
                    .width(segW).fillMaxHeight()
                    .offset { IntOffset((segW.toPx() * pos.value).roundToInt(), 0) }
                    .shadow(1.dp, thumbShape)
                    .clip(thumbShape).background(thumbColor)
            )
        }
        Row(Modifier.padding(3.dp).selectableGroup()) {
            options.forEachIndexed { i, o ->
                val on = i == index
                val fg by animateColorAsState(if (on) c.ink else c.inkSub, label = "seg-fg")
                Box(
                    Modifier.weight(1f).heightIn(min = 42.dp)
                        .selectable(
                            selected = on, enabled = enabled, role = Role.RadioButton,
                            interactionSource = remember { MutableInteractionSource() }, indication = null,
                            onClick = { if (!on) tick(); onSelect(o.value) }
                        )
                        .semantics { contentDescription = if (label != null) "$label, ${o.label}" else o.label }
                        .padding(horizontal = 6.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
                        if (o.icon != null) {
                            Icon(o.icon, null, tint = fg, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                        }
                        Text(
                            o.label, style = MaterialTheme.typography.labelLarge, color = fg,
                            maxLines = 2, textAlign = TextAlign.Center, overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

/** A choice from a list: a check on the chosen one, a soft highlight, the whole row is the target. */
@Composable
fun MadChoice(
    title: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    tag: String? = null,
    enabled: Boolean = true
) {
    val c = Mad.colors
    val tick = rememberTick()
    val bg by animateColorAsState(if (selected) c.accentSoft else Color.Transparent, label = "choice-bg")
    val check = animateFloatAsState(if (selected) 1f else 0f, spring(stiffness = 600f), label = "choice-check")
    Row(
        modifier.fillMaxWidth().background(bg)
            .madClick({ if (!selected) tick(); onClick() }, enabled, Role.RadioButton)
            .semantics { this.selected = selected }
            .graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .heightIn(min = Mad.metrics.rowMin).padding(horizontal = 16.dp, vertical = Mad.metrics.rowPadV),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(26.dp), contentAlignment = Alignment.CenterStart) {
            Icon(
                Icons.Rounded.Check, null, tint = c.accent,
                modifier = Modifier.size(20.dp).graphicsLayer { alpha = check.value; scaleX = 0.6f + 0.4f * check.value; scaleY = 0.6f + 0.4f * check.value }
            )
        }
        Column(Modifier.weight(1f)) {
            Text(
                title, style = MaterialTheme.typography.bodyLarge.followLayout(),
                color = if (selected) c.ink else c.ink
            )
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub)
        }
        if (tag != null) {
            Spacer(Modifier.width(10.dp))
            Text(tag, style = MaterialTheme.typography.labelMedium, color = c.inkSub, maxLines = 1)
        }
    }
}

// --------------------------------------------------------------------------------------------------- buttons

enum class MadButtonKind { Primary, Tinted, Plain, Danger }

/** A capsule button. Primary is the one filled action of a screen; the others stay quiet. */
@Composable
fun MadButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: MadButtonKind = MadButtonKind.Primary,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    compact: Boolean = false
) {
    val c = Mad.colors
    val (bg, fg) = when (kind) {
        MadButtonKind.Primary -> c.accent to c.onAccent
        MadButtonKind.Tinted -> c.accentSoft to c.accent
        MadButtonKind.Plain -> Color.Transparent to c.accent
        MadButtonKind.Danger -> c.danger.copy(alpha = if (c.dark) 0.20f else 0.12f) to c.danger
    }
    val source = remember { MutableInteractionSource() }
    val tick = rememberTick()
    Box(
        modifier
            .pressScale(source, 0.97f)
            .graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .clip(Mad.metrics.shape(26.dp)).background(bg)
            .clickable(interactionSource = source, indication = null, enabled = enabled, role = Role.Button, onClick = { tick(); onClick() })
            .heightIn(min = if (compact) 44.dp else 52.dp)
            .padding(horizontal = if (compact) 16.dp else 22.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
            if (icon != null) {
                Icon(icon, null, tint = fg, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
            }
            Text(text, style = MaterialTheme.typography.labelLarge, color = fg, textAlign = TextAlign.Center)
        }
    }
}

/** A round floating button (back, close, a bar action). 48 dp target, 40 dp drawn. */
@Composable
fun MadIconButton(
    icon: ImageVector,
    description: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color? = null,
    enabled: Boolean = true
) {
    val c = Mad.colors
    val source = remember { MutableInteractionSource() }
    Box(
        modifier.size(48.dp).graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .clickable(interactionSource = source, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center
    ) {
        Box(Modifier.pressScale(source, 0.92f).size(40.dp).glass(CircleShape), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = tint ?: c.ink, modifier = Modifier.size(22.dp))
        }
    }
}

// ----------------------------------------------------------------------------------------------------- fields

/**
 * A text field: the label above it, a filled container, the accent edge while focused and the danger colour on error.
 * [ltrText] keeps addresses and keys left-to-right inside a Persian layout.
 */
@Composable
fun MadTextField(
    value: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    supporting: String? = null,
    error: Boolean = false,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else 8,
    mono: Boolean = false,
    ltrText: Boolean = false,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    visualTransformation: VisualTransformation = VisualTransformation.None
) {
    val c = Mad.colors
    var focused by remember { mutableStateOf(false) }
    val shape = Mad.metrics.shape(MadDims.ControlRadius)
    val edge by animateColorAsState(
        when { error -> c.danger; focused -> c.accent; else -> Color.Transparent }, label = "field-edge"
    )
    val textStyle = MaterialTheme.typography.bodyLarge.copy(
        color = c.ink,
        fontFamily = if (mono) MonoFamily else MaterialTheme.typography.bodyLarge.fontFamily,
        textDirection = if (ltrText) TextDirection.Ltr else TextDirection.Content
    )
    Column(modifier.fillMaxWidth()) {
        if (label != null) {
            Text(
                label, style = MaterialTheme.typography.labelLarge.followLayout(), color = c.inkSub,
                modifier = Modifier.padding(start = 4.dp, bottom = 6.dp)
            )
        }
        Row(
            Modifier.fillMaxWidth().clip(shape).background(c.fill).border(1.5.dp, edge, shape)
                .heightIn(min = 48.dp).padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = if (singleLine) Alignment.CenterVertically else Alignment.Top
        ) {
            if (leading != null) { leading(); Spacer(Modifier.width(8.dp)) }
            Box(Modifier.weight(1f)) {
                if (value.isEmpty() && placeholder != null) {
                    Text(placeholder, style = textStyle.copy(color = c.inkFaint), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                BasicTextField(
                    value = value, onValueChange = onChange,
                    modifier = Modifier.fillMaxWidth().onFocusChanged { focused = it.isFocused },
                    enabled = enabled, readOnly = readOnly, textStyle = textStyle,
                    cursorBrush = SolidColor(c.accent), singleLine = singleLine,
                    minLines = minLines, maxLines = maxLines,
                    keyboardOptions = keyboardOptions, keyboardActions = keyboardActions,
                    visualTransformation = visualTransformation
                )
            }
            if (trailing != null) { Spacer(Modifier.width(8.dp)); trailing() }
        }
        if (supporting != null) {
            Text(
                supporting, style = MaterialTheme.typography.bodySmall.followLayout(),
                color = if (error) c.danger else c.inkSub, modifier = Modifier.padding(start = 4.dp, top = 6.dp)
            )
        }
    }
}

/** The search field of every list: a magnifier, a placeholder and a clear button that shows once there is text. */
@Composable
fun MadSearchField(value: String, onChange: (String) -> Unit, placeholder: String, modifier: Modifier = Modifier) {
    val c = Mad.colors
    MadTextField(
        value, onChange, modifier, placeholder = placeholder,
        leading = { Icon(Icons.Rounded.Search, null, tint = c.inkSub, modifier = Modifier.size(20.dp)) },
        trailing = if (value.isEmpty()) null else ({
            Icon(
                Icons.Rounded.Close, stringResource(R.string.action_clear), tint = c.inkSub,
                modifier = Modifier.size(20.dp).clip(CircleShape).clickable(role = Role.Button) { onChange("") }
            )
        })
    )
}

/** A slider with the accent track. [onFinished] fires on release, which is when settings are saved. */
@Composable
fun MadSlider(
    value: Float,
    onChange: (Float) -> Unit,
    range: ClosedFloatingPointRange<Float>,
    modifier: Modifier = Modifier,
    steps: Int = 0,
    onFinished: (() -> Unit)? = null,
    enabled: Boolean = true
) {
    val c = Mad.colors
    Slider(
        value = value, onValueChange = onChange, valueRange = range, steps = steps, enabled = enabled,
        onValueChangeFinished = onFinished, modifier = modifier,
        colors = SliderDefaults.colors(
            thumbColor = c.accent, activeTrackColor = c.accent, inactiveTrackColor = c.fill,
            activeTickColor = c.onAccent.copy(alpha = 0.5f), inactiveTickColor = c.inkFaint.copy(alpha = 0.5f)
        )
    )
}

/**
 * A wrapping row of capsule options for short lists (sleep times, languages). One is chosen; the chosen one is filled
 * with the accent. Each capsule is at least 44 dp tall and reports every tap.
 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun <T> MadChips(options: List<MadSeg<T>>, selected: T, onSelect: (T) -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val c = Mad.colors
    val tick = rememberTick()
    androidx.compose.foundation.layout.FlowRow(
        modifier.fillMaxWidth().selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        options.forEach { o ->
            val on = o.value == selected
            val bg by animateColorAsState(if (on) c.accent else c.fill, label = "chip-bg")
            val fg by animateColorAsState(if (on) c.onAccent else c.ink, label = "chip-fg")
            Row(
                Modifier.heightIn(min = 44.dp).clip(Mad.metrics.shape(22.dp)).background(bg)
                    .selectable(selected = on, enabled = enabled, role = Role.RadioButton, onClick = { if (!on) tick(); onSelect(o.value) })
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (o.icon != null) {
                    Icon(o.icon, null, tint = fg, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                }
                Text(o.label, style = MaterialTheme.typography.labelLarge, color = fg, maxLines = 1)
            }
        }
    }
}
