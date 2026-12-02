package com.madshield.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.ui.theme.Mad

/**
 * MadShield's design kit, one small vocabulary every screen is written in.
 *
 *  - A screen is a large title that collapses into a quiet bar (a hard edge with a hairline, no soft gradient),
 *    over grouped content: inset groups of rows on a tinted background.
 *  - A row is a title, optionally an icon tile, a value and a chevron. Groups separate their rows with hairlines.
 *  - The material is "defined edge": a mostly opaque surface and a thin rim (lit on top, shaded below), not a shadow.
 *  - Press feedback is a short tint on rows and a small spring scale on buttons; there is no ripple anywhere.
 *
 * Colours come from [Mad.colors], radii and spacing from [Mad.metrics], so the person's own choices (roundness,
 * density, surface style, accent) change every screen at once. Nothing here animates by itself: every motion answers
 * a touch or a change of state, and moving values are read only while drawing so the screens do not recompose.
 */
object MadDims {
    val Gutter = 16.dp
    val BarHeight = 52.dp
    val GroupRadius = 20.dp
    val ControlRadius = 14.dp
    val IconTile = 30.dp
}

/** Space the floating tab bar needs at the bottom of a tab (its height, margin and the system bar). */
val NavClearance = 96.dp

val MonoFamily: FontFamily = FontFamily.Monospace

/**
 * Paragraph direction follows the layout, not the first strong letter: a Persian sentence that begins with "QUIC" or
 * a Latin protocol name must not flip to left-to-right and jump to the other side.
 */
@Composable
fun TextStyle.followLayout(): TextStyle =
    copy(textDirection = if (LocalLayoutDirection.current == LayoutDirection.Rtl) TextDirection.Rtl else TextDirection.Ltr)

// ----------------------------------------------------------------------------------------------- touch feedback

/** A row-sized press: the surface tints while a finger is down and eases back when it lifts. No ripple. */
@Composable
fun Modifier.madClick(
    onClick: () -> Unit,
    enabled: Boolean = true,
    role: Role? = Role.Button,
    onClickLabel: String? = null
): Modifier {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val level = animateFloatAsState(if (pressed) 1f else 0f, tween(if (pressed) 40 else 240), label = "press")
    val tint = Mad.colors.ink
    return this
        .drawBehind { if (level.value > 0.01f) drawRect(tint.copy(alpha = 0.075f * level.value)) }
        .clickable(
            interactionSource = source, indication = null, enabled = enabled,
            onClickLabel = onClickLabel, role = role, onClick = onClick
        )
}

/** A small spring scale while pressed, for buttons and the connect control. */
@Composable
fun Modifier.pressScale(source: MutableInteractionSource, pressedScale: Float = 0.96f): Modifier {
    val pressed by source.collectIsPressedAsState()
    val scale = animateFloatAsState(if (pressed) pressedScale else 1f, spring(dampingRatio = 0.7f, stiffness = 600f), label = "scale")
    return this.graphicsLayer { scaleX = scale.value; scaleY = scale.value }
}

/** A floating surface: the translucent tint plus the defined rim. Used for the tab bar, round buttons and sheets. */
@Composable
fun Modifier.glass(shape: Shape): Modifier {
    val c = Mad.colors
    return this
        .background(c.glass, shape)
        .border(1.dp, Brush.verticalGradient(listOf(c.rimTop, c.rimBottom)), shape)
}

// ----------------------------------------------------------------------------------------------- screens

@Composable
private fun TitleBlock(title: String, subtitle: String?) {
    val c = Mad.colors
    Column(Modifier.padding(horizontal = 4.dp)) {
        Text(
            title, style = MaterialTheme.typography.headlineLarge.followLayout(), color = c.ink,
            modifier = Modifier.semantics { heading() }
        )
        if (subtitle != null) {
            Text(subtitle, style = MaterialTheme.typography.bodyMedium.followLayout(), color = c.inkSub, modifier = Modifier.padding(top = 2.dp))
        }
    }
}

/**
 * The collapsing bar. [progress] is 0 while the large title is on screen and 1 once it has scrolled away; the bar's
 * surface, its hairline and its small title fade in with it. It is a hard edge, as in iOS 27, not a soft gradient.
 */
@Composable
fun MadTopBar(
    title: String,
    onBack: (() -> Unit)?,
    progress: () -> Float,
    actions: @Composable RowScope.() -> Unit = {}
) {
    val c = Mad.colors
    Box(Modifier.fillMaxWidth()) {
        Box(Modifier.matchParentSize().graphicsLayer { alpha = progress() }.background(c.glass))
        Box(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(0.75.dp)
                .graphicsLayer { alpha = progress() }.background(c.line)
        )
        Box(Modifier.statusBarsPadding().fillMaxWidth().height(MadDims.BarHeight).padding(horizontal = 8.dp)) {
            if (onBack != null) {
                MadIconButton(
                    Icons.AutoMirrored.Rounded.KeyboardArrowLeft, stringResource(R.string.action_back), onBack,
                    Modifier.align(Alignment.CenterStart)
                )
            }
            Text(
                title,
                style = MaterialTheme.typography.titleMedium, color = c.ink, maxLines = 1, overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
                modifier = Modifier.align(Alignment.Center).padding(horizontal = 56.dp).graphicsLayer { alpha = progress() }
            )
            Row(Modifier.align(Alignment.CenterEnd), verticalAlignment = Alignment.CenterVertically, content = actions)
        }
    }
}

/**
 * A scrolling screen: large title, then [content] as inset groups spaced by the person's density. [bottomClearance]
 * is the space under the last group (a tab leaves room for the floating bar).
 */
@Composable
fun MadScreen(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    subtitle: String? = null,
    actions: @Composable RowScope.() -> Unit = {},
    bottomClearance: Dp = 28.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val c = Mad.colors
    val scroll = rememberScrollState()
    val fade = with(LocalDensity.current) { 36.dp.toPx() }
    Box(modifier.fillMaxSize().background(c.bg)) {
        Column(
            Modifier.fillMaxSize().imePadding().verticalScroll(scroll).statusBarsPadding()
                .padding(top = MadDims.BarHeight).padding(horizontal = MadDims.Gutter),
            verticalArrangement = Arrangement.spacedBy(Mad.metrics.gap)
        ) {
            TitleBlock(title, subtitle)
            content()
            Spacer(Modifier.navigationBarsPadding().height(bottomClearance))
        }
        MadTopBar(title, onBack, { (scroll.value / fade).coerceIn(0f, 1f) }, actions)
    }
}

/** The same frame for long lists (a [LazyColumn]): the title is the first item and the bar follows the list state. */
@Composable
fun MadLazyScreen(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    subtitle: String? = null,
    actions: @Composable RowScope.() -> Unit = {},
    state: LazyListState = rememberLazyListState(),
    header: (@Composable () -> Unit)? = null,
    bottomClearance: Dp = 28.dp,
    itemSpacing: Dp? = null,
    content: LazyListScope.() -> Unit
) {
    val c = Mad.colors
    val fade = with(LocalDensity.current) { 36.dp.toPx() }
    val top = WindowInsets.statusBars.asPaddingValues().calculateTopPadding() + MadDims.BarHeight
    val bottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding() + bottomClearance
    Box(modifier.fillMaxSize().background(c.bg)) {
        LazyColumn(
            Modifier.fillMaxSize(), state = state,
            contentPadding = PaddingValues(start = MadDims.Gutter, end = MadDims.Gutter, top = top, bottom = bottom),
            verticalArrangement = Arrangement.spacedBy(itemSpacing ?: Mad.metrics.gap)
        ) {
            item(key = "title") { TitleBlock(title, subtitle) }
            if (header != null) item(key = "header") { header() }
            content()
        }
        MadTopBar(
            title, onBack,
            { if (state.firstVisibleItemIndex > 0) 1f else (state.firstVisibleItemScrollOffset / fade).coerceIn(0f, 1f) },
            actions
        )
    }
}

// ----------------------------------------------------------------------------------------------- groups and rows

/** The surface of a group: its own colour, the person's corner roundness, and the defined edge unless they chose flat. */
@Composable
fun MadCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val c = Mad.colors
    val m = Mad.metrics
    val shape = m.shape(MadDims.GroupRadius)
    Column(
        modifier.fillMaxWidth().clip(shape).background(c.card)
            .then(if (m.edge) Modifier.border(0.75.dp, c.line, shape) else Modifier),
        content = content
    )
}

/** A titled group: a sentence-case header above, an explanation below (the footer), and a card of rows between. */
@Composable
fun MadGroup(
    modifier: Modifier = Modifier,
    header: String? = null,
    footer: String? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val c = Mad.colors
    Column(modifier.fillMaxWidth()) {
        if (header != null) {
            Text(
                header, style = MaterialTheme.typography.labelLarge.followLayout(), color = c.inkSub,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 7.dp).semantics { heading() }
            )
        }
        MadCard(content = content)
        if (footer != null) {
            Text(
                footer, style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp)
            )
        }
    }
}

/** The hairline between two rows. [withIcon] lines it up with the text of a row that has an icon tile. */
@Composable
fun MadDivider(withIcon: Boolean = false) {
    Box(
        Modifier.fillMaxWidth().padding(start = if (withIcon) 58.dp else 16.dp).height(0.75.dp).background(Mad.colors.line)
    )
}

/** The small rounded tile behind a row's icon. */
@Composable
fun MadIconTile(icon: ImageVector, tint: Color? = null, size: Dp = MadDims.IconTile) {
    val c = Mad.colors
    val color = tint ?: c.accent
    Box(
        Modifier.size(size).clip(Mad.metrics.shape(9.dp)).background(color.copy(alpha = if (c.dark) 0.20f else 0.12f)),
        contentAlignment = Alignment.Center
    ) { Icon(icon, null, tint = color, modifier = Modifier.size(size * 0.62f)) }
}

/**
 * One row. Whole row is the target when [onClick] is set. [value] is the current choice on the far side, [trailing]
 * replaces it (a switch, a tag), and [chevron] shows that the row opens something. Text follows the layout direction;
 * pass values that are always left-to-right (addresses, versions) through `ltr()`.
 */
@Composable
fun MadRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    value: String? = null,
    icon: ImageVector? = null,
    iconTint: Color? = null,
    onClick: (() -> Unit)? = null,
    chevron: Boolean = onClick != null,
    enabled: Boolean = true,
    danger: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
    leadingFlag: String? = null
) {
    val c = Mad.colors
    val m = Mad.metrics
    Row(
        modifier.fillMaxWidth()
            .then(if (onClick != null) Modifier.madClick(onClick, enabled) else Modifier)
            .graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .heightIn(min = m.rowMin)
            .padding(horizontal = 16.dp, vertical = m.rowPadV),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (icon != null) {
            MadIconTile(icon, if (danger) c.danger else iconTint)
            Spacer(Modifier.width(12.dp))
        } else if (leadingFlag != null) {
            Box(Modifier.size(MadDims.IconTile), contentAlignment = Alignment.Center) {
                Text(leadingFlag, style = MaterialTheme.typography.titleLarge)
            }
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge.followLayout(), color = if (danger) c.danger else c.ink)
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, modifier = Modifier.padding(top = 1.dp))
            }
        }
        if (value != null) {
            Spacer(Modifier.width(12.dp))
            Text(
                value, style = MaterialTheme.typography.bodyMedium, color = c.inkSub,
                maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.End,
                // Shares the row with the title: a long value can take at most its half, so the title never gets squeezed to a letter a line.
                modifier = Modifier.weight(1f, fill = false).widthIn(max = 210.dp)
            )
        }
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        }
        if (chevron) {
            Spacer(Modifier.width(6.dp))
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = c.inkFaint, modifier = Modifier.size(20.dp))
        }
    }
}

/** A free-form block inside a card, with the same side padding as a row. */
@Composable
fun MadPad(modifier: Modifier = Modifier, vertical: Dp = 12.dp, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = vertical), content = content)
}

// ----------------------------------------------------------------------------------------------- notices and small marks

enum class MadTone { Info, Ok, Warn, Danger }

/** A tinted notice with an icon (never colour alone) and, optionally, the one action that resolves it. */
@Composable
fun MadNotice(
    text: String,
    modifier: Modifier = Modifier,
    tone: MadTone = MadTone.Info,
    actionText: String? = null,
    onAction: (() -> Unit)? = null
) {
    val c = Mad.colors
    val color = when (tone) { MadTone.Info -> c.accent; MadTone.Ok -> c.ok; MadTone.Warn -> c.warn; MadTone.Danger -> c.danger }
    val icon = when (tone) {
        MadTone.Info -> Icons.Outlined.Info; MadTone.Ok -> Icons.Rounded.CheckCircle
        MadTone.Warn -> Icons.Rounded.WarningAmber; MadTone.Danger -> Icons.Rounded.ErrorOutline
    }
    val shape = Mad.metrics.shape(16.dp)
    Column(
        modifier.fillMaxWidth().clip(shape).background(color.copy(alpha = if (c.dark) 0.16f else 0.10f)).padding(14.dp)
    ) {
        Row(verticalAlignment = Alignment.Top) {
            Icon(icon, null, tint = color, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(10.dp))
            Text(text, style = MaterialTheme.typography.bodyMedium.followLayout(), color = c.ink, modifier = Modifier.weight(1f))
        }
        if (actionText != null && onAction != null) {
            Spacer(Modifier.height(8.dp))
            MadButton(actionText, onAction, kind = MadButtonKind.Tinted, compact = true)
        }
    }
}

/** A small capsule label ("VPN only", "Auto"). */
@Composable
fun MadTag(text: String, modifier: Modifier = Modifier, tone: MadTone = MadTone.Info) {
    val c = Mad.colors
    val color = when (tone) { MadTone.Info -> c.accent; MadTone.Ok -> c.ok; MadTone.Warn -> c.warn; MadTone.Danger -> c.danger }
    Text(
        text, style = MaterialTheme.typography.labelMedium, color = color, maxLines = 1,
        modifier = modifier.clip(CircleShape).background(color.copy(alpha = if (c.dark) 0.20f else 0.12f)).padding(horizontal = 9.dp, vertical = 3.dp)
    )
}

/** A thin indeterminate bar for "working". */
@Composable
fun MadProgress(modifier: Modifier = Modifier) {
    val c = Mad.colors
    LinearProgressIndicator(modifier = modifier.clip(CircleShape).height(4.dp), color = c.accent, trackColor = c.accentSoft)
}

/**
 * A "More" line that opens a longer explanation in place. Long text never sits under a control by default; whoever
 * wants it asks. Open or closed survives a rotation.
 */
@Composable
fun MadMore(text: String, modifier: Modifier = Modifier, danger: Boolean = false) {
    val c = Mad.colors
    var open by rememberSaveable { mutableStateOf(false) }
    val color = if (danger) c.danger else c.accent
    Column(modifier.fillMaxWidth()) {
        Row(
            Modifier.heightIn(min = 40.dp)
                .clip(Mad.metrics.shape(10.dp)).madClick({ open = !open }, role = Role.Button)
                .padding(horizontal = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(Icons.Outlined.Info, null, tint = color, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text(
                stringResource(if (open) R.string.hint_less else R.string.hint_more),
                style = MaterialTheme.typography.labelMedium, color = color
            )
        }
        AnimatedVisibility(visible = open, enter = Motion.reveal, exit = Motion.conceal) {
            Text(
                text, style = MaterialTheme.typography.bodySmall.followLayout(),
                color = if (danger) c.danger else c.inkSub, modifier = Modifier.padding(top = 2.dp, bottom = 6.dp)
            )
        }
    }
}

// ----------------------------------------------------------------------------------------------- foreground state

/**
 * True while the app's screen is visible (lifecycle STARTED or later). Polling loops that only feed the UI
 * (uptime, throughput) must stop when this is false: a LaunchedEffect keeps running after the screen goes
 * off, and one JNI call a second all night is exactly the kind of idle drain that heats a phone.
 */
@Composable
fun rememberIsForeground(): State<Boolean> {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val lifecycle = remember(ctx) {
        generateSequence(ctx) { (it as? android.content.ContextWrapper)?.baseContext }
            .filterIsInstance<androidx.lifecycle.LifecycleOwner>()
            .firstOrNull()?.lifecycle
    }
    val state = remember(lifecycle) {
        mutableStateOf(lifecycle?.currentState?.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED) ?: true)
    }
    DisposableEffect(lifecycle) {
        val observer = androidx.lifecycle.LifecycleEventObserver { _, _ ->
            state.value = lifecycle?.currentState?.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED) ?: true
        }
        lifecycle?.addObserver(observer)
        onDispose { lifecycle?.removeObserver(observer) }
    }
    return state
}

/**
 * One item of a long list that should read as a single group: the first item has the top corners, the last the bottom
 * ones, the rest are square, and all share the group's surface. A [MadDivider] between items is up to the caller.
 */
@Composable
fun Modifier.groupedItem(index: Int, count: Int): Modifier {
    val r = Mad.metrics.r(MadDims.GroupRadius)
    val top = if (index == 0) r else 0.dp
    val bottom = if (index == count - 1) r else 0.dp
    return this.fillMaxWidth()
        .clip(RoundedCornerShape(topStart = top, topEnd = top, bottomStart = bottom, bottomEnd = bottom))
        .background(Mad.colors.card)
}
