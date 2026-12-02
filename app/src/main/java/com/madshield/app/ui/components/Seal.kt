package com.madshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.ConnectionState
import com.madshield.app.ui.theme.ConnectStyle
import com.madshield.app.ui.theme.Mad
import kotlin.math.abs
import kotlin.math.pow
import kotlin.math.sign
import androidx.compose.ui.geometry.Size as GeoSize

/**
 * The connect control. Its default form, the Seal, is the app's signature: a key-shaped squircle carrying the M of the
 * logo in two halves. Idle, the halves stand apart (nothing is joined); while connecting they close; connected, the M is
 * whole and the key is lit. A ring appears around it only while something is happening, and a light travels along that
 * ring (fast while connecting, slow while connected). That travelling light is the one piece of continuous motion in
 * the app, it exists only while connecting or connected and the screen is showing, and it moves as a layer, so nothing
 * recomposes while it turns.
 *
 * The other six styles stay selectable under Appearance; they are drawn here in the same language and are static.
 */
fun ConnectionState.actionLabelRes(): Int = when (this) {
    is ConnectionState.Disconnecting -> R.string.status_disconnecting
    is ConnectionState.Connecting -> R.string.action_cancel
    is ConnectionState.Connected -> R.string.action_disconnect
    else -> R.string.action_connect
}

/** Spin speeds in degrees per second: one turn per 3.2 s while connecting, one per 24 s while connected. */
private const val SPIN_BUSY_DPS = 112.5f
private const val SPIN_LIVE_DPS = 15f

/**
 * The angle of the travelling light. The speed is animated and the angle is the running sum of speed x frame time, so
 * going from "connecting" to "connected" (or to idle) slows it smoothly instead of restarting an animation. The frame
 * loop exists only while [active], plus the moment the speed needs to die away; an idle control runs nothing. The angle
 * is State read from a graphicsLayer, so nothing recomposes.
 */
@Composable
private fun rememberSealSpin(active: Boolean, busy: Boolean): State<Float> {
    val angle = remember { mutableFloatStateOf(0f) }
    val speed = animateFloatAsState(
        when { !active -> 0f; busy -> SPIN_BUSY_DPS; else -> SPIN_LIVE_DPS },
        spring(dampingRatio = Spring.DampingRatioNoBouncy, stiffness = Spring.StiffnessVeryLow), label = "seal-speed"
    )
    LaunchedEffect(active) {
        var last = androidx.compose.runtime.withFrameNanos { it }
        while (active || speed.value > 0.5f) {
            val now = androidx.compose.runtime.withFrameNanos { it }
            angle.floatValue = (angle.floatValue + speed.value * (now - last) / 1_000_000_000f) % 360f
            last = now
        }
    }
    return angle
}

// The logo's M, split at its centre line. Coordinates are the launcher icon's (viewport units).
private const val M_LEFT = 27.4f
private const val M_RIGHT = 80.6f
private const val M_TOP = 30.05f
private const val M_BOTTOM = 77.95f
private const val M_MID = 54.0f

private val LEFT_HALF = floatArrayOf(27.4f, 30.05f, 54.0f, 50.15f, 54.0f, 62.85f, 37.1f, 49.65f, 37.1f, 69.35f, 27.4f, 77.95f)
private val RIGHT_HALF = floatArrayOf(54.0f, 50.15f, 80.6f, 30.05f, 80.6f, 77.95f, 70.9f, 69.35f, 70.9f, 49.65f, 54.0f, 62.85f)

/** A squircle (superellipse) outline, the shape of the key: rounder than a rounded square, flatter than a circle. */
private fun squirclePath(cx: Float, cy: Float, r: Float, n: Float = 4.6f): Path {
    val p = Path()
    val steps = 96
    for (i in 0..steps) {
        val t = (2.0 * Math.PI * i / steps)
        val ct = Math.cos(t).toFloat()
        val st = Math.sin(t).toFloat()
        val x = cx + r * sign(ct) * abs(ct).pow(2f / n)
        val y = cy + r * sign(st) * abs(st).pow(2f / n)
        if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
    }
    p.close()
    return p
}

private fun halfPath(pts: FloatArray, scale: Float, ox: Float, oy: Float, dx: Float): Path {
    val p = Path()
    var i = 0
    while (i < pts.size) {
        val x = ox + (pts[i] - M_LEFT) * scale + dx
        val y = oy + (pts[i + 1] - M_TOP) * scale
        if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
        i += 2
    }
    p.close()
    return p
}

@Composable
fun ConnectControl(state: ConnectionState, style: ConnectStyle, size: Dp, onTap: () -> Unit) {
    if (style == ConnectStyle.BLOB) ConnectSeal(state, size, onTap) else ConnectOther(state, style, size, onTap)
}

@Composable
private fun ConnectSeal(state: ConnectionState, size: Dp, onTap: () -> Unit) {
    val c = Mad.colors
    val live = state is ConnectionState.Connected
    val busy = state is ConnectionState.Connecting || state is ConnectionState.Disconnecting
    val active = live || busy
    val spin = rememberSealSpin(active, busy)
    // 0 = idle, 1 = lit. Halves: 0 = apart, 1 = joined. Ring: how visible the travelling ring is.
    val lit = animateFloatAsState(if (active) 1f else 0f, spring(dampingRatio = 0.85f, stiffness = 180f), label = "seal-lit")
    val join = animateFloatAsState(
        when { live -> 1f; busy -> 0.55f; else -> 0f }, spring(dampingRatio = 0.62f, stiffness = 220f), label = "seal-join"
    )
    val source = remember { MutableInteractionSource() }
    val tick = rememberTick()
    val action = stringResource(state.actionLabelRes())
    val labelColor by animateColorAsState(if (active) c.onAccent else c.ink, label = "seal-label")
    val keyScale = 0.78f

    Box(
        Modifier.size(size)
            .pressScale(source, 0.965f)
            .semantics { contentDescription = action }
            .clip(CircleShape)
            .clickable(
                interactionSource = source, indication = null, role = Role.Button,
                enabled = state !is ConnectionState.Disconnecting, onClick = { tick(); onTap() }
            ),
        contentAlignment = Alignment.Center
    ) {
        // The ring: a faint track, and a light that travels along it. Only drawn while active.
        Canvas(Modifier.size(size).graphicsLayer { alpha = lit.value }) {
            val stroke = 3.dp.toPx()
            val r = this.size.minDimension / 2f - stroke
            drawCircle(c.line, r, style = Stroke(stroke))
        }
        Canvas(Modifier.size(size).graphicsLayer { alpha = lit.value; rotationZ = spin.value }) {
            val stroke = 3.dp.toPx()
            val r = this.size.minDimension / 2f - stroke
            val brush = Brush.sweepGradient(
                0f to Color.Transparent, 0.62f to Color.Transparent,
                0.93f to c.accent.copy(alpha = 0.55f), 1f to c.accent
            )
            drawCircle(brush, r, style = Stroke(stroke, cap = StrokeCap.Round))
        }
        // The key and the M.
        Canvas(Modifier.size(size * keyScale)) {
            val s = this.size.minDimension
            val cx = s / 2f
            val key = squirclePath(cx, cx, s / 2f - 1.dp.toPx())
            val top = lerp(c.card, lerp(c.accent, Color.White, 0.18f), lit.value)
            val bottom = lerp(c.fill, lerp(c.accent, Color.Black, 0.30f), lit.value)
            drawPath(key, Brush.linearGradient(listOf(top, bottom), Offset(0f, 0f), Offset(s * 0.45f, s)))
            val rimTop = lerp(c.rimTop, Color.White.copy(alpha = 0.38f), lit.value)
            val rimBottom = lerp(c.rimBottom, Color.Black.copy(alpha = 0.40f), lit.value)
            drawPath(key, Brush.verticalGradient(listOf(rimTop, rimBottom)), style = Stroke(1.6.dp.toPx()))
            // The mark, a little above the centre so the word has room under it.
            val markScale = s * 0.50f / (M_RIGHT - M_LEFT)
            val ox = cx - (M_RIGHT - M_LEFT) * markScale / 2f
            val oy = s * 0.22f
            val gap = (1f - join.value) * 3.6f * markScale
            val markColor = lerp(c.accent, c.onAccent, lit.value)
            drawPath(halfPath(LEFT_HALF, markScale, ox, oy, -gap), markColor)
            drawPath(halfPath(RIGHT_HALF, markScale, ox, oy, gap), markColor)
        }
        Text(
            action, style = MaterialTheme.typography.labelLarge, color = labelColor, maxLines = 1, textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = size * 0.40f)
        )
    }
}

/** The six static styles, in the same material as the Seal. */
@Composable
private fun ConnectOther(state: ConnectionState, style: ConnectStyle, size: Dp, onTap: () -> Unit) {
    val c = Mad.colors
    val live = state is ConnectionState.Connected
    val busy = state is ConnectionState.Connecting || state is ConnectionState.Disconnecting
    val fill by animateColorAsState(
        when { live -> c.accent; busy -> c.accent.copy(alpha = 0.72f); else -> c.card }, label = "btn-fill"
    )
    val fg by animateColorAsState(if (live || busy) c.onAccent else c.accent, label = "btn-fg")
    val edge by animateColorAsState(if (live || busy) c.accent else c.inkFaint.copy(alpha = 0.55f), label = "btn-edge")
    val action = stringResource(state.actionLabelRes())
    val source = remember { MutableInteractionSource() }
    val tick = rememberTick()
    val tap = Modifier
        .pressScale(source, 0.965f)
        .semantics { contentDescription = action }
        .clickable(
            interactionSource = source, indication = null, role = Role.Button,
            enabled = state !is ConnectionState.Disconnecting, onClick = { tick(); onTap() }
        )
    val rim = Brush.verticalGradient(listOf(c.rimTop, c.rimBottom))
    val shapeMod = Modifier.border(1.dp, rim, CircleShape)
    when (style) {
        ConnectStyle.HERO -> Box(Modifier.size(size * 0.86f).then(tap).clip(CircleShape).background(fill).then(shapeMod), Alignment.Center) {
            Icon(Icons.Rounded.PowerSettingsNew, null, tint = fg, modifier = Modifier.size(size * 0.32f))
        }
        ConnectStyle.RING -> Box(
            Modifier.size(size * 0.86f).then(tap).clip(CircleShape).border(10.dp, edge, CircleShape), Alignment.Center
        ) { Icon(Icons.Rounded.PowerSettingsNew, null, tint = if (live || busy) c.accent else c.inkSub, modifier = Modifier.size(size * 0.30f)) }
        ConnectStyle.ICON -> Box(
            Modifier.size(size * 0.55f).then(tap).clip(Mad.metrics.shape(34.dp)).background(fill)
                .border(1.dp, rim, Mad.metrics.shape(34.dp)),
            Alignment.Center
        ) { Icon(Icons.Rounded.PowerSettingsNew, null, tint = fg, modifier = Modifier.size(size * 0.26f)) }
        ConnectStyle.SWITCH -> Box(
            Modifier.width(size * 1.06f).height(size * 0.55f).then(tap).clip(CircleShape).background(if (live || busy) c.accent else c.fill)
                .padding(8.dp),
            contentAlignment = if (live) Alignment.CenterEnd else Alignment.CenterStart
        ) {
            Box(Modifier.size(size * 0.55f - 16.dp).clip(CircleShape).background(Color.White), Alignment.Center) {
                Icon(Icons.Rounded.PowerSettingsNew, null, tint = if (live || busy) c.accent else c.inkSub, modifier = Modifier.size(size * 0.2f))
            }
        }
        else -> {
            val pill = style == ConnectStyle.PILL
            val shape = if (pill) CircleShape else Mad.metrics.shape(24.dp)
            Row(
                (if (pill) Modifier.width(size * 1.35f) else Modifier.fillMaxWidth()).height(if (pill) 84.dp else 76.dp)
                    .then(tap).clip(shape).background(fill).border(1.dp, rim, shape),
                horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Rounded.PowerSettingsNew, null, tint = fg, modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(10.dp))
                Text(action, style = MaterialTheme.typography.titleMedium, color = fg, maxLines = 1)
            }
        }
    }
}

/** The logo's M, whole, drawn in one colour. The brand mark in the Home bar. */
@Composable
fun MadMark(width: Dp, color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(width, width * (M_BOTTOM - M_TOP) / (M_RIGHT - M_LEFT))) {
        val scale = this.size.width / (M_RIGHT - M_LEFT)
        drawPath(halfPath(LEFT_HALF, scale, 0f, 0f, 0f), color)
        drawPath(halfPath(RIGHT_HALF, scale, 0f, 0f, 0f), color)
    }
}
