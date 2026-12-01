package com.madshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

/** One choice of [SlidingSegments]. */
class SegmentOption<T>(val value: T, val label: String, val icon: ImageVector? = null)

/**
 * A full-width selector with ONE highlight that slides under the choices (a spring). The Route tab has its own,
 * slimmer variants (RouteKit.kt); this one is used by the Connections tab. The highlight is drawn behind the row and its position is read only while drawing,
 * so moving it never recomposes; in a right-to-left layout the row reverses and so does the highlight. With
 * [enabled] false the control is dimmed and ignores taps (used while a connection exists and the choice is locked).
 */
@Composable
fun <T> SlidingSegments(
    options: List<SegmentOption<T>>,
    selected: T,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onSelect: (T) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val index = animateFloatAsState(
        options.indexOfFirst { it.value == selected }.coerceAtLeast(0).toFloat(),
        spring(dampingRatio = 0.8f, stiffness = Spring.StiffnessMediumLow), label = "segments-index"
    )
    val gap = 4.dp
    val pill = cs.primary
    Row(
        modifier
            .fillMaxWidth()
            .graphicsLayer { alpha = if (enabled) 1f else 0.5f }
            .clip(RoundedCornerShape(26.dp))
            .background(cs.surfaceContainerHigh)
            .padding(gap)
            .drawBehind {
                val n = options.size
                val gapPx = gap.toPx()
                val w = (size.width - gapPx * (n - 1)) / n
                var x = index.value * (w + gapPx)
                if (layoutDirection == LayoutDirection.Rtl) x = size.width - w - x
                drawRoundRect(
                    pill, topLeft = Offset(x, 0f), size = Size(w, size.height),
                    cornerRadius = CornerRadius(22.dp.toPx())
                )
            },
        horizontalArrangement = Arrangement.spacedBy(gap)
    ) {
        options.forEach { opt ->
            val on = opt.value == selected
            val fg by animateColorAsState(if (on) cs.onPrimary else cs.onSurfaceVariant, label = "segments-fg")
            Surface(
                onClick = { onSelect(opt.value) },
                enabled = enabled,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .semantics { this.selected = on; role = Role.RadioButton },
                shape = RoundedCornerShape(22.dp),
                color = Color.Transparent,
                contentColor = fg
            ) {
                Column(
                    Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    if (opt.icon != null) {
                        Icon(opt.icon, null, modifier = Modifier.size(22.dp))
                        Spacer(Modifier.height(4.dp))
                    }
                    Text(
                        opt.label, style = MaterialTheme.typography.labelLarge,
                        maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}
