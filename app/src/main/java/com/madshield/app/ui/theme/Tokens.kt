package com.madshield.app.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.core.SurfaceStyle
import com.madshield.app.core.UiDensity

/**
 * Everything the screens draw with that Material's ColorScheme has no slot for. One object, built once per theme
 * change in [PaletteScheme.build]; screens never hold a literal colour.
 */
@Immutable
data class MadColors(
    val bg: Color, val card: Color, val raised: Color, val fill: Color, val line: Color,
    val ink: Color, val inkSub: Color, val inkFaint: Color,
    val accent: Color, val onAccent: Color, val accentSoft: Color, val accent2: Color, val accent3: Color,
    val ok: Color, val warn: Color, val danger: Color,
    /** The lit top edge and shaded bottom edge of a raised object (the "defined edge" of the material). */
    val rimTop: Color, val rimBottom: Color,
    /** A mostly opaque tint for floating bars and sheets; no real blur is behind it, so it stays legible everywhere. */
    val glass: Color,
    val dark: Boolean
)

/** The person's shape and spacing choices, as numbers the kit multiplies by. */
@Immutable
class MadMetrics(
    val cornerPercent: Int = 100,
    val density: UiDensity = UiDensity.COMFORTABLE,
    val surface: SurfaceStyle = SurfaceStyle.EDGE
) {
    /** A designed radius scaled by the person's roundness setting. */
    fun r(base: Dp): Dp = (base.value * cornerPercent / 100f).dp

    fun shape(base: Dp) = RoundedCornerShape(r(base))

    /** Height of a list row. Never under the 48 dp touch target, and rows grow with the font size. */
    val rowMin: Dp get() = if (density == UiDensity.COMPACT) 48.dp else 54.dp
    val rowPadV: Dp get() = if (density == UiDensity.COMPACT) 8.dp else 11.dp
    val gap: Dp get() = if (density == UiDensity.COMPACT) 14.dp else 20.dp
    val edge: Boolean get() = surface == SurfaceStyle.EDGE
}

val LocalMadColors = compositionLocalOf<MadColors> { error("MadShieldTheme missing") }
val LocalMadMetrics = compositionLocalOf { MadMetrics() }

object Mad {
    val colors: MadColors @Composable @ReadOnlyComposable get() = LocalMadColors.current
    val metrics: MadMetrics @Composable @ReadOnlyComposable get() = LocalMadMetrics.current
}
