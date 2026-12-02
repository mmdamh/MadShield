package com.madshield.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp

/** Radii of the designed look; [MadMetrics.r] scales them by the person's roundness setting. */
private fun shapesFor(m: MadMetrics) = Shapes(
    extraSmall = RoundedCornerShape(m.r(8.dp)),
    small = RoundedCornerShape(m.r(12.dp)),
    medium = RoundedCornerShape(m.r(16.dp)),
    large = RoundedCornerShape(m.r(22.dp)),
    extraLarge = RoundedCornerShape(m.r(30.dp)),
)

@Composable
fun MadShieldTheme(prefs: UiPrefs = UiPrefs(), scaleText: Boolean = true, content: @Composable () -> Unit) {
    val dark = when (prefs.darkMode) {
        DarkMode.SYSTEM -> isSystemInDarkTheme()
        DarkMode.LIGHT -> false
        DarkMode.DARK -> true
    }
    val built = remember(prefs.themeId, prefs.customColor, dark, prefs.amoled, prefs.surface) {
        val palette =
            if (prefs.themeId == Palettes.CUSTOM_ID && prefs.customColor != 0) Palettes.custom(prefs.customColor)
            else Palettes.byId(prefs.themeId)
        PaletteScheme.build(palette, dark, prefs.amoled && dark, prefs.surface)
    }
    val metrics = remember(prefs.corner, prefs.density, prefs.surface) { MadMetrics(prefs.corner, prefs.density, prefs.surface) }
    val tag = LocalConfiguration.current.locales.get(0)?.toLanguageTag() ?: "en"
    val type = remember(tag, prefs.font) { typographyFor(tag, prefs.font) }
    // The person's text size sits on top of the phone's own font size, so both are honoured.
    val base = LocalDensity.current
    // A preview nested inside an already themed page passes scaleText = false so the size is not applied twice.
    val density = remember(base.density, base.fontScale, prefs.textScale, scaleText) {
        if (scaleText) Density(base.density, base.fontScale * prefs.textScale / 100f) else base
    }
    CompositionLocalProvider(
        LocalMadColors provides built.second,
        LocalMadMetrics provides metrics,
        LocalDensity provides density
    ) {
        MaterialTheme(
            colorScheme = built.first,
            shapes = remember(metrics) { shapesFor(metrics) },
            typography = type,
            content = content
        )
    }
}
