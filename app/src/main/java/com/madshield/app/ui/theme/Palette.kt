package com.madshield.app.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.core.graphics.ColorUtils
import com.madshield.app.core.ConnectSize
import com.madshield.app.core.HomeLayout
import com.madshield.app.core.SurfaceStyle
import com.madshield.app.core.TabBarStyle
import com.madshield.app.core.UiDensity
import com.madshield.app.core.UiFont

enum class DarkMode { SYSTEM, LIGHT, DARK }

/** Shape of the Home connect button. BLOB is the original scalloped button and stays the default. */
enum class ConnectStyle { BLOB, PILL, HERO, RING, BAR, ICON, SWITCH;

    companion object {
        fun fromStored(name: String?): ConnectStyle =
            name?.let { n -> entries.firstOrNull { it.name == n } } ?: BLOB
    }
}

/** Appearance only; never touches the tunnel. */
data class UiPrefs(
    val themeId: String = Palettes.DEFAULT_ID,
    val darkMode: DarkMode = DarkMode.SYSTEM,
    val amoled: Boolean = false,
    /** ARGB of the user-picked colour; only used while [themeId] is [Palettes.CUSTOM_ID]. */
    val customColor: Int = 0,
    val connectStyle: ConnectStyle = ConnectStyle.BLOB,
    // Appearance studio: the person's own choices (see core/UiOptions.kt). Defaults are the designed look.
    val surface: SurfaceStyle = SurfaceStyle.EDGE,
    val corner: Int = 100,
    val density: UiDensity = UiDensity.COMFORTABLE,
    val textScale: Int = 100,
    val font: UiFont = UiFont.MADSHIELD,
    val connectSize: ConnectSize = ConnectSize.MEDIUM,
    val tabBar: TabBarStyle = TabBarStyle.FLOATING,
    val tabLabels: Boolean = true,
    val homeLayout: HomeLayout = HomeLayout(),
    val homeGlow: Boolean = true
)

/**
 * A colour theme is three seed colours, like the connect / download / upload
 * accents of the ZedSecure themes this look is modelled on. Everything else
 * (surfaces, containers, text) is derived from them in [PaletteScheme], so each
 * theme stays coherent in both light and dark.
 */
data class Palette(
    val id: String,
    val name: String,
    val primary: Color,
    val secondary: Color,
    val tertiary: Color
)

object Palettes {
    const val DEFAULT_ID = "madshield"
    /** The default before the 1.22 design; a stored "aurora" from an older version is read as the new default once. */
    const val LEGACY_DEFAULT_ID = "aurora"

    val ALL: List<Palette> = listOf(
        Palette("madshield", "MadShield", Color(0xFF6D3BFF), Color(0xFFB48CFF), Color(0xFFE05CFF)),
        Palette("aurora", "Aurora", Color(0xFF12A594), Color(0xFF4FE3D8), Color(0xFFB49BFF)),
        Palette("ember", "Ember", Color(0xFFE07A1F), Color(0xFFFFB870), Color(0xFFFF8A65)),
        Palette("midnight", "Midnight", Color(0xFF2563EB), Color(0xFF7FB2FF), Color(0xFF9BC4FF)),
        Palette("sakura", "Sakura", Color(0xFFD9407A), Color(0xFFFFA8C5), Color(0xFFFFC2D6)),
        Palette("citrus", "Citrus", Color(0xFF9BC91F), Color(0xFFC7F24E), Color(0xFF8FD14F)),
        Palette("moss", "Moss", Color(0xFF10B981), Color(0xFF6EE7A8), Color(0xFF34D399)),
        Palette("tokyo", "Tokyo", Color(0xFF7AA2F7), Color(0xFFBB9AF7), Color(0xFF9AA5CE)),
        Palette("solar", "Solar", Color(0xFFFFC107), Color(0xFFFFD54F), Color(0xFFFFB300)),
        Palette("mono", "Mono", Color(0xFF8E8E96), Color(0xFFE4E4E7), Color(0xFFB4B4BB)),
    )

    fun byId(id: String?): Palette = ALL.firstOrNull { it.id == id } ?: ALL.first()

    const val CUSTOM_ID = "custom"

    /** A palette built from one picked colour: the other two seeds are the same colour with its hue turned. */
    fun custom(argb: Int): Palette {
        val hsl = FloatArray(3)
        ColorUtils.colorToHSL(argb, hsl)
        fun turned(deg: Float) = Color(
            ColorUtils.HSLToColor(
                floatArrayOf((hsl[0] + deg + 360f) % 360f, hsl[1].coerceIn(0.45f, 1f), hsl[2].coerceIn(0.40f, 0.70f))
            )
        )
        return Palette(CUSTOM_ID, "Custom", Color(argb), turned(30f), turned(-40f))
    }
}

object PaletteScheme {

    private fun hsl(c: Color): FloatArray =
        FloatArray(3).also { ColorUtils.colorToHSL(c.toArgb(), it) }

    private fun hslColor(h: Float, s: Float, l: Float): Color =
        Color(ColorUtils.HSLToColor(floatArrayOf(h.mod(360f), s.coerceIn(0f, 1f), l.coerceIn(0f, 1f))))

    private fun contrast(a: Color, b: Color): Double = ColorUtils.calculateContrast(a.toArgb(), b.toArgb())

    /**
     * [c] moved lighter or darker (by steps of lightness, hue and saturation kept) until it reads at [ratio]:1 on [bg].
     * This is why a colour the person picks can never produce unreadable text: the accent is corrected, not trusted.
     */
    fun readable(c: Color, bg: Color, ratio: Double, lighter: Boolean): Color {
        if (contrast(c, bg) >= ratio) return c
        val f = hsl(c)
        var l = f[2]
        repeat(60) {
            l = if (lighter) l + 0.015f else l - 0.015f
            val t = hslColor(f[0], f[1], l)
            if (contrast(t, bg) >= ratio || l <= 0f || l >= 1f) return t
        }
        return hslColor(f[0], f[1], l)
    }

    fun on(c: Color): Color {
        val dark = Color(0xFF120B22)
        return if (contrast(Color.White, c) >= contrast(dark, c)) Color.White else dark
    }

    /** The semantic colours. Fixed, never taken from the theme: green must mean "good" in every theme. */
    fun semantic(dark: Boolean, card: Color): Triple<Color, Color, Color> {
        val ok = readable(if (dark) Color(0xFF4ADE9C) else Color(0xFF12794F), card, 4.5, dark)
        val warn = readable(if (dark) Color(0xFFF2B455) else Color(0xFF9A5B00), card, 4.5, dark)
        val bad = readable(if (dark) Color(0xFFFF8A80) else Color(0xFFC62828), card, 4.5, dark)
        return Triple(ok, warn, bad)
    }

    /**
     * The colour scheme and the extra tokens, built from a palette's three seeds. Surfaces are grouped-list style: a
     * quiet tinted background and cards that are one step off it (white on light, one step lighter on dark), so a card
     * is seen by its surface, edge and spacing rather than by a shadow.
     */
    fun build(p: Palette, dark: Boolean, amoled: Boolean, surface: com.madshield.app.core.SurfaceStyle = com.madshield.app.core.SurfaceStyle.EDGE): Pair<ColorScheme, MadColors> {
        val h = hsl(p.primary)[0]
        val s = hsl(p.primary)[1].coerceIn(0.4f, 1f)
        val sh = hsl(p.secondary)[0]
        val th = hsl(p.tertiary)[0]
        fun n(l: Float, sat: Float = 0.14f) = hslColor(h, sat, l)

        val bg = if (dark) (if (amoled) Color.Black else n(0.055f, 0.22f)) else n(0.955f, 0.22f)
        val card = if (dark) (if (amoled) n(0.075f, 0.2f) else n(0.10f, 0.2f)) else Color.White
        val raised = if (dark) (if (amoled) n(0.11f, 0.2f) else n(0.145f, 0.2f)) else n(0.925f, 0.2f)
        val fill = if (dark) (if (amoled) n(0.14f, 0.18f) else n(0.185f, 0.18f)) else n(0.90f, 0.18f)
        val ink = if (dark) n(0.95f, 0.14f) else n(0.09f, 0.2f)
        val inkSub = readable(if (dark) n(0.72f, 0.1f) else n(0.38f, 0.1f), card, 4.5, dark)
        val inkFaint = readable(if (dark) n(0.56f, 0.08f) else n(0.52f, 0.08f), card, 3.0, dark)

        val seed = hslColor(h, s, if (dark) 0.70f else 0.46f)
        val accent = readable(seed, card, 4.5, dark)
        val accentInk = on(accent)
        val accent2 = readable(hslColor(sh, hsl(p.secondary)[1].coerceIn(0.4f, 1f), if (dark) 0.76f else 0.46f), card, 3.0, dark)
        val accent3 = readable(hslColor(th, hsl(p.tertiary)[1].coerceIn(0.4f, 1f), if (dark) 0.76f else 0.46f), card, 3.0, dark)
        val soft = accent.copy(alpha = if (dark) 0.20f else 0.11f)
        val container = if (dark) hslColor(h, s * 0.7f, 0.22f) else hslColor(h, s * 0.9f, 0.90f)
        val onContainer = readable(if (dark) hslColor(h, 0.8f, 0.92f) else hslColor(h, s, 0.18f), container, 7.0, dark)
        val line = if (dark) Color.White.copy(alpha = 0.09f) else hslColor(h, 0.3f, 0.2f).copy(alpha = 0.10f)
        val (ok, warn, bad) = semantic(dark, card)

        val colors = MadColors(
            bg = bg, card = if (surface == com.madshield.app.core.SurfaceStyle.TINTED) tint(card, accent, if (dark) 0.07f else 0.045f) else card,
            raised = raised, fill = fill, line = line, ink = ink, inkSub = inkSub, inkFaint = inkFaint,
            accent = accent, onAccent = accentInk, accentSoft = soft, accent2 = accent2, accent3 = accent3,
            ok = ok, warn = warn, danger = bad,
            rimTop = if (dark) Color.White.copy(alpha = 0.22f) else Color.White,
            rimBottom = if (dark) Color.Black.copy(alpha = 0.55f) else hslColor(h, 0.4f, 0.15f).copy(alpha = 0.16f),
            glass = (if (dark) n(0.14f, 0.2f) else Color.White).copy(alpha = 0.94f),
            dark = dark
        )
        val errBg = if (dark) Color(0xFF3A1412) else Color(0xFFFFE3E0)
        val base = if (dark) darkColorScheme() else lightColorScheme()
        val scheme = base.copy(
            primary = accent, onPrimary = accentInk, primaryContainer = container, onPrimaryContainer = onContainer,
            secondary = accent2, onSecondary = on(accent2), secondaryContainer = fill, onSecondaryContainer = ink,
            tertiary = accent3, onTertiary = on(accent3), tertiaryContainer = container, onTertiaryContainer = onContainer,
            background = bg, onBackground = ink, surface = bg, onSurface = ink,
            surfaceVariant = fill, onSurfaceVariant = inkSub, surfaceTint = accent,
            surfaceDim = bg, surfaceBright = card, surfaceContainerLowest = bg, surfaceContainerLow = card,
            surfaceContainer = colors.card, surfaceContainerHigh = raised, surfaceContainerHighest = fill,
            outline = inkFaint, outlineVariant = line,
            error = bad, onError = on(bad), errorContainer = errBg, onErrorContainer = readable(bad, errBg, 4.5, dark)
        )
        return scheme to colors
    }

    private fun tint(base: Color, with: Color, amount: Float): Color =
        Color(ColorUtils.blendARGB(base.toArgb(), with.toArgb(), amount))
}
