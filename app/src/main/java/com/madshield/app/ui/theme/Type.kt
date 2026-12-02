package com.madshield.app.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import com.madshield.app.R
import com.madshield.app.core.UiFont

/**
 * Inter for Latin text and Estedad for Persian/Arabic script, both bundled
 * (SIL OFL, see THIRD_PARTY_FONTS.md). The two are combined per language: Persian
 * gets Estedad with the taller line heights its script needs; every other
 * language gets Inter.
 */
val InterFamily = FontFamily(
    Font(R.font.inter_regular, FontWeight.Normal),
    Font(R.font.inter_medium, FontWeight.Medium),
    Font(R.font.inter_semibold, FontWeight.SemiBold),
    Font(R.font.inter_bold, FontWeight.Bold),
)

val EstedadFamily = FontFamily(
    Font(R.font.estedad_regular, FontWeight.Normal),
    Font(R.font.estedad_medium, FontWeight.Medium),
    Font(R.font.estedad_semibold, FontWeight.SemiBold),
    Font(R.font.estedad_bold, FontWeight.Bold),
)

private val centered = LineHeightStyle(
    alignment = LineHeightStyle.Alignment.Center,
    trim = LineHeightStyle.Trim.None,
)

private fun s(f: FontFamily, w: FontWeight, size: TextUnit, line: TextUnit, track: TextUnit = 0.sp) =
    TextStyle(
        fontFamily = f, fontWeight = w, fontSize = size, lineHeight = line,
        letterSpacing = track, lineHeightStyle = centered
    )

/** Numbers that change (speeds, timers, counters) keep every digit the same width, so they do not shimmer. */
fun TextStyle.tabular(): TextStyle = copy(fontFeatureSettings = "tnum")

/**
 * The scale. Large titles are tight and heavy, body text sits at 16 and nothing is tracked out. Persian gets the same
 * sizes with taller lines and no letter spacing (spacing breaks the joined letters of the script).
 */
private fun scale(f: FontFamily, fa: Boolean): Typography {
    fun st(w: FontWeight, size: Int, line: Int, trackLatin: Float = 0f): TextStyle =
        s(f, w, size.sp, (if (fa) (line + size * 0.35f).toInt() else line).sp, if (fa) 0.sp else trackLatin.sp)
    return Typography(
        displayLarge = st(FontWeight.Bold, 44, 50, -1.0f),
        displayMedium = st(FontWeight.Bold, 36, 42, -0.9f),
        displaySmall = st(FontWeight.Bold, 30, 36, -0.7f),
        headlineLarge = st(FontWeight.Bold, 34, 40, -0.8f),
        headlineMedium = st(FontWeight.Bold, 28, 34, -0.5f),
        headlineSmall = st(FontWeight.SemiBold, 22, 28, -0.3f),
        titleLarge = st(FontWeight.SemiBold, 20, 26, -0.2f),
        titleMedium = st(FontWeight.SemiBold, 17, 22),
        titleSmall = st(FontWeight.Medium, 15, 20),
        bodyLarge = st(FontWeight.Normal, 16, 22),
        bodyMedium = st(FontWeight.Normal, 15, 20),
        bodySmall = st(FontWeight.Normal, 13, 18),
        labelLarge = st(FontWeight.SemiBold, 15, 20),
        labelMedium = st(FontWeight.Medium, 12, 16),
        labelSmall = st(FontWeight.Medium, 11, 14),
    )
}

fun typographyFor(languageTag: String, font: UiFont = UiFont.MADSHIELD): Typography {
    val fa = languageTag.startsWith("fa") || languageTag.startsWith("ar")
    val family = when {
        font == UiFont.SYSTEM -> FontFamily.Default
        fa -> EstedadFamily
        else -> InterFamily
    }
    return scale(family, fa)
}
