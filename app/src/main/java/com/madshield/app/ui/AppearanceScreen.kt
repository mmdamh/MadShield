package com.madshield.app.ui

import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.graphics.ColorUtils
import com.madshield.app.R
import com.madshield.app.core.AppLanguage
import com.madshield.app.core.ConnectSize
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.HexColor
import com.madshield.app.core.HomeBlock
import com.madshield.app.core.SurfaceStyle
import com.madshield.app.core.TabBarStyle
import com.madshield.app.core.UiDensity
import com.madshield.app.core.UiFont
import com.madshield.app.core.UiRanges
import com.madshield.app.ui.components.ConnectControl
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadMark
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSlider
import com.madshield.app.ui.components.MadSwitch
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.Tab
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.theme.ConnectStyle
import com.madshield.app.ui.theme.DarkMode
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.MadShieldTheme
import com.madshield.app.ui.theme.Palettes
import com.madshield.app.ui.theme.UiPrefs
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadTone

/**
 * The Appearance studio. Everything here only changes what is drawn: no setting on this page is read by the tunnel,
 * a service or the routing code. The preview at the top is built from the real components and follows a change at
 * once, also while a slider is still being dragged (the value is saved when the finger lifts, not on every pixel).
 */
@Composable
fun AppearanceScreen(
    uiPrefs: UiPrefs,
    onUpdateUi: ((UiPrefs) -> UiPrefs) -> Unit,
    onBack: () -> Unit
) {
    // Values being dragged: they reach the preview now and storage on release.
    var pendingHue by remember { mutableStateOf<Float?>(null) }
    var pendingCorner by remember { mutableStateOf<Int?>(null) }
    val shown = uiPrefs.copy(
        themeId = if (pendingHue != null) Palettes.CUSTOM_ID else uiPrefs.themeId,
        customColor = pendingHue?.let { hueColor(it) } ?: uiPrefs.customColor,
        corner = pendingCorner ?: uiPrefs.corner
    )
    var askReset by remember { mutableStateOf(false) }

    MadScreen(title = stringResource(R.string.sec_appearance), onBack = onBack) {
        Preview(shown)

        // ---------------------------------------------------------------- language
        val ctx = LocalContext.current
        var lang by remember { mutableStateOf(AppLanguage.get(ctx)) }
        MadGroup(header = stringResource(R.string.lbl_language)) {
            MadPad {
                // Empty = follow the phone (default). Changing it restarts this screen once, nothing else.
                MadSegments(
                    options = listOf(
                        MadSeg(AppLanguage.SYSTEM, stringResource(R.string.lang_system)),
                        MadSeg(AppLanguage.FA, stringResource(R.string.lang_fa)),
                        MadSeg(AppLanguage.EN, stringResource(R.string.lang_en))
                    ),
                    selected = lang, label = stringResource(R.string.lbl_language),
                    onSelect = { v ->
                        if (v != lang) {
                            lang = v
                            AppLanguage.set(ctx, v)
                            ctx.findActivity()?.recreate()
                        }
                    }
                )
            }
        }

        // ---------------------------------------------------------------- colour
        MadGroup(header = stringResource(R.string.lbl_palette)) {
            val customOn = uiPrefs.themeId == Palettes.CUSTOM_ID
            MadPad {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Palettes.ALL.forEach { p ->
                        Swatch(
                            name = p.name, on = p.id == uiPrefs.themeId && pendingHue == null,
                            brush = Brush.linearGradient(listOf(p.primary, p.tertiary))
                        ) { onUpdateUi { it.copy(themeId = p.id) } }
                    }
                    val picked = hueColor(pendingHue ?: hueOf(uiPrefs.customColor))
                    Swatch(
                        name = stringResource(R.string.palette_custom), on = customOn,
                        brush = if (customOn && uiPrefs.customColor != 0 || pendingHue != null) {
                            Brush.linearGradient(listOf(Color(pendingHue?.let { hueColor(it) } ?: uiPrefs.customColor), Color(pendingHue?.let { hueColor(it) } ?: uiPrefs.customColor)))
                        } else {
                            Brush.sweepGradient(listOf(Color.Red, Color.Yellow, Color.Green, Color.Cyan, Color.Blue, Color.Magenta, Color.Red))
                        }
                    ) {
                        onUpdateUi { it.copy(themeId = Palettes.CUSTOM_ID, customColor = if (it.customColor != 0) it.customColor else picked) }
                    }
                }
            }
            if (customOn) {
                MadDivider()
                MadPad {
                    // The hue is local while dragging and saved once on release: no storage write per pixel.
                    MadSlider(
                        value = pendingHue ?: hueOf(uiPrefs.customColor), onChange = { pendingHue = it }, range = 0f..359f,
                        onFinished = {
                            pendingHue?.let { h -> onUpdateUi { it.copy(customColor = hueColor(h)) } }
                            pendingHue = null
                        }
                    )
                    var hex by remember(uiPrefs.customColor) { mutableStateOf(HexColor.format(uiPrefs.customColor.takeIf { it != 0 } ?: hueColor(200f))) }
                    val parsed = HexColor.parse(hex)
                    MadTextField(
                        hex, { v ->
                            hex = v
                            HexColor.parse(v)?.let { c -> onUpdateUi { it.copy(customColor = c) } }
                        },
                        modifier = Modifier.padding(top = 8.dp), label = stringResource(R.string.ui_hex),
                        mono = true, ltrText = true, error = parsed == null
                    )
                    if (parsed == null) MadNotice(stringResource(R.string.ui_hex_invalid), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                }
            }
            MadDivider()
            MadPad {
                Label(stringResource(R.string.lbl_dark_mode))
                MadSegments(
                    options = listOf(
                        MadSeg(DarkMode.SYSTEM, stringResource(R.string.dark_system)),
                        MadSeg(DarkMode.LIGHT, stringResource(R.string.dark_light)),
                        MadSeg(DarkMode.DARK, stringResource(R.string.dark_dark))
                    ),
                    selected = uiPrefs.darkMode, label = stringResource(R.string.lbl_dark_mode),
                    onSelect = { v -> onUpdateUi { it.copy(darkMode = v) } }
                )
            }
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.sw_amoled), uiPrefs.amoled, { v -> onUpdateUi { it.copy(amoled = v) } },
                subtitle = stringResource(R.string.sw_amoled_sub)
            )
        }

        // ---------------------------------------------------------------- shape and spacing
        MadGroup(header = stringResource(R.string.ui_shape_title)) {
            MadPad {
                Label(stringResource(R.string.ui_surface))
                MadSegments(
                    options = listOf(
                        MadSeg(SurfaceStyle.EDGE, stringResource(R.string.ui_surface_edge)),
                        MadSeg(SurfaceStyle.FLAT, stringResource(R.string.ui_surface_flat)),
                        MadSeg(SurfaceStyle.TINTED, stringResource(R.string.ui_surface_tinted))
                    ),
                    selected = uiPrefs.surface, label = stringResource(R.string.ui_surface),
                    onSelect = { v -> onUpdateUi { it.copy(surface = v) } }
                )
            }
            MadDivider()
            MadPad {
                StepSlider(
                    title = stringResource(R.string.ui_corner), value = uiPrefs.corner,
                    min = UiRanges.CORNER_MIN, max = UiRanges.CORNER_MAX, step = UiRanges.CORNER_STEP,
                    onPending = { pendingCorner = it }, onSave = { v -> onUpdateUi { it.copy(corner = UiRanges.corner(v)) } }
                )
            }
            MadDivider()
            MadPad {
                Label(stringResource(R.string.ui_density))
                MadSegments(
                    options = listOf(
                        MadSeg(UiDensity.COMFORTABLE, stringResource(R.string.ui_density_comfortable)),
                        MadSeg(UiDensity.COMPACT, stringResource(R.string.ui_density_compact))
                    ),
                    selected = uiPrefs.density, label = stringResource(R.string.ui_density),
                    onSelect = { v -> onUpdateUi { it.copy(density = v) } }
                )
            }
        }

        // ---------------------------------------------------------------- text
        MadGroup(header = stringResource(R.string.ui_text_title)) {
            MadPad {
                StepSlider(
                    title = stringResource(R.string.ui_text_size), value = uiPrefs.textScale,
                    min = UiRanges.TEXT_MIN, max = UiRanges.TEXT_MAX, step = UiRanges.TEXT_STEP,
                    onPending = {}, onSave = { v -> onUpdateUi { it.copy(textScale = UiRanges.textScale(v)) } }
                )
            }
            MadDivider()
            MadPad {
                Label(stringResource(R.string.ui_font))
                MadSegments(
                    options = listOf(
                        MadSeg(UiFont.MADSHIELD, stringResource(R.string.ui_font_madshield)),
                        MadSeg(UiFont.SYSTEM, stringResource(R.string.ui_font_system))
                    ),
                    selected = uiPrefs.font, label = stringResource(R.string.ui_font),
                    onSelect = { v -> onUpdateUi { it.copy(font = v) } }
                )
            }
        }

        // ---------------------------------------------------------------- connect button
        MadGroup(header = stringResource(R.string.lbl_connect_style)) {
            MadPad {
                MadChips(
                    options = listOf(
                        MadSeg(ConnectStyle.BLOB, stringResource(R.string.cs_blob)),
                        MadSeg(ConnectStyle.PILL, stringResource(R.string.cs_pill)),
                        MadSeg(ConnectStyle.HERO, stringResource(R.string.cs_hero)),
                        MadSeg(ConnectStyle.RING, stringResource(R.string.cs_ring)),
                        MadSeg(ConnectStyle.BAR, stringResource(R.string.cs_bar)),
                        MadSeg(ConnectStyle.ICON, stringResource(R.string.cs_icon)),
                        MadSeg(ConnectStyle.SWITCH, stringResource(R.string.cs_switch))
                    ),
                    selected = uiPrefs.connectStyle, onSelect = { v -> onUpdateUi { it.copy(connectStyle = v) } }
                )
            }
            MadDivider()
            MadPad {
                Label(stringResource(R.string.ui_size))
                MadSegments(
                    options = listOf(
                        MadSeg(ConnectSize.SMALL, stringResource(R.string.ui_size_small)),
                        MadSeg(ConnectSize.MEDIUM, stringResource(R.string.ui_size_medium)),
                        MadSeg(ConnectSize.LARGE, stringResource(R.string.ui_size_large))
                    ),
                    selected = uiPrefs.connectSize, label = stringResource(R.string.ui_size),
                    onSelect = { v -> onUpdateUi { it.copy(connectSize = v) } }
                )
                MadMore(stringResource(R.string.connect_style_help), Modifier.padding(top = 4.dp))
            }
        }

        // ---------------------------------------------------------------- tab bar
        MadGroup(header = stringResource(R.string.ui_nav_title)) {
            MadPad {
                Label(stringResource(R.string.ui_tab_bar))
                MadSegments(
                    options = listOf(
                        MadSeg(TabBarStyle.FLOATING, stringResource(R.string.ui_tab_floating)),
                        MadSeg(TabBarStyle.DOCKED, stringResource(R.string.ui_tab_docked))
                    ),
                    selected = uiPrefs.tabBar, label = stringResource(R.string.ui_tab_bar),
                    onSelect = { v -> onUpdateUi { it.copy(tabBar = v) } }
                )
            }
            MadDivider()
            MadSwitchRow(stringResource(R.string.ui_tab_labels), uiPrefs.tabLabels, { v -> onUpdateUi { it.copy(tabLabels = v) } })
        }

        // ---------------------------------------------------------------- home layout
        MadGroup(header = stringResource(R.string.ui_home_title), footer = stringResource(R.string.ui_home_hint)) {
            val order = uiPrefs.homeLayout.order
            order.forEachIndexed { i, block ->
                if (i > 0) MadDivider()
                val name = blockName(block)
                MadRow(
                    name, chevron = false,
                    trailing = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            MadIconButton(
                                Icons.Rounded.KeyboardArrowUp, stringResource(R.string.ui_move_up, name),
                                onClick = { onUpdateUi { it.copy(homeLayout = it.homeLayout.move(block, -1)) } }, enabled = i > 0
                            )
                            MadIconButton(
                                Icons.Rounded.KeyboardArrowDown, stringResource(R.string.ui_move_down, name),
                                onClick = { onUpdateUi { it.copy(homeLayout = it.homeLayout.move(block, 1)) } }, enabled = i < order.lastIndex
                            )
                            Spacer(Modifier.width(6.dp))
                            MadSwitch(
                                checked = block !in uiPrefs.homeLayout.hidden,
                                onChange = { v -> onUpdateUi { it.copy(homeLayout = it.homeLayout.setShown(block, v)) } },
                                modifier = Modifier.semantics { contentDescription = name }
                            )
                        }
                    }
                )
            }
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.ui_glow), uiPrefs.homeGlow, { v -> onUpdateUi { it.copy(homeGlow = v) } },
                subtitle = stringResource(R.string.ui_glow_sub)
            )
        }

        // ---------------------------------------------------------------- reset
        MadGroup(footer = stringResource(R.string.battery_motion_note)) {
            MadRow(stringResource(R.string.ui_reset), danger = true, chevron = false, onClick = { askReset = true })
        }
    }

    if (askReset) {
        MadDialog(
            onDismiss = { askReset = false },
            title = stringResource(R.string.ui_reset_title),
            message = stringResource(R.string.ui_reset_msg),
            confirmText = stringResource(R.string.ui_reset_confirm),
            destructive = true,
            onConfirm = {
                askReset = false
                onUpdateUi { UiPrefs() }
            }
        )
    }
}

@Composable
private fun blockName(b: HomeBlock): String = stringResource(
    when (b) {
        HomeBlock.TRAFFIC -> R.string.ui_block_traffic
        HomeBlock.DETAILS -> R.string.ui_block_details
        HomeBlock.SHORTCUTS -> R.string.ui_block_shortcuts
    }
)

/** Small title over a control inside a group. */
@Composable
private fun Label(text: String) {
    Text(
        text, style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink,
        modifier = Modifier.padding(bottom = 10.dp)
    )
}

/**
 * A slider that moves in fixed steps and shows its value as a percentage. The value is local while the finger is down
 * ([onPending] lets the preview follow) and saved once on release.
 */
@Composable
private fun StepSlider(
    title: String,
    value: Int,
    min: Int,
    max: Int,
    step: Int,
    onPending: (Int?) -> Unit,
    onSave: (Int) -> Unit
) {
    var drag by remember { mutableStateOf<Float?>(null) }
    val now = drag?.let { Math.round(it) } ?: value
    Row(Modifier.fillMaxWidth().padding(bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink)
        Text("$now%", style = MaterialTheme.typography.bodyLarge, color = Mad.colors.inkSub)
    }
    MadSlider(
        value = drag ?: value.toFloat(),
        onChange = { drag = it; onPending(Math.round(it)) },
        range = min.toFloat()..max.toFloat(),
        steps = (max - min) / step - 1,
        onFinished = {
            val v = drag?.let { Math.round(it) }
            drag = null
            onPending(null)
            if (v != null) onSave(v)
        }
    )
}

/** One round colour choice with its name under it; the chosen one carries a check, not only a colour. */
@Composable
private fun Swatch(name: String, on: Boolean, brush: Brush, onClick: () -> Unit) {
    val c = Mad.colors
    Column(
        Modifier.clip(Mad.metrics.shape(14.dp)).madClick(onClick, role = Role.RadioButton)
            .semantics { selected = on }.padding(horizontal = 6.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            Modifier.size(46.dp).clip(CircleShape).background(brush)
                .border(if (on) 2.5.dp else 1.dp, if (on) c.ink else c.line, CircleShape),
            contentAlignment = Alignment.Center
        ) { if (on) Icon(Icons.Rounded.Check, null, tint = Color.White) }
        Spacer(Modifier.height(4.dp))
        Text(name, style = MaterialTheme.typography.labelSmall, color = if (on) c.ink else c.inkSub, maxLines = 1)
    }
}

/**
 * What the choices add up to, drawn with the real components inside its own theme so the colours, corners and
 * surface follow the pending values. It shows the idle state only (nothing here animates) and carries one label for
 * screen readers instead of its parts.
 */
@Composable
private fun Preview(prefs: UiPrefs) {
    val label = stringResource(R.string.ui_preview)
    MadShieldTheme(prefs, scaleText = false) {
        val c = Mad.colors
        val shape = Mad.metrics.shape(26.dp)
        Column(
            Modifier.fillMaxWidth().clip(shape).background(c.bg).border(BorderStroke(1.dp, c.line), shape)
                .padding(14.dp).clearAndSetSemantics { contentDescription = label },
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                MadMark(18.dp, c.accent)
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleMedium, color = c.ink)
            }
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                val size = when (prefs.connectSize) { ConnectSize.SMALL -> 84.dp; ConnectSize.MEDIUM -> 100.dp; ConnectSize.LARGE -> 118.dp }
                ConnectControl(ConnectionState.Idle, prefs.connectStyle, size) {}
            }
            MadGroup {
                val palette = if (prefs.themeId == Palettes.CUSTOM_ID && prefs.customColor != 0) stringResource(R.string.palette_custom) else Palettes.byId(prefs.themeId).name
                MadRow(stringResource(R.string.lbl_palette), value = palette, icon = Icons.Rounded.Palette, chevron = true)
                MadDivider(withIcon = true)
                MadSwitchRow(stringResource(R.string.sw_amoled), prefs.amoled, {})
            }
            MiniTabs(prefs)
        }
    }
}

/** A small stand-in for the tab bar: the same four icons in the chosen form, the first one selected. */
@Composable
private fun MiniTabs(prefs: UiPrefs) {
    val c = Mad.colors
    val shape = if (prefs.tabBar == TabBarStyle.FLOATING) CircleShape else Mad.metrics.shape(14.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(c.card).border(BorderStroke(1.dp, c.line), shape).padding(6.dp),
        horizontalArrangement = Arrangement.SpaceEvenly, verticalAlignment = Alignment.CenterVertically
    ) {
        Tab.entries.forEachIndexed { i, t ->
            val on = i == 0
            Column(
                Modifier.weight(1f).clip(CircleShape).background(if (on) c.accentSoft else Color.Transparent).padding(vertical = 6.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Icon(t.icon, null, tint = if (on) c.accent else c.inkSub, modifier = Modifier.size(22.dp))
                if (prefs.tabLabels) Text(stringResource(t.labelRes), style = MaterialTheme.typography.labelSmall, color = if (on) c.accent else c.inkSub, maxLines = 1)
            }
        }
    }
}

private fun hueOf(argb: Int): Float {
    if (argb == 0) return 200f
    val hsl = FloatArray(3)
    ColorUtils.colorToHSL(argb, hsl)
    return hsl[0]
}

private fun hueColor(hue: Float): Int = ColorUtils.HSLToColor(floatArrayOf(hue, 0.62f, 0.40f))

private fun Context.findActivity(): android.app.Activity? {
    var c: Context = this
    while (c is ContextWrapper) {
        if (c is android.app.Activity) return c
        c = c.baseContext
    }
    return null
}
