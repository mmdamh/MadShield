package com.madshield.app.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.Chain
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.Protocol
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconTile
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSearchField
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.theme.Mad
import java.util.Locale

/**
 * The exit profile: Direct (the WARP exit itself), Psiphon (with a country), Tor, or your own link(s).
 *
 * One selector, and under it ONE panel that shows only the chosen profile: what you are using right now and the one
 * action that profile has (change country / pick a link). The long explanations sit behind "More info". The Psiphon
 * country list is a searchable sheet.
 *
 * The behaviour is exactly as before: the choice is the same setting (privacyChain / psiphonRegion) and is read when a
 * connection starts. Psiphon, Tor and Link carry TCP only and need a fixed WARP protocol, so picking one while the
 * protocol is "Smart" moves the protocol to MASQUE over HTTP/2 (TCP, which is what they need anyway).
 */
@Composable
fun ExitSection(
    config: EngineConfig,
    state: ConnectionState,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    header: String
) {
    val selected = config.effectiveChain
    // MASQUE-2 chains only to your own link (Psiphon and Tor do not fit it), and it has no WARP protocol to move.
    val m2 = config.engineKind == EngineKind.MASQUE2
    var picker by rememberSaveable { mutableStateOf(false) }

    fun select(chain: PrivacyChain) = onUpdate { cfg ->
        val needsFixedProtocol = !m2 && chain != PrivacyChain.NONE && cfg.protocol == Protocol.SMART
        cfg.copy(privacyChain = chain, protocol = if (needsFixedProtocol) Protocol.MASQUE_H2 else cfg.protocol)
    }

    MadGroup(header = header, footer = if (state !is ConnectionState.Idle) stringResource(R.string.profile_apply_next) else null) {
        MadPad {
            MadSegments(
                options = if (m2) listOf(
                    MadSeg(PrivacyChain.NONE, stringResource(R.string.profile_direct)),
                    MadSeg(PrivacyChain.SINGBOX, stringResource(R.string.profile_custom))
                ) else listOf(
                    MadSeg(PrivacyChain.NONE, stringResource(R.string.profile_direct)),
                    MadSeg(PrivacyChain.PSIPHON, stringResource(R.string.profile_psiphon)),
                    MadSeg(PrivacyChain.TOR, stringResource(R.string.profile_tor)),
                    MadSeg(PrivacyChain.SINGBOX, stringResource(R.string.profile_custom))
                ),
                selected = selected,
                onSelect = { select(it) },
                label = header
            )
        }
        MadDivider()
        AnimatedContent(targetState = selected, transitionSpec = { Motion.crossfade }, label = "profile-body") { chain ->
            Column(Modifier.fillMaxWidth()) {
                when (chain) {
                    PrivacyChain.NONE ->
                        MadRow(stringResource(R.string.profile_direct), subtitle = stringResource(R.string.profile_direct_line), icon = Icons.Rounded.Speed)
                    PrivacyChain.PSIPHON -> {
                        val region = Chain.normalizeRegion(config.psiphonRegion)
                        MadRow(
                            region?.let { countryName(it) } ?: stringResource(R.string.region_auto),
                            subtitle = stringResource(R.string.profile_psiphon_line),
                            icon = if (region == null) Icons.Rounded.Language else null,
                            onClick = { picker = true },
                            value = stringResource(R.string.region_change),
                            leadingFlag = region?.let { flagOf(it) }
                        )
                    }
                    PrivacyChain.TOR ->
                        MadRow(stringResource(R.string.profile_tor), subtitle = stringResource(R.string.profile_tor_line), icon = Icons.Rounded.Security)
                    PrivacyChain.SINGBOX -> CustomLinkEditor()
                }
            }
        }
        MadDivider()
        MadPad(vertical = 8.dp) {
            MadMore(
                stringResource(
                    when (selected) {
                        PrivacyChain.NONE -> R.string.chain_help
                        PrivacyChain.PSIPHON -> R.string.chain_psiphon_help
                        PrivacyChain.TOR -> R.string.chain_tor_help
                        PrivacyChain.SINGBOX -> R.string.chain_singbox_help
                    }
                )
            )
            if (selected != PrivacyChain.NONE && !m2) {
                Text(
                    stringResource(R.string.profile_protocol_note),
                    style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub,
                    modifier = Modifier.padding(bottom = 4.dp)
                )
            }
        }
    }

    if (picker) {
        MadSheet(onDismiss = { picker = false }, title = stringResource(R.string.lbl_psiphon_region), fullHeight = true) {
            CountryPicker(
                current = Chain.normalizeRegion(config.psiphonRegion),
                onPick = { code ->
                    onUpdate { it.copy(psiphonRegion = code) }
                    picker = false
                }
            )
        }
    }
}

/** The Psiphon exit country list: searchable by name (in the app's language) or by code, "Automatic" first. */
@Composable
internal fun CountryPicker(
    current: String?, onPick: (String?) -> Unit, allowAuto: Boolean = true,
    codes: List<String> = Chain.REGIONS, autoLabel: Int = R.string.region_auto
) {
    var query by remember { mutableStateOf("") }
    val all = remember(codes) {
        val collator = java.text.Collator.getInstance(Locale.getDefault())
        codes.map { it to countryName(it) }.sortedWith { a, b -> collator.compare(a.second, b.second) }
    }
    val shown = remember(query, all) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) all else all.filter { it.first.lowercase().contains(q) || it.second.lowercase().contains(q) }
    }
    Column(Modifier.fillMaxWidth().fillMaxHeight(0.88f).padding(horizontal = 16.dp)) {
        // A handful of countries needs no search field.
        if (codes.size > 8) {
            MadSearchField(query, { query = it }, stringResource(R.string.region_search))
            Spacer(Modifier.size(10.dp))
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
            if (query.isBlank() && allowAuto) {
                item(key = "auto") { CountryRow(null, stringResource(autoLabel), current == null, null) { onPick(null) } }
            }
            items(shown, key = { it.first }) { (code, name) ->
                CountryRow(flagOf(code), name, current == code, code) { onPick(code) }
            }
            item(key = "end") { Spacer(Modifier.navigationBarsPadding().size(24.dp)) }
        }
    }
}

@Composable
private fun CountryRow(flag: String?, name: String, on: Boolean, code: String?, onClick: () -> Unit) {
    val c = Mad.colors
    Row(
        Modifier.fillMaxWidth().heightIn(min = 52.dp)
            .madClick(onClick, role = Role.RadioButton)
            .semantics { selected = on }
            .padding(horizontal = 6.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(40.dp), contentAlignment = Alignment.Center) {
            if (flag != null) Text(flag, style = MaterialTheme.typography.titleLarge)
            else Icon(Icons.Rounded.Language, null, tint = c.inkSub)
        }
        Spacer(Modifier.width(8.dp))
        Text(name, style = MaterialTheme.typography.bodyLarge.followLayout(), color = c.ink, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (code != null) Text(code, style = MaterialTheme.typography.labelMedium, color = c.inkSub)
        Box(Modifier.width(36.dp), contentAlignment = Alignment.Center) {
            if (on) Icon(Icons.Rounded.Check, null, tint = c.accent, modifier = Modifier.size(20.dp))
        }
    }
}

/** "DE" -> its flag emoji. */
internal fun flagOf(code: String): String =
    String(code.map { Character.toChars(0x1F1E6 + (it - 'A')) }.flatMap { it.asList() }.toCharArray())

/** "DE" -> "Germany" / "آلمان", in the app's language; falls back to the code if the system has no name for it. */
internal fun countryName(code: String): String {
    val name = Locale("", code).getDisplayCountry(Locale.getDefault())
    return if (name.isBlank() || name.equals(code, ignoreCase = true)) code else name
}
