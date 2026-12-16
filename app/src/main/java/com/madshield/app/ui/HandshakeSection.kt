package com.madshield.app.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.Chain
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.Handshake
import com.madshield.app.core.HandshakeVia
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.Protocol
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChoice
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.Motion
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Handshake from abroad" on the Route tab: one list of ways, and under it only what the chosen way needs. With a
 * protocol that cannot use it, one line says which can (and the saved choice stays for when it does).
 */
@Composable
fun HandshakeSection(config: EngineConfig, state: ConnectionState, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val supported = Handshake.supported(config.protocol, config.masqueHttp2)
    var picker by rememberSaveable { mutableStateOf(false) }
    var natPicker by rememberSaveable { mutableStateOf(false) }

    MadGroup(
        header = stringResource(R.string.hs_header),
        footer = if (supported && state !is ConnectionState.Idle) stringResource(R.string.profile_apply_next) else null
    ) {
        if (!supported) {
            MadPad {
                val goolOverH2 = config.protocol == Protocol.GOOL
                MadNotice(
                    stringResource(if (goolOverH2) R.string.hs_needs_h3_gool else R.string.hs_needs_h3),
                    actionText = if (goolOverH2) stringResource(R.string.hs_use_h3) else null,
                    onAction = if (goolOverH2) ({ onUpdate { it.copy(masqueHttp2 = false) } }) else null
                )
                MadMore(stringResource(R.string.hs_help))
            }
        } else {
            val wireGuard = config.protocol == Protocol.WIREGUARD
            // The saved choice stays when the protocol cannot use it (Psiphon with WireGuard): it shows as Off, which is what runs.
            val shown = Handshake.effective(config.copy(engineKind = EngineKind.WARP))
            Handshake.viaOptions(config.protocol).forEachIndexed { i, via ->
                if (i > 0) MadDivider()
                MadChoice(
                    title = stringResource(viaTitle(via)), subtitle = stringResource(viaLine(via)),
                    selected = shown == via,
                    onClick = { onUpdate { it.copy(handshakeVia = via) } }
                )
            }
            AnimatedContent(targetState = shown, transitionSpec = { Motion.crossfade }, label = "hs-body") { via ->
                Column(Modifier.fillMaxWidth()) {
                    when (via) {
                        HandshakeVia.OFF -> Unit
                        HandshakeVia.NAT64 -> {
                            MadDivider()
                            val country = Handshake.nat64CountryOrAuto(config.handshakeNat64)
                            MadRow(
                                if (country.isEmpty()) stringResource(R.string.hs_any_country) else countryName(country),
                                value = stringResource(R.string.region_change),
                                leadingFlag = if (country.isEmpty()) null else flagOf(country),
                                onClick = { natPicker = true }
                            )
                            if (country == "DE" && !wireGuard) MadPad(vertical = 8.dp) { MadNotice(stringResource(R.string.hs_nat64_de_note)) }
                            if (country in Handshake.NAT64_UNSURE) MadPad(vertical = 8.dp) { MadNotice(stringResource(R.string.hs_nat64_unsure_note)) }
                        }
                        HandshakeVia.PSIPHON -> {
                            MadDivider()
                            val region = Chain.normalizeRegion(config.handshakeRegion) ?: Handshake.DEFAULT_REGION
                            MadRow(
                                countryName(region), value = stringResource(R.string.region_change),
                                leadingFlag = flagOf(region), onClick = { picker = true }
                            )
                        }
                        HandshakeVia.LINK -> {
                            MadDivider()
                            // With the Link exit chain the editor is already on this page, in "Where traffic leaves".
                            if (config.effectiveChain == PrivacyChain.SINGBOX) {
                                MadPad { MadNotice(stringResource(R.string.hs_link_shared)) }
                            } else {
                                CustomLinkEditor()
                            }
                        }
                        HandshakeVia.PROXY -> {
                            MadDivider()
                            ProxyEditor(onUpdate)
                        }
                    }
                }
            }
            if (wireGuard && shown != HandshakeVia.OFF) {
                MadDivider()
                MadPad(vertical = 8.dp) {
                    MadNotice(stringResource(if (shown == HandshakeVia.NAT64) R.string.hs_wg_nat64_note else R.string.hs_wg_note))
                }
            }
            MadDivider()
            MadPad(vertical = 8.dp) { MadMore(stringResource(R.string.hs_help)) }
        }
    }

    if (natPicker) {
        MadSheet(onDismiss = { natPicker = false }, title = stringResource(R.string.hs_nat64_country), fullHeight = true) {
            CountryPicker(
                current = Handshake.nat64CountryOrAuto(config.handshakeNat64).ifEmpty { null },
                onPick = { code ->
                    onUpdate { it.copy(handshakeNat64 = code.orEmpty()) }
                    natPicker = false
                },
                codes = Handshake.NAT64_COUNTRIES,
                autoLabel = R.string.hs_any_country
            )
        }
    }

    if (picker) {
        MadSheet(onDismiss = { picker = false }, title = stringResource(R.string.lbl_psiphon_region), fullHeight = true) {
            CountryPicker(
                current = Chain.normalizeRegion(config.handshakeRegion),
                onPick = { code ->
                    if (code != null) onUpdate { it.copy(handshakeRegion = code) }
                    picker = false
                },
                allowAuto = false
            )
        }
    }
}

private fun viaTitle(via: HandshakeVia): Int = when (via) {
    HandshakeVia.OFF -> R.string.hs_off
    HandshakeVia.NAT64 -> R.string.hs_nat64
    HandshakeVia.LINK -> R.string.hs_link
    HandshakeVia.PSIPHON -> R.string.hs_psiphon
    HandshakeVia.PROXY -> R.string.hs_proxy
}

private fun viaLine(via: HandshakeVia): Int = when (via) {
    HandshakeVia.OFF -> R.string.hs_off_sub
    HandshakeVia.NAT64 -> R.string.hs_nat64_sub
    HandshakeVia.LINK -> R.string.hs_link_sub
    HandshakeVia.PSIPHON -> R.string.hs_psiphon_sub
    HandshakeVia.PROXY -> R.string.hs_proxy_sub
}

/** The custom helper proxy: kept in the Keystore store (it may hold a password), saved only when it is a valid one. */
@Composable
private fun ProxyEditor(onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val appContext = LocalContext.current.applicationContext
    val store = remember { SettingsStore(appContext) }
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var saved by remember { mutableStateOf<String?>(null) }
    var invalid by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { saved = withContext(Dispatchers.IO) { store.getHandshakeProxy() } }

    MadPad {
        MadTextField(
            value = text, onChange = { text = it; invalid = false; failed = false },
            label = stringResource(R.string.hs_proxy_label), placeholder = "socks5://127.0.0.1:1080",
            supporting = when {
                invalid -> stringResource(R.string.hs_proxy_invalid)
                failed -> stringResource(R.string.hs_proxy_not_saved)
                else -> saved?.let { stringResource(R.string.hs_proxy_saved, Handshake.redact(it)) }
                    ?: stringResource(R.string.hs_proxy_none)
            },
            error = invalid || failed, mono = true, ltrText = true
        )
        Spacer(Modifier.height(8.dp))
        MadButton(
            stringResource(R.string.action_save), kind = MadButtonKind.Tinted, compact = true, enabled = text.isNotBlank(),
            onClick = {
                val proxy = Handshake.normalizeProxy(text)
                if (proxy == null) invalid = true
                else scope.launch {
                    if (withContext(Dispatchers.IO) { store.setHandshakeProxy(proxy) }) {
                        saved = proxy
                        text = ""
                        onUpdate { it.copy(handshakeProxyRev = it.handshakeProxyRev + 1) }
                    } else failed = true
                }
            }
        )
    }
}
