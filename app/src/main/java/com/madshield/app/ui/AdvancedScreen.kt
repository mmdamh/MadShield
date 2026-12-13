package com.madshield.app.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.CertCheck
import com.madshield.app.core.CoreChoices
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.MasqueSni
import com.madshield.app.core.Opener
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.TlsPreset
import com.madshield.app.core.TunEngineId
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadFold
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSlider
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad
import com.madshield.app.vpn.SingBoxTunEngine
import kotlin.math.roundToInt

/**
 * Advanced: the engine's own tuning. The first group is what most people touch (scan, performance, IP version,
 * obfuscation, MTU); the TLS look and the tunnel engine are folded and off by default, so with the defaults nothing
 * new is sent to the core. Every control and every default is the one that was here before.
 */
@Composable
fun AdvancedScreen(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onBack: () -> Unit
) {
    MadScreen(title = stringResource(R.string.sec_advanced), onBack = onBack) {
        EngineGroup(config, onUpdate)
        TlsGroup(config, onUpdate)
        TunEngineGroup(config, onUpdate)
    }
}

/** A title, the choices, and (optionally) the longer explanation behind "More". */
@Composable
private fun <T> OptionPad(
    title: String,
    options: List<MadSeg<T>>,
    selected: T,
    onSelect: (T) -> Unit,
    help: String? = null
) {
    MadPad {
        Text(title, style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink, modifier = Modifier.padding(bottom = 10.dp))
        MadChips(options, selected, onSelect)
        if (help != null) MadMore(help, Modifier.padding(top = 4.dp))
    }
}

@Composable
internal fun Hint(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub)
}

@Composable
private fun EngineGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    MadGroup(header = stringResource(R.string.sec_engine)) {
        OptionPad(
            stringResource(R.string.lbl_scan), CoreChoices.SCAN_MODES.map { MadSeg(it, scanLabel(it)) }, config.scanMode,
            { v -> onUpdate { it.copy(scanMode = v) } }, help = stringResource(R.string.scan_help)
        )
        MadDivider()
        OptionPad(
            stringResource(R.string.lbl_perf),
            listOf(
                MadSeg("auto", stringResource(R.string.perf_auto)),
                MadSeg("medium", stringResource(R.string.perf_medium)),
                MadSeg("low", stringResource(R.string.perf_low))
            ),
            CoreChoices.perfOrDefault(config.perfProfile), { v -> onUpdate { it.copy(perfProfile = v) } },
            help = stringResource(R.string.perf_help)
        )
        MadDivider()
        OptionPad(
            stringResource(R.string.lbl_ip), CoreChoices.IP_MODES.map { MadSeg(it, ipLabel(it)) }, config.ipMode,
            { v -> onUpdate { it.copy(ipMode = v) } }
        )
        MadDivider()
        OptionPad(
            stringResource(R.string.lbl_noize), CoreChoices.NOIZE_PROFILES.map { MadSeg(it, noizeLabel(it)) }, config.noizeProfile,
            { v -> onUpdate { it.copy(noizeProfile = v) } }, help = stringResource(R.string.noize_help)
        )
        MadDivider()
        SwitchWithHelp(stringResource(R.string.sw_fragment), stringResource(R.string.sw_fragment_sub), config.fragment, { v -> onUpdate { it.copy(fragment = v) } })
        MadDivider()
        SwitchWithHelp(stringResource(R.string.sw_ech), stringResource(R.string.sw_ech_sub), config.ech, { v -> onUpdate { it.copy(ech = v) } })
        MadDivider()
        SwitchWithHelp(stringResource(R.string.sw_quick), stringResource(R.string.sw_quick_sub), config.quickReconnect, { v -> onUpdate { it.copy(quickReconnect = v) } })
        MadDivider()
        SwitchWithHelp(stringResource(R.string.mtu_smart), stringResource(R.string.mtu_smart_help), config.mtuAuto, { v -> onUpdate { it.copy(mtuAuto = v) } })
        MadDivider()
        MadPad {
            if (config.mtuAuto) {
                MtuSlider(R.string.mtu_warp, config.mtu, CoreChoices.MAX_MTU) { v -> onUpdate { it.copy(mtu = v) } }
                Spacer(Modifier.height(8.dp))
                MtuSlider(R.string.mtu_foxy, config.foxyMtu, CoreChoices.FOXY_MAX_MTU) { v -> onUpdate { it.copy(foxyMtu = v) } }
            } else {
                MtuSlider(R.string.lbl_mtu, config.mtu, CoreChoices.MAX_MTU) { v -> onUpdate { it.copy(mtu = v) } }
            }
            // What is really used by the engine that is selected now (a protocol can carry less than the slider says).
            val shown = if (config.mtuAuto && config.engineKind == EngineKind.FIREFOX) config.foxyMtu else config.mtu
            if (config.effectiveMtu != shown) {
                MadNotice(stringResource(R.string.mtu_capped, config.effectiveMtu), Modifier.padding(top = 8.dp), tone = MadTone.Warn)
            }
            MadMore(stringResource(if (config.mtuAuto) R.string.mtu_smart_note else R.string.mtu_help), Modifier.padding(top = 4.dp))
            if (config.effectiveChain == PrivacyChain.SINGBOX) {
                Spacer(Modifier.height(12.dp))
                WgMtuSlider(config.wgMtu) { v -> onUpdate { it.copy(wgMtu = v) } }
            }
        }
    }
}

/** One MTU slider. The value is local while dragging and saved once on release: no storage write per step. */
@Composable
private fun MtuSlider(label: Int, stored: Int, max: Int, onSave: (Int) -> Unit) {
    var v by remember(stored) { mutableFloatStateOf(stored.toFloat()) }
    Text(
        stringResource(label, v.roundToInt()),
        style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink,
        modifier = Modifier.padding(bottom = 4.dp)
    )
    MadSlider(
        value = v, onChange = { v = it },
        range = CoreChoices.MIN_MTU.toFloat()..max.toFloat(),
        steps = (max - CoreChoices.MIN_MTU) / 10 - 1,
        onFinished = { onSave(((v / 10f).roundToInt() * 10).coerceIn(CoreChoices.MIN_MTU, max)) }
    )
}

/**
 * update60: MTU of a WireGuard link in the custom chain. 0 (the stored default) means "the link's own value, at most 1200".
 * Local while dragging, saved once on release; the button puts the default back.
 */
@Composable
private fun WgMtuSlider(stored: Int, onSave: (Int) -> Unit) {
    var v by remember(stored) { mutableFloatStateOf((if (stored > 0) stored else CoreChoices.WG_MTU_DEFAULT).toFloat()) }
    var touched by remember(stored) { mutableStateOf(false) }
    Text(
        if (stored <= 0 && !touched) stringResource(R.string.mtu_wg_default) else stringResource(R.string.mtu_wg, v.roundToInt()),
        style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink,
        modifier = Modifier.padding(bottom = 4.dp)
    )
    MadSlider(
        value = v, onChange = { v = it; touched = true },
        range = CoreChoices.WG_MTU_MIN.toFloat()..CoreChoices.WG_MTU_MAX.toFloat(),
        steps = (CoreChoices.WG_MTU_MAX - CoreChoices.WG_MTU_MIN) / 10 - 1,
        onFinished = { onSave(((v / 10f).roundToInt() * 10).coerceIn(CoreChoices.WG_MTU_MIN, CoreChoices.WG_MTU_MAX)) }
    )
    if (stored > 0) {
        MadButton(stringResource(R.string.mtu_wg_reset), onClick = { onSave(0) }, modifier = Modifier.padding(top = 4.dp), kind = MadButtonKind.Tinted)
    }
    MadMore(stringResource(R.string.mtu_wg_help), Modifier.padding(top = 4.dp))
}

/** update19: TLS look and MASQUE server name. Folded and off by default. */
@Composable
private fun TlsGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val sniKind = MasqueSni.kindOf(config.masqueSni)
    val presetLabel = stringResource(
        when (config.tlsPreset) {
            TlsPreset.DEFAULT -> R.string.tls_default
            TlsPreset.CHROME_PLUS -> R.string.tls_chrome_plus
            TlsPreset.FIREFOX -> R.string.tls_firefox
        }
    )
    MadGroup {
        MadFold(
            stringResource(R.string.sec_tls),
            value = if (sniKind == MasqueSni.Kind.DEFAULT) presetLabel else presetLabel + " · " + MasqueSni.names(config.masqueSni).let { names ->
                if (names.size > 1) stringResource(R.string.tls_summary_sni_many, names.size) else stringResource(R.string.tls_summary_sni, config.masqueSni)
            },
            icon = Icons.Rounded.Tune
        ) {
            OptionPad(
                stringResource(R.string.lbl_tls_look),
                listOf(
                    MadSeg(TlsPreset.DEFAULT, stringResource(R.string.tls_default)),
                    MadSeg(TlsPreset.CHROME_PLUS, stringResource(R.string.tls_chrome_plus)),
                    MadSeg(TlsPreset.FIREFOX, stringResource(R.string.tls_firefox))
                ),
                config.tlsPreset, { v -> onUpdate { it.copy(tlsPreset = v) } }
            )
            MadPad(vertical = 0.dp) {
                Hint(
                    stringResource(
                        when (config.tlsPreset) {
                            TlsPreset.DEFAULT -> R.string.tls_help_default
                            TlsPreset.CHROME_PLUS -> R.string.tls_help_chrome
                            TlsPreset.FIREFOX -> R.string.tls_help_firefox
                        }
                    )
                )
            }
            MadDivider()
            var customOpen by remember(config.masqueSni) { mutableStateOf(sniKind == MasqueSni.Kind.CUSTOM) }
            val shownKind = if (customOpen) MasqueSni.Kind.CUSTOM else sniKind
            OptionPad(
                stringResource(R.string.lbl_sni),
                listOf(
                    MadSeg(MasqueSni.Kind.DEFAULT, stringResource(R.string.sni_default)),
                    MadSeg(MasqueSni.Kind.WARP_CLIENT, stringResource(R.string.sni_warp)),
                    MadSeg(MasqueSni.Kind.CUSTOM, stringResource(R.string.sni_custom))
                ),
                shownKind,
                { k ->
                    when (k) {
                        MasqueSni.Kind.DEFAULT -> { customOpen = false; onUpdate { it.copy(masqueSni = "") } }
                        MasqueSni.Kind.WARP_CLIENT -> { customOpen = false; onUpdate { it.copy(masqueSni = MasqueSni.WARP_CLIENT) } }
                        MasqueSni.Kind.CUSTOM -> { customOpen = true }
                    }
                }
            )
            if (shownKind == MasqueSni.Kind.CUSTOM) {
                var text by remember(config.masqueSni) { mutableStateOf(if (sniKind == MasqueSni.Kind.CUSTOM) config.masqueSni else "") }
                val list = MasqueSni.normalizeList(text)
                val valid = list != null
                MadPad(vertical = 0.dp) {
                    MadTextField(text, { text = it }, label = stringResource(R.string.sni_custom_label), ltrText = true, error = text.isNotBlank() && !valid)
                    if (text.isNotBlank() && !valid) MadNotice(stringResource(R.string.sni_invalid), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                    MadButton(
                        stringResource(R.string.action_save),
                        onClick = { onUpdate { it.copy(masqueSni = list ?: "") } },
                        enabled = valid && list != config.masqueSni,
                        modifier = Modifier.padding(top = 8.dp), compact = true
                    )
                }
            }
            MadPad(vertical = 8.dp) {
                if (!MasqueSni.appliesTo(config.protocol)) Hint(stringResource(R.string.sni_not_masque), Modifier.padding(bottom = 4.dp))
                MadMore(stringResource(R.string.tls_info))
            }
            if (MasqueSni.appliesTo(config.protocol)) {
                MadDivider()
                SniCheckPanel(config, onUpdate)
            }
            if (Opener.appliesTo(config.protocol, config.masqueHttp2)) {
                MadDivider()
                OptionPad(
                    stringResource(R.string.lbl_opener),
                    listOf(
                        MadSeg(Opener.AUTO, stringResource(R.string.opener_auto)),
                        MadSeg("stun", "STUN"),
                        MadSeg("quic-v2", "QUIC v2"),
                        MadSeg("off", stringResource(R.string.opener_off))
                    ),
                    Opener.orDefault(config.opener), { v -> onUpdate { it.copy(opener = v) } }, help = stringResource(R.string.opener_help)
                )
            }
            MadDivider()
            OptionPad(
                stringResource(R.string.lbl_cert_check),
                listOf(
                    MadSeg(CertCheck.AUTO, stringResource(R.string.cert_auto)),
                    MadSeg(CertCheck.ON, stringResource(R.string.cert_on)),
                    MadSeg(CertCheck.OFF, stringResource(R.string.cert_off))
                ),
                config.certCheck, { v -> onUpdate { it.copy(certCheck = v) } }
            )
            MadPad(vertical = 0.dp) {
                when (config.certCheck) {
                    CertCheck.AUTO -> Hint(stringResource(R.string.cert_help_auto))
                    CertCheck.ON -> Hint(stringResource(R.string.cert_help_on))
                    CertCheck.OFF -> MadNotice(stringResource(R.string.cert_help_off), tone = MadTone.Danger)
                }
                Spacer(Modifier.height(12.dp))
            }
        }
    }
}

/** update24: tunnel engine (experimental). Folded; hev stays the default and is what runs unless this is changed. */
@Composable
private fun TunEngineGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val ctx = LocalContext.current
    val singTunInBuild = remember { SingBoxTunEngine.isInBuild(ctx) }
    MadGroup {
        MadFold(
            stringResource(R.string.sec_tunengine),
            value = stringResource(if (config.tunEngine == TunEngineId.HEV) R.string.tunengine_hev else R.string.tunengine_singbox),
            icon = Icons.Rounded.Tune
        ) {
            OptionPad(
                stringResource(R.string.lbl_tunengine),
                listOf(
                    MadSeg(TunEngineId.HEV, stringResource(R.string.tunengine_hev)),
                    MadSeg(TunEngineId.SINGBOX_TUN, stringResource(R.string.tunengine_singbox))
                ),
                config.tunEngine, { v -> onUpdate { it.copy(tunEngine = v) } }
            )
            MadPad(vertical = 0.dp) {
                Hint(stringResource(if (config.tunEngine == TunEngineId.HEV) R.string.tunengine_help_hev else R.string.tunengine_help_singbox))
                if (config.tunEngine == TunEngineId.SINGBOX_TUN && !singTunInBuild) {
                    MadNotice(stringResource(R.string.tunengine_missing), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                }
            }
            MadPad(vertical = 8.dp) { MadMore(stringResource(R.string.tunengine_info)) }
        }
    }
}
