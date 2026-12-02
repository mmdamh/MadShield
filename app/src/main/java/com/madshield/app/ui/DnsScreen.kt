package com.madshield.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.DnsConfig
import com.madshield.app.core.DnsEntry
import com.madshield.app.core.DnsPresets
import com.madshield.app.core.DnsProbe
import com.madshield.app.core.DohPresets
import com.madshield.app.core.DohSpec
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.SocksProbe
import com.madshield.app.core.TunnelConfig
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChoice
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadFold
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.NavClearance
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * DNS tab. Three different things are configured here and the groups say so:
 *  1. Secure DNS (local DoH): names resolved by THIS APP through DoH, in every mode. Independent of the core.
 *  2. DNS servers (AETHER_DNS): plain IPs only, the stock core ignores anything else, so every entry is validated here
 *     and rejected ones are listed instead of vanishing. The speed test queries each one from the phone, not through
 *     the tunnel.
 *  3. The ECH resolver (AETHER_ECH_DNS): the one place the core speaks DoH.
 * A provider list is a list with a check on the chosen row, the same way the protocol list is; the free-text forms sit
 * inside a fold so a person who just wants a provider never sees them. Every control that was here is still here.
 */
@Composable
fun DnsScreen(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    connectionState: ConnectionState = ConnectionState.Idle,
    bottomClearance: Dp = NavClearance
) {
    MadScreen(
        title = stringResource(R.string.nav_dns),
        subtitle = stringResource(R.string.dns_subtitle),
        bottomClearance = bottomClearance
    ) {
        SecureDnsGroup(config, onUpdate, connectionState)
        ResolversGroup(config, onUpdate)
        EchGroup(config, onUpdate)
    }
}

// ------------------------------------------------------------------------------------------------- secure DNS (DoH)

@Composable
private fun SecureDnsGroup(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    connectionState: ConnectionState
) {
    val scope = rememberCoroutineScope()
    var dohText by remember(config.dohResolvers) { mutableStateOf(config.dohResolvers.joinToString("\n")) }
    val dohParsed = remember(dohText) { DohSpec.parseList(dohText) }
    val dohCanonical = dohParsed.valid.map { it.canonical }
    val dohDirty = dohCanonical != config.dohResolvers
    // the one-tap providers, in the same canonical form the list is saved in, so the matching row gets the check
    val providers = remember {
        DohPresets.ALL.map { (name, value) -> name to (DohSpec.parseList(value).valid.firstOrNull()?.canonical ?: value) }
    }
    val current = config.dohResolvers.joinToString("\n")
    val customDoh = config.dohResolvers.isNotEmpty() && current !in providers.map { it.second }
    val activeConfig by AetherController.active.collectAsState()
    var testing by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<Int?>(null) }

    MadGroup(header = stringResource(R.string.sec_doh)) {
        MadSwitchRow(
            stringResource(R.string.doh_sw), config.dohOn,
            onChange = { v -> onUpdate { it.copy(dohOn = v) } },
            subtitle = stringResource(R.string.doh_sw_short), icon = Icons.Rounded.Lock
        )
        MadPad(vertical = 4.dp) { MadMore(stringResource(R.string.doh_sw_sub)) }
        AnimatedVisibility(visible = config.dohOn && config.dohResolvers.isEmpty(), enter = Motion.reveal, exit = Motion.conceal) {
            MadPad { MadNotice(stringResource(R.string.doh_need_pick), tone = MadTone.Warn) }
        }
        providers.forEach { (name, canonical) ->
            MadDivider()
            MadChoice(name, selected = current == canonical, onClick = { onUpdate { it.copy(dohResolvers = listOf(canonical)) } })
        }
        if (customDoh) {
            MadDivider()
            // the custom entry just stays what it is; picking a provider replaces it
            MadChoice(stringResource(R.string.doh_custom), selected = true, onClick = {})
        }
        MadDivider()
        MadPad {
            MadButton(
                stringResource(if (testing) R.string.dns_testing else R.string.doh_test_btn),
                kind = MadButtonKind.Tinted, enabled = !testing, modifier = Modifier.fillMaxWidth(),
                onClick = {
                    scope.launch {
                        val live = activeConfig
                        when {
                            connectionState !is ConnectionState.Connected -> result = R.string.doh_test_not_connected
                            live?.dohActive != true -> result = R.string.doh_test_reconnect
                            else -> {
                                testing = true
                                result = null
                                val port = live.socksPort
                                // A literal IP tests the tunnel alone; a name also needs the DoH lookup.
                                val (ipOk, nameOk) = withContext(Dispatchers.IO) {
                                    SocksProbe.connectThrough(TunnelConfig.SOCKS_HOST, port, "1.1.1.1", 443) to
                                        SocksProbe.connectThrough(TunnelConfig.SOCKS_HOST, port, "www.cloudflare.com", 443)
                                }
                                result = when {
                                    nameOk -> R.string.doh_test_ok
                                    ipOk -> R.string.doh_test_doh_fail
                                    else -> R.string.doh_test_tunnel_fail
                                }
                                testing = false
                            }
                        }
                    }
                }
            )
            AnimatedVisibility(visible = testing, enter = Motion.reveal, exit = Motion.conceal) {
                MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
            }
            result?.let { id ->
                MadNotice(
                    stringResource(id), Modifier.padding(top = 12.dp),
                    tone = if (id == R.string.doh_test_ok) MadTone.Ok else MadTone.Danger
                )
            }
        }
        MadDivider()
        MadFold(stringResource(R.string.more_options), icon = Icons.Rounded.Tune) {
            MadPad {
                MadTextField(
                    dohText, { dohText = it },
                    label = stringResource(R.string.lbl_doh_resolvers),
                    placeholder = "https://cloudflare-dns.com/dns-query@address=1.1.1.1",
                    mono = true, ltrText = true, singleLine = false, minLines = 3,
                    error = dohParsed.errors.isNotEmpty()
                )
                dohParsed.errors.forEach { (token, why) ->
                    MadNotice(stringResource(R.string.doh_rejected, ltr(token), why), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                }
                MadMore(stringResource(R.string.doh_help), Modifier.padding(top = 4.dp))
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    MadButton(
                        stringResource(R.string.action_save), onClick = { onUpdate { it.copy(dohResolvers = dohCanonical) } },
                        enabled = dohDirty && dohParsed.errors.isEmpty(), compact = true
                    )
                    MadButton(
                        stringResource(R.string.action_revert), onClick = { dohText = config.dohResolvers.joinToString("\n") },
                        kind = MadButtonKind.Plain, enabled = dohDirty, compact = true
                    )
                }
            }
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.doh_via_tor), config.dohViaTor,
                onChange = { v -> onUpdate { it.copy(dohViaTor = v) } }, subtitle = stringResource(R.string.doh_via_tor_sub)
            )
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.doh_stale), config.dohServeStale,
                onChange = { v -> onUpdate { it.copy(dohServeStale = v) } }, subtitle = stringResource(R.string.doh_stale_sub)
            )
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.doh_direct), config.dohForDirect,
                onChange = { v -> onUpdate { it.copy(dohForDirect = v) } }, subtitle = stringResource(R.string.doh_direct_sub)
            )
            MadDivider()
            MadPad(vertical = 4.dp) { MadMore(stringResource(R.string.doh_limits)) }
        }
    }
}

// ------------------------------------------------------------------------------------------------- plain DNS servers

@Composable
private fun ResolversGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val scope = rememberCoroutineScope()
    var text by remember(config.dnsResolvers) { mutableStateOf(config.dnsResolvers.joinToString("\n")) }
    val parsed = remember(text) { DnsConfig.parseList(text) }
    val canonical = parsed.valid.map { it.canonical }
    val dirty = canonical != config.dnsResolvers
    var testing by remember { mutableStateOf(false) }
    var results by remember { mutableStateOf<List<Pair<DnsEntry, Long?>>>(emptyList()) }
    val matching = DnsPresets.matching(config.dnsResolvers)?.name

    MadGroup(header = stringResource(R.string.sec_dns_resolvers)) {
        MadChoice(stringResource(R.string.dns_default), selected = config.dnsResolvers.isEmpty(), onClick = { onUpdate { it.copy(dnsResolvers = emptyList()) } })
        DnsPresets.ALL.forEach { p ->
            MadDivider()
            MadChoice(
                p.name, selected = config.dnsResolvers == p.servers,
                subtitle = ltr(p.servers.joinToString("  ")),
                onClick = { onUpdate { it.copy(dnsResolvers = p.servers) } }
            )
        }
        if (config.dnsResolvers.isNotEmpty() && matching == null) {
            MadDivider()
            MadChoice(stringResource(R.string.dns_custom_count, config.dnsResolvers.size), selected = true, onClick = {})
        }
        MadDivider()
        MadPad(vertical = 4.dp) { MadMore(stringResource(R.string.dns_presets_help)) }
        MadDivider()
        MadFold(stringResource(R.string.sec_dns_custom), icon = Icons.Rounded.Dns) {
            MadPad {
                MadTextField(
                    text, { text = it },
                    label = stringResource(R.string.lbl_resolvers),
                    placeholder = "1.1.1.1\n9.9.9.9:53\n[2606:4700:4700::1111]:53",
                    mono = true, ltrText = true, singleLine = false, minLines = 4,
                    error = parsed.rejected.isNotEmpty()
                )
                if (parsed.rejected.isNotEmpty()) {
                    MadNotice(
                        stringResource(R.string.dns_rejected, ltr(parsed.rejected.joinToString("  "))),
                        Modifier.padding(top = 10.dp), tone = MadTone.Danger
                    )
                }
                MadMore(stringResource(R.string.dns_custom_help), Modifier.padding(top = 4.dp))
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    MadButton(
                        stringResource(R.string.action_save), onClick = { onUpdate { it.copy(dnsResolvers = canonical) } },
                        enabled = dirty && parsed.rejected.isEmpty(), compact = true
                    )
                    MadButton(
                        stringResource(R.string.action_revert), onClick = { text = config.dnsResolvers.joinToString("\n") },
                        kind = MadButtonKind.Plain, enabled = dirty, compact = true
                    )
                }
            }
        }
        MadDivider()
        MadFold(stringResource(R.string.sec_dns_test), icon = Icons.Rounded.Speed) {
            MadPad {
                MadButton(
                    stringResource(if (testing) R.string.dns_testing else R.string.dns_test_btn),
                    kind = MadButtonKind.Tinted, enabled = !testing, modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val targets = parsed.valid.ifEmpty { DnsPresets.ALL.flatMap { it.servers }.mapNotNull { DnsConfig.parse(it) } }
                        scope.launch {
                            testing = true
                            results = emptyList()
                            val measured = withContext(Dispatchers.IO) {
                                targets.map { e -> async { e to DnsProbe.measure(e) } }.awaitAll()
                            }
                            results = measured.sortedWith(compareBy({ it.second == null }, { it.second ?: 0L }))
                            testing = false
                        }
                    }
                )
                AnimatedVisibility(visible = testing, enter = Motion.reveal, exit = Motion.conceal) {
                    MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
                }
            }
            results.forEach { (entry, ms) ->
                MadDivider()
                MadRow(
                    ltr(entry.canonical), chevron = false,
                    trailing = {
                        if (ms != null) MadTag(ltr("$ms ms"), tone = MadTone.Ok)
                        else MadTag(stringResource(R.string.dns_no_answer), tone = MadTone.Danger)
                    }
                )
            }
            val fastest = results.filter { it.second != null }.take(2).map { it.first.canonical }
            if (fastest.isNotEmpty() && !testing) {
                MadDivider()
                MadPad {
                    MadButton(
                        stringResource(R.string.dns_use_fastest), onClick = { onUpdate { it.copy(dnsResolvers = fastest) } },
                        kind = MadButtonKind.Tinted, modifier = Modifier.fillMaxWidth()
                    )
                }
            }
            MadDivider()
            MadPad(vertical = 4.dp) { MadMore(stringResource(R.string.dns_test_help)) }
        }
    }
}

// ------------------------------------------------------------------------------------------------- ECH resolver

@Composable
private fun EchGroup(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    var ech by remember(config.echDns) { mutableStateOf(config.echDns ?: "") }
    val valid = ech.isBlank() || DnsConfig.isValidEchResolver(ech)
    MadGroup(header = stringResource(R.string.sec_dns_ech)) {
        DnsPresets.ECH_RESOLVERS.forEachIndexed { i, (name, value) ->
            if (i > 0) MadDivider()
            MadChoice(name, selected = ech.trim() == value, subtitle = ltr(value), onClick = { ech = value })
        }
        MadDivider()
        MadPad {
            MadTextField(
                ech, { ech = it },
                label = stringResource(R.string.lbl_ech_resolver),
                placeholder = "https://cloudflare-dns.com/dns-query",
                mono = true, ltrText = true, singleLine = true, error = !valid,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
            )
            if (!valid) MadNotice(stringResource(R.string.ech_invalid), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
            MadMore(stringResource(R.string.ech_help), Modifier.padding(top = 4.dp))
            MadButton(
                stringResource(R.string.action_save),
                onClick = { onUpdate { it.copy(echDns = ech.trim().ifBlank { null }) } },
                enabled = valid && ech.trim() != (config.echDns ?: ""),
                modifier = Modifier.padding(top = 8.dp)
            )
        }
    }
}
