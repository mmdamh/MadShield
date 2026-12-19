package com.madshield.app.core

import android.content.Context
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.madshield.app.ui.theme.ConnectStyle
import com.madshield.app.ui.theme.DarkMode
import com.madshield.app.ui.theme.UiPrefs
import com.madshield.app.ui.theme.Palettes
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.dataStore by preferencesDataStore(name = "aethershield_settings")

/**
 * Everything here is local-only. There is no backend, no sync, no telemetry --
 * this class only ever talks to on-device storage.
 *
 * Non-secret settings (mode, DNS list, rule lists, toggles) live in plain
 * DataStore, because they are not sensitive and readability during debugging
 * matters more than encrypting a list of domain names.
 *
 * The one thing that IS sensitive -- an optional Zero Trust service-token
 * secret -- goes through EncryptedSharedPreferences instead, which wraps a
 * non-exportable AES-256-GCM key held in the Android Keystore. It is never
 * written to the plain DataStore file and never leaves the device.
 */
/** Which design generation last saved the appearance values (see SettingsStore.storedThemeId). */
private const val UI_DESIGN_GENERATION = 1

class SettingsStore(private val context: Context) {

    private object Keys {
        val MODE = stringPreferencesKey("mode")
        val TUN_ENGINE = stringPreferencesKey("tun_engine")
        val ENGINE_KIND = stringPreferencesKey("engine_kind")
        val FX_PORT_POLICY = stringPreferencesKey("fx_port_policy")
        val PROTOCOL = stringPreferencesKey("protocol")
        val DNS = stringSetPreferencesKey("dns_resolvers")
        val DIRECT_RULES = stringSetPreferencesKey("direct_rules")
        val BLOCK_RULES = stringSetPreferencesKey("block_rules")
        val APP_SELECTION_MODE = stringPreferencesKey("app_selection_mode")
        val SELECTED_PACKAGES = stringSetPreferencesKey("selected_packages")
        val KILL_SWITCH = booleanPreferencesKey("kill_switch")
        val ZT_TEAM = stringPreferencesKey("zt_team")
        val EXIT_LOC = stringPreferencesKey("exit_loc")
        val SCAN = stringPreferencesKey("scan_mode")
        val IP_MODE = stringPreferencesKey("ip_mode")
        val NOIZE = stringPreferencesKey("noize_profile")
        val FRAGMENT = booleanPreferencesKey("fragment")
        val ECH = booleanPreferencesKey("ech")
        val ECH_DNS = stringPreferencesKey("ech_dns")
        val MASQUE_H2 = booleanPreferencesKey("masque_http2_v2") // v2: older builds stored an unset "false" here, which would hide the new HTTP/2 default
        val MTU = intPreferencesKey("mtu")
        val MTU_AUTO = booleanPreferencesKey("mtu_auto")
        val MTU_FOXY = intPreferencesKey("mtu_foxy")
        val WG_MTU = intPreferencesKey("wg_mtu")
        val QUICK_RECONNECT = booleanPreferencesKey("quick_reconnect")
        val CHAIN = stringPreferencesKey("privacy_chain")
        val PSIPHON_REGION = stringPreferencesKey("psiphon_region")
        val PERF = stringPreferencesKey("perf_profile")
        val NOTIF_SPEED = booleanPreferencesKey("notif_speed")
        val LIVE_UPDATE = booleanPreferencesKey("live_update")
        val POWER_SAVER = booleanPreferencesKey("power_saver")
        val DEBUG_LOG = booleanPreferencesKey("debug_log")

        // Local DoH (update11). The resolver list is ONE newline-separated string, not a set: order is the
        // order they are tried in, and a string set would lose it.
        val UDP_ENABLED = booleanPreferencesKey("udp_enabled")
        val DOH_ON = booleanPreferencesKey("doh_on")
        val DOH_RESOLVERS = stringPreferencesKey("doh_resolvers")
        val DOH_VIA_TOR = booleanPreferencesKey("doh_via_tor")
        val DOH_SERVE_STALE = booleanPreferencesKey("doh_serve_stale")
        val DOH_FOR_DIRECT = booleanPreferencesKey("doh_for_direct")

        // update19: MASQUE server name and TLS look (both off by default)
        val MASQUE_SNI = stringPreferencesKey("masque_sni")
        val TLS_PRESET = stringPreferencesKey("tls_preset")

        // Appearance (never affects the tunnel)
        val THEME_ID = stringPreferencesKey("ui_theme_id")
        val DARK_MODE = stringPreferencesKey("ui_dark_mode")
        val AMOLED = booleanPreferencesKey("ui_amoled")
        val CUSTOM_COLOR = intPreferencesKey("ui_custom_color")
        val CONNECT_STYLE = stringPreferencesKey("ui_connect_style")
        // Appearance studio (update53). UI_DESIGN marks which design generation wrote the values (see readUi).
        val UI_DESIGN = intPreferencesKey("ui_design")
        val UI_SURFACE = stringPreferencesKey("ui_surface")
        val UI_CORNER = intPreferencesKey("ui_corner")
        val UI_DENSITY = stringPreferencesKey("ui_density")
        val UI_TEXT_SCALE = intPreferencesKey("ui_text_scale")
        val UI_FONT = stringPreferencesKey("ui_font")
        val UI_CONNECT_SIZE = stringPreferencesKey("ui_connect_size")
        val UI_TAB_STYLE = stringPreferencesKey("ui_tab_style")
        val UI_TAB_LABELS = booleanPreferencesKey("ui_tab_labels")
        val UI_HOME_LAYOUT = stringPreferencesKey("ui_home_layout")
        val UI_HOME_GLOW = booleanPreferencesKey("ui_home_glow")

        // Storage clean-up (update26). Never affects the tunnel.
        val STORAGE_AUTO = booleanPreferencesKey("storage_auto_clean")
        val STORAGE_DAYS = intPreferencesKey("storage_max_age_days")
        val STORAGE_KEEP_ENGINE = booleanPreferencesKey("storage_keep_engine")
        val STORAGE_LAST = longPreferencesKey("storage_last_clean_ms")

        val HS_VIA = stringPreferencesKey("handshake_via")
        val HS_NAT64 = stringPreferencesKey("handshake_nat64")
        val HS_REGION = stringPreferencesKey("handshake_region")
        val HS_PROXY_REV = intPreferencesKey("handshake_proxy_rev")
        val GOOL_NAT64 = stringPreferencesKey("gool_nat64")
        val OPENER = stringPreferencesKey("opener")
        val CERT_CHECK = stringPreferencesKey("cert_check")

        // update67: the saved Setups (names + settings snapshots; links only by id, never the link itself)
        val SETUPS = stringPreferencesKey("setups")
        val M2_REV = stringPreferencesKey("masque2_rev")
    }

    // ---- Backup (update41). Every stored setting that can be backed up, by type. A key missing here is simply not
    // backed up; a key present here is the ONLY kind a restore will write, with its own type, so a damaged or hand-made
    // file can never put a value of the wrong type under a key (that would crash the next read). Add new keys here too.
    private val backupStringKeys = listOf(
        Keys.MODE, Keys.TUN_ENGINE, Keys.ENGINE_KIND, Keys.FX_PORT_POLICY, Keys.PROTOCOL, Keys.APP_SELECTION_MODE,
        Keys.ZT_TEAM, Keys.EXIT_LOC, Keys.SCAN, Keys.IP_MODE, Keys.NOIZE, Keys.ECH_DNS, Keys.CHAIN, Keys.PSIPHON_REGION,
        Keys.PERF, Keys.DOH_RESOLVERS, Keys.MASQUE_SNI, Keys.TLS_PRESET, Keys.THEME_ID, Keys.DARK_MODE, Keys.CONNECT_STYLE,
        Keys.UI_SURFACE, Keys.UI_DENSITY, Keys.UI_FONT, Keys.UI_CONNECT_SIZE, Keys.UI_TAB_STYLE, Keys.UI_HOME_LAYOUT,
        Keys.HS_VIA, Keys.HS_NAT64, Keys.HS_REGION, Keys.GOOL_NAT64, Keys.OPENER, Keys.CERT_CHECK, Keys.SETUPS, Keys.M2_REV
    ).associateBy { it.name }
    private val backupBoolKeys = listOf(
        Keys.KILL_SWITCH, Keys.FRAGMENT, Keys.ECH, Keys.MASQUE_H2, Keys.QUICK_RECONNECT, Keys.NOTIF_SPEED,
        Keys.LIVE_UPDATE, Keys.POWER_SAVER, Keys.DEBUG_LOG, Keys.UDP_ENABLED, Keys.MTU_AUTO, Keys.DOH_ON, Keys.DOH_VIA_TOR, Keys.DOH_SERVE_STALE,
        Keys.DOH_FOR_DIRECT, Keys.AMOLED, Keys.STORAGE_AUTO, Keys.STORAGE_KEEP_ENGINE, Keys.UI_TAB_LABELS, Keys.UI_HOME_GLOW
    ).associateBy { it.name }
    private val backupIntKeys = listOf(
        Keys.MTU, Keys.MTU_FOXY, Keys.WG_MTU, Keys.CUSTOM_COLOR, Keys.STORAGE_DAYS, Keys.UI_DESIGN, Keys.UI_CORNER, Keys.UI_TEXT_SCALE
    ).associateBy { it.name }
    private val backupSetKeys = listOf(Keys.DNS, Keys.DIRECT_RULES, Keys.BLOCK_RULES, Keys.SELECTED_PACKAGES).associateBy { it.name }

    /** All backed-up settings that are set right now (an unset one is left out, so restoring it keeps the default). */
    suspend fun exportPrefs(): List<PrefEntry> {
        val p = context.dataStore.data.first()
        val out = ArrayList<PrefEntry>()
        for (k in backupStringKeys.values) p[k]?.let { out.add(PrefEntry(k.name, PrefType.STRING, it)) }
        for (k in backupBoolKeys.values) p[k]?.let { out.add(PrefEntry(k.name, PrefType.BOOL, it)) }
        for (k in backupIntKeys.values) p[k]?.let { out.add(PrefEntry(k.name, PrefType.INT, it)) }
        for (k in backupSetKeys.values) p[k]?.let { out.add(PrefEntry(k.name, PrefType.SET, it.toList().sorted())) }
        return out
    }

    /** Writes the known entries in ONE transaction and returns how many were applied. Unknown names and mismatched types are ignored. */
    @Suppress("UNCHECKED_CAST")
    suspend fun importPrefs(entries: List<PrefEntry>): Int {
        var applied = 0
        context.dataStore.edit { p ->
            applied = 0
            for (e in entries) {
                when (e.type) {
                    PrefType.STRING -> backupStringKeys[e.key]?.let { p[it] = e.value as String; applied++ }
                    PrefType.BOOL -> backupBoolKeys[e.key]?.let { p[it] = e.value as Boolean; applied++ }
                    PrefType.INT -> backupIntKeys[e.key]?.let { p[it] = e.value as Int; applied++ }
                    PrefType.SET -> backupSetKeys[e.key]?.let { p[it] = (e.value as List<String>).toSet(); applied++ }
                    PrefType.LONG -> Unit
                }
            }
        }
        return applied
    }

    private val encryptedPrefs by lazy {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            "aethershield_secrets",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    private fun readConfig(p: Preferences): EngineConfig =
        EngineConfig(
            mode = p[Keys.MODE]?.let { runCatching { ConnectionMode.valueOf(it) }.getOrNull() }
                ?: ConnectionMode.PROXY_ONLY,
            protocol = Protocol.fromStored(p[Keys.PROTOCOL]),
            dnsResolvers = (p[Keys.DNS] ?: emptySet()).toList(),
            directRules = (p[Keys.DIRECT_RULES] ?: emptySet()).toList(),
            blockRules = (p[Keys.BLOCK_RULES] ?: emptySet()).toList(),
            appSelectionMode = p[Keys.APP_SELECTION_MODE]
                ?.let { runCatching { AppSelectionMode.valueOf(it) }.getOrNull() }
                ?: AppSelectionMode.NONE,
            selectedPackages = p[Keys.SELECTED_PACKAGES] ?: emptySet(),
            killSwitchEnabled = p[Keys.KILL_SWITCH] ?: true,
            zeroTrustTeam = p[Keys.ZT_TEAM],
            exitLoc = p[Keys.EXIT_LOC]?.takeIf { it.isNotBlank() },
            scanMode = CoreChoices.scanOrDefault(p[Keys.SCAN]),
            ipMode = CoreChoices.ipOrDefault(p[Keys.IP_MODE]),
            noizeProfile = CoreChoices.noizeOrDefault(p[Keys.NOIZE]),
            fragment = p[Keys.FRAGMENT] ?: false,
            ech = p[Keys.ECH] ?: false,
            echDns = p[Keys.ECH_DNS]?.takeIf { it.isNotBlank() },
            masqueHttp2 = p[Keys.MASQUE_H2] ?: true,
            mtu = (p[Keys.MTU] ?: CoreChoices.DEFAULT_MTU).coerceIn(CoreChoices.MIN_MTU, CoreChoices.MAX_MTU),
            mtuAuto = p[Keys.MTU_AUTO] ?: true,
            foxyMtu = (p[Keys.MTU_FOXY] ?: CoreChoices.FOXY_DEFAULT_MTU).coerceIn(CoreChoices.MIN_MTU, CoreChoices.FOXY_MAX_MTU),
            wgMtu = (p[Keys.WG_MTU] ?: 0).let { if (it <= 0) 0 else it.coerceIn(CoreChoices.WG_MTU_MIN, CoreChoices.WG_MTU_MAX) },
            quickReconnect = p[Keys.QUICK_RECONNECT] ?: true,
            privacyChain = PrivacyChain.fromStored(p[Keys.CHAIN]),
            psiphonRegion = Chain.normalizeRegion(p[Keys.PSIPHON_REGION]),
            perfProfile = CoreChoices.perfOrDefault(p[Keys.PERF]),
            notifSpeed = p[Keys.NOTIF_SPEED] ?: true,
            liveUpdate = p[Keys.LIVE_UPDATE] ?: false,
            powerSaver = p[Keys.POWER_SAVER] ?: true,
            debugLog = p[Keys.DEBUG_LOG] ?: false,
            dohOn = p[Keys.DOH_ON] ?: false,
            dohResolvers = (p[Keys.DOH_RESOLVERS] ?: "").split('\n').map { it.trim() }.filter { it.isNotEmpty() },
            dohViaTor = p[Keys.DOH_VIA_TOR] ?: true,
            dohServeStale = p[Keys.DOH_SERVE_STALE] ?: false,
            dohForDirect = p[Keys.DOH_FOR_DIRECT] ?: false,
            masqueSni = MasqueSni.names(p[Keys.MASQUE_SNI]).joinToString(","),
            tlsPreset = TlsPreset.fromStored(p[Keys.TLS_PRESET]),
            udpEnabled = p[Keys.UDP_ENABLED] ?: true,
            tunEngine = TunEngineId.fromStored(p[Keys.TUN_ENGINE]),
            engineKind = EngineKind.fromStored(p[Keys.ENGINE_KIND]),
            fxPortPolicy = FxPortPolicy.fromStored(p[Keys.FX_PORT_POLICY]),
            handshakeVia = HandshakeVia.fromStored(p[Keys.HS_VIA]),
            handshakeNat64 = Handshake.nat64CountryOrAuto(p[Keys.HS_NAT64]),
            handshakeRegion = Chain.normalizeRegion(p[Keys.HS_REGION]) ?: Handshake.DEFAULT_REGION,
            handshakeProxyRev = p[Keys.HS_PROXY_REV] ?: 0,
            goolNat64 = GoolNat64.orDefault(p[Keys.GOOL_NAT64]),
            opener = Opener.orDefault(p[Keys.OPENER]),
            certCheck = CertCheck.fromStored(p[Keys.CERT_CHECK]),
            masque2Rev = p[Keys.M2_REV] ?: ""
        )

    val configFlow: Flow<EngineConfig> = context.dataStore.data.map { readConfig(it) }

    private fun readUi(p: Preferences): UiPrefs = UiPrefs(
        themeId = storedThemeId(p),
        darkMode = p[Keys.DARK_MODE]?.let { runCatching { DarkMode.valueOf(it) }.getOrNull() } ?: DarkMode.SYSTEM,
        amoled = p[Keys.AMOLED] ?: false,
        customColor = p[Keys.CUSTOM_COLOR] ?: 0,
        connectStyle = ConnectStyle.fromStored(p[Keys.CONNECT_STYLE]),
        surface = SurfaceStyle.fromStored(p[Keys.UI_SURFACE]),
        corner = UiRanges.corner(p[Keys.UI_CORNER]),
        density = UiDensity.fromStored(p[Keys.UI_DENSITY]),
        textScale = UiRanges.textScale(p[Keys.UI_TEXT_SCALE]),
        font = UiFont.fromStored(p[Keys.UI_FONT]),
        connectSize = ConnectSize.fromStored(p[Keys.UI_CONNECT_SIZE]),
        tabBar = TabBarStyle.fromStored(p[Keys.UI_TAB_STYLE]),
        tabLabels = p[Keys.UI_TAB_LABELS] ?: true,
        homeLayout = HomeLayout.decode(p[Keys.UI_HOME_LAYOUT]),
        homeGlow = p[Keys.UI_HOME_GLOW] ?: true
    )

    /**
     * Older versions wrote every appearance value on any change, so "aurora" in their data usually means "never chose a
     * theme": it was the default. Until this design generation has saved once, it is read as the new default. After
     * that a stored "aurora" is a real choice and is kept.
     */
    private fun storedThemeId(p: Preferences): String {
        val stored = p[Keys.THEME_ID] ?: return UiPrefs().themeId
        return if (p[Keys.UI_DESIGN] == null && stored == Palettes.LEGACY_DEFAULT_ID) Palettes.DEFAULT_ID else stored
    }

    val uiPrefsFlow: Flow<UiPrefs> = context.dataStore.data.map { readUi(it) }

    /**
     * Read, change and write inside ONE DataStore transaction. The old version read the value first and wrote it
     * afterwards, so two quick changes (two switches flipped in a row, or the UI and a service) could each start
     * from the same old value and the second write silently undid the first. [transform] must have no side effects.
     */
    suspend fun updateUi(transform: (UiPrefs) -> UiPrefs) {
        context.dataStore.edit { p ->
            val current = transform(readUi(p))
            p[Keys.THEME_ID] = current.themeId
            p[Keys.DARK_MODE] = current.darkMode.name
            p[Keys.AMOLED] = current.amoled
            p[Keys.CUSTOM_COLOR] = current.customColor
            p[Keys.CONNECT_STYLE] = current.connectStyle.name
            p[Keys.UI_DESIGN] = UI_DESIGN_GENERATION
            p[Keys.UI_SURFACE] = current.surface.name
            p[Keys.UI_CORNER] = UiRanges.corner(current.corner)
            p[Keys.UI_DENSITY] = current.density.name
            p[Keys.UI_TEXT_SCALE] = UiRanges.textScale(current.textScale)
            p[Keys.UI_FONT] = current.font.name
            p[Keys.UI_CONNECT_SIZE] = current.connectSize.name
            p[Keys.UI_TAB_STYLE] = current.tabBar.name
            p[Keys.UI_TAB_LABELS] = current.tabLabels
            p[Keys.UI_HOME_LAYOUT] = current.homeLayout.encode()
            p[Keys.UI_HOME_GLOW] = current.homeGlow
        }
    }

    private fun readStorage(p: Preferences): StoragePrefs = StoragePrefs(
        autoClean = p[Keys.STORAGE_AUTO] ?: true,
        maxAgeDays = StoragePrefs.normalizeDays(p[Keys.STORAGE_DAYS]),
        keepEngineData = p[Keys.STORAGE_KEEP_ENGINE] ?: true,
        lastCleanMs = p[Keys.STORAGE_LAST] ?: 0L
    )

    val storagePrefsFlow: Flow<StoragePrefs> = context.dataStore.data.map { readStorage(it) }

    /** Same single-transaction rule as [updateUi]. */
    suspend fun updateStorage(transform: (StoragePrefs) -> StoragePrefs) {
        context.dataStore.edit { p ->
            val current = transform(readStorage(p))
            p[Keys.STORAGE_AUTO] = current.autoClean
            p[Keys.STORAGE_DAYS] = StoragePrefs.normalizeDays(current.maxAgeDays)
            p[Keys.STORAGE_KEEP_ENGINE] = current.keepEngineData
            p[Keys.STORAGE_LAST] = current.lastCleanMs
        }
    }

    /** Same single-transaction rule as [updateUi]. [transform] must have no side effects (it may run again on a retry). */
    suspend fun update(transform: (EngineConfig) -> EngineConfig) = update(transform) { }

    /** [alsoWrite] runs in the same transaction (used to mark the active Setup together with the settings it holds). */
    suspend fun update(transform: (EngineConfig) -> EngineConfig, alsoWrite: (MutablePreferences) -> Unit) {
        context.dataStore.edit { p ->
            alsoWrite(p)
            val current = transform(readConfig(p))
            p[Keys.MODE] = current.mode.name
            p[Keys.PROTOCOL] = current.protocol.name
            p[Keys.DNS] = current.dnsResolvers.toSet()
            p[Keys.DIRECT_RULES] = current.directRules.toSet()
            p[Keys.BLOCK_RULES] = current.blockRules.toSet()
            p[Keys.APP_SELECTION_MODE] = current.appSelectionMode.name
            p[Keys.SELECTED_PACKAGES] = current.selectedPackages
            p[Keys.KILL_SWITCH] = current.killSwitchEnabled
            if (current.zeroTrustTeam.isNullOrBlank()) p.remove(Keys.ZT_TEAM) else p[Keys.ZT_TEAM] = current.zeroTrustTeam
            if (current.exitLoc.isNullOrBlank()) p.remove(Keys.EXIT_LOC) else p[Keys.EXIT_LOC] = current.exitLoc
            p[Keys.SCAN] = current.scanMode
            p[Keys.IP_MODE] = current.ipMode
            p[Keys.NOIZE] = current.noizeProfile
            p[Keys.FRAGMENT] = current.fragment
            p[Keys.ECH] = current.ech
            if (current.echDns.isNullOrBlank()) p.remove(Keys.ECH_DNS) else p[Keys.ECH_DNS] = current.echDns
            p[Keys.MASQUE_H2] = current.masqueHttp2
            p[Keys.MTU] = current.mtu.coerceIn(CoreChoices.MIN_MTU, CoreChoices.MAX_MTU)
            p[Keys.MTU_AUTO] = current.mtuAuto
            p[Keys.MTU_FOXY] = current.foxyMtu.coerceIn(CoreChoices.MIN_MTU, CoreChoices.FOXY_MAX_MTU)
            p[Keys.WG_MTU] = if (current.wgMtu <= 0) 0 else current.wgMtu.coerceIn(CoreChoices.WG_MTU_MIN, CoreChoices.WG_MTU_MAX)
            p[Keys.QUICK_RECONNECT] = current.quickReconnect
            p[Keys.CHAIN] = current.privacyChain.name
            p[Keys.PERF] = CoreChoices.perfOrDefault(current.perfProfile)
            p[Keys.NOTIF_SPEED] = current.notifSpeed
            p[Keys.LIVE_UPDATE] = current.liveUpdate
            p[Keys.POWER_SAVER] = current.powerSaver
            p[Keys.DEBUG_LOG] = current.debugLog
            p[Keys.UDP_ENABLED] = current.udpEnabled
            p[Keys.TUN_ENGINE] = current.tunEngine.stored
            p[Keys.ENGINE_KIND] = current.engineKind.stored
            p[Keys.FX_PORT_POLICY] = current.fxPortPolicy.stored
            p[Keys.HS_VIA] = current.handshakeVia.name
            p[Keys.HS_NAT64] = Handshake.nat64CountryOrAuto(current.handshakeNat64)
            p[Keys.HS_REGION] = Chain.normalizeRegion(current.handshakeRegion) ?: Handshake.DEFAULT_REGION
            p[Keys.HS_PROXY_REV] = current.handshakeProxyRev
            p[Keys.GOOL_NAT64] = GoolNat64.orDefault(current.goolNat64)
            p[Keys.OPENER] = Opener.orDefault(current.opener)
            p[Keys.CERT_CHECK] = current.certCheck.name
            p[Keys.DOH_ON] = current.dohOn
            if (current.dohResolvers.isEmpty()) p.remove(Keys.DOH_RESOLVERS) else p[Keys.DOH_RESOLVERS] = current.dohResolvers.joinToString("\n")
            p[Keys.DOH_VIA_TOR] = current.dohViaTor
            p[Keys.DOH_SERVE_STALE] = current.dohServeStale
            p[Keys.DOH_FOR_DIRECT] = current.dohForDirect
            val sni = MasqueSni.names(current.masqueSni).joinToString(",")
            if (sni.isEmpty()) p.remove(Keys.MASQUE_SNI) else p[Keys.MASQUE_SNI] = sni
            if (current.tlsPreset == TlsPreset.DEFAULT) p.remove(Keys.TLS_PRESET) else p[Keys.TLS_PRESET] = current.tlsPreset.name
            val region = Chain.normalizeRegion(current.psiphonRegion)
            if (region == null) p.remove(Keys.PSIPHON_REGION) else p[Keys.PSIPHON_REGION] = region
        }
    }

    // ---- Setups (update67)
    val setupsFlow: Flow<SetupBook> = context.dataStore.data.map { Setups.decode(it[Keys.SETUPS]) }

    suspend fun saveSetups(transform: (SetupBook) -> SetupBook) {
        context.dataStore.edit { p ->
            val next = transform(Setups.decode(p[Keys.SETUPS]))
            if (next.items.isEmpty()) p.remove(Keys.SETUPS) else p[Keys.SETUPS] = Setups.encode(next)
        }
    }

    /**
     * Switches to one Setup: the saved link first (when the Setup uses the custom chain), then every setting and the
     * "active" mark in ONE store transaction. A deleted link or a Keystore failure changes nothing at all.
     */
    suspend fun applySetup(id: String): SetupApply {
        val snap = context.dataStore.data.first()
        val book = Setups.decode(snap[Keys.SETUPS])
        val setup = book.items.firstOrNull { it.id == id } ?: return SetupApply.NotFound
        val links = loadLinkBook()
        val r = Setups.resolve(book, id, readConfig(snap), links)
        if (r !is SetupApply.Ready) return r
        val linkId = r.linkId
        if (linkId != null && links.activeId != linkId) {
            if (!saveLinkBook(LinkProfiles.activate(links, linkId))) return SetupApply.StoreFailed
        }
        // the MASQUE-2 account the Setup was saved with (only when it still exists)
        val m2Book = loadMasque2Book()
        val wantM2 = setup.values["m2"]?.takeIf { w -> w.isNotEmpty() && w != m2Book.activeId && m2Book.items.any { it.id == w } }
        if (wantM2 != null && !writeMasque2Book(Masque2.activate(m2Book, wantM2))) return SetupApply.StoreFailed
        update({ Setups.applyTo(it, setup) }) { p ->
            val current = Setups.decode(p[Keys.SETUPS])
            p[Keys.SETUPS] = Setups.encode(Setups.activate(current, id))
            if (wantM2 != null) p[Keys.M2_REV] = "$wantM2:${System.nanoTime().toString(36)}"
        }
        return r
    }

    /**
     * Zero Trust service-token secret, Keystore-encrypted, separate from the rest. Null when none is saved OR when the
     * Keystore cannot be read (it fails on some phones after a restore or a lock-screen change): a connect must
     * never crash on that, it simply goes ahead without the secret.
     */
    fun getServiceTokenSecret(): String? =
        runCatching { encryptedPrefs.getString("zt_service_secret", null) }.getOrNull()

    /** The environment entry for the secret, and ONLY when a Zero Trust team is set, so the Keystore is not touched otherwise. */
    fun secretEnvFor(config: EngineConfig): Map<String, String> {
        if (config.zeroTrustTeam.isNullOrBlank()) return emptyMap()
        return getServiceTokenSecret()?.let { mapOf("AETHER_ACCESS_CLIENT_SECRET" to it) } ?: emptyMap()
    }

    /**
     * The custom chain's share link. It holds a UUID or a password, so it lives with the other secret, in the
     * Keystore-backed store, never in the plain DataStore. null = none saved, or the Keystore cannot be read.
     */
    fun getChainLink(): String? = runCatching { encryptedPrefs.getString("chain_link", null) }.getOrNull()

    /** @return false when it could not be saved (Keystore failure), so the UI can say so instead of pretending. */
    fun setChainLink(value: String?): Boolean = runCatching {
        encryptedPrefs.edit().apply {
            if (value.isNullOrBlank()) remove("chain_link") else putString("chain_link", value.trim())
        }.commit()
    }.getOrDefault(false)

    /**
     * All saved links (update17). Empty book when nothing is saved or the Keystore cannot be read. A single link saved
     * by update16 shows up here as one migrated profile; it is written back in the new form on the next change.
     */
    fun loadLinkBook(): LinkProfileBook = runCatching {
        val book = LinkProfiles.decode(encryptedPrefs.getString("chain_profiles", null))
        LinkProfiles.migrate(book, encryptedPrefs.getString("chain_link", null))
    }.getOrDefault(LinkProfileBook())

    /**
     * Saves the list AND copies the active link into `chain_link` in the same commit, because `chain_link` is the only
     * thing the engine reads. No active profile = `chain_link` is removed (the chain then reports "no link").
     * @return false when it could not be saved (Keystore failure), so the UI can say so instead of pretending.
     */
    fun saveLinkBook(book: LinkProfileBook): Boolean = runCatching {
        encryptedPrefs.edit().apply {
            if (book.profiles.isEmpty()) remove("chain_profiles") else putString("chain_profiles", LinkProfiles.encode(book))
            val active = book.active?.link
            if (active.isNullOrBlank()) remove("chain_link") else putString("chain_link", active)
        }.commit()
    }.getOrDefault(false)

    /** The link for [config], and ONLY when the chain is the custom one (so the Keystore is not touched otherwise). */
    fun chainLinkFor(config: EngineConfig): String? =
        if (config.effectiveChain == PrivacyChain.SINGBOX) getChainLink() else null

    // ---- update67: MASQUE-2 accounts (keys): Keystore store only, like the custom links -------------------------------

    /** Empty book when nothing is saved or the Keystore cannot be read. */
    fun loadMasque2Book(): Masque2Book = runCatching { Masque2.decode(encryptedPrefs.getString("m2_book", null)) }.getOrDefault(Masque2Book())

    /**
     * Saves the accounts, then stamps the plain store ("active id : time") so a change reaches the reconnect check
     * ([RestartKey]) without the key ever leaving the Keystore store.
     * @return false when it could not be saved (Keystore failure), so the UI can say so instead of pretending.
     */
    suspend fun saveMasque2Book(book: Masque2Book): Boolean {
        val ok = writeMasque2Book(book)
        if (ok) update({ it }) { p -> p[Keys.M2_REV] = "${book.activeId.orEmpty()}:${System.nanoTime().toString(36)}" }
        return ok
    }

    /** Only the Keystore part (a backup restore uses this: it runs while nothing is connected). */
    fun writeMasque2Book(book: Masque2Book): Boolean = runCatching {
        encryptedPrefs.edit().apply {
            if (book.items.isEmpty()) remove("m2_book") else putString("m2_book", Masque2.encode(book))
        }.commit()
    }.getOrDefault(false)

    /** The active account for [config], and ONLY for the MASQUE-2 engine (the Keystore is not touched otherwise). */
    fun masque2For(config: EngineConfig): Masque2Account? = if (config.engineKind == EngineKind.MASQUE2) loadMasque2Book().active else null

    /** The custom helper proxy of the handshake: it may hold a password, so it lives in the Keystore store. */
    fun getHandshakeProxy(): String? = runCatching { encryptedPrefs.getString("hs_proxy", null) }.getOrNull()

    /** @return false when it could not be saved. */
    fun setHandshakeProxy(value: String?): Boolean = runCatching {
        encryptedPrefs.edit().apply {
            if (value.isNullOrBlank()) remove("hs_proxy") else putString("hs_proxy", value.trim())
        }.commit()
    }.getOrDefault(false)

    /** What [EngineProcessManager] needs for the chosen handshake, and ONLY that (the Keystore is not touched otherwise). */
    fun handshakeSecretsFor(config: EngineConfig): HandshakeSecrets = when (Handshake.effective(config)) {
        HandshakeVia.LINK -> HandshakeSecrets(link = getChainLink())
        HandshakeVia.PROXY -> HandshakeSecrets(proxy = getHandshakeProxy())
        else -> HandshakeSecrets()
    }

    fun setServiceTokenSecret(value: String?) {
        runCatching {
            encryptedPrefs.edit().apply {
                if (value == null) remove("zt_service_secret") else putString("zt_service_secret", value)
            }.apply()
        }
    }

    /** For backup: the saved custom links (as the app stores them) and the Zero Trust secret; only what is set. */
    fun exportSecrets(): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        val book = loadLinkBook()
        if (book.profiles.isNotEmpty()) out["links"] = LinkProfiles.encode(book)
        getServiceTokenSecret()?.takeIf { it.isNotBlank() }?.let { out["ztSecret"] = it }
        getHandshakeProxy()?.takeIf { it.isNotBlank() }?.let { out["hsProxy"] = it }
        loadMasque2Book().takeIf { it.items.isNotEmpty() }?.let { out["m2"] = Masque2.encode(it) }
        return out
    }

    /**
     * Restores [raw] (what [exportSecrets] wrote): links are MERGED with the saved ones, the Zero Trust secret is set.
     * @return how many links were added, whether the secret was restored, and whether saving failed (Keystore).
     */
    fun importSecrets(raw: Any?): SecretsRestore {
        val m = raw as? Map<*, *> ?: return SecretsRestore(0, false, false, false)
        var added = 0
        var failed = false
        (m["links"] as? String)?.let { text ->
            val incoming = LinkProfiles.decode(text)
            val current = loadLinkBook()
            val merged = LinkBookMerge.merge(current, incoming)
            added = merged.profiles.size - current.profiles.size
            if (added > 0 || merged.activeId != current.activeId) {
                if (!saveLinkBook(merged)) { failed = true; added = 0 }
            }
        }
        var secret = false
        (m["ztSecret"] as? String)?.takeIf { it.isNotBlank() && it.length <= 4_000 }?.let { setServiceTokenSecret(it); secret = true }
        var proxy = false
        (m["hsProxy"] as? String)?.let { Handshake.normalizeProxy(it) }?.let { if (setHandshakeProxy(it)) proxy = true else failed = true }
        (m["m2"] as? String)?.let { text ->
            val incoming = Masque2.decode(text)
            val current = loadMasque2Book()
            var merged = current
            for (a in incoming.items) (Masque2.add(merged, a) as? Masque2Add.Added)?.let { merged = it.book }
            if (merged.items.size != current.items.size) {
                if (writeMasque2Book(merged)) added += merged.items.size - current.items.size else failed = true
            }
        }
        return SecretsRestore(added, secret, failed, proxy)
    }
}

/** What restoring the secrets part did (update41). */
data class SecretsRestore(val linksAdded: Int, val secretRestored: Boolean, val failed: Boolean, val proxyRestored: Boolean = false)
