package com.madshield.app.core

/**
 * What a running connection was started with, as far as a change needs a new connection to take effect.
 *
 * Settings the running service applies at once (UDP Support, Foxy's Block/Direct for other ports, the saved custom link,
 * notification options) are NOT in here: changing them never asks for a reconnect. Everything the engine reads only
 * while it starts is: when the user changes one of those while connected, the app asks "Reconnect now / Later".
 * Pure, so it is checked off-device.
 */
data class RestartKey(
    val mode: ConnectionMode,
    val engineKind: EngineKind,
    val protocol: Protocol,
    val socksPort: Int,
    val scanMode: String,
    val ipMode: String,
    val noizeProfile: String,
    val fragment: Boolean,
    val ech: Boolean,
    val echDns: String?,
    val masqueHttp2: Boolean,
    val mtu: Int,
    val quickReconnect: Boolean,
    val exitLoc: String?,
    val dnsResolvers: List<String>,
    val directRules: List<String>,
    val blockRules: List<String>,
    val appSelectionMode: AppSelectionMode,
    val selectedPackages: Set<String>,
    val killSwitchEnabled: Boolean,
    val zeroTrustTeam: String?,
    val chain: PrivacyChain,
    /** Only meaningful with Psiphon; null otherwise, so a stored country never asks for a reconnect by itself. */
    val psiphonRegion: String?,
    val perfProfile: String,
    val powerSaver: Boolean,
    val doh: List<String>?,
    val dohViaTor: Boolean,
    val dohServeStale: Boolean,
    val dohForDirect: Boolean,
    val masqueSni: String,
    val tlsPreset: TlsPreset,
    val tunEngine: TunEngineId,
    /** Only meaningful with a custom sing-box chain; 0 otherwise, so a stored value never asks for a reconnect by itself. */
    val wgMtu: Int,
    /** update61: a UDP switch only needs a reconnect when the sing-box TUN engine (not a front) carries the refusal. */
    val tunRejectsUdp: Boolean,
    /** What the handshake-from-abroad, Gool exit, opener and certificate settings come to for this protocol. */
    val handshake: List<String>,
    /** update67: the active MASQUE-2 account and its last change; "" for every other engine. */
    val masque2: String
)

fun EngineConfig.restartKey(): RestartKey {
    // Foxy and MASQUE-2 do not read the WARP core's settings: changing those must not ask for a reconnect there.
    val foxy = engineKind != EngineKind.WARP
    return RestartKey(
        mode = mode, engineKind = engineKind,
        // The WARP-only settings are not read by the Foxy engine: changing them must not ask for a reconnect there.
        protocol = if (foxy) Protocol.SMART else protocol,
        socksPort = socksPort,
        scanMode = if (foxy) "" else scanMode, ipMode = ipMode,
        noizeProfile = if (foxy) "" else noizeProfile,
        fragment = !foxy && fragment, ech = !foxy && ech, echDns = if (foxy) null else echDns,
        masqueHttp2 = !foxy && masqueHttp2, mtu = effectiveMtu, quickReconnect = !foxy && quickReconnect,
        exitLoc = if (foxy) null else exitLoc,
        dnsResolvers = if (engineKind == EngineKind.FIREFOX) emptyList() else dnsResolvers,
        directRules = directRules, blockRules = blockRules,
        appSelectionMode = appSelectionMode, selectedPackages = selectedPackages,
        killSwitchEnabled = killSwitchEnabled,
        zeroTrustTeam = if (foxy) null else zeroTrustTeam,
        chain = effectiveChain,
        psiphonRegion = if (effectiveChain == PrivacyChain.PSIPHON) Chain.normalizeRegion(psiphonRegion) else null,
        perfProfile = if (foxy) "" else perfProfile,
        powerSaver = powerSaver,
        doh = if (dohActive) dohResolvers else null,
        dohViaTor = dohEnabled && dohViaTor, dohServeStale = dohEnabled && dohServeStale, dohForDirect = dohEnabled && dohForDirect,
        masqueSni = if (foxy) "" else masqueSni, tlsPreset = if (foxy) TlsPreset.DEFAULT else tlsPreset,
        tunEngine = tunEngine,
        wgMtu = if (effectiveChain == PrivacyChain.SINGBOX) wgMtu else 0,
        tunRejectsUdp = tunRejectsUdp,
        handshake = if (foxy) emptyList() else listOf(
            Handshake.effective(this).name,
            when (Handshake.effective(this)) {
                HandshakeVia.NAT64 -> Handshake.nat64CountryOrAuto(handshakeNat64)
                HandshakeVia.PSIPHON -> Chain.normalizeRegion(handshakeRegion) ?: Handshake.DEFAULT_REGION
                HandshakeVia.PROXY -> handshakeProxyRev.toString()
                HandshakeVia.OFF, HandshakeVia.LINK -> ""
            },
            if (protocol == Protocol.GOOL) goolNat64 else "",
            if (Opener.appliesTo(protocol, masqueHttp2)) opener else "",
            certCheck.name
        ),
        masque2 = if (engineKind == EngineKind.MASQUE2) masque2Rev else ""
    )
}
