import com.madshield.app.core.*

/** The second MASQUE engine's accounts (update67): addresses, import, the settings line, list rules, storage text. */
fun masque2Tests() {
    var n = 0
    val mk = { "id%05d".format(++n) }
    // a throw-away key made for these tests only
    val key = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+ZV+d7PsNlOFucq5Z0D1eZ1SBUd6YsgRRmlI5J7qU9GhRANCAAQW71w7sRXcDxHJx2NRaCZJ68/XoO1uQfLA/E9BgtIjQZsO8veW08UGfFyrVMgO+39PYy+w6JKKE1+tOFk1AFQa"

    check("masque2: endpoints get port 443 when none is written", Masque2.normalizeEndpoint("162.159.198.1") == "162.159.198.1:443" &&
        Masque2.normalizeEndpoint("162.159.198.2:2408") == "162.159.198.2:2408")
    check("masque2: IPv6 endpoints are bracketed", Masque2.normalizeEndpoint("2606:4700:103::1") == "[2606:4700:103::1]:443" &&
        Masque2.normalizeEndpoint("[2606:4700:103::1]:500") == "[2606:4700:103::1]:500")
    check("masque2: names, bad ports and junk are not endpoints", listOf("engage.cloudflareclient.com", "1.2.3.4:0", "1.2.3.4:70000", "300.1.1.1", "[::1", "", "a:b").all { Masque2.normalizeEndpoint(it) == null })
    val (ok, bad) = Masque2.parseEndpoints("1.1.1.1\n1.1.1.1:443, 2.2.2.2 junk")
    check("masque2: an endpoint list drops repeats and reports what was not an address", ok == listOf("1.1.1.1:443", "2.2.2.2:443") && bad == listOf("junk"))

    check("masque2: the account's endpoints come first, then the built-in ones, without repeats",
        Masque2.endpointsFor(Masque2Account("a", "n", key, endpoints = listOf("162.159.198.2:443", "9.9.9.9:443"))) ==
            listOf("162.159.198.2:443", "9.9.9.9:443", "162.159.198.1:443") &&
            Masque2.endpointsFor(Masque2Account("a", "n", key)) == Masque2.DEFAULT_ENDPOINTS)

    // update67 (second part): the WireGuard gateway blocks are not MASQUE gateways; the address family can be chosen
    check("masque2: WireGuard gateway blocks are told apart from the MASQUE ones",
        Masque2.isWireGuardEdge("162.159.192.9:443") && Masque2.isWireGuardEdge("188.114.97.1:443") && Masque2.isWireGuardEdge("[2606:4700:d0::a29f:c001]:443") &&
            !Masque2.isWireGuardEdge("162.159.198.2:443") && !Masque2.isWireGuardEdge("[2606:4700:103::2]:443"))
    check("masque2: an assigned endpoint inside a WireGuard block is never tried",
        Masque2.endpointsFor(Masque2Account("a", "n", key, endpoints = listOf("162.159.192.9:443", "9.9.9.9:443"))) == listOf("9.9.9.9:443", "162.159.198.1:443", "162.159.198.2:443"))
    val both = Masque2Account("a", "n", key, endpoints = listOf("9.9.9.9:443", "[2001:db8::1]:443"))
    check("masque2: IPv4 only keeps IPv4 addresses, IPv6 only keeps IPv6 and falls back to the built-in IPv6 address",
        Masque2.endpointsFor(both.copy(ipMode = Masque2.IP_V4)).none { it.startsWith("[") } &&
            Masque2.endpointsFor(both.copy(ipMode = Masque2.IP_V6)) == listOf("[2001:db8::1]:443", "[2606:4700:103::2]:443") &&
            Masque2.endpointsFor(Masque2Account("a", "n", key, ipMode = Masque2.IP_V6)) == Masque2.DEFAULT_ENDPOINTS_V6 &&
            Masque2.endpointsFor(both.copy(ipMode = "nonsense")).size == 4)
    val fromEngine = Masque2.fromImportOutput("""{"private_key":"$key","addr4":"172.16.0.2","addr6":"","endpoint":"162.159.192.9:443"}""", "WARP") as Masque2Import.Ok
    check("masque2: the account made by the WARP engine does not keep its WireGuard endpoint", fromEngine.account.endpoints.isEmpty())
    val withMode = Masque2Account("m0001", "Mode", key, ipMode = Masque2.IP_V6)
    check("masque2: the address family survives storage and the settings line carries the cache file",
        Masque2.decode(Masque2.encode(Masque2Book(listOf(withMode), "m0001"))).items.single().ipMode == Masque2.IP_V6 &&
            Masque2.settingsJson(withMode, "127.0.0.1:1", 20, 1280, true, emptyList(), cacheFile = "/x/m2-last").let { it.contains("cache_file") && it.contains("/x/m2-last") } &&
            !Masque2.settingsJson(withMode, "127.0.0.1:1", 20, 1280, true, emptyList()).contains("cache_file"))
    check("masque2: a stored endpoint in a WireGuard block is dropped when the account is read back",
        Masque2.decode(Masque2.encode(Masque2Book(listOf(Masque2Account("m0002", "Old", key, endpoints = listOf("162.159.192.9:443", "9.9.9.9:443"))), "m0002"))).items.single().endpoints == listOf("9.9.9.9:443"))

    check("masque2: a key must look like a key", Masque2.looksLikeKey(key) && Masque2.looksLikeKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----") &&
        !Masque2.looksLikeKey("hello world") && !Masque2.looksLikeKey("short"))

    val json = """{"private_key":"$key","endpoint_v4":"162.159.198.2","endpoint_v6":"2606:4700:103::2","endpoint_pub_key":"PUB","ipv4":"172.16.0.2","ipv6":"2606:4700:110:8000::1/128","id":"x","license":"y"}"""
    val imp = Masque2.parseImport(json, "My WARP", mk) as Masque2Import.Ok
    check("masque2: a JSON account is read (addresses, endpoints, key)", imp.account.privateKey == key && imp.account.addr4 == "172.16.0.2" &&
        imp.account.addr6 == "2606:4700:110:8000::1" && imp.account.endpoints == listOf("162.159.198.2:443", "[2606:4700:103::2]:443") &&
        imp.account.peerPublicKey == "PUB" && imp.account.name == "My WARP")
    val link = "masque://162.159.198.1:443?privatekey=$key&publickey=P&address=172.16.0.2%2F32,2606:4700::1%2F128&sni=www.example.com#Home%20WARP"
    val li = Masque2.parseImport(link, "x", mk) as Masque2Import.Ok
    check("masque2: a masque:// link is read", li.account.name == "Home WARP" && li.account.endpoints == listOf("162.159.198.1:443") && li.account.addr4 == "172.16.0.2" &&
        li.account.addr6 == "2606:4700::1" && li.account.sni == "www.example.com" && li.account.peerPublicKey == "P")
    check("masque2: junk, a link without a key and a bad key are refused with a reason",
        Masque2.parseImport("hello", "x", mk) is Masque2Import.Err && Masque2.parseImport("masque://1.1.1.1:443#a", "x", mk) is Masque2Import.Err &&
            Masque2.parseImport("""{"private_key":"nope"}""", "x", mk) is Masque2Import.Err && Masque2.parseImport("", "x", mk) is Masque2Import.Err)

    val acc = imp.account
    val line = Masque2.settingsJson(acc, "127.0.0.1:1823", 20, 1280, true, listOf("1.1.1.1", "not-an-ip"))
    val parsed = MiniJson.parseObject(line)!!
    check("masque2: the settings are ONE line", !line.contains('\n') && !line.contains('\r'))
    check("masque2: the settings carry what the engine reads", parsed["socks"] == "127.0.0.1:1823" && parsed["private_key"] == key && parsed["addr4"] == "172.16.0.2" &&
        (parsed["endpoints"] as List<*>).first() == "162.159.198.2:443" && parsed["udp"] == true && parsed["dns"] == listOf("1.1.1.1") && parsed["peer_public_key"] == "PUB")
    check("masque2: MTU and keepalive are clamped", MiniJson.parseObject(Masque2.settingsJson(acc, "127.0.0.1:1", 1, 9000, false, emptyList()))!!.let { (it["mtu"] as Number).toInt() == 1400 && (it["keepalive_secs"] as Number).toInt() == 5 })
    check("masque2: a PEM key survives the one-line form", Masque2.settingsJson(acc.copy(privateKey = "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----\n"), "127.0.0.1:1", 20, 1280, true, emptyList())
        .let { !it.contains('\n') && MiniJson.parseObject(it)!!["private_key"] == "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----" })
    check("masque2: the summary never shows the key", !Masque2.summary(acc).contains(key.take(12)) && Masque2.summary(acc.copy(endpointMode = "custom")) == "IPv4 + IPv6 · 3 endpoints" &&
        Masque2.summary(acc) == "IPv4 + IPv6 · auto endpoints")
    // update69: HTTP/2 or HTTP/3, the HTTP/3 sender, and the handshake name
    val tr = MiniJson.parseObject(line)!!
    check("masque2: transport and congestion default to auto and cubic and always reach the engine", tr["transport"] == "auto" && tr["congestion"] == "cubic")
    val h2 = MiniJson.parseObject(Masque2.settingsJson(acc.copy(transport = "h2", congestion = "bbr"), "127.0.0.1:1", 20, 1280, true, emptyList()))!!
    check("masque2: the chosen transport and sender are passed on", h2["transport"] == "h2" && h2["congestion"] == "bbr")
    check("masque2: unknown transport and sender values fall back", Masque2.cleanTransport("quic") == "auto" && Masque2.cleanTransport(" H3 ") == "h3" &&
        Masque2.cleanCongestion("x") == "cubic" && Masque2.cleanCongestion("Reno") == "reno" && Masque2.cleanTransport(null) == "auto")
    // update70: automatic endpoints (the engine brings the edge's own ranges), or only the account's list
    check("masque2: automatic is the default and the engine is told the mode and the family",
        parsed["endpoint_mode"] == "auto" && parsed["family"] == "auto" && Masque2.cleanEndpointMode("x") == "auto" && Masque2.cleanEndpointMode(" Custom ") == "custom")
    val listedAcc = Masque2Account("e1", "n", key, endpoints = listOf("9.9.9.9:443", "[2001:db8::1]:443", "162.159.192.9:443"))
    check("masque2: automatic sends only the account's own usable addresses, no built-in ones and no gateway blocks",
        Masque2.listedFor(listedAcc) == listOf("9.9.9.9:443", "[2001:db8::1]:443") && Masque2.listedFor(Masque2Account("e2", "n", key)).isEmpty() &&
            Masque2.listedFor(listedAcc.copy(ipMode = Masque2.IP_V6)) == listOf("[2001:db8::1]:443") &&
            Masque2.listedFor(listedAcc.copy(ipMode = Masque2.IP_V4)) == listOf("9.9.9.9:443"))
    val autoLine = MiniJson.parseObject(Masque2.settingsJson(Masque2Account("e2", "n", key, ipMode = Masque2.IP_V6), "127.0.0.1:1", 20, 1280, true, emptyList()))!!
    check("masque2: automatic may send an empty list and passes the family on", (autoLine["endpoints"] as List<*>).isEmpty() && autoLine["family"] == "v6")
    val customLine = MiniJson.parseObject(Masque2.settingsJson(listedAcc.copy(endpointMode = "custom"), "127.0.0.1:1", 20, 1280, true, emptyList()))!!
    check("masque2: custom keeps the old list (listedAcc addresses, then the built-in ones)",
        customLine["endpoint_mode"] == "custom" && (customLine["endpoints"] as List<*>).take(2) == listOf("9.9.9.9:443", "[2001:db8::1]:443") && (customLine["endpoints"] as List<*>).size == 4)
    val customBook = Masque2Book(listOf(listedAcc.copy(id = "em001", endpointMode = "custom", endpoints = listOf("9.9.9.9:443", "[2001:db8::1]:443"))), "em001")
    check("masque2: the endpoint mode survives storage and an old account reads as automatic",
        Masque2.decode(Masque2.encode(customBook)) == customBook && Masque2.decode(Masque2.encode(customBook).replace("\"em\"", "\"zz\"")).items.single().endpointMode == "auto")
    check("masque2: the summary names a forced transport only", Masque2.summary(acc.copy(transport = "h2")).endsWith("HTTP/2") &&
        Masque2.summary(acc.copy(transport = "h3")).endsWith("HTTP/3") && !Masque2.summary(acc).contains("HTTP"))
    val chosen = Masque2Book(listOf(acc.copy(id = "tr001", transport = "h2", congestion = "reno", sni = "yahoo.com")), "tr001")
    check("masque2: transport, sender and name survive storage", Masque2.decode(Masque2.encode(chosen)) == chosen)
    check("masque2: an old stored account reads as auto and cubic",
        Masque2.decode("""{"items":[{"id":"old01","name":"o","key":"$key"}]}""").items.single().let { it.transport == "auto" && it.congestion == "cubic" })
    check("masque2: the one-tap names are real server names", Masque2.SNI_PRESETS.all { it.contains('.') && it == it.lowercase() && !it.contains(' ') })

    // list
    val a1 = (Masque2.add(Masque2Book(), acc, ) as Masque2Add.Added)
    check("masque2: the first account becomes active", a1.book.activeId == a1.account.id && a1.book.items.size == 1)
    check("masque2: the same key twice is a duplicate", Masque2.add(a1.book, acc.copy(id = "zzzz1", name = "other")) is Masque2Add.Duplicate)
    val other = acc.copy(id = "zzzz2", privateKey = key.dropLast(4) + "AAAA", name = "My WARP")
    val a2 = Masque2.add(a1.book, other) as Masque2Add.Added
    check("masque2: names stay unique and a new account does not take over", a2.book.items.map { it.name } == listOf("My WARP", "My WARP 2") && a2.book.activeId == a1.account.id)
    check("masque2: a bad key is not added", Masque2.add(Masque2Book(), acc.copy(privateKey = "x")) is Masque2Add.Invalid)
    val full = (1..Masque2.MAX_ACCOUNTS).fold(Masque2Book()) { b, i -> (Masque2.add(b, acc.copy(id = "idid$i", privateKey = key.dropLast(4) + "%04d".format(i))) as Masque2Add.Added).book }
    check("masque2: the list has a limit", Masque2.add(full, acc.copy(id = "idxx", privateKey = key.dropLast(4) + "ZZZZ")) is Masque2Add.Full)
    check("masque2: an edit replaces in place, clamps the MTU and keeps the name unique",
        Masque2.replace(a2.book, a2.book.items[1].copy(name = "Travel", mtu = 5000)).items[1].let { it.name == "Travel" && it.mtu == 1400 } &&
            Masque2.replace(a2.book, a2.book.items[1].copy(name = "My WARP")).items[1].name == "My WARP 2" &&
            Masque2.replace(a2.book, a2.book.items[1].copy(privateKey = "bad")) == a2.book)
    check("masque2: deleting the active account activates another", Masque2.delete(a2.book, a2.book.items[0].id).activeId == a2.book.items[1].id && Masque2.delete(Masque2.delete(a2.book, a2.book.items[0].id), a2.book.items[1].id).activeId == null)
    check("masque2: an unknown id changes nothing", Masque2.activate(a2.book, "nope") == a2.book)

    // storage
    val again = Masque2.decode(Masque2.encode(a2.book))
    check("masque2: the stored text round-trips", again == a2.book)
    check("masque2: damaged text gives an empty book and bad entries are dropped", Masque2.decode("{oops").items.isEmpty() && Masque2.decode(null).items.isEmpty() &&
        Masque2.decode("""{"items":[{"id":"!!","name":"x","key":"$key"},{"id":"okid1","name":"y","key":"bad"},{"id":"okid2","name":"z","key":"$key","mtu":99999,"eps":["x","1.1.1.1"]}]}""").items.let {
            it.size == 1 && it[0].mtu == 1400 && it[0].endpoints == listOf("1.1.1.1:443")
        })

    // ---- how the engine fits the rest of the app -------------------------------------------------------------------
    val m = EngineConfig(engineKind = EngineKind.MASQUE2, protocol = Protocol.WIREGUARD, mtu = 1420, privacyChain = PrivacyChain.PSIPHON, udpEnabled = true, masque2Rev = "a:1")
    check("masque2: the kind is stored and read back", EngineKind.fromStored("masque2") == EngineKind.MASQUE2 && EngineKind.MASQUE2.stored == "masque2" && EngineKind.fromStored("zzz") == EngineKind.WARP)
    check("masque2: Psiphon and Tor are not available, the user's own link is", m.effectiveChain == PrivacyChain.NONE &&
        m.copy(privacyChain = PrivacyChain.TOR).effectiveChain == PrivacyChain.NONE && m.copy(privacyChain = PrivacyChain.SINGBOX).effectiveChain == PrivacyChain.SINGBOX)
    check("masque2: UDP follows the setting (the Foxy engine has none)", m.udpEffective && !m.copy(udpEnabled = false).udpEffective && !m.copy(engineKind = EngineKind.FIREFOX).udpEffective)
    check("masque2: the MTU is held to 1400 whatever protocol is stored", m.effectiveMtu == 1400 && m.copy(mtu = 1000).effectiveMtu == 1280)
    check("masque2: the first pass has its own time", ConnectPolicy.firstPassTimeoutMs(m) == ConnectPolicy.MASQUE2_PASS_MS &&
        ConnectPolicy.firstPassTimeoutMs(m.copy(privacyChain = PrivacyChain.SINGBOX)) == ConnectPolicy.MASQUE2_PASS_MS + ConnectPolicy.SINGBOX_ALLOWANCE_MS)

    val own = FrontPlan.of(PrivacyChain.NONE, false, true, 1819, true, false, coreEnforcesRules = false)
    check("masque2: with rules the front is on, owns the public port and the engine gets no routes file",
        own.frontOn && own.corePort == Chain.UNDERLAY_PORT && own.upstreamPort == Chain.UNDERLAY_PORT && !own.coreGetsRoutes && own.udpRelay)
    val bare = FrontPlan.of(PrivacyChain.NONE, false, false, 1819, true, false, coreEnforcesRules = false)
    check("masque2: with nothing to enforce the engine sits on the public port itself", !bare.frontOn && bare.corePort == 1819 && !bare.coreGetsRoutes)
    check("masque2: DoH puts the front on, as for every engine", FrontPlan.of(PrivacyChain.NONE, true, false, 1819, true, false, coreEnforcesRules = false).let { it.frontOn && it.localDoh })
    check("masque2: the WARP core keeps its own rules (nothing changed there)", FrontPlan.of(PrivacyChain.NONE, false, true, 1819).let { !it.frontOn && it.coreGetsRoutes && it.corePort == 1819 })
    check("masque2: behind the user's link the front owns the rules and the engine is on the underlay port",
        FrontPlan.of(PrivacyChain.SINGBOX, false, true, 1819, true, false, coreEnforcesRules = false).let { it.frontOn && it.chainPort == Chain.CHAIN_PORT && it.corePort == Chain.UNDERLAY_PORT && !it.coreGetsRoutes })

    check("masque2: changing the account asks for a reconnect, a WARP-only setting does not",
        m.restartKey() != m.copy(masque2Rev = "b:2").restartKey() && m.restartKey() == m.copy(protocol = Protocol.MASQUE_H3, ech = true, scanMode = "x").restartKey())
    check("masque2: the account stamp means nothing for other engines", EngineConfig().restartKey() == EngineConfig(masque2Rev = "z").restartKey())

    val printed = """{"private_key":"$key","addr4":"172.16.0.2/32","addr6":"2606:4700:110:8000::1","endpoint":"162.159.198.2:443"}"""
    val fi = Masque2.fromImportOutput("noise\n$printed\n", "Fresh") as Masque2Import.Ok
    check("masque2: what the engine prints for an identity becomes a draft account", fi.account.privateKey == key && fi.account.addr4 == "172.16.0.2" &&
        fi.account.addr6 == "2606:4700:110:8000::1" && fi.account.endpoints == listOf("162.159.198.2:443") && fi.account.name == "Fresh" && fi.account.id == "")
    check("masque2: an engine error line and unreadable output are reported, not turned into accounts",
        (Masque2.fromImportOutput("error=this identity has no MASQUE key yet", "x") as Masque2Import.Err).reason.startsWith("this identity") &&
            Masque2.fromImportOutput("", "x") is Masque2Import.Err && Masque2.fromImportOutput("{bad", "x") is Masque2Import.Err &&
            Masque2.fromImportOutput("""{"private_key":"x"}""", "x") is Masque2Import.Err)
}
