import com.madshield.app.core.*

/** Setups (update67): capture / apply, the safety rules, list operations and the storage text. */
fun setupTests() {
    var seed = 12345L
    val rnd = { seed = seed * 6364136223846793005L + 1442695040888963407L; seed }

    val base = EngineConfig(
        protocol = Protocol.MASQUE_H3, mtu = 1280, killSwitchEnabled = true, zeroTrustTeam = "team",
        dnsResolvers = listOf("1.1.1.1"), directRules = listOf("example.ir"), blockRules = listOf("ads.example"),
        selectedPackages = setOf("com.a"), socksPort = 1819
    )
    val alt = base.copy(protocol = Protocol.WIREGUARD, mtu = 1380, dnsResolvers = listOf("9.9.9.9", "8.8.8.8"), directRules = emptyList(),
        privacyChain = PrivacyChain.NONE, ech = true, killSwitchEnabled = false, zeroTrustTeam = null, selectedPackages = setOf("com.b"), socksPort = 2000)

    val added = Setups.add(SetupBook(), "  Home  ", base, null, rnd) as SetupAdd.Added
    check("setups: a name is trimmed and the new setup becomes active", added.setup.name == "Home" && added.book.activeId == added.setup.id)
    check("setups: the id is plain lower-case text", Regex("^[a-z0-9]{8}$").matches(added.setup.id))
    check("setups: an empty name is refused", Setups.add(SetupBook(), "   ", base, null, rnd) is SetupAdd.EmptyName)

    val applied = Setups.applyTo(alt, added.setup)
    check("setups: applying brings back protocol, MTU, DNS and rules",
        applied.protocol == Protocol.MASQUE_H3 && applied.mtu == 1280 && applied.dnsResolvers == listOf("1.1.1.1") &&
            applied.directRules == listOf("example.ir") && applied.blockRules == listOf("ads.example") && !applied.ech)
    check("setups: the Kill Switch is never changed by a setup", applied.killSwitchEnabled == alt.killSwitchEnabled &&
        Setups.applyTo(base.copy(killSwitchEnabled = true), Setups.add(SetupBook(), "X", base.copy(killSwitchEnabled = false), null, rnd).let { (it as SetupAdd.Added).setup }).killSwitchEnabled)
    check("setups: secrets, per-app lists and the local port are not part of a setup",
        applied.zeroTrustTeam == alt.zeroTrustTeam && applied.selectedPackages == alt.selectedPackages && applied.socksPort == alt.socksPort)
    check("setups: an emptied list is applied as empty (not kept)", Setups.applyTo(base, Setups.add(SetupBook(), "E", base.copy(directRules = emptyList(), echDns = null), null, rnd).let { (it as SetupAdd.Added).setup }).directRules.isEmpty())
    check("setups: a value that is missing or unreadable keeps the current one",
        Setups.applyTo(alt, Setup("abcd1234", "Broken", mapOf("mtu" to "banana", "protocol" to "NOPE", "udp" to "maybe"))) == alt)

    val book = added.book
    check("setups: right after saving, nothing is modified", !Setups.isModified(book, base, null))
    check("setups: any captured change shows as modified", Setups.isModified(book, base.copy(mtu = 1400), null) && Setups.isModified(book, base.copy(ech = true), null))
    check("setups: a change outside the setup (Kill Switch, port) is not a modification",
        !Setups.isModified(book, base.copy(killSwitchEnabled = false, socksPort = 3000, zeroTrustTeam = null), null))
    check("setups: no active setup means never modified", !Setups.isModified(book.copy(activeId = null), alt, null))

    // custom chain: the setup points at a saved link by id, and a deleted link fails closed
    val chainCfg = base.copy(protocol = Protocol.MASQUE_H3, privacyChain = PrivacyChain.SINGBOX)
    val withLink = (Setups.add(book, "Chain", chainCfg, "link0001", rnd) as SetupAdd.Added)
    val links = LinkProfileBook(listOf(LinkProfile("link0001", "L", "vless://x")), "link0001")
    val ready = Setups.resolve(withLink.book, withLink.setup.id, base, links)
    check("setups: a chain setup makes its saved link active", ready is SetupApply.Ready && ready.linkId == "link0001" && ready.config.privacyChain == PrivacyChain.SINGBOX)
    check("setups: a deleted link refuses the switch and changes nothing",
        Setups.resolve(withLink.book, withLink.setup.id, base, LinkProfileBook()) == SetupApply.LinkMissing &&
            Setups.resolve(withLink.book, withLink.setup.id, base, LinkProfileBook(listOf(LinkProfile("other001", "O", "vless://y")), "other001")) == SetupApply.LinkMissing)
    check("setups: a setup without a chain never touches the links", (Setups.resolve(book, added.setup.id, alt, LinkProfileBook()) as SetupApply.Ready).linkId == null)
    check("setups: an unknown id is not found", Setups.resolve(book, "nope0000", base, links) == SetupApply.NotFound)
    check("setups: a changed link shows as modified", Setups.isModified(withLink.book, chainCfg, "link0002") && !Setups.isModified(withLink.book, chainCfg, "link0001"))

    // list operations
    val two = (Setups.add(book, "home", base, null, rnd) as SetupAdd.Added).book
    check("setups: names stay unique, ignoring case", two.items.map { it.name } == listOf("Home", "home 2"))
    check("setups: rename keeps names unique", Setups.rename(two, two.items[1].id, "HOME").items[1].name == "HOME 2")
    val dup = Setups.duplicate(two, two.items[0].id, rnd)
    check("setups: a copy has its own id and name", dup.items.size == 3 && dup.items.map { it.id }.toSet().size == 3 && dup.items[2].name == "Home 3")
    val deletedActive = Setups.delete(two, two.activeId!!)
    check("setups: deleting the active setup clears the active id", deletedActive.items.size == 1 && deletedActive.activeId == null)
    check("setups: move changes the order and stays in range",
        Setups.move(two, two.items[0].id, 1).items.map { it.name } == listOf("home 2", "Home") && Setups.move(two, two.items[0].id, -1) == two)
    check("setups: overwrite stores the current settings", Setups.overwrite(book, added.setup.id, alt, null).items[0].values == Setups.capture(alt))
    var full = SetupBook()
    repeat(Setups.MAX_SETUPS) { full = (Setups.add(full, "S$it", base, null, rnd) as SetupAdd.Added).book }
    check("setups: the list is capped", Setups.add(full, "More", base, null, rnd) is SetupAdd.Full && Setups.duplicate(full, full.items[0].id, rnd) == full)
    check("setups: a very long name is cut", Setups.cleanName("x".repeat(100)).length == Setups.MAX_NAME)

    // storage text
    val text = Setups.encode(withLink.book)
    val back = Setups.decode(text)
    check("setups: the book round-trips through its storage text", back == withLink.book)
    check("setups: the stored text holds no link, only the id", !text.contains("vless://") && text.contains("link0001"))
    check("setups: damaged text gives an empty book", Setups.decode("{not json") == SetupBook() && Setups.decode(null) == SetupBook() && Setups.decode("[]") == SetupBook())
    val hostile = """{"v":1,"active":"zzzzzzzz","items":[{"id":"../../x","name":"A","values":{}},{"id":"goodid01","name":"  ","values":{}},
        {"id":"goodid02","name":"Ok","values":{"mtu":"1300","evil":"1","killSwitch":"0"},"link":"lnk"},{"id":"goodid02","name":"Dup","values":{}}]}"""
    val dec = Setups.decode(hostile)
    check("setups: bad ids, empty names and duplicates are dropped; unknown fields too",
        dec.items.size == 1 && dec.items[0].id == "goodid02" && dec.items[0].values == mapOf("mtu" to "1300") && dec.activeId == null)
    check("setups: a stored Kill Switch value can never come back through a setup",
        Setups.applyTo(base, dec.items[0]).killSwitchEnabled)
    check("setups: the fields kept are exactly the ones listed (no secret key among them)",
        Setups.capture(EngineConfig()).keys.none { k -> k.lowercase().let { "secret" in it || "link" in it || "token" in it || "kill" in it || "team" in it } })
    val taken = Setups.newId(emptySet(), { 0L })
    check("setups: ids avoid a collision", Setups.newId(setOf(taken), { 0L }) != taken)
}
