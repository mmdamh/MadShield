import com.madshield.app.core.*

/** The Appearance studio's pure pieces: tolerant parsing, ranges, the Home layout and the hex colour field. */
fun uiOptionTests() {
    check("ui: unknown option names fall back to the default",
        SurfaceStyle.fromStored("nope") == SurfaceStyle.EDGE && UiDensity.fromStored(null) == UiDensity.COMFORTABLE &&
            UiFont.fromStored("") == UiFont.MADSHIELD && ConnectSize.fromStored("HUGE") == ConnectSize.MEDIUM &&
            TabBarStyle.fromStored(null) == TabBarStyle.FLOATING)
    check("ui: stored option names read back",
        SurfaceStyle.entries.all { SurfaceStyle.fromStored(it.name) == it } && ConnectSize.entries.all { ConnectSize.fromStored(it.name) == it } &&
            TabBarStyle.entries.all { TabBarStyle.fromStored(it.name) == it } && UiFont.entries.all { UiFont.fromStored(it.name) == it } &&
            UiDensity.entries.all { UiDensity.fromStored(it.name) == it })
    check("ui: corner is clamped and snapped to its steps",
        UiRanges.corner(null) == 100 && UiRanges.corner(-40) == 0 && UiRanges.corner(999) == 150 &&
            UiRanges.corner(110) == 100 && UiRanges.corner(113) == 125)
    check("ui: text size is clamped and snapped to its steps",
        UiRanges.textScale(null) == 100 && UiRanges.textScale(1) == 90 && UiRanges.textScale(500) == 120 && UiRanges.textScale(108) == 110)

    val def = HomeLayout.decode(null)
    check("home layout: nothing stored = every block, default order", def.visible == HomeBlock.entries.toList() && def.hidden.isEmpty())
    val moved = def.move(HomeBlock.SHORTCUTS, -2).setShown(HomeBlock.DETAILS, false)
    check("home layout: move and hide survive encode/decode",
        HomeLayout.decode(moved.encode()) == moved && moved.encode() == "shortcuts,traffic,-details" &&
            moved.visible == listOf(HomeBlock.SHORTCUTS, HomeBlock.TRAFFIC))
    check("home layout: a move past either end stops there",
        def.move(HomeBlock.TRAFFIC, -5) == def && def.move(HomeBlock.SHORTCUTS, 5) == def && def.move(HomeBlock.TRAFFIC, 9).order.last() == HomeBlock.TRAFFIC)
    check("home layout: showing a hidden block brings it back in place", moved.setShown(HomeBlock.DETAILS, true).visible.size == 3)
    val damaged = HomeLayout.decode("shortcuts,hologram,,shortcuts,-details")
    check("home layout: unknown and repeated names are skipped, missing blocks are added shown",
        damaged.order == listOf(HomeBlock.SHORTCUTS, HomeBlock.DETAILS, HomeBlock.TRAFFIC) && damaged.hidden == setOf(HomeBlock.DETAILS))
    check("home layout: junk text gives the default", HomeLayout.decode("%%%%").visible == def.visible)

    check("hex colour: with and without #, any case",
        HexColor.parse("#6D3BFF") == 0xFF6D3BFF.toInt() && HexColor.parse(" 6d3bff ") == 0xFF6D3BFF.toInt())
    check("hex colour: wrong length or letters are refused",
        HexColor.parse("#123") == null && HexColor.parse("#1234567") == null && HexColor.parse("zzzzzz") == null && HexColor.parse("") == null)
    check("hex colour: format round-trips and drops alpha",
        HexColor.format(0xFF00000A.toInt()) == "#00000A" && HexColor.parse(HexColor.format(0x80ABCDEF.toInt())) == 0xFFABCDEF.toInt())

    val root = System.getenv("MADSHIELD_ROOT") ?: "."
    val store = java.io.File(root, "app/src/main/java/com/madshield/app/core/SettingsStore.kt").readText()
    val lists = store.substring(store.indexOf("private val backupStringKeys"), store.indexOf("suspend fun exportPrefs"))
    val uiKeys = listOf("DESIGN", "SURFACE", "CORNER", "DENSITY", "TEXT_SCALE", "FONT", "CONNECT_SIZE", "TAB_STYLE", "TAB_LABELS", "HOME_LAYOUT", "HOME_GLOW")
    check("ui: every appearance key is part of the backup", uiKeys.all { lists.contains("Keys.UI_$it") })
    check("ui: every appearance key belongs to the Appearance part of a backup",
        Regex("""val UI_\w+ = \w+PreferencesKey\("([a-z0-9_]+)"\)""").findAll(store).map { it.groupValues[1] }.toList()
            .let { it.size == uiKeys.size && it.all { k -> BackupKeys.partOf(k) == BackupPart.APPEARANCE } })

    // Smart MTU: Foxy (TCP only, ended inside the phone) may use a full-size MTU; the WARP engines keep their own value and caps.
    val fx = EngineConfig(engineKind = EngineKind.FIREFOX, mtu = 1280, foxyMtu = 1500)
    val wp = EngineConfig(engineKind = EngineKind.WARP, protocol = Protocol.GOOL, mtu = 1280, foxyMtu = 1500)
    check("mtu: smart on, Foxy uses its own size", fx.effectiveMtu == 1500)
    check("mtu: smart on, WARP keeps its own size", wp.effectiveMtu == 1280)
    check("mtu: smart off, one value for every engine", fx.copy(mtuAuto = false).effectiveMtu == 1280)
    check("mtu: Foxy size is clamped to 1280..1500", fx.copy(foxyMtu = 9000).effectiveMtu == 1500 && fx.copy(foxyMtu = 100).effectiveMtu == 1280)
    check("mtu: the WARP protocol cap still applies", wp.copy(mtu = 1420).effectiveMtu == 1360)
    check("mtu: changing the WARP size does not ask Foxy to reconnect", fx.restartKey() == fx.copy(mtu = 1400).restartKey())
    check("mtu: changing the Foxy size asks Foxy to reconnect", fx.restartKey() != fx.copy(foxyMtu = 1400).restartKey())
    check("mtu: both new keys are part of the backup", lists.contains("Keys.MTU_AUTO") && lists.contains("Keys.MTU_FOXY"))
    check("mtu: the WireGuard chain MTU is part of the backup", lists.contains("Keys.WG_MTU"))
}
