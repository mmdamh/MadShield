package com.madshield.app.core

/**
 * The person's own choices about how the app looks (Appearance studio). Pure Kotlin so the parsing is tested without a
 * phone. Nothing here is ever read by the tunnel, a service or the routing code: it only changes what is drawn.
 *
 * Every value is read back through a tolerant parser: an unknown name, an out-of-range number or a damaged backup falls
 * back to the default instead of failing.
 */

/** How cards are drawn: a thin defined edge, no edge at all, or surfaces that carry some of the accent colour. */
enum class SurfaceStyle { EDGE, FLAT, TINTED;
    companion object { fun fromStored(v: String?): SurfaceStyle = entries.firstOrNull { it.name == v } ?: EDGE }
}

/** Row height and the space between groups. COMPACT never goes under the 48 dp touch target. */
enum class UiDensity { COMFORTABLE, COMPACT;
    companion object { fun fromStored(v: String?): UiDensity = entries.firstOrNull { it.name == v } ?: COMFORTABLE }
}

/** The bundled pair (Inter + Estedad) or the phone's own font. */
enum class UiFont { MADSHIELD, SYSTEM;
    companion object { fun fromStored(v: String?): UiFont = entries.firstOrNull { it.name == v } ?: MADSHIELD }
}

/** Size of the Home connect control. */
enum class ConnectSize { SMALL, MEDIUM, LARGE;
    companion object { fun fromStored(v: String?): ConnectSize = entries.firstOrNull { it.name == v } ?: MEDIUM }
}

/** The bottom bar: a floating capsule or a bar attached to the bottom edge. */
enum class TabBarStyle { FLOATING, DOCKED;
    companion object { fun fromStored(v: String?): TabBarStyle = entries.firstOrNull { it.name == v } ?: FLOATING }
}

object UiRanges {
    /** Corner roundness in percent of the designed radius: 0 is nearly square, 100 is the design, 150 is very round. */
    const val CORNER_MIN = 0
    const val CORNER_MAX = 150
    const val CORNER_DEFAULT = 100
    const val CORNER_STEP = 25

    /** Text size in percent, on top of the phone's own font size. */
    const val TEXT_MIN = 90
    const val TEXT_MAX = 120
    const val TEXT_DEFAULT = 100
    const val TEXT_STEP = 5

    fun corner(v: Int?): Int = snap(v ?: CORNER_DEFAULT, CORNER_MIN, CORNER_MAX, CORNER_STEP)
    fun textScale(v: Int?): Int = snap(v ?: TEXT_DEFAULT, TEXT_MIN, TEXT_MAX, TEXT_STEP)

    private fun snap(v: Int, min: Int, max: Int, step: Int): Int {
        val c = v.coerceIn(min, max)
        return min + ((c - min + step / 2) / step) * step
    }
}

/** The parts of the Home page below the connect control that the person may reorder or hide. */
enum class HomeBlock(val id: String) {
    /** Live download/upload in VPN mode, the local proxy address in Proxy mode. */
    TRAFFIC("traffic"),
    /** What the connection is using: protocol, exit, DNS, MTU. */
    DETAILS("details"),
    /** Connections, Usage and Advanced (all three are also on the More tab, so hiding this loses nothing). */
    SHORTCUTS("shortcuts");

    companion object { fun fromId(id: String): HomeBlock? = entries.firstOrNull { it.id == id } }
}

data class HomeLayout(val order: List<HomeBlock> = HomeBlock.entries.toList(), val hidden: Set<HomeBlock> = emptySet()) {

    /** The blocks to draw, in the person's order. */
    val visible: List<HomeBlock> get() = order.filter { it !in hidden }

    /** Moves [block] by [delta] places (negative = up). Out-of-range moves stop at the ends. */
    fun move(block: HomeBlock, delta: Int): HomeLayout {
        val from = order.indexOf(block)
        if (from < 0) return this
        val to = (from + delta).coerceIn(0, order.lastIndex)
        if (to == from) return this
        val next = order.toMutableList()
        next.removeAt(from)
        next.add(to, block)
        return copy(order = next)
    }

    fun setShown(block: HomeBlock, shown: Boolean): HomeLayout = copy(hidden = if (shown) hidden - block else hidden + block)

    /** "traffic,-details,shortcuts": the order, with a minus in front of a hidden block. */
    fun encode(): String = order.joinToString(",") { (if (it in hidden) "-" else "") + it.id }

    companion object {
        /** Unknown names and repeats are skipped; a block the text does not mention (a newer one) is added, shown, at the end. */
        fun decode(text: String?): HomeLayout {
            val order = ArrayList<HomeBlock>()
            val hidden = HashSet<HomeBlock>()
            for (raw in (text ?: "").take(200).split(',')) {
                val part = raw.trim()
                val off = part.startsWith("-")
                val block = HomeBlock.fromId(part.removePrefix("-")) ?: continue
                if (block in order) continue
                order.add(block)
                if (off) hidden.add(block)
            }
            for (b in HomeBlock.entries) if (b !in order) order.add(b)
            return HomeLayout(order, hidden)
        }
    }
}

/** "#RRGGBB" (the "#" optional) to an opaque ARGB int, and back. Used by the custom colour field. */
object HexColor {
    private val HEX = Regex("[0-9a-fA-F]{6}")

    fun parse(text: String): Int? {
        val t = text.trim().removePrefix("#")
        if (!HEX.matches(t)) return null
        return (0xFF000000L or t.toLong(16)).toInt()
    }

    fun format(argb: Int): String = "#" + (argb and 0xFFFFFF).toString(16).padStart(6, '0').uppercase()
}
