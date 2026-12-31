import com.madshield.app.core.*
import com.madshield.app.util.EngineLogFolder
import com.madshield.app.util.RingLogBuffer

var fails = 0
fun check(name: String, ok: Boolean) { if (!ok) { fails++; println("FAIL: $name") } else println("ok:   $name") }

fun main() {
    // ---- Diagnostics bug 1: broken pipe is not a TCP failure
    val pipe = LogSignals.scan(List(5) { "write: broken pipe" })
    check("broken pipe not counted as tcp", pipe.tcp == 0)
    check("connection refused still counts", LogSignals.scan(listOf("connection refused")).tcp == 1)

    // ---- bug 2: a lone TLS BAD_DECRYPT line is not a handshake failure
    val dec = LogSignals.scan(listOf("tls: alert BAD_DECRYPT"))
    check("lone TLS alert not handshake", dec.handshake == 0)
    check("real handshake failure counts", LogSignals.scan(listOf("handshake failed: timeout")).handshake == 1)
    val connected = DiagInput(StateKind.CONNECTED, true, true, signals = LogSignals(handshake = 1))
    check("1 handshake line while connected: no finding", Diagnosis.diagnose(connected).none { it.kind == DiagKind.HANDSHAKE_FAILING })
    val c3 = Diagnosis.diagnose(connected.copy(signals = LogSignals(handshake = 3)))
    check("3 handshake lines while connected: medium", c3.any { it.kind == DiagKind.HANDSHAKE_FAILING && it.confidence == Confidence.MEDIUM })
    val err1 = Diagnosis.diagnose(connected.copy(state = StateKind.ERROR, signals = LogSignals(handshake = 1)))
    check("1 handshake line while in error: low", err1.any { it.kind == DiagKind.HANDSHAKE_FAILING && it.confidence == Confidence.LOW })

    // ---- 1.2.1: in-app routing engine (same grammar and precedence as routing.rs)
    fun rm(block: String, direct: String) = RouteMatcher.parse("[block]\n$block\n[direct]\n$direct\n")
    fun ip(s: String) = s.split('.').map { it.toInt().toByte() }.toByteArray()
    val e = rm("", "")
    check("empty rules: proxy", e.isEmpty && e.decideDomain("example.com", 443) == RouteAction.PROXY)
    val d = rm("ads.example", "")
    check("bare domain matches itself", d.decideDomain("ads.example", 443) == RouteAction.BLOCK)
    check("bare domain matches subdomain", d.decideDomain("t.ads.example", 443) == RouteAction.BLOCK)
    check("notads.example is not a subdomain", d.decideDomain("notads.example", 443) == RouteAction.PROXY)
    check("ads.example.org is not a match", d.decideDomain("ads.example.org", 443) == RouteAction.PROXY)
    check("case-insensitive", d.decideDomain("ADS.Example", 443) == RouteAction.BLOCK)
    val f = rm("full:example.com", "")
    check("full matches exact only", f.decideDomain("example.com", 1) == RouteAction.BLOCK && f.decideDomain("www.example.com", 1) == RouteAction.PROXY)
    check("keyword", rm("keyword:doubleclick", "").decideDomain("stats.doubleclick.net", 443) == RouteAction.BLOCK)
    val rg = rm("regexp:^ad[0-9]+\\.", "")
    check("regexp", rg.decideDomain("ad42.example.com", 443) == RouteAction.BLOCK && rg.decideDomain("ads.example.com", 443) == RouteAction.PROXY)
    val c = rm("", "10.0.0.0/8")
    check("cidr inside", c.decideIp(ip("10.1.2.3"), 22) == RouteAction.DIRECT)
    check("cidr outside", c.decideIp(ip("11.1.2.3"), 22) == RouteAction.PROXY)
    val one = rm("1.2.3.4", "")
    check("bare address is a /32", one.decideIp(ip("1.2.3.4"), 80) == RouteAction.BLOCK && one.decideIp(ip("1.2.3.5"), 80) == RouteAction.PROXY)
    val pr = rm("port:25", "port:3000-3010")
    check("port rules", pr.decideDomain("m.example", 25) == RouteAction.BLOCK && pr.decideDomain("d.example", 3005) == RouteAction.DIRECT && pr.decideDomain("d.example", 3011) == RouteAction.PROXY)
    val pv = rm("", "private")
    check("private v4", listOf("10.1.1.1", "192.168.1.5", "172.16.9.9", "127.0.0.1", "100.96.0.2").all { pv.decideIp(ip(it), 80) == RouteAction.DIRECT })
    check("public is not private", pv.decideIp(ip("8.8.8.8"), 80) == RouteAction.PROXY)
    check("localhost is private", pv.decideDomain("localhost", 80) == RouteAction.DIRECT)
    check("block wins over direct", rm("example.com", "example.com").decideDomain("example.com", 443) == RouteAction.BLOCK)
    val w = rm("*.example.com", "")
    check("leading wildcard tolerated", w.decideDomain("a.example.com", 1) == RouteAction.BLOCK && w.decideDomain("example.com", 1) == RouteAction.BLOCK)
    val lst = rm("a.example, b.example\n# note\nc.example", "")
    check("lists accept commas, newlines, comments", listOf("a.example", "b.example", "c.example").all { lst.decideDomain(it, 1) == RouteAction.BLOCK } && lst.decideDomain("note", 1) == RouteAction.PROXY)
    val unk = RouteMatcher.parse("[proxy]\nexample.com\n[block]\nads.example\n")
    check("unknown section ignored", unk.decideDomain("example.com", 1) == RouteAction.PROXY && unk.decideDomain("ads.example", 1) == RouteAction.BLOCK)
    val bad = rm("regexp:[unclosed, port:abc, ip:not-an-ip, geoip:cn, :", "")
    check("malformed entries dropped without crashing", bad.decideDomain("example.com", 443) == RouteAction.PROXY)
    val v6r = rm("", "2001:db8::/32")
    val inside = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 1 }
    val outside = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb9.toByte() }
    check("bare ipv6 cidr is dropped, exactly like routing.rs (kind '2001' is unknown)", v6r.decideIp(inside, 80) == RouteAction.PROXY)
    check("ipv6 explicit cidr", rm("", "cidr:2001:db8::/32").decideIp(inside, 80) == RouteAction.DIRECT)

    // ---- bug 3: lines from before the recovery are history
    val log = listOf("[vpn] health check failed", "dns lookup failed", "connection reset", "handshake failed",
        "[vpn] tunnel bridge running (mtu=1500)", "[vpn] tunnel counters: 1 / 2 B / 3 / 4 B")
    check("old lines before recovery ignored", LogSignals.scanRecent(log) == LogSignals())
    check("plain scan still sees them", LogSignals.scan(log).dns == 1)
    val log2 = log + listOf("dns lookup failed")
    check("lines after recovery count", LogSignals.scanRecent(log2).dns == 1)
    check("no marker: all lines", LogSignals.scanRecent(listOf("dns failed")).dns == 1)
    check("proxy marker", LogSignals.scanRecent(listOf("dns failed", "[proxy] engine up")).dns == 0)

    // ---- IdleTracker
    val t = IdleTracker()
    var now = 1_000_000L
    fun tick(screen: Boolean, bytes: Long?, dt: Long = 30_000): Boolean { now += dt; return t.onTick(now, screen, bytes) }
    check("screen on: never idle", !tick(true, null))
    var b = 0L
    tick(false, b)                         // first sample: starts the clock
    var idle = false
    repeat(3) { b += 100; idle = tick(false, b) }   // 90 s quiet
    check("90 s quiet: not idle yet", !idle)
    b += 100; idle = tick(false, b)        // 120 s
    check("120 s quiet: idle", idle)
    b += 50_000; idle = tick(false, b, 60_000)      // 50 KB in a minute > busy
    check("traffic ends idle at once", !idle)
    repeat(4) { b += 100; idle = tick(false, b, 60_000) }
    check("quiet again for 2+ min: idle again", idle)
    b += 20_000; idle = tick(false, b, 60_000)      // 20 KB/min: between quiet and busy, hysteresis
    check("hysteresis: moderate traffic keeps idle", idle)
    idle = tick(true, null); check("screen on ends idle", !idle)
    check("light chatter counts as quiet", run {
        val u = IdleTracker(); var n = 0L; var by = 0L; var r = false
        u.onTick(n, false, by)
        repeat(5) { n += 30_000; by += 200; r = u.onTick(n, false, by) }
        r })
    check("unknown traffic (proxy mode): screen decides", run {
        val u = IdleTracker(); var n = 5_000L; var r = false
        repeat(6) { n += 30_000; r = u.onTick(n, false, null) }
        r })
    check("counter reset counts as activity", run {
        val u = IdleTracker(); var n = 5_000L; var by = 1_000_000L; var r = false
        u.onTick(n, false, by)
        repeat(5) { n += 30_000; by += 10; r = u.onTick(n, false, by) }
        n += 30_000; r = u.onTick(n, false, 5L)
        !r })
    t.wake(); check("wake() clears idle", !t.idle)

    // ---- PowerPolicy cadence
    check("cadence screen on", PowerPolicy.cadence(true).healthMs == 5_000L && PowerPolicy.cadence(true).sampleCpu)
    check("cadence screen off", PowerPolicy.cadence(false).healthMs == 30_000L && !PowerPolicy.cadence(false).sampleCpu)
    check("cadence idle", PowerPolicy.cadence(false, true).healthMs == 60_000L && PowerPolicy.cadence(false, true).logCountersEveryTicks == 0)
    check("idle never applies with screen on", PowerPolicy.cadence(true, true).healthMs == 5_000L)

    // ---- NotificationText
    check("rate B", NotificationText.rate(512) == "512 B/s")
    check("chip: bytes, KB, MB, GB", NotificationText.chip(512) == "↓512B" && NotificationText.chip(850 * 1024L) == "↓850K" &&
        NotificationText.chip((1.2 * 1048576).toLong()) == "↓1.2M" && NotificationText.chip(25L * 1048576) == "↓25M" &&
        NotificationText.chip(2L * 1073741824) == "↓2.0G")
    check("chip: always under 7 characters (the status-bar chip shows short text whole)",
        listOf(0L, 1L, 999L, 1023L, 1024L * 1023, 1048576L * 9, 1048576L * 999, 1073741824L * 50).all { NotificationText.chip(it).length < 7 })
    check("chip: a negative rate reads as zero", NotificationText.chip(-5) == "↓0B")
    check("rate KB", NotificationText.rate(12 * 1024L) == "12 KB/s")
    check("rate MB", NotificationText.rate((1.2 * 1048576).toLong()) == "1.2 MB/s")
    check("speed line", NotificationText.speedLine(1024, 2 * 1048576L).contains("↑ 1 KB/s") && NotificationText.speedLine(1024, 2 * 1048576L).contains("↓ 2.0 MB/s"))
    check("bps maths", NotificationText.bps(0, 10_000, 2_000) == 5_000L)
    check("bps backwards counter", NotificationText.bps(100, 50, 1_000) == 0L)
    check("bps zero time", NotificationText.bps(0, 50, 0) == 0L)

    // ---- RuleParser: hosts, AdGuard/ABP, domain lists, engine syntax
    fun rules(vararg lines: String): List<String> { val o = ArrayList<String>(); lines.forEach { l -> RuleParser.parse(l) { o.add(it) } }; return o }
    check("hosts line", rules("0.0.0.0 ads.example.com") == listOf("ads.example.com"))
    check("hosts 127.0.0.1 + comment", rules("127.0.0.1 Track.Example.COM # note") == listOf("track.example.com"))
    check("hosts several names", rules("0.0.0.0 a.com b.net") == listOf("a.com", "b.net"))
    check("hosts localhost skipped", rules("127.0.0.1 localhost", "::1 ip6-localhost", "0.0.0.0 0.0.0.0").isEmpty())
    check("hosts with other ip is not a block", rules("192.168.1.5 nas.home").isEmpty())
    check("abp domain rule", rules("||ads.example.com^") == listOf("ads.example.com"))
    check("abp important", rules("||ads.example.com^\$important") == listOf("ads.example.com"))
    check("abp third-party accepted", rules("||ads.example.com^\$third-party") == listOf("ads.example.com"))
    check("abp popup + third-party accepted", rules("||pop.example.net^\$popup,third-party") == listOf("pop.example.net"))
    check("abp document accepted", rules("||bad.example.org^\$document") == listOf("bad.example.org"))
    check("abp script option skipped", rules("||cdn.example.com^\$script").isEmpty())
    check("abp domain= option skipped", rules("||ads.example.com^\$domain=site.com").isEmpty())
    check("abp mixed with narrow option skipped", rules("||ads.example.com^\$third-party,image").isEmpty())
    check("abp path skipped", rules("||example.com/ads/banner").isEmpty())
    check("abp exception skipped", rules("@@||example.com^").isEmpty())
    check("cosmetic filter skipped", rules("example.com##.ad-banner", "##.ad").isEmpty())
    check("comments and headers skipped", rules("# c", "! c", "[Adblock Plus 2.0]", "", "   ").isEmpty())
    check("plain domain + wildcard", rules("Example.org", "*.cdn.example.org.") == listOf("example.org", "cdn.example.org"))
    check("single label rejected", rules("intranet").isEmpty())
    check("junk rejected", rules("exa mple", "http://example.com/x", "-bad.com", "a..com").isEmpty())
    check("idn to punycode", rules("bücher.de") == listOf("xn--bcher-kva.de"))
    check("engine syntax passes through", rules("full:Bank.Example.IR", "keyword:Sheba", "10.0.0.0/8", "private", "port:443", "regexp:^a.*#b") ==
        listOf("full:bank.example.ir", "keyword:sheba", "10.0.0.0/8", "private", "port:443", "regexp:^a.*#b"))
    check("collapse drops covered subdomains", RuleParser.collapse(listOf("a.b.com", "b.com", "x.y.com", "full:a.b.com")) == listOf("b.com", "x.y.com", "full:a.b.com"))
    check("collapse keeps unrelated suffix", RuleParser.collapse(listOf("notb.com", "b.com")) == listOf("notb.com", "b.com"))
    check("manual keeps unknown lines", RuleParser.normalizeManual("0.0.0.0 ads.com\nintranet\n# c\nads.com") == listOf("ads.com", "intranet"))

    // ---- GeoDat: v2ray geoip.dat / geosite.dat (protobuf), Iran entries only
    fun bytesOf(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }
    // GeoIP "IR" with 10.0.0.0/8 and an IPv6 2001:db8::/32; GeoIP "US" with 1.2.3.0/24 (must be ignored)
    val v6 = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte() }
    val cidr4 = bytesOf(0x0A, 4, 10, 0, 0, 0, 0x10, 8)
    val cidr6 = bytesOf(0x0A, 16) + v6 + bytesOf(0x10, 32)
    val irIp = bytesOf(0x0A, 2, 'I'.code, 'R'.code, 0x12, cidr4.size) + cidr4 + bytesOf(0x12, cidr6.size) + cidr6
    val usIp = bytesOf(0x0A, 2, 'U'.code, 'S'.code, 0x12, 8) + bytesOf(0x0A, 4, 1, 2, 3, 0, 0x10, 24)
    val geoip = bytesOf(0x0A, irIp.size) + irIp + bytesOf(0x0A, usIp.size) + usIp
    check("geoip: only IR entries, v4 and v6", GeoDat.extract(geoip, GeoDat.IRAN_CODES) == listOf("10.0.0.0/8", "2001:db8:0:0:0:0:0:0/32"))
    // GeoSite "IR": domain example.ir (type 2), full:pay.example.ir (3), keyword shop (0, field 1 omitted), regexp (1)
    fun dom(type: Int, v: String): ByteArray {
        val bytes = v.toByteArray()
        val body = (if (type != 0) bytesOf(0x08, type) else ByteArray(0)) + bytesOf(0x12, bytes.size) + bytes
        return bytesOf(0x12, body.size) + body
    }
    val irSite = bytesOf(0x0A, 2, 'I'.code, 'R'.code) + dom(2, "Example.ir") + dom(3, "pay.example.ir") + dom(0, "shop") + dom(1, "^a.*\\.ir\$") + dom(2, "ir")
    val geosite = bytesOf(0x0A, irSite.size) + irSite
    check("geosite: domain, full, keyword, regexp, single-label TLD",
        GeoDat.extract(geosite, GeoDat.IRAN_CODES) == listOf("example.ir", "full:pay.example.ir", "keyword:shop", "regexp:^a.*\\.ir\$", "ir"))
    check("geo: other code finds nothing", GeoDat.extract(geosite, setOf("CN")).isEmpty())
    check("geo: lowercase code matches", GeoDat.extract(geoip, setOf("ir")).size == 2)
    // A damaged file whose item length points backwards used to loop for ever; it must now be refused.
    val loopItem = bytesOf(0x0A, 0xFA, 0xFF, 0xFF, 0xFF, 0x0F) // field 1, length 4294967290 (= -6 as an Int): back to its own tag
    val loopEntry = bytesOf(0x0A, 2, 'I'.code, 'R'.code, 0x12, loopItem.size) + loopItem
    val loopFile = bytesOf(0x0A, loopEntry.size) + loopEntry
    check("geo: a length that points backwards is a damaged file, not a loop",
        runCatching { GeoDat.extract(loopFile, GeoDat.IRAN_CODES) }.exceptionOrNull() is java.io.IOException)
    val longItem = bytesOf(0x0A, 100, 1, 2, 3) // claims 100 bytes, has 3
    val longEntry = bytesOf(0x0A, 2, 'I'.code, 'R'.code, 0x12, longItem.size) + longItem
    check("geo: a length past the end of the data is a damaged file",
        runCatching { GeoDat.extract(bytesOf(0x0A, longEntry.size) + longEntry, GeoDat.IRAN_CODES) }.exceptionOrNull() is java.io.IOException)
    check("geo: truncated file throws", try { GeoDat.extract(geoip.copyOf(geoip.size - 3), GeoDat.IRAN_CODES); false } catch (e: java.io.IOException) { true })
    check("geo file detection", GeoDat.isGeoFile("https://x.org/release/geoip.dat?raw=1") && !GeoDat.isGeoFile("https://x.org/hosts"))

    // ---- RuleDedupe
    val dd = RuleDedupe(10)
    check("dedupe: new then duplicate", dd.add("a.com") && !dd.add("a.com") && dd.add("b.com"))
    check("dedupe: stops when half full", run { val t = RuleDedupe(4); var ok = 0; for (i in 0 until 20) if (t.add("r$i")) ok++; ok == 8 })

    // ---- ReconnectPolicy: slow retries for a blocked chain; flapping no longer resets the counter
    check("normal first retry 1 s", ReconnectPolicy.delayMs(1, true) == 1_000L)
    check("chain failure first retry 20 s", ReconnectPolicy.delayMs(1, true, 0.0, true) == 20_000L)
    check("chain failure third retry 3 min", ReconnectPolicy.delayMs(3, true, 0.0, true) == 180_000L)
    check("chain failure then waiting phase", ReconnectPolicy.delayMs(4, false, 0.0, true) == ReconnectPolicy.WAIT_SCREEN_OFF_MS)
    check("stable window is 10 min", ReconnectPolicy.STABLE_AFTER_MS == 600_000L)

    dohTests()
    linkProfileTests()
    stabilityTests()
    connectionViewTests()
    uiOptionTests()
    setupTests()
    masque2Tests()
    masque2SingBoxTests()

    println(if (fails == 0) "ALL PASSED" else "$fails FAILED")
    if (fails > 0) kotlin.system.exitProcess(1)
}


// =====================================================================================================
// update11: local DoH (DnsMessage, DnsCache, Singleflight, DohSpec, FrontPlan/FrontGuard, FrontResolver,
// RouteFront end to end over loopback sockets)
// =====================================================================================================

private fun w16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
private fun w32(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
private fun wname(n: String): ByteArray {
    val o = java.io.ByteArrayOutputStream()
    if (n.isNotEmpty()) for (l in n.split('.')) { o.write(l.length); o.write(l.toByteArray()) }
    o.write(0)
    return o.toByteArray()
}
/** A resource record whose owner name is written as a pointer to [ownerOff] (12 = the question name). */
private fun rr(ownerOff: Int, type: Int, ttl: Long, rdata: ByteArray) =
    w16(0xC000 or ownerOff) + w16(type) + w16(1) + w32(ttl) + w16(rdata.size) + rdata
private fun rrNamed(owner: String, type: Int, ttl: Long, rdata: ByteArray) =
    wname(owner) + w16(type) + w16(1) + w32(ttl) + w16(rdata.size) + rdata
private fun mkResp(qname: String, qtype: Int, rcode: Int = 0, answers: List<ByteArray> = emptyList(),
                   authority: List<ByteArray> = emptyList(), flags: Int = 0x8180 or rcode): ByteArray {
    val o = java.io.ByteArrayOutputStream()
    o.write(w16(0)); o.write(w16(flags)); o.write(w16(1)); o.write(w16(answers.size)); o.write(w16(authority.size)); o.write(w16(0))
    o.write(wname(qname)); o.write(w16(qtype)); o.write(w16(1))
    answers.forEach { o.write(it) }
    authority.forEach { o.write(it) }
    return o.toByteArray()
}
private fun soa(minimum: Long) = wname("ns.example.com") + wname("host.example.com") + w32(1) + w32(2) + w32(3) + w32(4) + w32(minimum)
private fun a4(vararg b: Int) = ByteArray(4) { b[it].toByte() }

/** Counts queries, can be slow or fail, answers from a lambda. */
private class FakeTransport(val answer: (ByteArray) -> ByteArray) : DnsTransport {
    val calls = java.util.concurrent.atomic.AtomicInteger()
    @Volatile var delayMs = 0L
    @Volatile var fail = false
    @Volatile var idleClosed = 0
    @Volatile var closed = 0
    override fun exchange(query: ByteArray): ByteArray {
        calls.incrementAndGet()
        if (delayMs > 0) Thread.sleep(delayMs)
        if (fail) throw java.io.IOException("down")
        return answer(query)
    }
    override fun closeIdle() { idleClosed++ }
    override fun close() { closed++ }
}
private fun qnameOf(q: ByteArray): String = DnsMessage.readName(q, 12)!!.first
private fun qtypeOf(q: ByteArray): Int { val e = DnsMessage.readName(q, 12)!!.second; return ((q[e].toInt() and 0xff) shl 8) or (q[e + 1].toInt() and 0xff) }

fun dohTests() {
    // ---------------------------------------------------------------- DnsMessage: query
    val q = DnsMessage.buildQuery("Example.COM.", DnsMessage.TYPE_A)!!
    check("query: id 0, RD, one question, no other sections (no EDNS)",
        q.take(12).toByteArray().contentEquals(byteArrayOf(0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)))
    check("query: labels + type A + class IN, name lower-cased",
        q.drop(12).toByteArray().contentEquals(wname("example.com") + w16(1) + w16(1)))
    check("query: AAAA type", DnsMessage.buildQuery("a.b", 28)!!.takeLast(4).toByteArray().contentEquals(w16(28) + w16(1)))
    check("query: empty / empty label / leading dot rejected",
        DnsMessage.buildQuery("", 1) == null && DnsMessage.buildQuery("a..b", 1) == null && DnsMessage.buildQuery(".a", 1) == null)
    check("query: 63-byte label ok, 64 rejected",
        DnsMessage.buildQuery("a".repeat(63) + ".com", 1) != null && DnsMessage.buildQuery("a".repeat(64) + ".com", 1) == null)
    val n253 = (List(3) { "a".repeat(63) } + "b".repeat(61)).joinToString(".")
    check("query: length limit", n253.length == 253 && DnsMessage.buildQuery(n253, 1) != null && DnsMessage.buildQuery(n253 + "x", 1) == null)
    check("query: IDN (non-ASCII) and spaces rejected", DnsMessage.buildQuery("b\u00fccher.de", 1) == null && DnsMessage.buildQuery("a b.com", 1) == null)
    check("query: punycode, underscore and digits accepted", DnsMessage.buildQuery("xn--bcher-kva.de", 1) != null && DnsMessage.buildQuery("_dmarc.example.com", 1) != null)

    // ---------------------------------------------------------------- DnsMessage: response
    val ok = DnsMessage.parseResponse(mkResp("example.com", 1, answers = listOf(rr(12, 1, 300, a4(93, 184, 216, 34)), rr(12, 1, 60, a4(1, 2, 3, 4)))))!!
    check("response: two A records via compression pointer",
        ok.rcode == 0 && ok.answers.size == 2 && ok.answers[0].name == "example.com" && ok.answers[0].address!!.contentEquals(a4(93, 184, 216, 34)) && ok.answers[1].ttl == 60L)
    check("response: question parsed", ok.question.name == "example.com" && ok.question.type == 1 && ok.question.clazz == 1)
    val v6 = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[15] = 1 }
    check("response: AAAA", DnsMessage.parseResponse(mkResp("a.b", 28, answers = listOf(rr(12, 28, 10, v6))))!!.answers[0].address!!.contentEquals(v6))
    // www.example.com CNAME example.com (target compressed to offset 16 = "example.com" inside the question)
    val cn = DnsMessage.parseResponse(mkResp("www.example.com", 1, answers = listOf(
        rr(12, 5, 100, byteArrayOf(0xC0.toByte(), 16)), rrNamed("example.com", 1, 50, a4(5, 6, 7, 8)))))!!
    check("response: CNAME target read through a pointer", cn.answers[0].target == "example.com" && cn.answers[1].name == "example.com")
    val nx = DnsMessage.parseResponse(mkResp("nope.example.com", 1, rcode = 3, authority = listOf(rrNamed("example.com", 6, 900, soa(60)))))!!
    check("response: NXDOMAIN, negative TTL = min(SOA ttl, minimum)", nx.rcode == 3 && nx.negativeTtl == 60L)
    check("response: negative TTL takes the SOA ttl when it is smaller",
        DnsMessage.parseResponse(mkResp("n.example.com", 1, rcode = 3, authority = listOf(rrNamed("example.com", 6, 20, soa(600)))))!!.negativeTtl == 20L)
    check("response: no SOA means no negative TTL", DnsMessage.parseResponse(mkResp("n.example.com", 1, rcode = 3))!!.negativeTtl == null)
    check("response: TTL above 2^31 is read unsigned", DnsMessage.parseResponse(mkResp("a.b", 1, answers = listOf(rr(12, 1, 0xFFFFFFFFL, a4(1, 1, 1, 1)))))!!.answers[0].ttl == 0xFFFFFFFFL)
    check("response: truncated flag", DnsMessage.parseResponse(mkResp("a.b", 1, flags = 0x8380))!!.truncated)

    // hostile input: never an exception, always null
    val good = mkResp("example.com", 1, answers = listOf(rr(12, 1, 300, a4(1, 2, 3, 4))))
    check("hostile: every truncation of a good answer is null or parses, never throws", (0 until good.size).all { n ->
        try { DnsMessage.parseResponse(good.copyOf(n)); true } catch (e: Throwable) { false } })
    check("hostile: cut inside the answer is null", DnsMessage.parseResponse(good.copyOf(good.size - 1)) == null)
    check("hostile: query bit (not a response)", DnsMessage.parseResponse(mkResp("a.b", 1, flags = 0x0100)) == null)
    check("hostile: non-QUERY opcode", DnsMessage.parseResponse(mkResp("a.b", 1, flags = 0x8980)) == null)
    check("hostile: empty and 11-byte input", DnsMessage.parseResponse(ByteArray(0)) == null && DnsMessage.parseResponse(ByteArray(11)) == null)
    val noQ = good.copyOf().also { it[5] = 0 }
    check("hostile: zero questions", DnsMessage.parseResponse(noQ) == null)
    val loop = good.copyOf().also { it[12] = 0xC0.toByte(); it[13] = 12 } // question name points at itself
    check("hostile: pointer loop", DnsMessage.parseResponse(loop) == null)
    // a chain of pointers longer than 128 hops
    run {
        val hdr = byteArrayOf(0, 0, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)
        val body = java.io.ByteArrayOutputStream()
        // question name at 12 is a pointer to 14, which points to 16, ... 200 hops, finally a root label
        val hops = 200
        for (i in 0 until hops) { val target = 12 + 2 * (i + 1); body.write(0xC0 or (target shr 8)); body.write(target and 0xff) }
        body.write(0)
        val msg = hdr + body.toByteArray() + w16(1) + w16(1)
        check("hostile: 200 pointer hops rejected", DnsMessage.parseResponse(msg) == null)
        val few = java.io.ByteArrayOutputStream()
        for (i in 0 until 100) { val target = 12 + 2 * (i + 1); few.write(0xC0 or (target shr 8)); few.write(target and 0xff) }
        few.write(1); few.write('a'.code); few.write(0)
        check("hostile: 100 pointer hops still fine", DnsMessage.parseResponse(hdr + few.toByteArray() + w16(1) + w16(1))?.question?.name == "a")
    }
    check("hostile: reserved label type 0x40", DnsMessage.parseResponse(good.copyOf().also { it[12] = 0x40 }) == null)
    val longName = byteArrayOf(0, 0, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 0, 0, 0, 0, 0) +
        (List(5) { byteArrayOf(63) + ByteArray(63) { 'a'.code.toByte() } }.reduce { a, b -> a + b }) + byteArrayOf(0) + w16(1) + w16(1)
    check("hostile: name over 255 bytes on the wire", DnsMessage.parseResponse(longName) == null)
    check("hostile: rdlength past the end", DnsMessage.parseResponse(good.copyOf().also { it[good.size - 5] = 0x7f }) == null)
    check("hostile: A record with 3 bytes of data", DnsMessage.parseResponse(mkResp("a.b", 1, answers = listOf(rr(12, 1, 1, byteArrayOf(1, 2, 3))))) == null)
    check("hostile: AAAA record with 4 bytes of data", DnsMessage.parseResponse(mkResp("a.b", 28, answers = listOf(rr(12, 28, 1, a4(1, 2, 3, 4))))) == null)
    check("hostile: answer count larger than the data", DnsMessage.parseResponse(good.copyOf().also { it[7] = 9 }) == null)
    check("hostile: random garbage never throws", run {
        val rnd = java.util.Random(7); var allOk = true
        repeat(3000) { val b = ByteArray(rnd.nextInt(80)); rnd.nextBytes(b); try { DnsMessage.parseResponse(b) } catch (e: Throwable) { allOk = false } }
        allOk })
    check("hostile: mutated good answers never throw", run {
        val rnd = java.util.Random(11); var allOk = true
        repeat(3000) { val b = good.copyOf(); b[rnd.nextInt(b.size)] = rnd.nextInt(256).toByte(); try { DnsMessage.parseResponse(b) } catch (e: Throwable) { allOk = false } }
        allOk })

    check("ip literal: v4", DnsMessage.parseIpLiteral("1.2.3.4")!!.contentEquals(a4(1, 2, 3, 4)))
    check("ip literal: v6 forms", DnsMessage.parseIpLiteral("2606:4700:4700::1111")!!.let { it.size == 16 && it[0] == 0x26.toByte() && it[15] == 0x11.toByte() } &&
        DnsMessage.parseIpLiteral("[::1]")!!.let { it.size == 16 && it[15] == 1.toByte() && it.take(15).all { b -> b == 0.toByte() } })
    check("ip literal: names and junk are not literals", listOf("example.com", "1.2.3", "256.1.1.1", "01.2.3.4", "").all { DnsMessage.parseIpLiteral(it) == null })

    // ---------------------------------------------------------------- DnsCache
    val c = DnsCache(3)
    fun key(n: String) = DnsCache.Key(n, 1)
    val one = Resolved(listOf(a4(1, 1, 1, 1)), false)
    c.put(key("a"), one, 100, 0); c.put(key("b"), one, 100, 0); c.put(key("c"), one, 100, 0)
    check("cache: hit before expiry, miss after", c.get(key("a"), 99_999) != null && c.get(key("b"), 100_000) == null)
    val lru = DnsCache(3)
    lru.put(key("a"), one, 100, 0); lru.put(key("b"), one, 100, 0); lru.put(key("c"), one, 100, 0)
    lru.get(key("a"), 1)                     // touch a: b is now the least recently used
    lru.put(key("d"), one, 100, 0)
    check("cache: LRU evicts the least recently used", lru.get(key("b"), 1) == null && lru.get(key("a"), 1) != null && lru.get(key("c"), 1) != null && lru.get(key("d"), 1) != null && lru.size == 3)
    check("cache: TTL clamps", DnsCache.positiveTtl(listOf(1L)) == 10L && DnsCache.positiveTtl(listOf(86_400L)) == 3600L &&
        DnsCache.positiveTtl(listOf(300L, 60L, 900L)) == 60L && DnsCache.positiveTtl(emptyList()) == 10L)
    check("cache: negative TTL clamps", DnsCache.negativeTtl(1L) == 5L && DnsCache.negativeTtl(9999L) == 300L && DnsCache.negativeTtl(60L) == 60L && DnsCache.negativeTtl(null) == 5L)
    val s = DnsCache(10)
    s.put(key("x"), one, 10, 0)
    check("stale: not before expiry needed, available just after", s.getStale(key("x"), 5_000) != null && s.getStale(key("x"), 12_000) != null)
    check("stale: 10 minutes after expiry is the limit", s.getStale(key("x"), 10_000 + 600_000) != null && s.getStale(key("x"), 10_000 + 600_001) == null)
    check("stale: an entry past the limit is dropped", s.get(key("x"), 1) == null)
    s.put(key("n"), Resolved(emptyList(), true), 10, 0)
    check("stale: negative answers are never served stale", s.getStale(key("n"), 12_000) == null)
    check("cache: clear", run { s.put(key("y"), one, 100, 0); s.clear(); s.size == 0 })

    // ---------------------------------------------------------------- Singleflight
    run {
        val sf = Singleflight<String, Int>()
        val runs = java.util.concurrent.atomic.AtomicInteger()
        val start = java.util.concurrent.CountDownLatch(1)
        val results = java.util.concurrent.ConcurrentLinkedQueue<Int>()
        val ts = List(8) { Thread { start.await(); results.add(sf.execute("k") { runs.incrementAndGet(); Thread.sleep(150); 42 }) } }
        ts.forEach { it.start() }; start.countDown(); ts.forEach { it.join() }
        check("singleflight: 8 concurrent callers, one execution", runs.get() == 1 && results.size == 8 && results.all { it == 42 })
        check("singleflight: entry removed afterwards", sf.pending == 0)
        check("singleflight: next call runs again", sf.execute("k") { runs.incrementAndGet(); 7 } == 7 && runs.get() == 2)
        val fails = java.util.concurrent.atomic.AtomicInteger()
        val go = java.util.concurrent.CountDownLatch(1)
        val ts2 = List(4) { Thread { go.await(); try { sf.execute("e") { Thread.sleep(100); throw java.io.IOException("boom") } } catch (e: java.io.IOException) { fails.incrementAndGet() } } }
        ts2.forEach { it.start() }; go.countDown(); ts2.forEach { it.join() }
        check("singleflight: a failure reaches every waiter and leaves nothing behind", fails.get() == 4 && sf.pending == 0)
        check("singleflight: after a failure the next caller retries", sf.execute("e") { 5 } == 5)
        val par = java.util.concurrent.atomic.AtomicInteger()
        val ts3 = List(3) { i -> Thread { sf.execute("p$i") { par.incrementAndGet(); Thread.sleep(50); i } } }
        ts3.forEach { it.start() }; ts3.forEach { it.join() }
        check("singleflight: different keys do not share work", par.get() == 3)
    }

    // ---------------------------------------------------------------- DohSpec
    fun spec(s: String) = DohSpec.parse(s).spec
    val cf = spec("https://cloudflare-dns.com/dns-query@address=1.1.1.1")!!
    check("doh spec: host, default port, path, address", cf.host == "cloudflare-dns.com" && cf.port == 443 && cf.path == "/dns-query" && cf.address == "1.1.1.1" && cf.sni == null)
    check("doh spec: path defaults to /dns-query", spec("https://dns.google@address=8.8.8.8")!!.path == "/dns-query")
    check("doh spec: custom port and path", spec("https://doh.example.net:8443/p/x@address=9.9.9.9")!!.let { it.port == 8443 && it.path == "/p/x" })
    check("doh spec: literal IPv4 host needs no @address", spec("https://1.1.1.1/dns-query")!!.let { it.address == "1.1.1.1" && it.host == "1.1.1.1" })
    check("doh spec: literal IPv6 host", spec("https://[2606:4700:4700::1111]/dns-query")!!.let { it.address == "2606:4700:4700::1111" && it.host == "2606:4700:4700::1111" })
    check("doh spec: name with IPv6 address", spec("https://dns.example@address=[2001:db8::1]")!!.address == "2001:db8::1")
    check("doh spec: sni option", spec("https://dns.example/dns-query@address=1.2.3.4@sni=front.example")!!.let { it.sni == "front.example" && it.tlsName == "front.example" })
    check("doh spec: options in either order", spec("https://dns.example@sni=a.example@address=1.2.3.4")!!.let { it.sni == "a.example" && it.address == "1.2.3.4" })
    check("doh spec: host is lower-cased", spec("https://DNS.Example@address=1.2.3.4")!!.host == "dns.example")
    DohSpec.parse("https://dns.example/dns-query").let {
        check("doh spec: a NAME without an IP is refused with the pinning message", it.spec == null && it.error == DohSpec.NEED_ADDRESS)
    }
    check("doh spec: http:// refused", spec("http://1.1.1.1/dns-query") == null)
    check("doh spec: udp:// and bare IP refused", spec("udp://1.1.1.1") == null && spec("1.1.1.1") == null)
    check("doh spec: user info refused", spec("https://user:pw@dns.example@address=1.2.3.4") == null && spec("https://user@dns.example/dns-query") == null)
    check("doh spec: bad address / option / port",
        spec("https://dns.example@address=not-an-ip") == null && spec("https://dns.example@address=dns2.example") == null &&
            spec("https://dns.example@foo=bar") == null && spec("https://dns.example@address") == null &&
            spec("https://dns.example:0@address=1.2.3.4") == null && spec("https://dns.example:99999@address=1.2.3.4") == null &&
            spec("https://dns.example:abc@address=1.2.3.4") == null)
    check("doh spec: duplicate options refused", spec("https://d.example@address=1.1.1.1@address=2.2.2.2") == null && spec("https://d.example@address=1.1.1.1@sni=a.b@sni=c.d") == null)
    check("doh spec: bad host names", listOf("https://-bad.example@address=1.1.1.1", "https://a..b@address=1.1.1.1", "https://b\u00fccher.de@address=1.1.1.1",
        "https://${"a".repeat(64)}.com@address=1.1.1.1", "https://@address=1.1.1.1", "https://").all { spec(it) == null })
    check("doh spec: query string / fragment / spaces refused", spec("https://d.example/dns-query?x=1@address=1.1.1.1") == null && spec("https://d.example/a b@address=1.1.1.1") == null)
    check("doh spec: canonical round-trips", listOf(
        "https://cloudflare-dns.com/dns-query@address=1.1.1.1", "https://1.1.1.1", "https://[2606:4700:4700::1111]",
        "https://dns.example:8443/p@address=9.9.9.9@sni=x.example", "https://dns.example/dns-query@address=[2001:db8::1]"
    ).all { raw -> val a = spec(raw)!!; spec(a.canonical) == a })
    check("doh spec: addressBytes", cf.addressBytes().contentEquals(a4(1, 1, 1, 1)))
    val lst = DohSpec.parseList("https://dns.google@address=8.8.8.8\nhttps://dns.google@address=8.8.8.8, https://cloudflare-dns.com@address=1.1.1.1 https://dns.quad9.net@address=9.9.9.9;https://x.example@address=2.2.2.2")
    check("doh list: order kept, duplicate dropped, at most 3", lst.valid.map { it.host } == listOf("dns.google", "cloudflare-dns.com", "dns.quad9.net") && lst.errors.size == 1)
    check("doh list: errors name the token", DohSpec.parseList("https://nope.example\nhttps://1.1.1.1").let { it.valid.size == 1 && it.errors.single().first == "https://nope.example" })
    check("doh presets all parse", DohPresets.ALL.all { spec(it.second) != null })

    // ---------------------------------------------------------------- FrontPlan / FrontGuard
    run {
        val none = PrivacyChain.NONE; val psi = PrivacyChain.PSIPHON; val tor = PrivacyChain.TOR
        val p1 = FrontPlan.of(none, false, false, 1819)
        check("plan: no chain, no DoH: update10 (core on the public port, no front)",
            !p1.frontOn && p1.corePort == 1819 && p1.chainPort == null && p1.upstreamPort == 1819 && !p1.udpRelay && p1.coreGetsRoutes && !p1.localDoh)
        val p1b = FrontPlan.of(none, false, true, 1819)
        check("plan: no chain, rules but no DoH: still no front (the core applies them)", !p1b.frontOn && p1b.corePort == 1819 && p1b.coreGetsRoutes)
        val p2 = FrontPlan.of(psi, false, true, 1819)
        check("plan: chain + rules, no DoH: update10 front", p2.frontOn && p2.corePort == 1823 && p2.chainPort == 1824 && p2.upstreamPort == 1824 && !p2.udpRelay && !p2.coreGetsRoutes && !p2.localDoh)
        val p3 = FrontPlan.of(tor, false, false, 1819)
        check("plan: chain, no rules, no DoH: update10 (chain on the public port)", !p3.frontOn && p3.corePort == 1823 && p3.chainPort == 1819 && p3.upstreamPort == 1819 && p3.coreGetsRoutes)
        val p4 = FrontPlan.of(none, true, false, 1819)
        check("plan: DoH without a chain: front on, core on 1823, UDP goes through the relay, core keeps the rules",
            p4.frontOn && p4.corePort == 1823 && p4.chainPort == null && p4.upstreamPort == 1823 && p4.udpRelay && p4.coreGetsRoutes && p4.localDoh)
        val p5 = FrontPlan.of(psi, true, false, 1819)
        check("plan: DoH with Psiphon (no rules): front on, chain on 1824, no UDP, no routes for the core",
            p5.frontOn && p5.corePort == 1823 && p5.chainPort == 1824 && p5.upstreamPort == 1824 && !p5.udpRelay && !p5.coreGetsRoutes && p5.localDoh)
        check("plan: DoH with Tor behaves like Psiphon", FrontPlan.of(tor, true, true, 1900).let { it.upstreamPort == 1824 && it.corePort == 1823 && it.frontOn })
        check("plan: the front never shares a port with the core or the chain", listOf(none, psi, tor).all { ch ->
            listOf(false, true).all { d -> listOf(false, true).all { r ->
                val p = FrontPlan.of(ch, d, r, 1819)
                val ports = listOfNotNull(p.corePort, p.chainPort)
                ports.distinct().size == ports.size && (!p.frontOn || 1819 !in ports) } } })
    }
    fun ipb(s: String) = s.split('.').map { it.toInt().toByte() }.toByteArray()
    check("guard: fake network 198.19.0.0/16", listOf("198.19.0.1", "198.19.100.5", "198.19.255.255").all { FrontGuard.check(ipb(it)) == FrontGuard.Verdict.STALE_FAKE_IP } &&
        listOf("198.20.0.0", "198.1.19.1", "199.19.0.1", "197.19.0.1").all { FrontGuard.check(ipb(it)) == FrontGuard.Verdict.OK })
    check("guard: the carrier-grade NAT range 100.64.0.0/10 is real traffic again", listOf("100.64.0.1", "100.100.5.5", "100.127.255.255").all { FrontGuard.check(ipb(it)) == FrontGuard.Verdict.OK })
    check("guard: the rest of 198.18.0.0/15 is reserved", listOf("198.18.0.2", "198.18.255.255").all { FrontGuard.check(ipb(it)) == FrontGuard.Verdict.RESERVED } &&
        listOf("198.17.255.255", "198.20.0.0", "198.1.0.2").all { FrontGuard.check(ipb(it)) == FrontGuard.Verdict.OK })
    check("update65: one definition of the fake IP pool", FakeIp.POOL_CIDR == "198.19.0.0/16" && SingBoxTunConfig.FAKEIP_RANGE == FakeIp.POOL_CIDR &&
        Chain.MAPDNS_ADDRESS == FakeIp.DNS_ADDRESS && !FakeIp.inPool(ipb(FakeIp.DNS_ADDRESS)) && FakeIp.inBlock(ipb(FakeIp.DNS_ADDRESS)) &&
        FakeIp.inBlock(ipb("198.19.0.1")) && FakeIp.inPool(ipb(FakeIp.POOL_NETWORK)) && FakeIp.POOL_NETMASK == "255.255.0.0")
    check("update66: the fakeip records outlive a restart of the service by more than the TTL apps were told, and expire after that",
        FakeIp.CACHE_MAX_AGE_MS > FakeIp.DNS_TTL_SECONDS * 1000L && !FakeIp.cacheIsStale(1_000_000L, 1_000_000L + 10 * 60_000L) &&
            !FakeIp.cacheIsStale(1_000_000L, 1_000_000L + FakeIp.CACHE_MAX_AGE_MS) && FakeIp.cacheIsStale(1_000_000L, 1_000_000L + FakeIp.CACHE_MAX_AGE_MS + 1))
    check("guard: ordinary and IPv6 addresses pass, reply codes", FrontGuard.check(ipb("8.8.8.8")) == FrontGuard.Verdict.OK && FrontGuard.check(ByteArray(16)) == FrontGuard.Verdict.OK &&
        FrontGuard.replyCode(FrontGuard.Verdict.STALE_FAKE_IP) == 4 && FrontGuard.replyCode(FrontGuard.Verdict.RESERVED) == 5)

    // ---------------------------------------------------------------- EngineConfig / EngineEnvironment
    run {
        val base = EngineConfig()
        check("config: DoH is off by default", !base.dohEnabled && !base.dohActive)
        check("config: switch on but no resolver is still off", !base.copy(dohOn = true).dohEnabled)
        check("config: a resolver without the switch is still off", !base.copy(dohResolvers = listOf("https://1.1.1.1")).dohEnabled)
        val on = base.copy(dohOn = true, dohResolvers = listOf("https://1.1.1.1"), protocol = Protocol.WIREGUARD)
        check("config: enabled", on.dohEnabled && on.dohActive)
        check("config: Psiphon keeps DoH", on.copy(privacyChain = PrivacyChain.PSIPHON).dohActive)
        check("config: Tor keeps DoH by default", on.copy(privacyChain = PrivacyChain.TOR).dohActive)
        check("config: Tor with the Tor switch off drops DoH", !on.copy(privacyChain = PrivacyChain.TOR, dohViaTor = false).dohActive)
        check("config: the Tor switch does not touch Psiphon or no chain", on.copy(privacyChain = PrivacyChain.PSIPHON, dohViaTor = false).dohActive && on.copy(dohViaTor = false).dohActive)
        check("config: SMART ignores the chain, so the Tor switch is moot", on.copy(protocol = Protocol.SMART, privacyChain = PrivacyChain.TOR, dohViaTor = false).dohActive)
        fun env(c: EngineConfig, rules: Boolean = false): Map<String, String> =
            EngineEnvironment.build(c, "/x/aether.toml", "/tmp", if (FrontPlan.of(c.effectiveChain, c.dohActive, rules, c.socksPort).coreGetsRoutes) "/x/routes" else null,
                emptyMap(), "/n/libpsiphon.so", "/d", FrontPlan.of(c.effectiveChain, c.dohActive, rules, c.socksPort))
        val e0 = env(base.copy(protocol = Protocol.WIREGUARD))
        check("env: update10 without chain and DoH: core on the public port", e0["AETHER_SOCKS"] == "127.0.0.1:1819" && "AETHER_PSIPHON" !in e0 && e0["AETHER_ROUTES_FILE"] == "/x/routes")
        val e1 = env(on)
        check("env: DoH without chain: core on 1823, routes kept for the core", e1["AETHER_SOCKS"] == "127.0.0.1:1823" && e1["AETHER_ROUTES_FILE"] == "/x/routes")
        val e2 = env(on.copy(privacyChain = PrivacyChain.PSIPHON))
        check("env: DoH + Psiphon: core 1823, Psiphon 1824, no routes file for the core", e2["AETHER_SOCKS"] == "127.0.0.1:1823" && e2["AETHER_PSIPHON_BIND"] == "127.0.0.1:1824" && "AETHER_ROUTES_FILE" !in e2)
        val e3 = env(on.copy(privacyChain = PrivacyChain.TOR))
        check("env: DoH + Tor: Tor on 1824", e3["AETHER_TOR_BIND"] == "127.0.0.1:1824" && e3["AETHER_SOCKS"] == "127.0.0.1:1823")
        val e4 = env(base.copy(protocol = Protocol.WIREGUARD, privacyChain = PrivacyChain.PSIPHON), rules = true)
        check("env: update10 chain + rules is unchanged (front, 1824, no routes)", e4["AETHER_PSIPHON_BIND"] == "127.0.0.1:1824" && "AETHER_ROUTES_FILE" !in e4 && e4["AETHER_SOCKS"] == "127.0.0.1:1823")
        val e5 = env(base.copy(protocol = Protocol.WIREGUARD, privacyChain = PrivacyChain.PSIPHON), rules = false)
        check("env: update10 chain, no rules is unchanged (Psiphon on the public port)", e5["AETHER_PSIPHON_BIND"] == "127.0.0.1:1819" && e5["AETHER_SOCKS"] == "127.0.0.1:1823")
        check("env: the core is never told about DoH (AETHER_DNS untouched)", listOf(e0, e1, e2, e3).all { it.keys.none { k -> k.contains("DOH") } } && "AETHER_DNS" !in e1)
    }

    // ---------------------------------------------------------------- FallbackTransport
    run {
        val bad = FakeTransport { error("unused") }.also { it.fail = true }
        val good2 = FakeTransport { mkResp(qnameOf(it), qtypeOf(it), answers = listOf(rr(12, 1, 60, a4(9, 9, 9, 9)))) }
        val fb = FallbackTransport(listOf(bad, good2))
        val r = fb.exchange(DnsMessage.buildQuery("x.example", 1)!!)
        check("fallback: next DoH resolver answers when the first failed", bad.calls.get() == 1 && good2.calls.get() == 1 && DnsMessage.parseResponse(r) != null)
        val nxT = FakeTransport { mkResp(qnameOf(it), qtypeOf(it), rcode = 3) }
        val second = FakeTransport { mkResp(qnameOf(it), qtypeOf(it)) }
        FallbackTransport(listOf(nxT, second)).exchange(DnsMessage.buildQuery("x.example", 1)!!)
        check("fallback: an NXDOMAIN answer is an answer, the second resolver is not asked", second.calls.get() == 0)
        val b1 = FakeTransport { error("x") }.also { it.fail = true }; val b2 = FakeTransport { error("x") }.also { it.fail = true }
        check("fallback: all failing is a failure (never plain DNS)", try { FallbackTransport(listOf(b1, b2)).exchange(ByteArray(12)); false } catch (e: java.io.IOException) { b1.calls.get() == 1 && b2.calls.get() == 1 })
        FallbackTransport(listOf(b1, b2)).also { it.closeIdle(); it.close() }
        check("fallback: closeIdle/close reach every transport", b1.idleClosed == 1 && b2.idleClosed == 1 && b1.closed == 1 && b2.closed == 1)
    }

    // ---------------------------------------------------------------- FrontResolver
    fun answerA(ip: IntArray, ttl: Long = 300) = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), answers = if (qtypeOf(q) == 1) listOf(rr(12, 1, ttl, a4(ip[0], ip[1], ip[2], ip[3]))) else emptyList()) }
    run {
        val t = answerA(intArrayOf(93, 184, 216, 34))
        val r = FrontResolver(t)
        val a = r.resolve("Example.com")
        check("resolver: resolves a name", a.size == 1 && a[0].address.contentEquals(a4(93, 184, 216, 34)))
        r.resolve("example.com"); r.resolve("EXAMPLE.COM.")
        check("resolver: repeat requests are served from the cache", t.calls.get() == 1 && r.cacheHits == 2L && r.queries == 1L)
        check("resolver: IP literals never touch DNS", r.resolve("8.8.8.8")[0].address.contentEquals(a4(8, 8, 8, 8)) && r.resolve("[2001:db8::1]")[0].address.size == 16 && t.calls.get() == 1)
        check("resolver: unsendable name is a failure, not a lookup", try { r.resolve("bad name"); false } catch (e: ResolveFailure) { t.calls.get() == 1 })
        r.closeIdle(); check("resolver: closeIdle reaches the transport", t.idleClosed == 1)
        r.clear(); r.resolve("example.com")
        check("resolver: clear() empties the cache and closes the transport", t.calls.get() == 2 && t.closed == 1)
    }
    run {
        val t = answerA(intArrayOf(1, 2, 3, 4)).also { it.delayMs = 200 }
        val r = FrontResolver(t)
        val go = java.util.concurrent.CountDownLatch(1)
        val ok = java.util.concurrent.atomic.AtomicInteger()
        val ts = List(8) { Thread { go.await(); if (r.resolve("busy.example").size == 1) ok.incrementAndGet() } }
        ts.forEach { it.start() }; go.countDown(); ts.forEach { it.join() }
        check("resolver: 8 simultaneous lookups of one name cost one request", t.calls.get() == 1 && ok.get() == 8)
    }
    run {
        val t = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), rcode = 3, authority = listOf(rrNamed("example.com", 6, 300, soa(120)))) }
        val r = FrontResolver(t)
        val f1 = try { r.resolve("nope.example.com"); null } catch (e: ResolveFailure) { e }
        val f2 = try { r.resolve("nope.example.com"); null } catch (e: ResolveFailure) { e }
        check("resolver: NXDOMAIN is a failure flagged nxdomain and is cached", f1?.nxdomain == true && f2?.nxdomain == true && t.calls.get() == 1 && r.nxdomains == 2L)
    }
    run {
        val t = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q)) } // NOERROR, no records: NODATA
        check("resolver: NODATA with ipMode v4 never asks AAAA", run { try { FrontResolver(t, "v4").resolve("a.example"); false } catch (e: ResolveFailure) { !e.nxdomain && t.calls.get() == 1 } })
        val t2 = FakeTransport { q -> if (qtypeOf(q) == 28) mkResp(qnameOf(q), 28, answers = listOf(rr(12, 28, 60, v6))) else mkResp(qnameOf(q), 1) }
        check("resolver: ipMode both falls back to AAAA when there is no A", FrontResolver(t2, "both").resolve("a.example")[0].address.size == 16 && t2.calls.get() == 2)
        val t3 = FakeTransport { q -> if (qtypeOf(q) == 28) mkResp(qnameOf(q), 28, answers = listOf(rr(12, 28, 60, v6))) else mkResp(qnameOf(q), 1, answers = listOf(rr(12, 1, 60, a4(1, 1, 1, 1)))) }
        check("resolver: ipMode v6 asks AAAA first", FrontResolver(t3, "v6").resolve("a.example")[0].address.size == 16 && t3.calls.get() == 1)
        check("resolver: ipMode v4 asks only A", FrontResolver(t3, "v4").resolve("a.example")[0].address.size == 4)
    }
    run {
        // an answer that has an unrelated A record next to the CNAME chain: only the chain counts
        val t = FakeTransport { q -> mkResp(qnameOf(q), 1, answers = listOf(
            rr(12, 5, 100, byteArrayOf(0xC0.toByte(), 16)),                  // www.example.com -> example.com
            rrNamed("evil.example", 1, 100, a4(6, 6, 6, 6)),                  // not part of the chain
            rrNamed("example.com", 1, 100, a4(5, 6, 7, 8)))) }
        val a = FrontResolver(t).resolve("www.example.com")
        check("resolver: follows CNAMEs, ignores records for other names", a.size == 1 && a[0].address.contentEquals(a4(5, 6, 7, 8)))
        val t2 = FakeTransport { q -> mkResp(qnameOf(q), 1, answers = listOf(rrNamed("other.example", 1, 100, a4(6, 6, 6, 6)))) }
        check("resolver: only unrelated records means no address", try { FrontResolver(t2).resolve("www.example.com"); false } catch (e: ResolveFailure) { true })
    }
    run {
        val t = FakeTransport { q -> mkResp(qnameOf(q), 1, answers = listOf(rr(12, 1, 300, a4(1, 1, 1, 1)), rr(12, 1, 300, a4(1, 1, 1, 1)), rr(12, 1, 300, a4(2, 2, 2, 2)))) }
        check("resolver: duplicate addresses are removed", FrontResolver(t).resolve("d.example").size == 2)
    }
    run {
        // failures are failures: no plain-DNS fallback exists to be called
        val t = answerA(intArrayOf(1, 2, 3, 4)).also { it.fail = true }
        val r = FrontResolver(t)
        check("resolver: DoH down is a ResolveFailure", try { r.resolve("a.example"); false } catch (e: ResolveFailure) { !e.nxdomain && r.failures == 1L })
        t.fail = false
        check("resolver: a failed lookup is not cached, the next one works", r.resolve("a.example").size == 1)
        val servfail = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), rcode = 2) }
        check("resolver: SERVFAIL is a failure and is not cached", run { val rr2 = FrontResolver(servfail); repeat(2) { try { rr2.resolve("s.example") } catch (_: ResolveFailure) {} }; servfail.calls.get() == 2 })
        val trunc = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), flags = 0x8380) }
        check("resolver: truncated answer is a failure", try { FrontResolver(trunc).resolve("t.example"); false } catch (e: ResolveFailure) { true })
        val wrongQ = FakeTransport { mkResp("other.example", 1, answers = listOf(rr(12, 1, 60, a4(6, 6, 6, 6)))) }
        check("resolver: an answer for another question is refused", try { FrontResolver(wrongQ).resolve("a.example"); false } catch (e: ResolveFailure) { true })
        val junk = FakeTransport { byteArrayOf(1, 2, 3) }
        check("resolver: garbage is a failure", try { FrontResolver(junk).resolve("a.example"); false } catch (e: ResolveFailure) { true })
    }
    run {
        var now = 1_000_000L
        val t = answerA(intArrayOf(7, 7, 7, 7), ttl = 30)
        val r = FrontResolver(t, serveStale = true, clock = { now })
        r.resolve("stale.example")
        now += 31_000; t.fail = true
        check("stale: expired entry is served when DoH is down", r.resolve("stale.example")[0].address.contentEquals(a4(7, 7, 7, 7)) && r.staleServed == 1L)
        now += 10 * 60 * 1000L
        check("stale: not after 10 minutes", try { r.resolve("stale.example"); false } catch (e: ResolveFailure) { true })
        var now2 = 1_000_000L
        val t2 = answerA(intArrayOf(7, 7, 7, 7), ttl = 30)
        val r2 = FrontResolver(t2, serveStale = false, clock = { now2 })
        r2.resolve("s.example"); now2 += 31_000; t2.fail = true
        check("stale: off by default means a failure", try { r2.resolve("s.example"); false } catch (e: ResolveFailure) { true })
        val t3 = answerA(intArrayOf(7, 7, 7, 7), ttl = 30)
        var now3 = 0L
        val r3 = FrontResolver(t3, serveStale = true, clock = { now3 })
        r3.resolve("f.example"); now3 += 31_000
        check("stale: a fresh answer is preferred when DoH works", run { r3.resolve("f.example"); t3.calls.get() == 2 && r3.staleServed == 0L })
    }
    check("resolver: summary never contains a name", run {
        val t = answerA(intArrayOf(1, 1, 1, 1)); val r = FrontResolver(t); r.resolve("secret-name.example")
        !r.summary().contains("secret") })

    routeFrontTests()
    refusalBackoffTests()
    udpRelayTests()
    udpProbeTests()
    mtuProbeTests()
    insightTests()
    appTagFrontTests()
    sessionTrafficTests()
    fxTests()
    handshakeTests()
}


// ---------------------------------------------------------------------------------------------------
// RouteFront end to end: a real front on a loopback port, a fake SOCKS5 upstream, a fake DoH transport.
// ---------------------------------------------------------------------------------------------------

/**
 * [udp]: a real UDP relay behind ASSOCIATE. It echoes every datagram back with the same SOCKS5 header and the payload
 * prefixed "R:", and records the destination of each ("host:port"). [failUdp]: ASSOCIATE is answered with an error.
 */
private class FakeUpstream(val rejectIps: Set<String> = emptySet(), val udp: Boolean = false, val failUdp: Boolean = false) {
    val server = java.net.ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"))
    val port: Int get() = server.localPort
    val requests = java.util.concurrent.ConcurrentLinkedQueue<String>()
    val udpSeen = java.util.concurrent.ConcurrentLinkedQueue<String>()
    val udpSock: java.net.DatagramSocket? = if (udp) java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1")) else null
    val udpBnd = byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0x15, 0xB3.toByte()).also {
        udpSock?.let { u -> it[8] = (u.localPort shr 8).toByte(); it[9] = u.localPort.toByte() } // 127.0.0.1:5555 unless real
    }
    val controlClosed = java.util.concurrent.CountDownLatch(1)
    init {
        udpSock?.let { u ->
            Thread {
                val b = ByteArray(65535)
                while (!u.isClosed) {
                    val pk = java.net.DatagramPacket(b, b.size)
                    try { u.receive(pk) } catch (_: Exception) { break }
                    val n = pk.length
                    val hs = when (b[3].toInt()) { 1 -> 10; 4 -> 22; else -> 7 + (b[4].toInt() and 0xff) }
                    val host = when (b[3].toInt()) { 1 -> (4..7).joinToString(".") { (b[it].toInt() and 0xff).toString() }; 3 -> String(b, 5, b[4].toInt() and 0xff); else -> "v6" }
                    val prt = ((b[hs - 2].toInt() and 0xff) shl 8) or (b[hs - 1].toInt() and 0xff)
                    udpSeen.add("$host:$prt")
                    val out = b.copyOfRange(0, hs) + "R:".toByteArray() + b.copyOfRange(hs, n)
                    try { u.send(java.net.DatagramPacket(out, out.size, pk.socketAddress)) } catch (_: Exception) { }
                }
            }.apply { isDaemon = true }.start()
        }
        Thread {
            while (!server.isClosed) {
                val c = try { server.accept() } catch (_: Exception) { break }
                Thread { serve(c) }.apply { isDaemon = true }.start()
            }
        }.apply { isDaemon = true }.start()
    }
    private fun rd(i: java.io.InputStream, n: Int): ByteArray { val b = ByteArray(n); var g = 0; while (g < n) { val r = i.read(b, g, n - g); if (r < 0) throw java.io.IOException("eof"); g += r }; return b }
    private fun serve(c: java.net.Socket) {
        try {
            val i = c.getInputStream(); val o = c.getOutputStream()
            rd(i, 3); o.write(byteArrayOf(5, 0)); o.flush()
            val h = rd(i, 4)
            val target = when (h[3].toInt()) {
                1 -> rd(i, 4).joinToString(".") { (it.toInt() and 0xff).toString() }
                4 -> "v6"
                else -> { val l = rd(i, 1)[0].toInt() and 0xff; String(rd(i, l)) }
            }
            val pb = rd(i, 2); val prt = ((pb[0].toInt() and 0xff) shl 8) or (pb[1].toInt() and 0xff)
            if (h[1].toInt() == 3) {
                requests.add("UDP")
                if (failUdp) { o.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush(); return }
                o.write(udpBnd); o.flush()
                try { while (i.read() >= 0) { } } catch (_: Exception) { }
                controlClosed.countDown()
                return
            }
            requests.add("CONNECT $target:$prt")
            if (target in rejectIps) { o.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush(); return }
            o.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
            val buf = ByteArray(1024)
            while (true) { val n = i.read(buf); if (n < 0) break; o.write(buf, 0, n); o.flush() }
        } catch (_: Exception) { } finally { try { c.close() } catch (_: Exception) { } }
    }
    fun close() { try { server.close() } catch (_: Exception) { }; udpSock?.close() }
}

/** Plain TCP echo server: the target of DIRECT connections. */
private class EchoServer {
    val server = java.net.ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"))
    val port: Int get() = server.localPort
    val accepted = java.util.concurrent.atomic.AtomicInteger()
    init {
        Thread {
            while (!server.isClosed) {
                val c = try { server.accept() } catch (_: Exception) { break }
                accepted.incrementAndGet()
                Thread {
                    try { val i = c.getInputStream(); val o = c.getOutputStream(); val b = ByteArray(1024)
                        while (true) { val n = i.read(b); if (n < 0) break; o.write(b, 0, n); o.flush() } } catch (_: Exception) { } finally { try { c.close() } catch (_: Exception) { } }
                }.apply { isDaemon = true }.start()
            }
        }.apply { isDaemon = true }.start()
    }
    fun close() { try { server.close() } catch (_: Exception) { } }
}

private fun freePort(): Int = java.net.ServerSocket(0).use { it.localPort }

/** Speaks SOCKS5 to the front. Returns the reply code and the open socket. */
private fun socks(frontPort: Int, request: ByteArray): Pair<Int, java.net.Socket> {
    val s = java.net.Socket("127.0.0.1", frontPort); s.soTimeout = 5000
    val o = s.getOutputStream(); val i = s.getInputStream()
    o.write(byteArrayOf(5, 1, 0)); o.flush()
    val g = ByteArray(2); var n = 0; while (n < 2) n += i.read(g, n, 2 - n)
    o.write(request); o.flush()
    val head = ByteArray(4); n = 0; while (n < 4) n += i.read(head, n, 4 - n)
    val rest = when (head[3].toInt()) { 1 -> 6; 4 -> 18; else -> 0 }
    val tail = ByteArray(rest); n = 0; while (n < rest) n += i.read(tail, n, rest - n)
    lastReply = head + tail
    return head[1].toInt() to s
}
private var lastReply: ByteArray = ByteArray(0)
private fun reqName(name: String, port: Int) = byteArrayOf(5, 1, 0, 3, name.length.toByte()) + name.toByteArray() + w16(port)
private fun reqIp(ip: String, port: Int) = byteArrayOf(5, 1, 0, 1) + ip.split('.').map { it.toInt().toByte() }.toByteArray() + w16(port)

private fun echoOk(s: java.net.Socket): Boolean = try {
    s.getOutputStream().write("hello".toByteArray()); s.getOutputStream().flush()
    val b = ByteArray(5); var n = 0; while (n < 5) { val r = s.getInputStream().read(b, n, 5 - n); if (r < 0) break; n += r }
    String(b, 0, n) == "hello"
} catch (_: Exception) { false }

fun routeFrontTests() {
    val rules = RouteMatcher.parse("[block]\nblocked.example\n[direct]\nlocalhost\ndirect.example\n127.0.0.1\n")
    fun front(up: FakeUpstream, resolver: FrontResolver?, opts: RouteFront.Options? = null, matcher: RouteMatcher = rules, logs: MutableList<String> = ArrayList()): Pair<RouteFront, Int> {
        val port = freePort()
        val f = RouteFront(port, up.port, matcher, opts ?: RouteFront.Options(resolver = resolver, guardFakeIps = resolver != null)) { synchronized(logs) { logs.add(it) } }
        f.start()
        return f to port
    }
    fun transportFor(vararg ips: String, calls: MutableList<String>? = null) = FakeTransport { q ->
        calls?.add(qnameOf(q))
        val parts = ips.map { it.split('.').map { x -> x.toInt() }.toIntArray() }
        mkResp(qnameOf(q), qtypeOf(q), answers = if (qtypeOf(q) == 1) parts.map { rr(12, 1, 120, a4(it[0], it[1], it[2], it[3])) } else emptyList())
    }

    // --- PROXY name -> DoH -> CONNECT with the IP, data flows
    run {
        val up = FakeUpstream(); val t = transportFor("93.184.216.34"); val logs = ArrayList<String>()
        val (f, port) = front(up, FrontResolver(t), logs = logs)
        val (code, sock) = socks(port, reqName("example.com", 443))
        check("front: PROXY name is resolved by DoH and forwarded as an IP CONNECT", code == 0 && up.requests.toList() == listOf("CONNECT 93.184.216.34:443"))
        check("front: data flows both ways through the upstream", echoOk(sock))
        sock.close()
        val (code2, s2) = socks(port, reqName("example.com", 443)); s2.close()
        check("front: second connection to the same name uses the cache", code2 == 0 && t.calls.get() == 1)
        f.onIdle(); check("front: onIdle() closes idle DoH connections", t.idleClosed == 1)
        f.stop()
        check("front: stop() closes the DoH transport and logs one summary", t.closed == 1 && logs.any { it.startsWith("[route] front stopped") } && logs.any { it.contains("doh:") })
        check("front: no domain name ever reaches the log", logs.none { it.contains("example") })
        up.close()
    }
    // --- NXDOMAIN, DoH down: refused, upstream never contacted
    run {
        val up = FakeUpstream(); val nxT = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), rcode = 3) }
        val (f, port) = front(up, FrontResolver(nxT))
        val (code, s) = socks(port, reqName("nothing.example", 443)); s.close()
        check("front: NXDOMAIN becomes SOCKS 0x04 and nothing is forwarded", code == 4 && up.requests.isEmpty())
        f.stop(); up.close()
        val up2 = FakeUpstream(); val down = FakeTransport { error("x") }.also { it.fail = true }
        val (f2, port2) = front(up2, FrontResolver(down))
        val (code2, s2) = socks(port2, reqName("a.example", 443)); s2.close()
        check("front: DoH unreachable is SOCKS 0x04 with NO fallback to the upstream resolving the name", code2 == 4 && up2.requests.isEmpty() && down.calls.get() >= 1)
        f2.stop(); up2.close()
    }
    // --- stale fake IPs and the DNS range
    run {
        val up = FakeUpstream(); val (f, port) = front(up, FrontResolver(transportFor("1.1.1.1")))
        val (c1, s1) = socks(port, reqIp("198.19.9.9", 443)); s1.close()
        val (c2, s2) = socks(port, reqIp("198.18.0.2", 853)); s2.close()
        val (c3, s3) = socks(port, reqIp("198.18.1.1", 53)); s3.close()
        check("front: a stale fake IP is refused (0x04), DoT to the DNS address at once (0x05)", c1 == 4 && c2 == 5 && c3 == 5 && up.requests.isEmpty())
        val (c4, s4) = socks(port, reqIp("8.8.8.8", 53)); s4.close()
        check("front: an ordinary IP goes to the upstream", c4 == 0 && up.requests.toList() == listOf("CONNECT 8.8.8.8:53"))
        f.stop(); up.close()
        val up2 = FakeUpstream(); val (f2, port2) = front(up2, null, RouteFront.Options()) // update10 behaviour
        val (c5, s5) = socks(port2, reqIp("198.19.9.9", 443)); s5.close()
        check("front: without DoH there is no fake-IP guard (update10 behaviour)", c5 == 0 && up2.requests.toList() == listOf("CONNECT 198.19.9.9:443"))
        f2.stop(); up2.close()
    }
    // --- rules
    run {
        val up = FakeUpstream(); val calls = ArrayList<String>(); val t = transportFor("1.1.1.1", calls = calls)
        val (f, port) = front(up, FrontResolver(t))
        val (cb, sb) = socks(port, reqName("blocked.example", 443)); sb.close()
        check("front: BLOCK rule refuses with 0x02 and never resolves the name", cb == 2 && calls.isEmpty() && up.requests.isEmpty())
        f.stop(); up.close()
    }
    run {
        val up = FakeUpstream(); val echo = EchoServer(); val calls = ArrayList<String>()
        val t = transportFor("127.0.0.1", calls = calls)
        val (f, port) = front(up, FrontResolver(t))
        val (c1, s1) = socks(port, reqName("localhost", echo.port))
        check("front: DIRECT name uses the system resolver and connects from the app", c1 == 0 && echoOk(s1) && up.requests.isEmpty() && calls.isEmpty())
        s1.close()
        val (c2, s2) = socks(port, reqIp("127.0.0.1", echo.port))
        check("front: DIRECT IP connects from the app", c2 == 0 && echoOk(s2) && up.requests.isEmpty()); s2.close()
        f.stop()
        // DoH for direct names
        val dcalls = ArrayList<String>()
        val dt = transportFor("127.0.0.1", calls = dcalls)
        val (f2, port2) = front(up, null, RouteFront.Options(resolver = FrontResolver(transportFor("1.1.1.1")), directResolver = FrontResolver(dt), guardFakeIps = true))
        val (c3, s3) = socks(port2, reqName("direct.example", echo.port))
        check("front: DoH-for-Direct resolves the DIRECT name by DoH and connects from the app", c3 == 0 && echoOk(s3) && dcalls == listOf("direct.example") && up.requests.isEmpty()); s3.close()
        f2.stop()
        val nxD = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), rcode = 3) }
        val (f3, port3) = front(up, null, RouteFront.Options(resolver = FrontResolver(transportFor("1.1.1.1")), directResolver = FrontResolver(nxD)))
        val (c4, s4) = socks(port3, reqName("direct.example", echo.port)); s4.close()
        check("front: DoH-for-Direct failure is a refusal, never the system resolver", c4 == 4)
        f3.stop(); echo.close(); up.close()
    }
    // --- address fallback
    run {
        val up = FakeUpstream(rejectIps = setOf("1.1.1.1")); val (f, port) = front(up, FrontResolver(transportFor("1.1.1.1", "2.2.2.2")))
        val (code, s) = socks(port, reqName("multi.example", 80))
        check("front: the next address is tried when the first is refused (order kept)", code == 0 && up.requests.toList() == listOf("CONNECT 1.1.1.1:80", "CONNECT 2.2.2.2:80") && echoOk(s))
        s.close(); f.stop(); up.close()
        val up2 = FakeUpstream(rejectIps = setOf("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"))
        val (f2, port2) = front(up2, FrontResolver(transportFor("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4")))
        val (code2, s2) = socks(port2, reqName("multi.example", 80)); s2.close()
        check("front: at most three addresses are tried, then the upstream's error is reported", code2 == 5 && up2.requests.size == 3)
        f2.stop(); up2.close()
    }
    // --- UDP ASSOCIATE: refusals (the carried case is in udpRelayTests)
    run {
        val up2 = FakeUpstream(); val (f2, port2) = front(up2, FrontResolver(transportFor("1.1.1.1")))
        val (code2, s2) = socks(port2, byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); s2.close()
        check("front: UDP ASSOCIATE on a chain that cannot carry UDP (udpCapable=false) is refused with 0x07", code2 == 7 && up2.requests.isEmpty())
        f2.stop(); up2.close()
        val up3 = FakeUpstream(); val (f3, port3) = front(up3, null, RouteFront.Options())
        val (code3, s3) = socks(port3, byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); s3.close()
        check("front: update10 behaviour for UDP is unchanged (0x07)", code3 == 7)
        f3.stop(); up3.close()
        val up4 = FakeUpstream(); val (f4, port4) = front(up4, null, RouteFront.Options(udpCapable = true))
        val (code4, s4) = socks(port4, byteArrayOf(5, 4, 0, 1, 0, 0, 0, 0, 0, 0)); s4.close()
        check("front: an unknown command is 0x07", code4 == 7 && up4.requests.isEmpty())
        f4.stop(); up4.close()
    }
    // --- .onion and the legacy path
    run {
        val up = FakeUpstream(); val calls = ArrayList<String>()
        val (f, port) = front(up, FrontResolver(transportFor("1.1.1.1", calls = calls)))
        val (c1, s1) = socks(port, reqName("abcdefghijklmnop.onion", 80)); s1.close()
        check("front: .onion without Tor is refused and the name goes nowhere", c1 == 4 && up.requests.isEmpty() && calls.isEmpty())
        f.stop()
        val (f2, port2) = front(up, null, RouteFront.Options(resolver = FrontResolver(transportFor("1.1.1.1", calls = calls)), guardFakeIps = true, allowOnion = true))
        val (c2, s2) = socks(port2, reqName("abcdefghijklmnop.onion", 80)); s2.close()
        check("front: .onion with Tor is forwarded as a name, not resolved", c2 == 0 && up.requests.toList() == listOf("CONNECT abcdefghijklmnop.onion:80") && calls.isEmpty())
        f2.stop(); up.close()
        val up2 = FakeUpstream(); val (f3, port3) = front(up2, null, RouteFront.Options())
        val (c3, s3) = socks(port3, reqName("legacy.example", 443)); s3.close()
        check("front: without DoH a name is forwarded unresolved, exactly as in update10", c3 == 0 && up2.requests.toList() == listOf("CONNECT legacy.example:443"))
        f3.stop(); up2.close()
    }
    // --- robustness
    run {
        val up = FakeUpstream(); val (f, port) = front(up, FrontResolver(transportFor("1.1.1.1")))
        val bad = java.net.Socket("127.0.0.1", port); bad.getOutputStream().write(byteArrayOf(4, 1, 0)); bad.close()
        val (ok, s) = socks(port, reqName("fine.example", 443)); s.close()
        check("front: garbage from a client does not disturb the next one", ok == 0)
        f.stop(); up.close()
    }

    // ---- 1.3.1: no network pauses the engine; the probe EOF line is folded
    run {
        val t = OnlineTracker<String>()
        check("online at the start", t.online)
        check("first network is new", t.available("wifi"))
        check("same network again is not new", !t.available("wifi"))
        check("losing the current network goes offline", t.lost("wifi") && !t.online)
        check("a network coming back is new again", t.available("wifi") && t.online)
        // handover: the new network is announced first, then the old one is lost
        check("mobile takes over", t.available("mobile"))
        check("old network lost after takeover: still online", !t.lost("wifi") && t.online)
        check("losing the last one goes offline", t.lost("mobile") && !t.online)
        // other order: old lost first, then the new one appears
        check("online again after the gap", t.available("wifi") && t.online)
        check("a stranger network lost is ignored", !t.lost("other") && t.online)
        check("grace period is 5 s", PowerPolicy.OFFLINE_GRACE_MS == 5_000L)
    }
    // update57: the Debug log switch and the per-flow folder of the sing-box engines
    run {
        val flow = "ERROR[1853] [1895538584 8ms] connection: listen packet connection using  using outbound/socks[upstream]: socks5: request rejected, code=7"
        val flow2 = "ERROR[3320] [71002203 2ms] connection: open connection to ureca.samsungapps.com:443 using outbound/socks[upstream]: socks5: request rejected, code=2"
        val warn = "WARN[12] [5 1s] connection: report handshake success: go: connection reset by peer"
        val own = "ERROR[2405] endpoint/wireguard[proxy]: read packet: read udp 10.0.0.2:42907->10.0.0.1:39280: read: connection refused"
        val start = "INFO[0] sing-box started (0.12s)"
        check("per-flow lines are recognised", EngineLogFolder.isPerFlow(flow) && EngineLogFolder.isPerFlow(flow2) && EngineLogFolder.isPerFlow(warn))
        check("endpoint and start-up lines are not per-flow", !EngineLogFolder.isPerFlow(own) && !EngineLogFolder.isPerFlow(start))
        var clock = 1_000L
        val out = mutableListOf<String>()
        var debug = false
        val f = EngineLogFolder("[singtun]", { out += it }, { debug }, { clock })
        f.offer(start); f.offer(flow); f.offer(flow2); f.offer(warn)
        check("debug off: only the non-flow line is listed", out == listOf("[singtun] $start"))
        clock += 59_000L; f.offer(flow)
        check("still folded just before the period", out.size == 1)
        clock += 2_000L; f.offer(flow2)
        check("one summary after the period, with the count", out.size == 2 && out[1].contains("5 per-connection error lines") && out[1].contains("Debug log"))
        check("the summary does not trip the Diagnostics scan", LogSignals.scan(listOf(out[1])).let { it.tcp == 0 && it.handshake == 0 && it.dns == 0 })
        f.offer(flow); clock += 5_000L; f.flush()
        check("flush writes the pending count", out.size == 3 && out[2].contains("1 per-connection error lines"))
        f.flush()
        check("flush with nothing pending writes nothing", out.size == 3)
        f.offer(own)
        check("a real error line passes through", out.last() == "[singtun] $own")
        debug = true; f.offer(flow)
        check("debug on: every line is listed as it is", out.last() == "[singtun] $flow")
        // the buffer's own switch
        RingLogBuffer.clear(); RingLogBuffer.debug = false
        RingLogBuffer.appendDebug("[vpn] tunnel counters: 1 / 2 B")
        check("appendDebug records nothing while the switch is off", RingLogBuffer.size() == 0)
        RingLogBuffer.debug = true; RingLogBuffer.appendDebug("[vpn] tunnel counters: 1 / 2 B")
        check("appendDebug records while it is on", RingLogBuffer.size() == 1)
        RingLogBuffer.debug = false; RingLogBuffer.clear()
    }
    run {
        val eof = "[2026-10-22T08:31:40.850Z WARN  aether::psiphon] [-] psiphon: SOCKS proxy accept error: socks5ReadCommand: EOF"
        val eof2 = eof.replace("08:31:40.850", "08:31:45.863")
        val real = "[2026-10-22T08:35:11.000Z WARN  aether::psiphon] [-] psiphon: operate tunnel error for abc: timed out"
        check("probe line recognised", LogNoiseFolder.isOwnProbeNoise(eof))
        check("other psiphon lines are not noise", !LogNoiseFolder.isNoise(real))
        check("a line that merely says EOF elsewhere is not noise", !LogNoiseFolder.isOwnProbeNoise("[x] read: EOF"))
        val f = LogNoiseFolder()
        check("first noise line is kept", f.feed(eof) == listOf(eof))
        check("later noise is swallowed", f.feed(eof2).isEmpty() && f.feed(eof2).isEmpty())
        check("a real line after only 2 folded ones prints no summary", f.feed(real) == listOf(real))
        val g = LogNoiseFolder(); g.feed(eof)
        repeat(LogNoiseFolder.MIN_SUMMARY) { g.feed(eof2) }
        val out = g.feed(real)
        check("a real line flushes a summary first once enough were folded", out.size == 2 && out[0].contains("folded ${LogNoiseFolder.MIN_SUMMARY} more") && out[1] == real)
        check("no summary when nothing is left folded", g.feed(real) == listOf(real))
        val h = LogNoiseFolder(); h.feed(eof)
        var summaries = 0; var kept = 0
        repeat(LogNoiseFolder.SUMMARY_EVERY * 3) { for (l in h.feed(eof2)) { if (l.contains("folded")) summaries++ else kept++ } }
        check("a long run of noise leaves 1 summary per ${LogNoiseFolder.SUMMARY_EVERY} lines and no raw line", summaries == 3 && kept == 0)
        // Diagnostics never counted this line, so folding it changes nothing there
        val sig = LogSignals.scan(listOf(eof, eof2))
        check("probe line is not a diagnostics signal", sig.dns == 0 && sig.tcp == 0 && sig.handshake == 0 && sig.timeouts == 0)
    }

    // ---- 1.3.2: Psiphon retry noise folded; a stalled WireGuard tunnel is detected from the core's log
    run {
        val refused = "[2026-10-22T09:41:26.052Z WARN  aether::psiphon] [-] psiphon: meek round trip failed: psiphon.DialTCP#81: psiphon.proxiedTcpDial#170: socks connect tcp [redacted]->[redacted]: psiphon.proxiedTcpDial.func1#126: psiphon.tcpDial#304: dial tcp [redacted]: connect: connection refused"
        val deadline = "[2026-10-22T09:41:47.391Z WARN  aether::psiphon] [-] psiphon: meek round trip failed: context deadline exceeded"
        val relay = "[2026-10-22T09:41:32.988Z WARN  aether::psiphon] [-] psiphon: psiphon.(*MeekConn).relay.func1#1310: psiphon.(*MeekConn).relay#1438: dial tcp [redacted]: connect: connection refused"
        val tlsFail = "[2026-10-22T09:41:50.000Z WARN  aether::psiphon] [-] psiphon: meek round trip failed: tls: handshake failure"
        val serverList = "[2026-10-22T09:42:58.675Z WARN  aether::psiphon] [-] psiphon: failed to fetch common remote server list: connection refused"
        val wgLine = "[2026-10-22T09:41:08.463Z WARN  aether] [-] last known-good endpoint 188.114.*.*:955 no longer responds (io: Network is unreachable (os error 101)); rescanning"
        check("refused meek line is retry noise", LogNoiseFolder.isChainRetryNoise(refused))
        check("deadline meek line is retry noise", LogNoiseFolder.isChainRetryNoise(deadline))
        check("meek relay line is retry noise", LogNoiseFolder.isChainRetryNoise(relay))
        check("a meek failure with another reason is kept", !LogNoiseFolder.isNoise(tlsFail))
        check("the server-list failure is kept", !LogNoiseFolder.isNoise(serverList))
        check("core WireGuard lines are never noise", !LogNoiseFolder.isNoise(wgLine))
        val f = LogNoiseFolder()
        check("first retry line is kept", f.feed(refused) == listOf(refused))
        repeat(LogNoiseFolder.SUMMARY_EVERY - 1) { check("retry line swallowed", f.feed(deadline).isEmpty()) }
        val sum = f.feed(refused)
        check("one summary per ${LogNoiseFolder.SUMMARY_EVERY} retry lines", sum.size == 1 && sum[0].contains("folded ${LogNoiseFolder.SUMMARY_EVERY} more Psiphon retry"))
        // both kinds at once (what the real log looked like): each is counted on its own
        val eof = "[2026-10-22T09:41:31.000Z WARN  aether::psiphon] [-] psiphon: SOCKS proxy accept error: socks5ReadCommand: EOF"
        val g = LogNoiseFolder()
        g.feed(eof); g.feed(refused)
        repeat(12) { g.feed(eof); g.feed(refused) }
        val o = g.feed(wgLine)
        check("a real line flushes both summaries, then itself", o.size == 3 && o[2] == wgLine && o[0].contains("SOCKS proxy accept error") && o[1].contains("Psiphon retry"))
        check("exit-reason tail skips both kinds", LogNoiseFolder.isNoise(eof) && LogNoiseFolder.isNoise(refused))
    }
    run {
        val up = "[2026-10-22T09:40:42.989Z INFO  aether] [+] wireguard tunnel validated (end-to-end data confirmed); exposing socks5"
        val dead = "[2026-10-22T09:41:06.450Z WARN  aether::wireguard] [wg] no valid data from peer 188.114.*.*:955 in 12.4s; tunnel considered dead"
        val failed = "[2026-10-22T09:41:15.199Z WARN  aether] [-] no usable WireGuard endpoint found: prober: no clean endpoint found; rescanning shortly"
        val profileFail = "[2026-10-22T09:41:10.396Z WARN  aether] [-] profile 'balanced' found no data-plane endpoint: prober: no clean endpoint found; trying next profile"
        check("only the two lines that matter are relevant", TunnelStallTracker.isRelevant(up) && TunnelStallTracker.isRelevant(failed) &&
            !TunnelStallTracker.isRelevant(dead) && !TunnelStallTracker.isRelevant(profileFail))
        val t = TunnelStallTracker()
        check("a new engine is not stalled", !t.stalled && t.failedScans == 0)
        t.feed(up)
        check("a working tunnel is not stalled", !t.stalled)
        t.feed(failed)
        check("one failed scan is a bad moment, not a stall", !t.stalled && t.failedScans == 1)
        t.feed(failed)
        check("${TunnelStallTracker.STALL_AFTER_SCANS} failed scans in a row is a stall", t.stalled)
        t.feed(failed)
        check("it stays stalled while scans keep failing", t.stalled && t.failedScans == 3)
        t.feed(up)
        check("a validated tunnel ends the stall at once", !t.stalled && t.failedScans == 0)
        t.feed(failed); t.feed(up); t.feed(failed)
        check("failures separated by a working tunnel do not add up", !t.stalled)
        check("a restarted engine starts clean", !TunnelStallTracker().stalled)
        // the offline tracker: the system's direct look outranks a callback that never came
        val o = OnlineTracker<String>()
        o.available("wifi"); o.lost("wifi")
        check("callback said offline", !o.online)
        o.markOnline()
        check("markOnline puts it back", o.online)
        check("poll safety net is slower than the grace period", PowerPolicy.OFFLINE_POLL_MS > PowerPolicy.OFFLINE_GRACE_MS)
        check("offline poll: 30 s screen on, 120 s screen off", PowerPolicy.offlinePollMs(true) == 30_000L && PowerPolicy.offlinePollMs(false) == 120_000L)
        check("screen-off poll is never faster than screen-on", PowerPolicy.OFFLINE_POLL_SCREEN_OFF_MS >= PowerPolicy.OFFLINE_POLL_MS)
        // notification: sing-box style zero line while there is no traffic
        check("zero speed line", NotificationText.speedLine(0L, 0L).contains("↑ 0 B/s") && NotificationText.speedLine(0L, 0L).contains("↓ 0 B/s"))
        check("bps never negative after a bridge restart", NotificationText.bps(5_000L, 100L, 2_000L) == 0L)
    }

    // ------------------------------------------------------------------ update15
    run {
        // stall tracker: MASQUE scan failures count, every transport's "tunnel validated" resets
        val masqueFail = "[2026-10-23T09:00:00.000Z WARN  aether] [-] no usable MASQUE gateway found: scan: nothing reachable; rescanning shortly"
        val masqueUp = "[2026-10-23T09:00:10.000Z INFO  aether::quic] [+] masque tunnel validated (end-to-end data confirmed); exposing socks5"
        val h2Up = "[2026-10-23T09:00:10.000Z INFO  aether::masque_h2] [h2] tunnel validated (end-to-end data confirmed); exposing socks5"
        val goolUp = "[2026-10-23T09:00:10.000Z INFO  aether] [+] [inner] wireguard tunnel validated (end-to-end data confirmed)"
        check("update15: MASQUE failure and every validated line are relevant",
            TunnelStallTracker.isRelevant(masqueFail) && TunnelStallTracker.isRelevant(masqueUp) &&
                TunnelStallTracker.isRelevant(h2Up) && TunnelStallTracker.isRelevant(goolUp))
        check("update15: unrelated line is not relevant", !TunnelStallTracker.isRelevant("[x] socks5 server listening on 127.0.0.1:1823"))
        val t = TunnelStallTracker()
        t.feed(masqueFail)
        check("update15: one MASQUE miss is not a stall", !t.stalled && t.failedScans == 1)
        t.feed(masqueFail)
        check("update15: two MASQUE misses in a row are a stall", t.stalled)
        t.feed(h2Up)
        check("update15: an h2 validated line resets the count", !t.stalled && t.failedScans == 0)
        t.feed(masqueFail); t.feed(masqueUp); t.feed(masqueFail)
        check("update15: a validated line in between keeps it below the limit", !t.stalled)

        // power policy
        check("update15: health probe limits are above the old 250/400 ms",
            PowerPolicy.HEALTH_CONNECT_TIMEOUT_MS > 250 && PowerPolicy.HEALTH_READ_TIMEOUT_MS > 400)
        check("update15: ready poll is fast first, then slower",
            PowerPolicy.readyPollMs(0) == 150L && PowerPolicy.readyPollMs(9_999) == 150L &&
                PowerPolicy.readyPollMs(10_000) == 500L && PowerPolicy.readyPollMs(59_999) == 500L &&
                PowerPolicy.readyPollMs(60_000) == 1_000L && PowerPolicy.readyPollMs(300_000) == 1_000L)
        check("update15: ready poll never goes below a caller's own base", PowerPolicy.readyPollMs(0, 2_000L) == 2_000L && PowerPolicy.readyPollMs(70_000, 2_000L) == 2_000L)

        // battery saver profile
        check("update15: saver values are consistent (stale >= 3 probe intervals)", BatterySaver.isConsistent())
        check("update15: inconsistent pair is detected", !BatterySaver.isConsistent(healthSecs = 10, staleSecs = 20))
        val sv = BatterySaver.env()
        check("update15: saver env has exactly the six variables (two added in update67)",
            sv.keys == setOf("AETHER_WG_HEALTH_SECS", "AETHER_WG_STALE_SECS", "AETHER_WG_KEEPALIVE", "AETHER_MASQUE_H2_KEEPALIVE_SECS",
                "AETHER_MASQUE_H3_KEEPALIVE_SECS", "AETHER_NETSTACK_IDLE_TICK_MS"))
        check("update15: saver env values", sv["AETHER_WG_HEALTH_SECS"] == "10" && sv["AETHER_WG_STALE_SECS"] == "30" &&
            sv["AETHER_WG_KEEPALIVE"] == "25" && sv["AETHER_MASQUE_H2_KEEPALIVE_SECS"] == "30")
        check("update15: WireGuard keepalive stays under common 30 s NAT timeouts", BatterySaver.WG_KEEPALIVE_SECS <= 25)
        check("update67: saver H3 keepalive and idle tick are inside the core's accepted ranges",
            BatterySaver.H3_KEEPALIVE_SECS in 5..120 && BatterySaver.IDLE_TICK_MS in 50..2000 &&
                BatterySaver.H3_KEEPALIVE_SECS <= 30)

        fun envOf(c: EngineConfig): Map<String, String> {
            val plan = FrontPlan.of(c.effectiveChain, c.dohActive, false, c.socksPort)
            return EngineEnvironment.build(c, "/x/aether.toml", "/tmp", null, emptyMap(), "/n/libpsiphon.so", "/d", plan)
        }
        val cfg = EngineConfig(protocol = Protocol.WIREGUARD)
        check("update15: powerSaver is on by default", cfg.powerSaver)
        val eOn = envOf(cfg)
        check("update15: engine env carries the saver variables when on",
            eOn["AETHER_WG_STALE_SECS"] == "30" && eOn["AETHER_WG_KEEPALIVE"] == "25" && eOn["AETHER_WG_HEALTH_SECS"] == "10")
        val eOff = envOf(cfg.copy(powerSaver = false))
        check("update15: engine env is exactly the old one when off",
            eOff.keys.none { it in BatterySaver.env().keys })
        check("update15: log level stays info (the stall tracker needs the validated line)", eOn["AETHER_LOG_LEVEL"] == "info" && eOff["AETHER_LOG_LEVEL"] == "info")
        check("update64: balanced and light run the core on one thread",
            listOf("medium", "low").all { envOf(cfg.copy(perfProfile = it))["TOKIO_WORKER_THREADS"] == "1" })
        check("update64: auto and the Tor chain keep every thread",
            envOf(cfg.copy(perfProfile = "auto"))["TOKIO_WORKER_THREADS"] == null &&
                envOf(cfg.copy(privacyChain = PrivacyChain.TOR))["TOKIO_WORKER_THREADS"] == null)
        check("update15: a secret still wins over everything", EngineEnvironment.build(cfg, "/c", "/t", null,
            mapOf("AETHER_ACCESS_CLIENT_SECRET" to "s"), null, null, FrontPlan.of(cfg.effectiveChain, false, false, cfg.socksPort))["AETHER_ACCESS_CLIENT_SECRET"] == "s")

        // ECH failure detection: the word, not a substring
        check("update15: real ECH errors match",
            EchFallback.isEchFailure("ECH is on but there is no ECH key to offer") && EchFallback.isEchFailure("failed to fetch ech key") &&
                EchFallback.isEchFailure("[ECH] lookup failed"))
        check("update15: words that only contain 'ech' do not match",
            !EchFallback.isEchFailure("technical problem") && !EchFallback.isEchFailure("detected a fault") &&
                !EchFallback.isEchFailure("the check failed") && !EchFallback.isEchFailure(null) && !EchFallback.isEchFailure(""))
    }

    // ------------------------------------------------------------------ update16: custom chain (sing-box)
    run {
        // the links here are made up; they only have the SHAPE of real ones
        val uuid = "11111111-2222-3333-4444-555555555555"
        fun ok(l: String): LinkParse.Ok = (ProxyLink.parse(l) as? LinkParse.Ok) ?: error("expected Ok for $l")
        fun err(l: String): LinkError? = (ProxyLink.parse(l) as? LinkParse.Err)?.error
        fun b64url(s: String) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
        fun b64(s: String) = java.util.Base64.getEncoder().encodeToString(s.toByteArray())
        @Suppress("UNCHECKED_CAST") fun m(o: Any?) = o as Map<String, Any?>

        // MiniJson
        check("json: write keeps order and escapes", MiniJson.write(linkedMapOf("a" to 1, "b" to "x\"y\n", "c" to listOf(true, null))) ==
            "{\n  \"a\": 1,\n  \"b\": \"x\\\"y\\n\",\n  \"c\": [\n    true,\n    null\n  ]\n}")
        check("json: parse object", MiniJson.parseObject("{\"a\": 1, \"b\": [1,2,{\"c\":\"\\u0041\"}], \"d\": null, \"e\": -2.5}") ==
            mapOf("a" to 1L, "b" to listOf(1L, 2L, mapOf("c" to "A")), "d" to null, "e" to -2.5))
        check("json: garbage and trailing text are refused", MiniJson.parse("{\"a\":1} x") == null && MiniJson.parse("{\"a\":") == null && MiniJson.parseObject("[1]") == null)
        check("json: empty containers", MiniJson.write(emptyMap<String, Any?>()) == "{}" && MiniJson.write(emptyList<Any?>()) == "[]")

        // VLESS over WebSocket + TLS (the kind of link a CDN-fronted server gives)
        val v1 = ok("vless://$uuid@203.0.113.7:443?path=%2Fabc-def&security=tls&encryption=none&pbk=enabled&insecure=0&host=cdn.example.workers.dev&fp=chrome&type=ws&allowInsecure=0&sni=cdn.example.workers.dev#203.0.113.7-test%20%F0%9F%8E%88")
        check("vless ws: basics", v1.protocol == "vless" && v1.server == "203.0.113.7" && v1.port == 443 && v1.outbound["uuid"] == uuid && v1.outbound["type"] == "vless")
        check("vless ws: name is percent-decoded UTF-8", v1.name == "203.0.113.7-test \uD83C\uDF88")
        check("vless ws: tls with sni and utls", m(v1.outbound["tls"])["server_name"] == "cdn.example.workers.dev" &&
            m(m(v1.outbound["tls"])["utls"])["fingerprint"] == "chrome" && m(v1.outbound["tls"])["insecure"] == null)
        check("vless ws: transport has path and Host header", m(v1.outbound["transport"])["type"] == "ws" && m(v1.outbound["transport"])["path"] == "/abc-def" &&
            m(m(v1.outbound["transport"])["headers"])["Host"] == listOf("cdn.example.workers.dev"))
        check("vless ws: the summary never contains the id", !v1.summary.contains(uuid) && v1.summary.contains("203.0.113.7:443") && v1.summary.contains("WebSocket"))
        check("vless: 'pbk' is ignored when the security is not reality", m(v1.outbound["tls"])["reality"] == null)

        // XHTTP is refused with its own reason, not dropped
        check("vless xhttp is refused", err("vless://$uuid@vpn.example.com:443?type=xhttp&security=tls&sni=s.example.com&path=%2Fx&mode=auto") == LinkError.XHTTP)
        check("splithttp is refused too", err("vless://$uuid@vpn.example.com:443?type=splithttp&security=tls") == LinkError.XHTTP)

        // reality and grpc
        val v2 = ok("vless://$uuid@vpn.example.com:8443?security=reality&sni=www.example.org&fp=firefox&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=ab12&type=tcp&flow=xtls-rprx-vision&encryption=none#r")
        check("vless reality: flow, reality block, utls", v2.outbound["flow"] == "xtls-rprx-vision" && m(m(v2.outbound["tls"])["reality"])["public_key"] == "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA" &&
            m(m(v2.outbound["tls"])["reality"])["short_id"] == "ab12" && m(m(v2.outbound["tls"])["utls"])["fingerprint"] == "firefox" && v2.outbound["transport"] == null)
        check("vless reality with a malformed public key is refused", err("vless://$uuid@h.example.com:443?security=reality&sni=a.example.org&pbk=PUBKEY123") == LinkError.SECURITY)
        check("vless reality without a public key is refused", err("vless://$uuid@h.example.com:443?security=reality&sni=a.example.org") == LinkError.SECURITY)
        val v3 = ok("vless://$uuid@g.example.com:443?security=tls&type=grpc&serviceName=svc&alpn=h2,http%2F1.1&allowInsecure=1")
        check("vless grpc: service name, alpn, insecure on request", m(v3.outbound["transport"])["service_name"] == "svc" &&
            m(v3.outbound["tls"])["alpn"] == listOf("h2", "http/1.1") && m(v3.outbound["tls"])["insecure"] == true && m(v3.outbound["tls"])["server_name"] == "g.example.com")
        check("vless: unknown fingerprint is dropped, randomizedalpn is mapped", ok("vless://$uuid@h.example.com:443?security=tls&fp=nonsense").outbound.let { m(it["tls"])["utls"] == null } &&
            m(m(ok("vless://$uuid@h.example.com:443?security=tls&fp=randomizedalpn").outbound["tls"])["utls"])["fingerprint"] == "randomized")
        check("vless: IP server without sni gets no server_name", m(ok("vless://$uuid@203.0.113.9:443?security=tls").outbound["tls"])["server_name"] == null)
        check("vless: no security means no tls block", ok("vless://$uuid@203.0.113.9:80?type=ws&path=%2F").outbound["tls"] == null)
        check("vless: ipv6 server", ok("vless://$uuid@[2001:db8::1]:443?security=tls&sni=a.example.com").let { it.server == "2001:db8::1" && it.summary.contains("[2001:db8::1]:443") })
        check("vless: ws early data is split out", m(ok("vless://$uuid@h.example.com:443?type=ws&path=%2Fp%3Fed%3D2048").outbound["transport"]).let {
            it["path"] == "/p" && it["max_early_data"] == 2048 && it["early_data_header_name"] == "Sec-WebSocket-Protocol" })
        check("vless: http/h2 transport takes host list", m(ok("vless://$uuid@h.example.com:443?security=tls&type=h2&host=a.example.com,b.example.com&path=%2Fh").outbound["transport"]).let {
            it["type"] == "http" && it["host"] == listOf("a.example.com", "b.example.com") && it["path"] == "/h" })
        check("vless: httpupgrade", m(ok("vless://$uuid@h.example.com:80?type=httpupgrade&host=a.example.com&path=%2Fu").outbound["transport"]).let { it["type"] == "httpupgrade" && it["host"] == "a.example.com" })
        check("vless: bad ids, ports, encryption", err("vless://not-a-uuid@h.example.com:443") == LinkError.CREDENTIAL && err("vless://@h.example.com:443") == LinkError.CREDENTIAL &&
            err("vless://$uuid@h.example.com") == LinkError.PORT && err("vless://$uuid@h.example.com:99999") == LinkError.PORT &&
            err("vless://$uuid@h.example.com:443?encryption=mlkem768x25519plus") == LinkError.ENCRYPTION)
        check("vless: unsupported transports and security are refused", err("vless://$uuid@h.example.com:443?type=kcp") == LinkError.TRANSPORT &&
            err("vless://$uuid@h.example.com:443?type=tcp&headerType=http") == LinkError.TRANSPORT && err("vless://$uuid@h.example.com:443?security=xtls") == LinkError.SECURITY)

        // Shadowsocks: SIP002 (base64 userinfo), plain userinfo, legacy whole-base64
        val s1 = ok("ss://" + b64url("aes-256-gcm:test-password-123") + "@ss.example.com:990#de-test")
        check("ss sip002", s1.outbound == linkedMapOf<String, Any?>("type" to "shadowsocks", "server" to "ss.example.com", "server_port" to 990,
            "method" to "aes-256-gcm", "password" to "test-password-123") && s1.name == "de-test" && !s1.summary.contains("test-password"))
        val s2 = ok("ss://chacha20-ietf-poly1305:p%40ss%3Aword@203.0.113.5:8388")
        check("ss plain userinfo with percent-encoding", s2.outbound["password"] == "p@ss:word" && s2.outbound["method"] == "chacha20-ietf-poly1305")
        val s3 = ok("ss://" + b64("aes-128-gcm:pw@ss.example.com:443") + "#legacy")
        check("ss legacy base64 form", s3.server == "ss.example.com" && s3.port == 443 && s3.outbound["password"] == "pw" && s3.name == "legacy")
        check("ss padded and URL-safe base64 both work", ok("ss://" + b64("aes-256-gcm:abc") + "@h.example.com:1").outbound["password"] == "abc")
        check("ss alias chacha20-poly1305", ok("ss://chacha20-poly1305:pw@h.example.com:1").outbound["method"] == "chacha20-ietf-poly1305")
        check("ss 2022 method", ok("ss://2022-blake3-aes-256-gcm:KEYKEYKEY@h.example.com:1").outbound["method"] == "2022-blake3-aes-256-gcm")
        check("ss: plugins and bad methods are refused", err("ss://" + b64url("aes-256-gcm:x") + "@h.example.com:1?plugin=obfs-local%3Bobfs%3Dtls") == LinkError.PLUGIN &&
            err("ss://" + b64url("foo-cipher:x") + "@h.example.com:1") == LinkError.METHOD && err("ss://" + b64url("aes-256-gcm:x") + "@h.example.com") == LinkError.PORT &&
            err("ss://!!!notbase64!!!@h.example.com:1") == LinkError.MALFORMED)

        // Trojan
        val t1 = ok("trojan://p%40ss@t.example.com:443?sni=front.example.com&type=ws&host=front.example.com&path=%2Fws&fp=chrome#t")
        check("trojan: password decoded, tls by default, ws", t1.outbound["password"] == "p@ss" && m(t1.outbound["tls"])["server_name"] == "front.example.com" &&
            m(t1.outbound["transport"])["type"] == "ws")
        check("trojan: security=none really means none", ok("trojan://pw@t.example.com:80?security=none").outbound["tls"] == null)
        check("trojan: password is required", err("trojan://@t.example.com:443") == LinkError.CREDENTIAL)

        // VMess: v2rayN base64 JSON and the URI form
        val vm = b64("""{"v":"2","ps":"vm test","add":"vm.example.com","port":"443","id":"$uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/vm","tls":"tls","sni":"vm.example.com","alpn":"h2","fp":"chrome"}""")
        val vm1 = ok("vmess://$vm")
        check("vmess json: server, tls, ws", vm1.server == "vm.example.com" && vm1.port == 443 && vm1.name == "vm test" && vm1.outbound["security"] == "auto" &&
            m(vm1.outbound["tls"])["alpn"] == listOf("h2") && m(vm1.outbound["transport"])["path"] == "/vm" && vm1.outbound["alter_id"] == null)
        check("vmess json: port as a number and alterId", ok("vmess://" + b64("""{"add":"a.example.com","port":8080,"id":"$uuid","aid":4,"net":"tcp"}""")).let { it.port == 8080 && it.outbound["alter_id"] == 4 && it.outbound["tls"] == null })
        check("vmess json: grpc takes the path as service name", m(ok("vmess://" + b64("""{"add":"a.example.com","port":"443","id":"$uuid","net":"grpc","path":"svc","tls":"tls"}""")).outbound["transport"])["service_name"] == "svc")
        check("vmess: not base64 json is refused", err("vmess://%%%") == LinkError.MALFORMED && err("vmess://" + b64("{\"add\":\"x\"}")) != null)
        val vm2 = ok("vmess://$uuid@vm.example.com:443?security=tls&type=ws&path=%2Fv&encryption=aes-128-gcm")
        check("vmess uri form", vm2.outbound["security"] == "aes-128-gcm" && m(vm2.outbound["transport"])["path"] == "/v")

        // generic refusals
        check("empty / no scheme / unsupported scheme", err("  ") == LinkError.EMPTY && err("just text") == LinkError.SCHEME && err("hysteria2://x@h.example.com:443") == LinkError.SCHEME &&
            err("https://example.com") == LinkError.SCHEME)
        check("surrounding whitespace is ignored", ProxyLink.parse("  ss://" + b64url("aes-256-gcm:x") + "@h.example.com:1 \n") is LinkParse.Ok)
        check("every link error has a message", LinkError.values().all { LinkMessages.english(LinkParse.Err(it, "x")).isNotBlank() })
        check("base64 helper: both alphabets, with and without padding", Base64Lite.decode("aGk=")!!.toString(Charsets.UTF_8) == "hi" && Base64Lite.decode("aGk")!!.toString(Charsets.UTF_8) == "hi" &&
            Base64Lite.decode("_-8")!!.size == 2 && Base64Lite.decode("a") == null && Base64Lite.decode("a$") == null)

        // WireGuard (update55): only as the custom chain's server, over WARP. SYNTHETIC keys only, never a real file's.
        fun key(seed: Int) = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { if (it < 3) 0xFB.toByte() else (it * 7 + seed).toByte() })
        val wgPriv = key(1); val wgPub = key(2); val wgPsk = key(3)
        fun pe(x: String) = java.net.URLEncoder.encode(x, "UTF-8")
        check("wg test keys hold the characters a link must survive", wgPriv.contains('+') && wgPriv.contains('/') && wgPriv.endsWith("="))
        val wg1 = ok("wireguard://${pe(wgPriv)}@203.0.113.9:51820?publickey=${pe(wgPub)}&address=10.2.0.2%2F32&dns=10.2.0.1#wg%20test")
        val wg1Peer = m((wg1.outbound["peers"] as List<*>)[0])
        check("wg: endpoint fields", wg1.protocol == "wireguard" && wg1.outbound["type"] == "wireguard" && wg1.outbound["address"] == listOf("10.2.0.2/32") &&
            wg1.outbound["private_key"] == wgPriv && wg1.outbound["mtu"] == ProxyLink.WG_CHAIN_MTU && wg1.server == "203.0.113.9" && wg1.port == 51820 && wg1.name == "wg test")
        check("wg: peer fields, everything through the tunnel, keepalive 25 by default", wg1Peer["address"] == "203.0.113.9" && wg1Peer["port"] == 51820 &&
            wg1Peer["public_key"] == wgPub && wg1Peer["allowed_ips"] == listOf("0.0.0.0/0", "::/0") && wg1Peer["persistent_keepalive_interval"] == 25 &&
            wg1Peer["pre_shared_key"] == null && wg1Peer["reserved"] == null)
        check("wg: dns kept apart from the endpoint, summary has no key", wg1.dns == "10.2.0.1" && wg1.outbound["dns"] == null &&
            !wg1.summary.contains(wgPriv) && !wg1.summary.contains(wgPub) && wg1.summary.contains("203.0.113.9:51820"))
        val wg2 = ok("wireguard://$wgPriv@[2001:db8::9]:51820/?public_key=$wgPub&ip=10.0.0.2,fd00::2&mtu=1420&reserved=1,2,3&psk=$wgPsk&keepalive=0")
        val wg2Peer = m((wg2.outbound["peers"] as List<*>)[0])
        check("wg: raw keys with + / =, other parameter names, IPv6 server", wg2.outbound["private_key"] == wgPriv && wg2Peer["public_key"] == wgPub &&
            wg2Peer["pre_shared_key"] == wgPsk && wg2.server == "2001:db8::9" && wg2.outbound["address"] == listOf("10.0.0.2/32", "fd00::2/128"))
        check("wg: a direct-connection MTU is lowered for the WARP chain, reserved kept, keepalive 0 = off",
            wg2.outbound["mtu"] == ProxyLink.WG_CHAIN_MTU && wg2Peer["reserved"] == listOf(1, 2, 3) && wg2Peer["persistent_keepalive_interval"] == null && wg2.dns == null)
        val urlSafe = wgPriv.replace('+', '-').replace('/', '_').trimEnd('=')
        check("wg: url-safe unpadded keys become the standard form, wg:// works, a lower MTU is kept",
            ok("wg://$urlSafe@h.example.com:2408?publickey=$wgPub&address=172.16.0.2&mtu=1100&reserved=AQID").let {
                it.outbound["private_key"] == wgPriv && it.outbound["mtu"] == 1100 && it.outbound["address"] == listOf("172.16.0.2/32") &&
                    m((it.outbound["peers"] as List<*>)[0])["reserved"] == listOf(1, 2, 3) })
        check("wg: private key in the query instead", ok("wireguard://h.example.com:2408?privatekey=${pe(wgPriv)}&publickey=${pe(wgPub)}&address=10.0.0.2").outbound["private_key"] == wgPriv)
        val wgBase = "@h.example.com:51820?publickey=${pe(wgPub)}&address=10.0.0.2"
        check("wg: refusals", err("wireguard://h.example.com:51820?publickey=${pe(wgPub)}&address=10.0.0.2") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}@h.example.com:51820?address=10.0.0.2") == LinkError.WIREGUARD &&
            err("wireguard://YWJj$wgBase") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}@h.example.com:51820?publickey=${pe(wgPub)}") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}${wgBase}0.300") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}@h.example.com:51820?publickey=${pe(wgPub)}&address=host.example") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}${wgBase}&reserved=1,2") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}${wgBase}&mtu=abc") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}${wgBase}/33") == LinkError.WIREGUARD &&
            err("wireguard://${pe(wgPriv)}@h.example.com?publickey=${pe(wgPub)}&address=10.0.0.2") == LinkError.PORT &&
            err("wireguard://${pe(wgPriv)}@:51820?publickey=${pe(wgPub)}&address=10.0.0.2") == LinkError.MALFORMED)
        check("wg: address helper", ProxyLink.wgPrefix("10.2.0.2") == "10.2.0.2/32" && ProxyLink.wgPrefix("fd00::2") == "fd00::2/128" &&
            ProxyLink.wgPrefix("10.0.0.0/8") == "10.0.0.0/8" && ProxyLink.wgPrefix("fd00::/129") == null && ProxyLink.wgPrefix("1.2.3") == null &&
            ProxyLink.wgPrefix("::") == "::/128" && ProxyLink.wgPrefix("abc::xyz") == null)

        // a .conf file, written the way providers write them (comments, a commented-out alternative, CRLF, no final newline)
        val conf = "[Interface]\r\n# Bouncing = 1\r\nPrivateKey = $wgPriv\r\nAddress = 10.2.0.2/32, fd00::2/128\r\nAddress = 10.2.0.3\r\n" +
            "DNS = 10.2.0.1\r\n\r\n[Peer]\r\n# XX-TEST#1\r\nPublicKey = $wgPub   # inline comment\r\nPresharedKey = $wgPsk\r\n" +
            "AllowedIPs = 0.0.0.0/0, ::/0\r\n# Endpoint = 198.51.100.1:51820\r\nEndpoint = 203.0.113.9:51820\r\n\r\nPersistentKeepalive = 15"
        val confUri = WireGuardConf.toUri(conf)!!
        val wgConf = ok(confUri)
        val wgConfPeer = m((wgConf.outbound["peers"] as List<*>)[0])
        check("wg conf: one link line, every setting carried", WireGuardConf.looksLike(conf) && confUri.startsWith("wireguard://") && !confUri.contains('\n') &&
            wgConf.outbound["private_key"] == wgPriv && wgConfPeer["public_key"] == wgPub && wgConfPeer["pre_shared_key"] == wgPsk &&
            wgConf.outbound["address"] == listOf("10.2.0.2/32", "fd00::2/128", "10.2.0.3/32") && wgConfPeer["persistent_keepalive_interval"] == 15 &&
            wg1.server == wgConf.server && wgConf.port == 51820 && wgConf.dns == "10.2.0.1")
        check("wg conf: named after the peer comment, a settings comment is not a name", wgConf.name == "XX-TEST#1" &&
            ok(WireGuardConf.toUri(conf, "my file")!!).name == "my file")
        check("wg conf: parse takes the file text directly", (ProxyLink.parse("\n  $conf  \n") as? LinkParse.Ok)?.outbound == wgConf.outbound)
        check("wg conf: not a conf -> null; no endpoint -> refused with a reason", WireGuardConf.toUri("wireguard://x@h:1") == null && WireGuardConf.toUri("just text") == null &&
            err("[Interface]\nPrivateKey = $wgPriv\nAddress = 10.0.0.2\n[Peer]\nPublicKey = $wgPub\n") == LinkError.MALFORMED)
        val wgAdded = LinkProfiles.add(LinkProfileBook(), conf, "", makeId = { "w1" }) as LinkAdd.Added
        check("wg conf: saved as its one-line link, named, and the same file again is a duplicate",
            wgAdded.profile.link == confUri && wgAdded.profile.name == "XX-TEST#1" && LinkProfiles.normalize(conf) == confUri &&
                LinkProfiles.add(wgAdded.book, conf) is LinkAdd.Duplicate && LinkProfiles.add(wgAdded.book, confUri) is LinkAdd.Duplicate)

        // the configuration
        val cfg = MiniJson.parseObject(SingBoxConfig.build(v1, corePort = 1823, listenPort = 1824))!!
        val outs = cfg["outbounds"] as List<*>
        check("config: inbound is a local SOCKS on the chain port", (cfg["inbounds"] as List<*>).let { m(it[0]).let { i -> i["type"] == "socks" && i["listen"] == "127.0.0.1" && i["listen_port"] == 1824L } })
        check("config: proxy outbound goes through warp, warp is the core's SOCKS", m(outs[0])["tag"] == "proxy" && m(outs[0])["detour"] == "warp" &&
            m(outs[1]).let { it["tag"] == "warp" && it["type"] == "socks" && it["server"] == "127.0.0.1" && it["server_port"] == 1823L && it["version"] == "5" })
        check("config: everything leaves through the proxy, roots are built in", m(cfg["route"])["final"] == "proxy" && m(cfg["certificate"])["store"] == "mozilla")
        check("config: no dns, tun, rules, file output", cfg["dns"] == null && cfg["experimental"] == null && m(cfg["log"])["output"] == null && cfg["inbounds"].toString().contains("tun").not())
        check("config: bad ports are refused", runCatching { SingBoxConfig.build(v1, 0, 1824) }.isFailure && runCatching { SingBoxConfig.build(v1, 1823, 70000) }.isFailure)

        // the WireGuard configuration (update55)
        val wgCfg = MiniJson.parseObject(SingBoxConfig.build(wg1, corePort = 1823, listenPort = 1824))!!
        val wgEp = m((wgCfg["endpoints"] as List<*>)[0])
        val wgDns = m(wgCfg["dns"])
        val wgServers = (wgDns["servers"] as List<*>).map { m(it) }
        check("wg config: an ENDPOINT through warp (sing-box has no WireGuard outbound), never a listen port",
            wgEp["type"] == "wireguard" && wgEp["tag"] == "proxy" && wgEp["detour"] == "warp" && wgEp["listen_port"] == null &&
                (wgCfg["outbounds"] as List<*>).map { m(it)["tag"] } == listOf("warp") && m(wgCfg["route"])["final"] == "proxy")
        check("wg config: no DNS leak - sites resolved inside the tunnel, the server's own name via WARP",
            wgDns["final"] == "dns-tunnel" && wgEp["domain_resolver"] == "dns-warp" &&
                wgServers[0].let { it["tag"] == "dns-tunnel" && it["server"] == "10.2.0.1" && it["detour"] == "proxy" && it["type"] == "udp" } &&
                wgServers[1].let { it["tag"] == "dns-warp" && it["server"] == "1.1.1.1" && it["detour"] == "warp" && it["type"] == "tcp" } &&
                wgServers.none { it["detour"] == null })
        check("wg config: IPv4 only without an IPv6 address, prefer IPv4 with one", wgDns["strategy"] == "ipv4_only" &&
            m(MiniJson.parseObject(SingBoxConfig.build(wg2, 1823, 1824))!!["dns"]).let { it["strategy"] == "prefer_ipv4" && m((it["servers"] as List<*>)[0])["server"] == "1.1.1.1" })
        check("wg ipv6 (update56): the app's DoH asks AAAA when the WireGuard tunnel has IPv6, not when it has none",
            SingBoxConfig.carriesIpv6(wg2) && !SingBoxConfig.carriesIpv6(wg1) && !SingBoxConfig.carriesIpv6(v1) &&
                SingBoxConfig.frontIpMode("v4", wg2) == "both" && SingBoxConfig.frontIpMode("both", wg2) == "both" &&
                SingBoxConfig.frontIpMode("v6", wg2) == "v6" && SingBoxConfig.frontIpMode("v6", wg1) == "v4" &&
                SingBoxConfig.frontIpMode("both", wg1) == "v4")
        check("wg ipv6 (update56): other links and no link keep the setting as it is",
            SingBoxConfig.frontIpMode("v4", v1) == "v4" && SingBoxConfig.frontIpMode("v6", v1) == "v6" && SingBoxConfig.frontIpMode("both", null) == "both")
        check("wg config: an IPv6 DNS server is not used by an IPv4-only tunnel",
            m((m(MiniJson.parseObject(SingBoxConfig.build(wg1.copy(dns = "fd00::1"), 1823, 1824))!!["dns"])["servers"] as List<*>)[0])["server"] == "1.1.1.1")

        // update58: workers written out for WireGuard only; Go runtime variables per link type
        check("wg config: endpoint has workers = 2", m((m(MiniJson.parseObject(SingBoxConfig.build(wg1, 1823, 1824))!!)["endpoints"] as List<*>)[0])["workers"].toString().removeSuffix(".0") == "2")
        run {
            fun mtuOf(json: String) = m((m(MiniJson.parseObject(json)!!)["endpoints"] as List<*>)[0])["mtu"].toString().removeSuffix(".0")
            check("wg config: wgMtu replaces the link's MTU, 0 keeps it, out-of-range values are clamped",
                mtuOf(SingBoxConfig.build(wg1, 1823, 1824)) == "1200" && mtuOf(SingBoxConfig.build(wg1, 1823, 1824, wgMtu = 1420)) == "1420" &&
                mtuOf(SingBoxConfig.build(wg1, 1823, 1824, wgMtu = 9000)) == "1420" && mtuOf(SingBoxConfig.build(wg1, 1823, 1824, wgMtu = 500)) == "1000")
    check("update71: the log names the MTU that is really used, not the link's own capped one",
        SingBoxConfig.label(wg1, 0) == wg1.summary && SingBoxConfig.label(wg1, 1420).contains("MTU 1420") && !SingBoxConfig.label(wg1, 1420).contains("MTU 1200") &&
            SingBoxConfig.label(wg1, 500).contains("MTU 1000"))
        }
        check("non-wg config: no workers key", !SingBoxConfig.build(v1, 1823, 1824).contains("\"workers\""))
        check("goEnv: wireguard gets GOGC=200 and the roomier limit",
            Chain.goEnv(true) == mapOf("GOMAXPROCS" to "2", "GOMEMLIMIT" to "640MiB", "GOGC" to "200"))
        check("goEnv: other chains keep 256MiB and no GOGC", Chain.goEnv(false) == mapOf("GOMAXPROCS" to "2", "GOMEMLIMIT" to "256MiB"))
        check("goEnv: the limit is below the 1 GiB the user named as the top", Chain.GO_MEMORY_LIMIT_WIREGUARD == "640MiB")

        // update58: CPU report text
        check("cpu report: mbps 1.2 MB over 10 s = 0.96", CpuReport.mbps(1_200_000L, 10_000L)!!.let { Math.abs(it - 0.96) < 1e-9 })
        check("cpu report: mbps empty window / backwards counter = null", CpuReport.mbps(5L, 0L) == null && CpuReport.mbps(-1L, 1000L) == null)
        check("cpu report: by process lists those in both samples, in fixed order",
            CpuReport.byProcess(mapOf("singbox" to 100L, "aether" to 0L), mapOf("singbox" to 400L, "aether" to 600L, "psiphon" to 5L), 60_000L) ==
                "aether 10.0%, singbox 5.0%")
        check("cpu report: screen-off line", CpuReport.whileIdle(mapOf("masque2" to 100L), mapOf("masque2" to 700L), 0L, 60L, 600_000L) ==
            "10 min with the screen off, share of one core: masque2 1.00%, app 0.10%")
        check("cpu report: a restarted process counts from zero", CpuReport.whileIdle(mapOf("singtun" to 900L), mapOf("singtun" to 300L), null, null, 600_000L) ==
            "10 min with the screen off, share of one core: singtun 0.50%")
        check("cpu report: a short screen-off stretch says nothing", CpuReport.whileIdle(mapOf("aether" to 0L), mapOf("aether" to 50L), null, null, 60_000L) == null)
        check("cpu report: by process with nothing in common = null", CpuReport.byProcess(mapOf("aether" to 1L), mapOf("singbox" to 2L), 60_000L) == null)
        check("cpu report: per Mbps divides", CpuReport.perMbps(40.0, 10.0, 2.0) == "2.00 Mbps: engine 20.0, app 5.0, together 25.0 CPU% per Mbps")
        check("cpu report: tiny traffic is not divided by", CpuReport.perMbps(40.0, 10.0, 0.01).contains("too little traffic"))
        check("cpu report: unknown traffic", CpuReport.perMbps(40.0, 10.0, null).contains("unknown"))
        check("cpu report: missing engine sample prints n/a", CpuReport.perMbps(null, 10.0, 1.0) == "1.00 Mbps: engine n/a, app 10.0, together n/a CPU% per Mbps")

        // golden files: what the builder writes is exactly what CI hands to the real `sing-box check`
        val root = System.getenv("MADSHIELD_ROOT") ?: "."
        val goldenDir = java.io.File(root, "tests/pure/golden")
        val goldens = linkedMapOf(
            "vless-ws-tls.json" to v1, "vless-reality.json" to v2, "vless-grpc.json" to v3, "ss.json" to s1,
            "trojan-ws.json" to t1, "vmess-ws.json" to vm1, "wireguard.json" to wg1, "wireguard-v6.json" to wg2
        )
        for ((name, link) in goldens) {
            val text = SingBoxConfig.build(link, corePort = 1823, listenPort = 1824)
            val f = java.io.File(goldenDir, name)
            if (System.getenv("UPDATE_GOLDEN") == "1") { goldenDir.mkdirs(); f.writeText(text) }
            check("golden: $name matches the builder", f.isFile && f.readText() == text)
        }

        // update61: the sing-box TUN engine's own config (these files also go through the real `sing-box check` in CI)
        run {
            val tunDir = java.io.File(root, "tests/pure/golden-singtun")
            val tunGoldens = linkedMapOf(
                "singtun-plain.json" to SingBoxTunConfig.render(1400, 1819, false),
                "singtun-mapdns.json" to SingBoxTunConfig.render(1360, 10808, true),
                "singtun-udpoff.json" to SingBoxTunConfig.render(1360, 1819, true, rejectUdp = true),
                "singtun-fakeip-cache.json" to SingBoxTunConfig.render(1360, 1819, true, cachePath = "/data/user/0/com.madshield.app/cache/singtun/fakeip-cache.db")
            )
            for ((name, text) in tunGoldens) {
                val f = java.io.File(tunDir, name)
                if (System.getenv("UPDATE_GOLDEN") == "1") { tunDir.mkdirs(); f.writeText(text) }
                check("golden singtun: $name matches the builder", f.isFile && f.readText() == text)
            }
            val off = MiniJson.parseObject(tunGoldens["singtun-udpoff.json"]!!)!!
            val rules = ((off["route"] as Map<*, *>)["rules"] as List<*>).map { it as Map<*, *> }
            check("singtun udp off: DNS is hijacked first, then every UDP flow is rejected",
                rules.size == 2 && rules[0]["action"] == "hijack-dns" && rules[1]["network"] == "udp" && rules[1]["action"] == "reject")
            check("singtun udp on: no reject rule", !SingBoxTunConfig.render(1360, 1819, true).contains("reject"))
            // update65: the fakeip records survive a restart of the engine
            val cached = MiniJson.parseObject(tunGoldens["singtun-fakeip-cache.json"]!!)!!
            val cacheFile = ((cached["experimental"] as Map<*, *>)["cache_file"] as Map<*, *>)
            check("singtun fakeip: the records go to a cache file that is flushed every few seconds",
                cacheFile["enabled"] == true && cacheFile["store_fakeip"] == true && cacheFile["flush_interval"] == "5s" &&
                    cacheFile["path"] == "/data/user/0/com.madshield.app/cache/singtun/fakeip-cache.db")
            check("singtun fakeip: no cache without mapped DNS, none without a path, and the pool is the shared one",
                !SingBoxTunConfig.render(1360, 1819, false, cachePath = "/x/c.db").contains("cache_file") &&
                    !SingBoxTunConfig.render(1360, 1819, true).contains("cache_file") &&
                    tunGoldens["singtun-mapdns.json"]!!.contains("\"inet4_range\": \"198.19.0.0/16\"") && !tunGoldens["singtun-mapdns.json"]!!.contains("100.64"))
            check("singtun fakeip: a relative cache path is refused", runCatching { SingBoxTunConfig.render(1360, 1819, true, cachePath = "cache.db") }.isFailure)
        }

        // topology and policy
        for (chain in listOf(PrivacyChain.PSIPHON, PrivacyChain.TOR, PrivacyChain.SINGBOX)) {
            val a = FrontPlan.of(chain, false, false, 1819)
            val b = FrontPlan.of(chain, true, false, 1819)
            check("plan $chain: no front -> chain on the public port, core underneath", !a.frontOn && a.chainPort == 1819 && a.corePort == Chain.UNDERLAY_PORT && a.upstreamPort == 1819)
            check("plan $chain: with front -> chain on 1824, UDP via the relay only for sing-box (Psiphon/Tor refuse it)",
                b.frontOn && b.chainPort == Chain.CHAIN_PORT && b.upstreamPort == Chain.CHAIN_PORT && b.udpRelay == (chain == PrivacyChain.SINGBOX) && !b.coreGetsRoutes)
        }
        val sbCfg = EngineConfig(protocol = Protocol.WIREGUARD, privacyChain = PrivacyChain.SINGBOX)
        val sbPlan = FrontPlan.of(sbCfg.effectiveChain, false, false, sbCfg.socksPort)
        val sbEnv = EngineEnvironment.build(sbCfg, "/c", "/t", null, emptyMap(), null, null, sbPlan)
        check("env: the custom chain gives the core no chain variables, and the core sits on the underlay port",
            sbEnv.keys.none { it.startsWith("AETHER_PSIPHON") || it.startsWith("AETHER_TOR") || it == "GOMAXPROCS" } && sbEnv["AETHER_SOCKS"] == "127.0.0.1:${Chain.UNDERLAY_PORT}")
        check("custom chain is not offered with SMART", sbCfg.copy(protocol = Protocol.SMART).effectiveChain == PrivacyChain.NONE)
        check("policy: sing-box failures count as chain failures", ConnectPolicy.isChainFailure("the custom chain (sing-box) did not carry traffic in 45s") &&
            ConnectPolicy.isChainFailure("The custom chain (sing-box) stopped (exit code 1)") && !ConnectPolicy.isChainFailure("no answer from the engine after 90s") &&
            !ConnectPolicy.shouldTryHardened(sbCfg, "the custom chain (sing-box) did not carry traffic in 45s"))
        check("policy: allowance for the custom chain", ConnectPolicy.chainAllowanceMs(sbCfg) == ConnectPolicy.SINGBOX_ALLOWANCE_MS &&
            ConnectPolicy.firstPassTimeoutMs(sbCfg) == ConnectPolicy.SIMPLE_PASS_MS + ConnectPolicy.SINGBOX_ALLOWANCE_MS)
        check("stored chain names still load, unknown ones fall back to none", PrivacyChain.fromStored("SINGBOX") == PrivacyChain.SINGBOX && PrivacyChain.fromStored("PSIPHON") == PrivacyChain.PSIPHON && PrivacyChain.fromStored("bogus") == PrivacyChain.NONE)

        // the end-to-end probe, against a fake SOCKS5 server
        fun fakeSocks(connectReply: Int, http: String?): Pair<java.net.ServerSocket, Thread> {
            val ss = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
            val th = Thread {
                try {
                    ss.accept().use { c ->
                        val i = c.getInputStream(); val o = c.getOutputStream()
                        val g = ByteArray(3); i.readNBytes(g, 0, 3)
                        o.write(byteArrayOf(5, 0)); o.flush()
                        val r = ByteArray(10); i.readNBytes(r, 0, 10)
                        o.write(byteArrayOf(5, connectReply.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
                        if (connectReply == 0 && http != null) {
                            val buf = StringBuilder()
                            while (!buf.endsWith("\r\n\r\n")) { val b = i.read(); if (b < 0) break; buf.append(b.toChar()) }
                            o.write(http.toByteArray()); o.flush()
                        }
                    }
                } catch (_: Exception) {}
            }.also { it.isDaemon = true; it.start() }
            return ss to th
        }
        val (okSrv, _) = fakeSocks(0, "HTTP/1.1 301 Moved\r\n\r\n")
        check("e2e probe: an HTTP answer through SOCKS is success", SocksProbe.httpAnswersThrough("127.0.0.1", okSrv.localPort, "1.1.1.1", 80, 3_000))
        okSrv.close()
        val (badSrv, _) = fakeSocks(5, null)
        check("e2e probe: a refused CONNECT is failure", !SocksProbe.httpAnswersThrough("127.0.0.1", badSrv.localPort, "1.1.1.1", 80, 3_000))
        badSrv.close()
        val (junkSrv, _) = fakeSocks(0, "not http at all")
        check("e2e probe: bytes that are not HTTP are failure", !SocksProbe.httpAnswersThrough("127.0.0.1", junkSrv.localPort, "1.1.1.1", 80, 3_000))
        junkSrv.close()
        check("e2e probe: only literal IPv4 targets, and a closed port is failure",
            !SocksProbe.httpAnswersThrough("127.0.0.1", 1, "1.1.1.1", 80, 500) && !SocksProbe.httpAnswersThrough("127.0.0.1", 1, "example.com", 80, 500))
    }
}


// =====================================================================================================
// update17: several saved links for the custom chain (LinkProfiles)
// =====================================================================================================
fun linkProfileTests() {
    val uuid = "11111111-2222-3333-4444-555555555555"
    fun b64url(s: String) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
    val vless = "vless://$uuid@vpn.example.com:443?type=ws&security=tls&sni=vpn.example.com&path=%2Fw#My%20Berlin"
    val vlessNoName = "vless://$uuid@nn.example.com:443?type=ws&security=tls&sni=nn.example.com&path=%2Fw"
    val ss = "ss://" + b64url("aes-256-gcm:secret") + "@frankfurt.example.com:990#de-1"
    var n = 0
    val ids = { "id${++n}" }
    val empty = LinkProfileBook()

    val a1 = LinkProfiles.add(empty, vless, "", ids) as LinkAdd.Added
    check("links: first profile is added and becomes active", a1.book.profiles.size == 1 && a1.book.activeId == a1.profile.id)
    check("links: name comes from the link's #name, URL-decoded", a1.profile.name == "My Berlin")
    val a2 = LinkProfiles.add(a1.book, ss, "  Frankfurt\n ", ids) as LinkAdd.Added
    check("links: a second profile does NOT take over the active one", a2.book.profiles.size == 2 && a2.book.activeId == a1.profile.id)
    check("links: an own name is trimmed and flattened", a2.profile.name == "Frankfurt")
    val a3 = LinkProfiles.add(a2.book, vlessNoName, "", ids) as LinkAdd.Added
    check("links: no #name -> PROTOCOL · host, no credential in it", a3.profile.name == "VLESS · nn.example.com" && !a3.profile.name.contains(uuid))
    check("links: the same link twice is a duplicate, nothing added", LinkProfiles.add(a3.book, "  $vless \n", "x", ids).let { it is LinkAdd.Duplicate && it.existing.id == a1.profile.id })
    check("links: bad links are refused with the parser's reason", (LinkProfiles.add(a3.book, "vless://nope", "", ids) as? LinkAdd.Invalid)?.error?.error == LinkError.CREDENTIAL &&
        LinkProfiles.add(a3.book, "  ", "", ids) is LinkAdd.Invalid && LinkProfiles.add(a3.book, "https://example.com", "", ids) is LinkAdd.Invalid)
    check("links: a long name is cut at MAX_NAME", LinkProfiles.cleanName("x".repeat(100)).length == LinkProfiles.MAX_NAME)

    val act = LinkProfiles.activate(a3.book, a2.profile.id)
    check("links: activate switches the active profile", act.activeId == a2.profile.id && act.active?.link == ss)
    check("links: activating an unknown id changes nothing", LinkProfiles.activate(act, "zzz") == act)
    val ren = LinkProfiles.rename(act, a2.profile.id, "  Work  ")
    check("links: rename works and keeps the link and the active choice", ren.profiles.first { it.id == a2.profile.id }.let { it.name == "Work" && it.link == ss } && ren.activeId == act.activeId)
    check("links: a blank rename is ignored", LinkProfiles.rename(ren, a2.profile.id, "   ") == ren)
    val rmOther = LinkProfiles.remove(act, a1.profile.id)
    check("links: removing a non-active profile keeps the active one", rmOther.profiles.size == 2 && rmOther.activeId == a2.profile.id)
    val rmActive = LinkProfiles.remove(act, a2.profile.id)
    check("links: removing the ACTIVE profile leaves none active (no silent switch)", rmActive.profiles.size == 2 && rmActive.activeId == null && rmActive.active == null)
    check("links: removing the last one gives an empty book", LinkProfiles.remove(LinkProfiles.remove(LinkProfiles.remove(a3.book, "id1"), "id2"), "id3") == empty)

    var full = empty
    for (i in 1..LinkProfiles.MAX_PROFILES) {
        full = (LinkProfiles.add(full, "trojan://pw$i@h$i.example.com:443", "", ids) as LinkAdd.Added).book
    }
    check("links: the list is capped", full.profiles.size == LinkProfiles.MAX_PROFILES && LinkProfiles.add(full, "trojan://other@x.example.com:443", "", ids) is LinkAdd.Full)
    var fixedId = 0
    val clash = LinkProfiles.add(a1.book, ss, "", { if (fixedId++ < 1) a1.profile.id else "fresh" }) as LinkAdd.Added
    check("links: an id that already exists is never reused", clash.profile.id == "fresh")

    val text = LinkProfiles.encode(act)
    val back = LinkProfiles.decode(text)
    check("links: encode/decode round trip keeps everything, including odd characters", back == act &&
        LinkProfiles.decode(LinkProfiles.encode(LinkProfiles.rename(act, a1.profile.id, "a \"q\" \\ ü ✓"))).profiles[0].name == "a \"q\" \\ ü ✓")
    check("links: decode survives junk", LinkProfiles.decode(null) == empty && LinkProfiles.decode("") == empty && LinkProfiles.decode("not json") == empty &&
        LinkProfiles.decode("{\"items\": 5}") == empty && LinkProfiles.decode("[]") == empty)
    val half = LinkProfiles.decode("{\"active\":\"ghost\",\"items\":[{\"id\":\"a\",\"link\":\"$ss\"},{\"id\":\"\",\"link\":\"x\"},{\"name\":\"no id\",\"link\":\"y\"},{\"id\":\"a\",\"link\":\"$vless\"}]}")
    check("links: decode drops broken/duplicate items and an active id that does not exist", half.profiles.size == 1 && half.profiles[0].name == "Link" && half.activeId == null)

    val mig = LinkProfiles.migrate(empty, "  $vless ")
    check("links: update16's single link becomes one active profile", mig.profiles.size == 1 && mig.activeId == LinkProfiles.LEGACY_ID && mig.active?.link == vless && mig.active?.name == "My Berlin")
    check("links: migration never touches a non-empty book or an empty link", LinkProfiles.migrate(act, vless) == act && LinkProfiles.migrate(empty, "  ") == empty && LinkProfiles.migrate(empty, null) == empty)
    check("links: migrating an unparseable old link still keeps it", LinkProfiles.migrate(empty, "garbage").profiles.single().name == "Link")
    check("links: the stored text never leaks into the summary shown in the UI", (ProxyLink.parse(vless) as LinkParse.Ok).summary.let { !it.contains(uuid) })

    // ------------------------------------------------------------------ update19: MASQUE SNI and TLS look
    run {
        check("sni: a plain domain is accepted", MasqueSni.normalize("example.com") == "example.com")
        check("sni: case and one trailing dot are cleaned", MasqueSni.normalize("  WWW.Example.COM. ") == "www.example.com")
        check("sni: the core's default and the WARP client name are valid", MasqueSni.isValid(MasqueSni.DEFAULT) && MasqueSni.isValid(MasqueSni.WARP_CLIENT))
        check("sni: empty, null and blank give nothing", MasqueSni.normalize(null) == null && MasqueSni.normalize("") == null && MasqueSni.normalize("   ") == null)
        check("sni: IPv4 and IPv6 are refused (the core stops on them)",
            MasqueSni.normalize("1.1.1.1") == null && MasqueSni.normalize("104.16.0.1") == null && MasqueSni.normalize("1.2.3") == null &&
                MasqueSni.normalize("2606:4700::1111") == null && MasqueSni.normalize("[::1]") == null)
        check("sni: a single label, double dot and leading dot are refused",
            MasqueSni.normalize("localhost") == null && MasqueSni.normalize("a..com") == null && MasqueSni.normalize(".example.com") == null && MasqueSni.normalize("example.com..") == null)
        check("sni: spaces, schemes, paths, ports, underscores and non-ASCII are refused",
            MasqueSni.normalize("exa mple.com") == null && MasqueSni.normalize("https://example.com") == null &&
                MasqueSni.normalize("example.com/x") == null && MasqueSni.normalize("example.com:443") == null &&
                MasqueSni.normalize("my_host.example.com") == null && MasqueSni.normalize("exämple.com") == null)
        check("sni: hyphens only inside a label", MasqueSni.isValid("a-b.example.com") && !MasqueSni.isValid("-a.example.com") && !MasqueSni.isValid("a-.example.com"))
        check("sni: punycode names are fine", MasqueSni.isValid("xn--mnchen-3ya.de"))
        check("sni: label and total length limits", MasqueSni.isValid("a".repeat(63) + ".com") && !MasqueSni.isValid("a".repeat(64) + ".com") &&
            !MasqueSni.isValid(("a".repeat(60) + ".").repeat(5) + "com"))
        check("sni: kinds", MasqueSni.kindOf(null) == MasqueSni.Kind.DEFAULT && MasqueSni.kindOf("") == MasqueSni.Kind.DEFAULT &&
            MasqueSni.kindOf("WWW.cloudflare.com") == MasqueSni.Kind.CUSTOM && MasqueSni.kindOf(MasqueSni.WARP_CLIENT) == MasqueSni.Kind.WARP_CLIENT &&
            MasqueSni.kindOf("example.org") == MasqueSni.Kind.CUSTOM && MasqueSni.kindOf("1.1.1.1") == MasqueSni.Kind.DEFAULT)
        check("sni: env value only when it differs from the core default",
            MasqueSni.envValue("") == null && MasqueSni.envValue("www.cloudflare.com") == "www.cloudflare.com" && MasqueSni.envValue("junk") == null &&
                MasqueSni.envValue("Example.org") == "example.org")
        check("sni: only MASQUE-capable protocols use it",
            MasqueSni.appliesTo(Protocol.SMART) && MasqueSni.appliesTo(Protocol.MASQUE_H2) && MasqueSni.appliesTo(Protocol.MASQUE_H3) &&
                MasqueSni.appliesTo(Protocol.GOOL) && !MasqueSni.appliesTo(Protocol.WIREGUARD) && !MasqueSni.appliesTo(Protocol.GOOL_CLASSIC))

        check("tls: default preset sets nothing", TlsPreset.DEFAULT.env().isEmpty())
        check("tls: Chrome+ is exactly the four extras",
            TlsPreset.CHROME_PLUS.env() == mapOf(
                "AETHER_ENABLE_GREASE_SIGALGS" to "1", "AETHER_TLS_CERT_COMPRESSION" to "brotli",
                "AETHER_TLS_ALPS" to "new", "AETHER_ENABLE_ECH_GREASE" to "1"))
        val ff = TlsPreset.FIREFOX.env()
        val ffGroups = ff["AETHER_TLS_GROUPS"]!!.split(':')
        val ffShares = ff["AETHER_TLS_KEY_SHARES"]!!.split(':')
        check("tls: Firefox key shares are groups, in the groups' order, each once (the core refuses anything else)",
            ffShares.all { it in ffGroups } && ffShares == ffGroups.filter { it in ffShares } && ffShares.toSet().size == ffShares.size)
        check("tls: Firefox TLS 1.3 suites are the three standard ones, each once",
            ff["AETHER_TLS13_CIPHERS"]!!.split(':').sorted() == listOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"))
        check("tls: Firefox signature algorithms are each named once and contain no spaces",
            ff["AETHER_TLS_SIGALGS"]!!.split(':').let { it.toSet().size == it.size && it.none { n -> n.isBlank() || n.contains(' ') } })
        check("tls: Firefox compression is zlib, brotli, zstd", ff["AETHER_TLS_CERT_COMPRESSION"] == "zlib:brotli:zstd")
        check("tls: no preset value has a space or a newline",
            TlsPreset.entries.all { p -> p.env().values.all { v -> v.none { c -> c == ' ' || c == '\n' } } })
        check("tls: stored names round-trip, junk falls back to the default",
            TlsPreset.entries.all { TlsPreset.fromStored(it.name) == it } && TlsPreset.fromStored(null) == TlsPreset.DEFAULT && TlsPreset.fromStored("NOPE") == TlsPreset.DEFAULT)

        fun env19(c: EngineConfig): Map<String, String> {
            val plan = FrontPlan.of(c.effectiveChain, c.dohActive, false, c.socksPort)
            return EngineEnvironment.build(c, "/x/aether.toml", "/tmp", null, emptyMap(), "/n/libpsiphon.so", "/d", plan)
        }
        val newVars = TlsPreset.ALL_VARIABLES.toSet()
        for (proto in Protocol.entries) {
            check("update19: defaults add NO new variable for $proto", env19(EngineConfig(protocol = proto)).keys.none { it in newVars })
        }
        check("update19: SNI reaches the core for MASQUE h2, h3, Gool and Smart",
            listOf(Protocol.MASQUE_H2, Protocol.MASQUE_H3, Protocol.GOOL, Protocol.SMART).all {
                env19(EngineConfig(protocol = it, masqueSni = MasqueSni.WARP_CLIENT))["AETHER_MASQUE_SNI"] == MasqueSni.WARP_CLIENT
            })
        check("update19: SNI is not sent for WireGuard or classic Gool",
            env19(EngineConfig(protocol = Protocol.WIREGUARD, masqueSni = MasqueSni.WARP_CLIENT)).containsKey("AETHER_MASQUE_SNI").not() &&
                env19(EngineConfig(protocol = Protocol.GOOL_CLASSIC, masqueSni = MasqueSni.WARP_CLIENT)).containsKey("AETHER_MASQUE_SNI").not())
        check("update19: the core's own default name is never sent",
            env19(EngineConfig(protocol = Protocol.MASQUE_H2, masqueSni = "www.cloudflare.com"))["AETHER_MASQUE_SNI"] == "www.cloudflare.com")
        check("update19: an invalid stored name is dropped, never passed to the core",
            listOf("1.1.1.1", "not a domain", "https://x.com", "a_b.com").all {
                env19(EngineConfig(protocol = Protocol.MASQUE_H2, masqueSni = it)).containsKey("AETHER_MASQUE_SNI").not()
            })
        for (preset in listOf(TlsPreset.CHROME_PLUS, TlsPreset.FIREFOX)) {
            for (proto in Protocol.entries) {
                val e = env19(EngineConfig(protocol = proto, tlsPreset = preset))
                check("update19: preset $preset reaches the core for $proto (the WARP API calls use it too)", preset.env().all { (k, v) -> e[k] == v })
            }
        }
        check("update19: a preset never changes the carrier, port or protocol variables",
            env19(EngineConfig(protocol = Protocol.MASQUE_H2)).filterKeys { it !in newVars } ==
                env19(EngineConfig(protocol = Protocol.MASQUE_H2, tlsPreset = TlsPreset.FIREFOX, masqueSni = "example.org")).filterKeys { it !in newVars })
        check("update19: the fallback passes keep the user's SNI and preset",
            EngineConfig(masqueSni = "example.org", tlsPreset = TlsPreset.CHROME_PLUS).hardened().let { it.masqueSni == "example.org" && it.tlsPreset == TlsPreset.CHROME_PLUS })

        // CI must name every variable, so that a renamed upstream option fails the build instead of doing nothing
        val ci = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", ".github/workflows/build.yml")
        if (ci.isFile) {
            val text = ci.readText()
            check("update19: build.yml checks every variable of the presets and the SNI", TlsPreset.ALL_VARIABLES.all { text.contains(it) })
        }

        val insecure = ProxyLink.parse("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws&path=%2Fa&allowInsecure=1")
        val secure = ProxyLink.parse("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws&path=%2Fa")
        check("update19: a link with allowInsecure is recognised (and still parses)", insecure is LinkParse.Ok && ProxyLink.isInsecure(insecure))
        check("update19: a normal link is not flagged", secure is LinkParse.Ok && !ProxyLink.isInsecure(secure))
    }
}


// ====================================================================== UDP relay (update20)

private fun udpHdrName(name: String, port: Int) = byteArrayOf(0, 0, 0, 3, name.length.toByte()) + name.toByteArray() + w16(port)
private fun udpHdrIp(ip: String, port: Int) = byteArrayOf(0, 0, 0, 1) + ip.split('.').map { it.toInt().toByte() }.toByteArray() + w16(port)

/** One SOCKS5 UDP ASSOCIATE through [frontPort]: the reply code, the control socket and a datagram socket aimed at the BND port. */
private class UdpFlow(frontPort: Int) {
    val code: Int
    val ctrl: java.net.Socket
    val sock = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
    init {
        val (c, s) = socks(frontPort, byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
        code = c; ctrl = s
        if (c == 0) {
            val port = ((lastReply[8].toInt() and 0xff) shl 8) or (lastReply[9].toInt() and 0xff)
            sock.connect(java.net.InetAddress.getByName("127.0.0.1"), port)
            sock.soTimeout = 1500
        }
    }
    fun send(header: ByteArray, payload: String) { val b = header + payload.toByteArray(); sock.send(java.net.DatagramPacket(b, b.size)) }
    /** The datagram that comes back, or null after [ms] of silence. */
    fun recv(ms: Int = 1500): ByteArray? = try {
        sock.soTimeout = ms
        val pk = java.net.DatagramPacket(ByteArray(2048), 2048); sock.receive(pk); pk.data.copyOf(pk.length)
    } catch (_: java.net.SocketTimeoutException) { null } catch (_: java.io.IOException) { null }
    fun ctrlClosedWithin(ms: Int): Boolean = try { ctrl.soTimeout = ms; ctrl.getInputStream().read() < 0 } catch (_: java.net.SocketTimeoutException) { false } catch (_: java.io.IOException) { true }
    fun close() { try { ctrl.close() } catch (_: Exception) { }; sock.close() }
}

private fun relayThreads(): Int = Thread.getAllStackTraces().keys.count { it.name == "udp-relay" && it.isAlive }
private fun waitFor(ms: Long, cond: () -> Boolean): Boolean { val end = System.currentTimeMillis() + ms; while (System.currentTimeMillis() < end) { if (cond()) return true; Thread.sleep(20) }; return cond() }

/** A UDP echo server standing in for a DIRECT destination; counts what reaches it. */
private class UdpDirectServer {
    val sock = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
    val port: Int get() = sock.localPort
    val got = java.util.concurrent.atomic.AtomicInteger()
    init {
        Thread {
            val b = ByteArray(2048)
            while (!sock.isClosed) {
                val pk = java.net.DatagramPacket(b, b.size)
                try { sock.receive(pk) } catch (_: Exception) { break }
                got.incrementAndGet()
                val out = "D:".toByteArray() + b.copyOf(pk.length)
                try { sock.send(java.net.DatagramPacket(out, out.size, pk.socketAddress)) } catch (_: Exception) { }
            }
        }.apply { isDaemon = true }.start()
    }
    fun close() = sock.close()
}

fun udpRelayTests() {
    val rules = RouteMatcher.parse("[block]\nblocked.example\n198.51.100.7\n[direct]\ndirect.example\n127.0.0.1\n")
    val tun = UdpRelay.Tuning(idleMs = 120_000L, upstreamRetryMs = 200L, refuseLoopback = false)
    fun mk(up: FakeUpstream, opts: RouteFront.Options, matcher: RouteMatcher = rules, logs: MutableList<String> = ArrayList()): Pair<RouteFront, Int> {
        val port = freePort()
        val f = RouteFront(port, up.port, matcher, opts) { synchronized(logs) { logs.add(it) } }
        f.start(); return f to port
    }
    fun transportFor(ip: String, calls: MutableList<String>? = null) = FakeTransport { q ->
        calls?.add(qnameOf(q))
        val it = ip.split('.').map { x -> x.toInt() }
        mkResp(qnameOf(q), qtypeOf(q), answers = if (qtypeOf(q) == 1) listOf(rr(12, 1, 120, a4(it[0], it[1], it[2], it[3]))) else emptyList())
    }
    fun body(r: ByteArray?, hs: Int = 10): String = if (r == null) "" else String(r, hs, r.size - hs)

    // --- PROXY to an IP: carried through the upstream, in both directions; one upstream association for many datagrams
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        check("udp: ASSOCIATE answered with a loopback relay address", fl.code == 0 && lastReply[3].toInt() == 1 && lastReply[4].toInt() == 127)
        check("udp: nothing is opened upstream before the first datagram", up.requests.isEmpty())
        fl.send(udpHdrIp("93.184.216.34", 443), "one"); val r1 = fl.recv()
        fl.send(udpHdrIp("93.184.216.34", 443), "two"); val r2 = fl.recv()
        check("udp: PROXY datagram reaches the upstream and the answer comes back with its header",
            body(r1) == "R:one" && body(r2) == "R:two" && r1!!.copyOf(10).contentEquals(udpHdrIp("93.184.216.34", 443)))
        check("udp: one upstream association serves every datagram of the flow", up.requests.toList() == listOf("UDP") && up.udpSeen.toList() == listOf("93.184.216.34:443", "93.184.216.34:443"))
        waitFor(1000) { f.udpStats().fromUpstream == 2L } // the counter moves just after the client got the datagram
        val st = f.udpStats()
        check("udp: stats count the datagrams and the association", st.active == 1 && st.opened == 1L && st.toUpstream == 2L && st.fromUpstream == 2L && st.droppedTotal == 0L)
        fl.close()
        check("udp: closing the control connection ends the association upstream too", up.controlClosed.await(3, java.util.concurrent.TimeUnit.SECONDS))
        check("udp: with no association left the relay thread ends", waitFor(3000) { relayThreads() == 0 && f.udpStats().active == 0 })
        f.stop(); up.close()
    }
    // --- BLOCK by name and by IP: dropped, nothing opened, nothing sent anywhere
    run {
        val up = FakeUpstream(udp = true); val dir = UdpDirectServer()
        val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        fl.send(udpHdrName("blocked.example", 443), "x"); fl.send(udpHdrIp("198.51.100.7", 443), "y")
        check("udp: a BLOCK rule (name and IP) drops the datagram: no answer", fl.recv(600) == null)
        check("udp: ... and nothing is opened or sent upstream or direct", up.requests.isEmpty() && up.udpSeen.isEmpty() && dir.got.get() == 0)
        check("udp: ... and the drop is counted as a rule block", waitFor(1000) { f.udpStats().droppedBlocked == 2L }.also { if (!it) println("   stats: ${f.udpStats()}") })
        val blockedRows = f.connections().blocked
        check("udp: a refused flow is listed among the refused requests as UDP, never among the open connections",
            blockedRows.any { it.proto == ConnProto.UDP && it.name == "blocked.example" && it.port == 443 } &&
                blockedRows.any { it.proto == ConnProto.UDP && it.name == "198.51.100.7" } && f.connections().active.none { it.proto == ConnProto.UDP })
        fl.close(); f.stop(); up.close(); dir.close()
    }
    // --- DIRECT: from the app's own socket; the upstream is never contacted
    run {
        val up = FakeUpstream(udp = true); val dir = UdpDirectServer()
        val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("127.0.0.1", dir.port), "hi"); val r = fl.recv()
        check("udp: a DIRECT rule sends the datagram straight out and returns the answer with the right header",
            body(r) == "D:hi" && r!!.copyOf(10).contentEquals(udpHdrIp("127.0.0.1", dir.port)))
        check("udp: ... without touching the upstream", up.requests.isEmpty() && up.udpSeen.isEmpty())
        // the counter of the answer is raised just after the answer is handed on, so give it a moment
        var st = f.udpStats()
        for (i in 0 until 50) { if (st.toDirect == 1L && st.fromDirect == 1L) break; Thread.sleep(20); st = f.udpStats() }
        check("udp: direct counters", st.toDirect == 1L && st.fromDirect == 1L && st.toUpstream == 0L)
        // The same flow is listed on the Connections page: UDP, direct, with the bytes of each way.
        val row = f.connections().active.firstOrNull { it.proto == ConnProto.UDP }
        check("udp: a flow that sent a datagram is listed as a UDP connection (direct, name/IP, port)",
            row != null && row.route == RouteAction.DIRECT && row.port == dir.port && row.name == "127.0.0.1" && !row.hasName && row.id >= UDP_FLOW_ID_BASE)
        check("udp: ... with its bytes each way", waitFor(1000) { f.connections().active.firstOrNull { it.proto == ConnProto.UDP }?.let { it.upBytes == 2L && it.downBytes == 4L } == true })
        check("udp: ... counted among the direct connections", f.connections().directCount >= 1)
        check("udp: closing it by its id ends the flow", row != null && f.closeConnection(row.id) && waitFor(2000) { f.connections().active.none { it.proto == ConnProto.UDP } })
        check("udp: an id that does not exist closes nothing", !f.closeConnection(UDP_FLOW_ID_BASE + 999_999L))
        fl.close(); f.stop(); up.close(); dir.close()
    }
    // --- names: without DoH the NAME goes upstream unresolved
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        fl.send(udpHdrName("example.com", 443), "q"); val r = fl.recv()
        check("udp: a PROXY name without DoH is forwarded as a name", r != null && up.udpSeen.toList() == listOf("example.com:443") && body(r, r.size - 3) == "R:q")
        fl.close(); f.stop(); up.close()
    }
    // --- names with DoH: PROXY names are resolved by the app (cached), DIRECT names by the direct resolver
    run {
        val up = FakeUpstream(udp = true); val dir = UdpDirectServer(); val calls = ArrayList<String>(); val dcalls = ArrayList<String>()
        val opts = RouteFront.Options(
            resolver = FrontResolver(transportFor("93.184.216.34", calls)), directResolver = FrontResolver(transportFor("127.0.0.1", dcalls)),
            udpCapable = true, udpTuning = tun, guardFakeIps = true
        )
        val (f, port) = mk(up, opts)
        val fl = UdpFlow(port)
        fl.send(udpHdrName("example.com", 443), "a"); val r1 = fl.recv(); fl.send(udpHdrName("example.com", 443), "b"); val r2 = fl.recv()
        check("udp: with DoH a PROXY name reaches the upstream as an IP", r1 != null && r2 != null && up.udpSeen.toList() == listOf("93.184.216.34:443", "93.184.216.34:443"))
        check("udp: ... resolved once for the whole flow", calls.count { it == "example.com" } == 1)
        fl.send(udpHdrName("direct.example", dir.port), "d"); val r3 = fl.recv()
        check("udp: with DoH-for-direct a DIRECT name is resolved by the direct resolver and sent from the app", r3 != null && body(r3, r3.size - 3) == "D:d" && dir.got.get() == 1 && dcalls.contains("direct.example"))
        check("udp: ... the reply carries an IP header", r3 != null && r3[3].toInt() == 1)
        fl.close(); f.stop(); up.close(); dir.close()
    }
    // --- guard: stale fake IPs, malformed and fragmented packets
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun, guardFakeIps = true))
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("198.19.0.9", 443), "stale")                         // hev forgot its name
        fl.send(udpHdrIp("224.0.0.251", 5353), "mdns")                         // multicast
        fl.send(byteArrayOf(0, 0, 1, 1, 1, 2, 3, 4, 0, 80), "frag")            // FRAG != 0
        fl.send(byteArrayOf(0, 0, 0, 9, 1, 2), "junk")                         // bad ATYP
        check("udp: stale fake IP, multicast, fragments and junk are dropped, nothing is sent", fl.recv(600) == null && up.requests.isEmpty())
        waitFor(1000) { f.udpStats().droppedTotal == 4L }
        val st = f.udpStats()
        check("udp: each drop is counted under its reason", st.droppedGuard == 2L && st.droppedBadPacket == 2L)
        fl.close(); f.stop(); up.close()
    }
    // --- a proxy that fails must NOT become a leak: no fallback to DIRECT
    run {
        val dir = UdpDirectServer(); val logs = ArrayList<String>()
        val up = FakeUpstream(udp = true, failUdp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun), logs = logs)
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("93.184.216.34", 443), "a")
        check("udp: upstream refuses ASSOCIATE -> the datagram is dropped, no answer", fl.recv(800) == null)
        check("udp: ... and it is NOT sent direct instead", dir.got.get() == 0 && up.udpSeen.isEmpty())
        check("udp: ... the drop is counted and logged once without any destination",
            waitFor(1000) { f.udpStats().droppedNoUpstream >= 1L } && synchronized(logs) { logs.count { it.contains("never sent direct") } == 1 && logs.none { it.contains("93.184") } })
        fl.close(); f.stop(); up.close()
        // upstream gone altogether
        val up2 = FakeUpstream(udp = true); val (f2, port2) = mk(up2, RouteFront.Options(udpCapable = true, udpTuning = tun))
        up2.close()
        val fl2 = UdpFlow(port2)
        fl2.send(udpHdrIp("93.184.216.34", 443), "b")
        check("udp: upstream down -> dropped, not direct", fl2.recv(800) == null && waitFor(1000) { f2.udpStats().droppedNoUpstream >= 1L } && dir.got.get() == 0)
        fl2.close(); f2.stop(); dir.close()
    }
    // --- UDP switched OFF while connected: associations end at once, new ones are refused, TCP is untouched; ON again works
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("93.184.216.34", 443), "a"); fl.recv()
        check("udp live: before switching off there is one association and one relay thread", f.udpStats().active == 1 && relayThreads() == 1 && f.udpActive)
        f.setUdpEnabled(false)
        check("udp live: switching off closes the control connection", fl.ctrlClosedWithin(2000))
        check("udp live: ... frees the association and ends the relay thread", waitFor(3000) { f.udpStats().active == 0 && relayThreads() == 0 })
        check("udp live: ... and the upstream's side is closed too", up.controlClosed.await(3, java.util.concurrent.TimeUnit.SECONDS))
        val before = up.udpSeen.size
        try { fl.send(udpHdrIp("93.184.216.34", 443), "late") } catch (_: Exception) { }
        check("udp live: datagrams sent after switching off get no answer and reach no one", fl.recv(500) == null && up.udpSeen.size == before)
        val (code, s2) = socks(port, byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); s2.close()
        check("udp live: a new ASSOCIATE is refused with 0x07 and counted", code == 7 && f.udpStats().refusedAssociations == 1L && !f.udpActive)
        val (tc, ts) = socks(port, reqIp("93.184.216.34", 443))
        check("udp live: TCP through the same front still works while UDP is off", tc == 0 && echoOk(ts)); ts.close()
        f.setUdpEnabled(true)
        val fl2 = UdpFlow(port)
        fl2.send(udpHdrIp("93.184.216.34", 443), "back"); val r = fl2.recv()
        check("udp live: switching on again accepts and carries UDP", fl2.code == 0 && body(r) == "R:back")
        fl2.close(); fl.close(); f.stop(); up.close()
    }
    // --- started with UDP OFF: refused, no UDP socket or thread exists, TCP works
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpOn = false, udpTuning = tun))
        val (code, s) = socks(port, byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); s.close()
        check("udp off: ASSOCIATE is refused (0x07) and the upstream is never contacted", code == 7 && up.requests.isEmpty() && f.udpStats().refusedAssociations == 1L)
        check("udp off: no relay thread and no association exist", relayThreads() == 0 && f.udpStats().active == 0 && f.udpStats().opened == 0L)
        val (tc, ts) = socks(port, reqIp("93.184.216.34", 443))
        check("udp off: TCP works normally", tc == 0 && echoOk(ts)); ts.close()
        f.stop(); up.close()
    }
    // --- idle: the association ends by itself, the thread with it
    run {
        val up = FakeUpstream(udp = true)
        val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = UdpRelay.Tuning(idleMs = 400L, refuseLoopback = false)))
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("93.184.216.34", 443), "a"); fl.recv()
        check("udp idle: an idle association is closed after the idle timeout", fl.ctrlClosedWithin(4000))
        check("udp idle: ... its sockets and the relay thread are gone", waitFor(3000) { relayThreads() == 0 && f.udpStats().active == 0 })
        fl.close(); f.stop(); up.close()
    }
    // --- many flows: still ONE relay thread; stop() ends everything
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val flows = (1..20).map { UdpFlow(port) }
        flows.forEachIndexed { i, fl -> fl.send(udpHdrIp("93.184.216.34", 443), "m$i") }
        val answered = flows.count { it.recv() != null }
        check("udp: 20 flows are all answered", answered == 20)
        check("udp: ... by ONE relay thread", relayThreads() == 1 && f.udpStats().active == 20)
        f.stop()
        check("udp: stop() ends every association and the relay thread", waitFor(3000) { relayThreads() == 0 } && flows.all { it.ctrlClosedWithin(1000) })
        flows.forEach { it.close() }; up.close()
    }
    // --- the relay only listens to one client port
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("93.184.216.34", 443), "a"); fl.recv()
        val other = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        val b = udpHdrIp("93.184.216.34", 443) + "intruder".toByteArray()
        other.send(java.net.DatagramPacket(b, b.size, fl.sock.remoteSocketAddress)); other.close()
        Thread.sleep(300)
        check("udp: a datagram from another local port is not relayed", up.udpSeen.size == 1)
        fl.close(); f.stop(); up.close()
    }

    // --- churn: associations opened and closed in a tight loop (the relay thread starts and ends again and again)
    run {
        val up = FakeUpstream(udp = true); val (f, port) = mk(up, RouteFront.Options(udpCapable = true, udpTuning = tun))
        var allOpened = true
        for (i in 1..150) {
            val fl = UdpFlow(port)
            if (fl.code != 0) allOpened = false
            if (i % 3 == 0) fl.send(udpHdrIp("93.184.216.34", 443), "c$i")
            fl.close()
        }
        check("udp churn: 150 open/close cycles all succeed", allOpened)
        check("udp churn: everything is released afterwards", waitFor(5000) { f.udpStats().active == 0 && relayThreads() == 0 })
        val fl = UdpFlow(port)
        fl.send(udpHdrIp("93.184.216.34", 443), "after"); val r = fl.recv()
        check("udp churn: the relay still works after the churn", fl.code == 0 && body(r) == "R:after")
        fl.close(); f.stop(); up.close()
    }

    // --- pure: status text, plan
    run {
        val none = PrivacyChain.NONE; val sb = PrivacyChain.SINGBOX; val psi = PrivacyChain.PSIPHON
        check("status: front carrying UDP is RELAY", UdpStatus.of(true, sb, true, true, true) == UdpState.RELAY)
        check("status: setting off with a front is OFF", UdpStatus.of(false, none, true, false, false) == UdpState.OFF)
        check("status: no front, setting on, started on -> straight to the upstream", UdpStatus.of(true, none, false, false, true) == UdpState.UPSTREAM_DIRECT)
        check("status: no front, setting turned off -> applies at the next connect", UdpStatus.of(false, none, false, false, true) == UdpState.PENDING_OFF)
        check("status: no front, setting turned on after starting off -> PENDING_ON", UdpStatus.of(true, none, false, false, false) == UdpState.PENDING_ON)
        check("status: Psiphon/Tor refuse UDP", UdpStatus.of(true, psi, true, false, true) == UdpState.CHAIN_REFUSES && UdpStatus.of(true, PrivacyChain.TOR, false, false, true) == UdpState.CHAIN_REFUSES)
        val off = FrontPlan.of(none, false, false, 1819, udpEnabled = false)
        check("plan: UDP off without anything else still starts the front (only it can refuse ASSOCIATE) and forces hev's DNS",
            off.frontOn && !off.udpRelay && off.mappedDns && off.corePort == Chain.UNDERLAY_PORT && off.coreGetsRoutes)
        check("plan: UDP on, no DoH, no chain: no front, plain DNS as before", FrontPlan.of(none, false, false, 1819).let { !it.frontOn && !it.mappedDns })
        check("plan: sing-box with rules: relay on; UDP off turns it off", FrontPlan.of(sb, false, true, 1819).udpRelay && !FrontPlan.of(sb, false, true, 1819, udpEnabled = false).udpRelay)
        check("plan: UDP off with an engine that refuses UDP itself needs no front (no chain: core on the public port, mapped DNS)",
            FrontPlan.of(none, false, false, 1819, udpEnabled = false, engineRejectsUdp = true).let { !it.frontOn && it.corePort == 1819 && it.mappedDns && !it.udpRelay })
        check("plan: the same with a sing-box chain: no front, chain on the public port",
            FrontPlan.of(sb, false, false, 1819, udpEnabled = false, engineRejectsUdp = true).let { !it.frontOn && it.chainPort == 1819 && it.upstreamPort == 1819 })
        check("plan: DoH or rules still switch the front on", FrontPlan.of(none, true, false, 1819, false, true).frontOn && FrontPlan.of(sb, false, true, 1819, false, true).frontOn)
        check("plan: with hev, UDP off still needs the front", FrontPlan.of(none, false, false, 1819, udpEnabled = false).frontOn)
        run {
            val w = EngineConfig(engineKind = EngineKind.WARP, tunEngine = TunEngineId.SINGBOX_TUN, udpEnabled = false)
            check("tunRejectsUdp: only WARP + sing-box TUN + UDP off",
                w.tunRejectsUdp && !w.copy(udpEnabled = true).tunRejectsUdp && !w.copy(tunEngine = TunEngineId.HEV).tunRejectsUdp && !w.copy(engineKind = EngineKind.FIREFOX).tunRejectsUdp)
            check("tunRejectsUdp: a UDP switch asks for a reconnect only with the sing-box TUN engine",
                w.restartKey() != w.copy(udpEnabled = true).restartKey() &&
                    w.copy(tunEngine = TunEngineId.HEV).restartKey() == w.copy(tunEngine = TunEngineId.HEV, udpEnabled = true).restartKey())
        }
        check("plan: sing-box without rules and DoH: no front, hev -> sing-box directly", FrontPlan.of(sb, false, false, 1819).let { !it.frontOn && !it.udpRelay })
        val cfgOff = EngineConfig(udpEnabled = false); val cfgOn = EngineConfig()
        check("config: UDP on by default, mapped DNS only when needed", cfgOn.udpEnabled && !cfgOn.mappedDnsActive && cfgOff.mappedDnsActive)
        check("config: mappedDnsActive agrees with the plan", listOf(none, sb, psi, PrivacyChain.TOR).all { ch -> listOf(false, true).all { d -> listOf(false, true).all { u ->
            val c = EngineConfig(protocol = Protocol.WIREGUARD, privacyChain = ch, dohOn = d, dohResolvers = if (d) listOf("https://1.1.1.1/dns-query") else emptyList(), udpEnabled = u)
            c.mappedDnsActive == FrontPlan.of(c.effectiveChain, c.dohActive, false, c.socksPort, u).mappedDns } } })
    }
}



// ---------------------------------------------------------------------------------------------------
// update26: Connections list, daily usage, storage clean-up
// ---------------------------------------------------------------------------------------------------

private fun waitUntil(ms: Long = 3000, cond: () -> Boolean): Boolean {
    val end = System.currentTimeMillis() + ms
    while (System.currentTimeMillis() < end) { if (cond()) return true; Thread.sleep(20) }
    return cond()
}

fun insightTests() {
    insightPart1()
    insightPart2()
    insightPart3()
    insightPart4()
    insightPart5()
    insightPart6()
}

private fun insightPart1() {
    // --- ConnTracker
    run {
        var now = 1_000L
        val tr = ConnTracker { now }
        var closed = 0
        val c1 = tr.open("a.example", true, 443, RouteAction.PROXY) { closed++ }
        now = 6_000
        val c2 = tr.open("10.0.0.1", false, 80, RouteAction.DIRECT) { closed++ }
        c1.addUp(100); c1.addDown(2000); c2.addDown(50); c2.addUp(7)
        now = 9_000
        val s = tr.snapshot()
        check("tracker: newest connection first", s.active.map { it.name } == listOf("10.0.0.1", "a.example"))
        check("tracker: age and per-connection bytes", s.active[1].ageMs == 8_000L && s.active[1].upBytes == 100L && s.active[1].downBytes == 2000L)
        check("tracker: counts by route", s.vpnCount == 1 && s.directCount == 1 && s.active[0].hasName.not() && s.active[1].hasName)
        val t = tr.totals()
        check("tracker: totals by route", t.vpnUp == 100L && t.vpnDown == 2000L && t.directUp == 7L && t.directDown == 50L && t.blocked == 0L)
        tr.blocked("ads.example", true, 443); tr.blocked("ads.example", true, 443); tr.blocked("other.example", true, 80)
        val s2 = tr.snapshot()
        check("tracker: identical refused requests fold into one row with a count", s2.blocked.size == 2 && s2.blocked[1].repeat == 2 && s2.blocked[0].name == "other.example")
        run {
            val t2 = ConnTracker { 0L }
            t2.blocked("a.com", true, 443); t2.blocked("b.com", true, 443); t2.blocked("c.com", true, 80)
            val ids = t2.snapshot().blocked.map { it.id }
            check("tracker: every refused row has its own id (the list uses it as a key)", ids.size == 3 && ids.toSet().size == 3)
        }
        check("tracker: blocked total counts every request", s2.blockedTotal == 3L && tr.totals().blocked == 3L)
        check("tracker: closeConn closes that connection only", tr.closeConn(c1.id) && closed == 1 && !tr.closeConn(9999))
        tr.close(c1)
        check("tracker: a closed connection leaves the list but its bytes stay in the totals", tr.snapshot().active.size == 1 && tr.totals().vpnUp == 100L)
        check("tracker: closeAll tells the rest to close", tr.closeAll() == 1 && closed == 2)
        for (i in 1..50) tr.blocked("n$i.example", true, 443)
        check("tracker: refused list is bounded", tr.snapshot().blocked.size == ConnTracker.MAX_BLOCKED)
        val tr2 = ConnTracker { now }
        val many = (1..(ConnTracker.MAX_ACTIVE + 25)).map { tr2.open("h$it", true, 443, RouteAction.PROXY) { } }
        many.last().addUp(5)
        check("tracker: connections beyond the cap are counted but not listed", tr2.snapshot().active.size == ConnTracker.MAX_ACTIVE && tr2.totals().vpnUp == 5L)
    }
}

private fun insightPart2() {
    // --- RouteFront lists live connections, counts bytes, closes on request
    run {
        val rules = RouteMatcher.parse("[block]\nblocked.example\n[direct]\n127.0.0.1\n")
        val up = FakeUpstream(); val echo = EchoServer(); val port = freePort()
        val f = RouteFront(port, up.port, rules, RouteFront.Options()) { }
        f.start()
        val (c1, s1) = socks(port, reqName("example.com", 443))
        val (c2, s2) = socks(port, reqIp("127.0.0.1", echo.port))
        check("insight: both connections opened", c1 == 0 && c2 == 0 && echoOk(s1) && echoOk(s2))
        check("insight: bytes are counted", waitUntil { f.connections().active.all { it.upBytes >= 5 && it.downBytes >= 5 } && f.connections().active.size == 2 })
        val snap = f.connections()
        val v = snap.active.first { it.route == RouteAction.PROXY }
        val d = snap.active.first { it.route == RouteAction.DIRECT }
        check("insight: proxy connection shows the name, port and route", v.name == "example.com" && v.hasName && v.port == 443)
        check("insight: direct connection by address shows the IP and no name", d.name == "127.0.0.1" && !d.hasName && d.port == echo.port)
        val totals = f.routeTotals()
        check("insight: route totals split vpn and direct", totals.vpnUp >= 5 && totals.directUp >= 5 && totals.vpnDown >= 5 && totals.directDown >= 5)
        val (cb, sb) = socks(port, reqName("blocked.example", 443)); sb.close()
        check("insight: a refused request is listed as blocked and counted", cb == 2 && f.connections().blocked.any { it.name == "blocked.example" } && f.routeTotals().blocked == 1L)
        check("insight: closing one connection ends it for the app", f.closeConnection(v.id) && (try { s1.getInputStream().read() < 0 } catch (_: Exception) { true }))
        check("insight: the closed connection leaves the list, the other stays", waitUntil { f.connections().active.size == 1 } && f.connections().active[0].route == RouteAction.DIRECT)
        check("insight: closeAll ends the rest", f.closeAllConnections() == 1 && waitUntil { f.connections().active.isEmpty() })
        s1.close(); s2.close(); f.stop(); up.close(); echo.close()
    }
}

/** update76: hev names the app socket in the SOCKS login; the front keeps it with the connection (app icons). */
private fun appTagFrontTests() {
    val rules = RouteMatcher.parse("[block]\nblocked.example\n")
    val up = FakeUpstream(); val port = freePort()
    val f = RouteFront(port, up.port, rules, RouteFront.Options()) { }
    val asked = java.util.concurrent.ConcurrentLinkedQueue<FlowTag>()
    f.ownerOf = { asked.add(it); 10123 }
    f.start()
    /** The greeting and login exactly as the patched hev sends them: both methods offered, then user + "-". */
    fun tagged(user: String, request: ByteArray): Pair<Int, java.net.Socket> {
        val s = java.net.Socket("127.0.0.1", port); s.soTimeout = 5000
        val o = s.getOutputStream(); val i = java.io.DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 2, 2, 0)); o.flush()
        val g = ByteArray(2); i.readFully(g)
        check("app tag: the front chooses the login method when it is offered", g[0].toInt() == 5 && g[1].toInt() == 2)
        o.write(byteArrayOf(1, user.length.toByte()) + user.toByteArray() + byteArrayOf(1, '-'.code.toByte())); o.flush()
        i.readFully(g)
        check("app tag: the login is accepted", g[0].toInt() == 1 && g[1].toInt() == 0)
        o.write(request); o.flush()
        val reply = ByteArray(10); i.readFully(reply)
        return reply[1].toInt() to s
    }
    val (c1, s1) = tagged("ms1|t|10.0.0.2|40000|93.184.216.34|443", reqName("example.com", 443))
    check("app tag: a tagged connection works like any other", c1 == 0 && echoOk(s1))
    val row = f.connections().active.single()
    check("app tag: the row carries the app's own address pair", row.tag == FlowTag(false, "10.0.0.2", 40000, "93.184.216.34", 443))
    check("app tag: an open row is not looked up by the front (the page does that)", asked.isEmpty() && row.uid == -1)
    val (cb, sb) = tagged("ms1|t|10.0.0.2|40001|93.184.216.35|443", reqName("blocked.example", 443))
    sb.close()
    check("app tag: a refused request is looked up at once, while its socket still exists",
        cb == 2 && f.connections().blocked.single().uid == 10123 && asked.single().srcPort == 40001)
    val (c2, s2) = tagged("someone", reqName("plain.example", 80))
    check("app tag: a user name that is not a tag is ignored, the connection still works", c2 == 0 && f.connections().active.any { it.name == "plain.example" && it.tag == null })
    val (c3, s3) = socks(port, reqName("other.example", 80))
    check("app tag: without a login the front behaves as before", c3 == 0 && f.connections().active.any { it.name == "other.example" && it.tag == null })
    s1.close(); s2.close(); s3.close(); f.stop(); up.close()

    check("app tag: TCP and UDP, IPv4 and IPv6 are read",
        FlowTag.parse("ms1|u|fd00::2|5353|2606:4700:4700::1111|53") == FlowTag(true, "fd00::2", 5353, "2606:4700:4700::1111", 53))
    check("app tag: a host name is never accepted (it would start a DNS lookup)",
        FlowTag.parse("ms1|t|evil.example|1|1.1.1.1|1") == null && FlowTag.parse("ms1|t|1.1.1.1|1|beef.cafe|1") == null)
    check("app tag: bad numbers and shapes are refused",
        listOf("", "ms1|t|10.0.0.2|0|1.1.1.1|443", "ms1|x|10.0.0.2|1|1.1.1.1|443", "ms1|t|999.0.0.1|1|1.1.1.1|443",
            "ms1|t|10.0.0.2|1|1.1.1.1", "ms2|t|10.0.0.2|1|1.1.1.1|443").all { FlowTag.parse(it) == null })
}

/** update76: the Home page counts only what this connection moved. */
private fun sessionTrafficTests() {
    fun c(up: Long, down: Long) = TunCounters(null, up, null, down)
    val s = SessionTraffic()
    check("session: nothing is known before an engine runs", s.sample(c(5, 5)) == null)

    // an interface counter that holds everything since boot
    s.engineStarted(c(9_000_000_000, 50_000_000_000))
    check("session: earlier traffic in the counter is not this connection's", s.sample(c(9_000_000_100, 50_000_000_900)) == SessionBytes(100, 900))
    s.engineStopping(c(9_000_000_300, 50_000_001_900))
    check("session: readings while the engine is stopped are ignored", s.sample(c(9_000_009_000, 50_000_090_000)) == SessionBytes(300, 1900))
    s.engineStarted(c(9_000_009_000, 50_000_090_000))
    check("session: a restart in the middle keeps the totals and adds from there", s.sample(c(9_000_009_010, 50_000_090_020)) == SessionBytes(310, 1920))

    s.newConnection()
    check("session: a new connection starts from nothing", s.sample(c(1, 1)) == null)
    // hev: counts from zero with every start, so everything it shows is this connection's
    s.engineStarted(c(0, 0))
    check("session: a counter that starts at zero is counted whole", s.sample(c(700, 4000)) == SessionBytes(700, 4000))
    s.engineStopping(c(800, 4100))
    s.engineStarted(c(0, 0))
    check("session: hev restarting from zero adds to the same connection", s.sample(c(10, 20)) == SessionBytes(810, 4120))
    check("session: a counter that went backwards adds nothing", s.sample(c(1, 2)) == SessionBytes(810, 4120))
    check("session: and counting goes on from there", s.sample(c(11, 22)) == SessionBytes(820, 4140))

    s.newConnection()
    s.engineStarted(null) // the counter could not be read at the start
    check("session: without a starting value the first reading is the baseline", s.sample(c(5_000_000, 6_000_000)) == SessionBytes(0, 0) && s.sample(c(5_000_001, 6_000_002)) == SessionBytes(1, 2))
}

private fun insightPart3() {
    // --- UsageLedger
    run {
        val l = UsageLedger()
        l.add(DayUsage("2026-10-30", wifiUp = 10, wifiDown = 100))
        l.add(DayUsage("2026-10-30", mobileUp = 1, mobileDown = 2, blocked = 3))
        l.add(DayUsage("2026-10-31", wifiDown = 5))
        l.add(DayUsage("2026-11-01"))
        val d = l.get("2026-10-30")
        check("ledger: adds into the same day", d.wifiUp == 10L && d.wifiDown == 100L && d.mobileUp == 1L && d.mobileDown == 2L && d.blocked == 3L && d.total == 113L && d.wifi == 110L && d.mobile == 3L)
        check("ledger: an all-zero delta is not stored", l.all().map { it.day } == listOf("2026-10-30", "2026-10-31"))
        val back = UsageLedger.parse(l.serialize())
        check("ledger: round trip", back.all() == l.all())
        val rough = UsageLedger.parse("v1\n2026-10-29,1,2,3,4,5,6,7,8,9\nnot a line\n2026-10-28,1,2\n2026-10-27,a,2,3,4,5,6,7,8,9\n2026-10-26,-1,2,3,4,5,6,7,8,9\n")
        check("ledger: a damaged line is skipped, the good one kept", rough.all().map { it.day } == listOf("2026-10-29") && rough.get("2026-10-29").directDown == 8L)
        check("ledger: empty or missing text is an empty ledger", UsageLedger.parse(null).all().isEmpty() && UsageLedger.parse("").all().isEmpty())
        val big = UsageLedger()
        for (i in 0 until 100) big.add(DayUsage("2026-%02d-%02d".format(1 + i / 28, 1 + i % 28), wifiDown = 1))
        check("ledger: only the newest ${UsageLedger.KEEP_DAYS} days are kept", big.all().size == UsageLedger.KEEP_DAYS && big.all().last().day == "2026-04-16")
        check("ledger: file stays small", big.serialize().length < 12_000)
    }
}

private fun insightPart4() {
    // --- counterDelta and UsageRecorder
    run {
        check("delta: normal growth", counterDelta(100, 250) == 150L)
        check("delta: a counter that restarted counts from zero", counterDelta(1000, 40) == 40L)
        val ledger = UsageLedger(); val writes = ArrayList<String>()
        val r = UsageRecorder(ledger) { writes.add(it) }
        // first sample: baseline only (an interface counter may hold everything since boot)
        r.sample("2026-10-31", 0, 5_000_000, 90_000_000, RouteTotals(), Transport.WIFI, false)
        check("recorder: the first sample only sets the baseline", ledger.all().isEmpty() && writes.isEmpty())
        r.sample("2026-10-31", 1_000, 5_000_100, 90_000_900, RouteTotals(vpnUp = 60, vpnDown = 700, directUp = 40, directDown = 200, blocked = 2), Transport.WIFI, false)
        val d = ledger.get("2026-10-31")
        check("recorder: tunnel growth goes to the network in use, route split from the front", d.wifiUp == 100L && d.wifiDown == 900L && d.mobile == 0L && d.vpnUp == 60L && d.vpnDown == 700L && d.directUp == 40L && d.directDown == 200L && d.blocked == 2L)
        check("recorder: the first change is written at once", writes.size == 1)
        r.sample("2026-10-31", 2_000, 5_000_200, 90_001_900, RouteTotals(vpnUp = 160, vpnDown = 1700, directUp = 40, directDown = 200, blocked = 5), Transport.WIFI, false)
        val d2 = ledger.get("2026-10-31")
        check("recorder: route deltas accumulate", d2.vpnUp == 160L && d2.vpnDown == 1700L && d2.directUp == 40L && d2.blocked == 5L)
        check("recorder: not written more often than every 5 minutes", writes.size == 1)
        // a network switch: the bytes before it belong to the OLD network, even though the sample is taken on the new one
        r.sample("2026-10-31", 3_000, 5_000_300, 90_002_900, RouteTotals(vpnUp = 160, vpnDown = 1700, directUp = 40, directDown = 200, blocked = 5), Transport.MOBILE, true)
        val d3 = ledger.get("2026-10-31")
        check("recorder: bytes before a Wi-Fi to mobile switch stay on Wi-Fi", d3.mobile == 0L && d3.wifiUp == 300L)
        check("recorder: force writes the file", writes.size == 2 && UsageLedger.parse(writes[1]).get("2026-10-31").wifiUp == 300L)
        r.sample("2026-10-31", 4_000, 5_000_400, 90_003_000, null, Transport.MOBILE, false)
        check("recorder: now on mobile, new bytes go to mobile", ledger.get("2026-10-31").mobileUp == 100L && ledger.get("2026-10-31").mobileDown == 100L)
        // a new tunnel: counters start over
        r.newConnection()
        r.sample("2026-10-31", 5_000, 10, 20, RouteTotals(), Transport.MOBILE, false)
        r.sample("2026-10-31", 6_000, 15, 30, RouteTotals(), Transport.MOBILE, false)
        check("recorder: after newConnection a fresh baseline, nothing is counted twice", ledger.get("2026-10-31").mobileUp == 105L)
        // counters that went back without newConnection (hev restarted its own counters)
        r.sample("2026-10-31", 7_000, 3, 4, RouteTotals(), Transport.MOBILE, false)
        check("recorder: a counter that went back counts from zero", ledger.get("2026-10-31").mobileUp == 108L)
        // no tunnel counters: the front's totals stand in
        val l2 = UsageLedger(); val r2 = UsageRecorder(l2) { }
        r2.sample("2026-11-01", 0, null, null, RouteTotals(vpnUp = 10, vpnDown = 20, directUp = 1, directDown = 2), Transport.WIFI, false)
        r2.sample("2026-11-01", 1_000, null, null, RouteTotals(vpnUp = 110, vpnDown = 220, directUp = 11, directDown = 22), Transport.WIFI, false)
        check("recorder: without tunnel counters the route totals are used", l2.get("2026-11-01").wifiUp == 110L && l2.get("2026-11-01").wifiDown == 220L)
        // a day change: the delta lands on the day of the sample
        r.sample("2026-11-01", 8_000, 103, 104, RouteTotals(), Transport.MOBILE, false)
        check("recorder: the sample's day gets the new bytes", ledger.get("2026-11-01").mobileUp == 100L)
        // a persist after more than 5 minutes
        r.sample("2026-11-01", 8_000 + UsageRecorder.PERSIST_EVERY_MS, 203, 204, RouteTotals(), Transport.MOBILE, false)
        check("recorder: a write after 5 minutes when something changed", writes.size == 3)
        // an engine restart rebuilds the routing front: its totals start from zero while the baseline still holds the old ones
        val l3 = UsageLedger(); val r3 = UsageRecorder(l3) { }
        r3.sample("2026-11-02", 0, 1_000, 1_000, RouteTotals(vpnUp = 5_000, vpnDown = 9_000), Transport.WIFI, false)
        r3.routeRestarted()
        r3.sample("2026-11-02", 1_000, 1_100, 1_200, RouteTotals(vpnUp = 7_000, vpnDown = 12_000), Transport.WIFI, false)
        check("recorder: after routeRestarted the new front counts from zero",
            l3.get("2026-11-02").vpnUp == 7_000L && l3.get("2026-11-02").vpnDown == 12_000L &&
                l3.get("2026-11-02").wifiUp == 100L && l3.get("2026-11-02").wifiDown == 200L)
        // a sample taken while no front existed must not lose the new front's first bytes either
        val l4 = UsageLedger(); val r4 = UsageRecorder(l4) { }
        r4.sample("2026-11-02", 0, 1_000, 1_000, RouteTotals(vpnUp = 5_000, vpnDown = 9_000), Transport.WIFI, false)
        r4.sample("2026-11-02", 500, 1_050, 1_050, null, Transport.WIFI, false)
        r4.routeRestarted()
        r4.sample("2026-11-02", 1_000, 1_100, 1_200, RouteTotals(vpnUp = 300, vpnDown = 400), Transport.WIFI, false)
        check("recorder: a sample while the front was gone does not drop the new front's first bytes",
            l4.get("2026-11-02").vpnUp == 300L && l4.get("2026-11-02").vpnDown == 400L)
    }
}

private fun insightPart5() {
    // --- UsageFile
    run {
        val dir = java.nio.file.Files.createTempDirectory("usage").toFile()
        val l = UsageLedger(); l.add(DayUsage("2026-10-31", wifiUp = 1, wifiDown = 2))
        UsageFile.write(dir, l.serialize())
        check("usage file: written and read back", UsageFile.read(dir).get("2026-10-31").wifiDown == 2L && java.io.File(dir, "usage.txt.tmp").exists().not())
        UsageFile.delete(dir)
        check("usage file: deleted", UsageFile.read(dir).all().isEmpty())
        check("usage file: a missing folder does not throw", run { UsageFile.write(java.io.File(dir, "nope/never"), "x"); true })
        dir.deleteRecursively()
    }
}

private fun insightPart6() {
    // --- StorageCleaner
    run {
        val day = 24L * 60 * 60 * 1000
        val now = System.currentTimeMillis()
        val files = java.nio.file.Files.createTempDirectory("files").toFile()
        val cache = java.nio.file.Files.createTempDirectory("cache").toFile()
        fun mk(dir: java.io.File, rel: String, bytes: Int, ageDays: Double): java.io.File {
            val f = java.io.File(dir, rel); f.parentFile.mkdirs(); f.writeBytes(ByteArray(bytes)); f.setLastModified(now - (ageDays * day).toLong()); return f
        }
        val oldCache = mk(cache, "singbox/old.bin", 1000, 20.0)
        val newCache = mk(cache, "singbox/new.bin", 500, 1.0)
        val deepOld = mk(cache, "a/b/c.bin", 300, 40.0)
        val identity = mk(files, "aether.toml", 200, 400.0)
        val rule = mk(files, "rules/list.txt", 700, 400.0)
        val tmpOld = mk(files, "routes.tmp", 50, 1.0)
        val tmpNew = mk(files, "rules/x.tmp", 60, 0.0)
        val usageFile = mk(files, "usage.txt", 80, 100.0)
        val psiOld = mk(files, "psiphon/data.old", 4000, 40.0)
        val psiNew = mk(files, "psiphon/data.new", 4000, 1.0)
        val rep = StorageCleaner.report(files, cache, null)
        check("storage: report splits rules, engine, cache, settings", rep.rules == 760L && rep.engine == 200L + 8000L && rep.cache == 1800L && rep.settings == 80L && rep.total == 760L + 8200L + 1800L + 80L)
        val p14 = CleanPolicy(14, true)
        check("storage: reclaimable counts old cache and stale tmp only; engine data kept", StorageCleaner.reclaimable(files, cache, p14, now) == 1000L + 300L + 50L)
        check("storage: reclaimable removes nothing", oldCache.exists() && tmpOld.exists())
        val freed = StorageCleaner.clean(files, cache, p14, now)
        check("storage: old cache and the stale tmp are removed, the new ones kept", freed == 1350L && !oldCache.exists() && !deepOld.exists() && !tmpOld.exists() && newCache.exists() && tmpNew.exists())
        check("storage: empty cache folders are removed too", !java.io.File(cache, "a").exists() && java.io.File(cache, "singbox").exists())
        check("storage: identity, rules, usage totals and engine data are untouched", identity.exists() && rule.exists() && usageFile.exists() && psiOld.exists() && psiNew.exists())
        val now0 = StorageCleaner.clean(files, cache, CleanPolicy(0, true), now)
        check("storage: age 0 (clean now) removes every cache file", now0 == 500L && !newCache.exists())
        val drop = StorageCleaner.clean(files, cache, CleanPolicy(14, false), now)
        check("storage: with engine data not kept, engine files older than the age go", drop == 4000L && !psiOld.exists() && psiNew.exists())
        // over the cap: oldest first, only past the age, until under the cap
        val big1 = mk(files, "tor/a.big", 30 * 1024 * 1024, 30.0)
        val big2 = mk(files, "tor/b.big", 30 * 1024 * 1024, 20.0)
        val big3 = mk(files, "tor/c.big", 10 * 1024 * 1024, 1.0)
        val trimmed = StorageCleaner.clean(files, cache, CleanPolicy(14, true), now)
        check("storage: over 50 MB the oldest files past the age are trimmed until under the cap", !big1.exists() && big2.exists() && big3.exists() && trimmed >= 30L * 1024 * 1024)
        check("storage: auto clean runs at most once a day", StoragePrefs(autoClean = true, lastCleanMs = now - 2 * 60 * 60 * 1000).autoDue(now).not() &&
            StoragePrefs(autoClean = true, lastCleanMs = now - 25 * 60 * 60 * 1000).autoDue(now) && !StoragePrefs(autoClean = false).autoDue(now))
        check("storage: age choices are normalised", StoragePrefs.normalizeDays(30) == 30 && StoragePrefs.normalizeDays(5) == 14 && StoragePrefs.normalizeDays(null) == 14)
        files.deleteRecursively(); cache.deleteRecursively()
    }
}



// ---------------------------------------------------------------------------------------------------
// RefusalBackoff: an app that keeps asking for a refused host gets its refusals answered late.
// ---------------------------------------------------------------------------------------------------
fun refusalBackoffTests() {
    // --- the counting rules, with a fake clock
    run {
        var now = 0L
        val b = RefusalBackoff({ now }, windowMs = 60_000, nameThreshold = 3, ruleThreshold = 5, holdMs = 8_000, maxHolds = 2)
        val r = (1..4).map { now += 1_000; b.refused("a.example", false) }
        check("backoff: the first two refusals of a name are answered at once, the third is held", r == listOf(0L, 0L, 8_000L, 8_000L))
        check("backoff: another host has its own streak", b.refused("b.example", false) == 0L)
        b.succeeded("a.example")
        check("backoff: one success forgets the streak", b.refused("a.example", false) == 0L)
        now += 61_000
        repeat(2) { b.refused("c.example", false) }
        now += 61_000
        check("backoff: a streak ends by itself when the host is not asked for a minute", b.refused("c.example", false) == 0L)
        val rule = (1..5).map { b.refused("ad.example", true) }
        check("backoff: a block rule needs more refusals before it is held", rule == listOf(0L, 0L, 0L, 0L, 8_000L))
        check("backoff: at most maxHolds answers are held at once", b.tryHold() && b.tryHold() && !b.tryHold() && b.heldNow == 2)
        b.release(); check("backoff: a released hold frees a slot", b.tryHold())
    }
    // --- the capacity is bounded
    run {
        var now = 0L
        val b = RefusalBackoff({ now }, nameThreshold = 2, capacity = 4)
        for (i in 0 until 50) { now += 10; b.refused("h$i.example", false) }
        check("backoff: only the newest hosts are remembered (the oldest one starts again)", b.refused("h0.example", false) == 0L && b.refused("h49.example", false) > 0L)
    }
    // --- end to end: a real front, a name the DNS refuses
    run {
        val rules = RouteMatcher.parse("[block]\nblocked.example\n")
        val up = FakeUpstream()
        val nx = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), rcode = 3) }
        val port = freePort()
        val backoff = RefusalBackoff(nameThreshold = 2, ruleThreshold = 2, holdMs = 700)
        val f = RouteFront(port, up.port, rules, RouteFront.Options(resolver = FrontResolver(nx), guardFakeIps = true, backoff = backoff)) { }
        f.start()
        fun timed(name: String): Pair<Int, Long> {
            val t0 = System.nanoTime(); val (c, s) = socks(port, reqName(name, 443)); s.close()
            return c to (System.nanoTime() - t0) / 1_000_000
        }
        val a = timed("gone.example"); val b = timed("gone.example"); val c = timed("gone.example")
        check("backoff e2e: the first refusal is fast", a.first == 4 && a.second < 500)
        check("backoff e2e: the repeated refusal of the same name is answered late, with the same code", b.first == 4 && b.second >= 600 && c.first == 4 && c.second >= 600)
        val other = timed("else.example")
        check("backoff e2e: another name is not held", other.first == 4 && other.second < 500)
        timed("blocked.example"); val rb = timed("blocked.example")
        check("backoff e2e: a block rule is held too once it keeps being asked, still 0x02", rb.first == 2 && rb.second >= 600)
        check("backoff e2e: the upstream was never contacted", up.requests.isEmpty())
        f.stop(); up.close()
    }
    // --- a DNS block that answers 0.0.0.0, and a resolver that is down (must NOT count as a refusal)
    run {
        val up = FakeUpstream()
        val sink = FakeTransport { q -> mkResp(qnameOf(q), qtypeOf(q), answers = if (qtypeOf(q) == 1) listOf(rr(12, 1, 120, a4(0, 0, 0, 0))) else emptyList()) }
        val port = freePort()
        val f = RouteFront(port, up.port, RouteMatcher.parse(""), RouteFront.Options(resolver = FrontResolver(sink), guardFakeIps = true, backoff = RefusalBackoff(nameThreshold = 2, holdMs = 700))) { }
        f.start()
        val (c1, s1) = socks(port, reqName("tracker.example", 443)); s1.close()
        check("backoff e2e: a name answered 0.0.0.0 is refused (0x04) and never sent to the upstream", c1 == 4 && up.requests.isEmpty())
        f.stop(); up.close()
        val up2 = FakeUpstream(); val down = FakeTransport { error("x") }.also { it.fail = true }
        val port2 = freePort()
        val f2 = RouteFront(port2, up2.port, RouteMatcher.parse(""), RouteFront.Options(resolver = FrontResolver(down), guardFakeIps = true, backoff = RefusalBackoff(nameThreshold = 2, holdMs = 700))) { }
        f2.start()
        val times = (1..3).map { val t0 = System.nanoTime(); val (_, s) = socks(port2, reqName("x.example", 443)); s.close(); (System.nanoTime() - t0) / 1_000_000 }
        check("backoff e2e: a resolver that cannot be reached is never held (the network may just be down)", times.all { it < 500 })
        f2.stop(); up2.close()
    }
}


// ---------------------------------------------------------------------------------------------------
// update28: Firefox VPN engine (pure parts: SOCKS5 login, environment, API models, connect policy)
// ---------------------------------------------------------------------------------------------------

fun fxPingTests() {
    val json = """{"pinged_at":"2026-12-03T10:00:00Z","locations":[
        {"code":"DE","name":"Germany","city":"Frankfurt","recommended":true,"ping_ms":180},
        {"code":"NL","name":"Netherlands","city":"Amsterdam","recommended":false,"ping_ms":65},
        {"code":"US","name":"United States","city":"","recommended":false,"ping_error":"timeout"},
        {"code":"JP","name":"Japan","city":"Tokyo","recommended":false}]}"""
    val list = FxJson.locationList(json)
    check("ping: the list is read with its time of measurement", list != null && list.items.size == 4 && list.pingedAtMs == 1_796_292_000_000L)
    check("ping: a delay and a failure are kept per location",
        list!!.items[1].pingMs == 65L && list.items[2].pingMs == 0L && list.items[2].pingError == "timeout" && list.items[3].pingError.isEmpty())
    check("ping: the old reader still gives the same locations", FxJson.locations(json)?.map { it.code } == listOf("DE", "NL", "US", "JP"))
    check("ping: Go's zero time, nothing and garbage mean never measured",
        FxJson.instantMs("0001-01-01T00:00:00Z") == 0L && FxJson.instantMs("") == 0L && FxJson.instantMs("yesterday") == 0L &&
        FxJson.locationList("""{"locations":[]}""")!!.pingedAtMs == 0L)
    check("ping: Go's fractional seconds are read", FxJson.instantMs("2026-12-03T10:00:00.123456789+00:00") == 1_796_292_000_123L)
    check("ping: grades by step, and nothing for no delay",
        FxPing.grade(0) == FxPing.Grade.NONE && FxPing.grade(1) == FxPing.Grade.GOOD && FxPing.grade(150) == FxPing.Grade.GOOD &&
        FxPing.grade(151) == FxPing.Grade.FAIR && FxPing.grade(350) == FxPing.Grade.FAIR && FxPing.grade(351) == FxPing.Grade.SLOW)
    val byPing = FxPing.order(list.items, true).map { it.code }
    check("ping: by ping, the lowest delay first and the untested ones after, in their order", byPing == listOf("NL", "DE", "US", "JP"))
    check("ping: by name leaves the list as it is", FxPing.order(list.items, false) === list.items)
    check("ping: equal delays keep the given order",
        FxPing.order(listOf(FxLocation("B", "B", "", false, 50), FxLocation("A", "A", "", false, 50)), true).map { it.code } == listOf("B", "A"))
    check("ping: anything measured is seen", FxPing.anyMeasured(list.items) && !FxPing.anyMeasured(listOf(FxLocation("X", "X", "", false, 0, "timeout"))))
    check("ping: the age is in whole minutes, and never negative or invented",
        FxPing.ageMinutes(0, 5) == null && FxPing.ageMinutes(1_000, 500) == null && FxPing.ageMinutes(60_000, 60_000 + 59_999) == 0L &&
        FxPing.ageMinutes(60_000, 60_000 + 180_000) == 3L)
}

fun fxTests() {
    fxPingTests()
    fxEdgeScanTests()
    fxSocksTests()
    fxModelTests()
    fxPolicyTests()
    fxHardeningTests()
    fxPortTests()
    fxLocationTests()
    fxSplitTests()
    fxWebTests()
    liveApplyTests()
    fxSpeedTests()
    exitIpTests()
    sleepTimerTests()
    backupTests()
}

// update37: what applies at once and what asks for a reconnect
private fun liveApplyTests() {
    val base = EngineConfig()
    val gate = PortGate(setOf(80, 443), RouteAction.BLOCK)
    check("live: the port gate follows a changed policy at once", gate.decide(RouteAction.PROXY, 25) == RouteAction.BLOCK)
    gate.otherwise = RouteAction.DIRECT
    check("live: Block -> Direct is taken by the next connection, rules are untouched",
        gate.decide(RouteAction.PROXY, 25) == RouteAction.DIRECT && gate.decide(RouteAction.PROXY, 443) == RouteAction.PROXY &&
        gate.decide(RouteAction.BLOCK, 25) == RouteAction.BLOCK)
    check("reconnect: nothing changed -> same key", base.restartKey() == EngineConfig().restartKey())
    check("reconnect: Foxy port policy never asks for a reconnect",
        base.copy(engineKind = EngineKind.FIREFOX).restartKey() == base.copy(engineKind = EngineKind.FIREFOX, fxPortPolicy = FxPortPolicy.DIRECT).restartKey())
    check("reconnect: UDP Support, notification options never ask for one",
        base.restartKey() == base.copy(udpEnabled = false, notifSpeed = false, liveUpdate = true).restartKey())
    check("reconnect: a different profile, protocol, rule or app choice asks",
        base.restartKey() != base.copy(protocol = Protocol.MASQUE_H2, privacyChain = PrivacyChain.TOR).restartKey() &&
        base.restartKey() != base.copy(directRules = listOf("example.com")).restartKey() &&
        base.restartKey() != base.copy(appSelectionMode = AppSelectionMode.EXCLUDE_SELECTED).restartKey() &&
        base.restartKey() != base.copy(engineKind = EngineKind.FIREFOX).restartKey())
    check("reconnect: a Psiphon country alone (chain not Psiphon) does not ask; with Psiphon it does",
        base.restartKey() == base.copy(psiphonRegion = "DE").restartKey() &&
        base.copy(protocol = Protocol.MASQUE_H2, privacyChain = PrivacyChain.PSIPHON).restartKey() !=
            base.copy(protocol = Protocol.MASQUE_H2, privacyChain = PrivacyChain.PSIPHON, psiphonRegion = "DE").restartKey())
    check("reconnect: WARP-only knobs do not ask while Foxy runs",
        base.copy(engineKind = EngineKind.FIREFOX).restartKey() == base.copy(engineKind = EngineKind.FIREFOX, scanMode = "thorough", noizeProfile = "off").restartKey())
}

private fun fxEdgeScanTests() {
    val r1 = FxCredentials("mfxabc", "0123456789abcdef0123456789abcdef")
    check("fx edge scan: on by default and always said in the environment, \"0\" included",
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c")["MFX_EDGE_SCAN"] == "1" &&
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", edgeScan = true)["MFX_EDGE_SCAN"] == "1" &&
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", edgeScan = false)["MFX_EDGE_SCAN"] == "0")
    val daemon = fxCoreFile("internal/service/daemon.go") ?: ""
    check("fx edge scan: the core's daemon scans only when MFX_EDGE_SCAN is 1",
        daemon.contains("MFX_EDGE_SCAN") && daemon.contains("EnableUpstreamEdgeScan"))
}

private fun fxSplitTests() {
    val r1 = FxCredentials("mfxabc", "0123456789abcdef0123456789abcdef")
    check("fx split: the default is splitting inside the name", FxHelloSplit.DEFAULT == FxHelloSplit.SNI && FxHelloSplit.fromStored(null) == FxHelloSplit.SNI)
    check("fx split: stored names round-trip, junk falls back to the default",
        FxHelloSplit.entries.all { FxHelloSplit.fromStored(it.stored) == it } && FxHelloSplit.fromStored("zzz") == FxHelloSplit.SNI)
    check("fx split: the four names are exactly the core's own choices", FxHelloSplit.entries.map { it.stored } == listOf("off", "sni", "first-byte", "record"))
    check("fx split: the environment carries it, \"off\" included (the core keeps its setting in a file)",
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c")["MFX_HELLO_SPLIT"] == "sni" &&
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", helloSplit = FxHelloSplit.OFF)["MFX_HELLO_SPLIT"] == "off" &&
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", helloSplit = FxHelloSplit.RECORD)["MFX_HELLO_SPLIT"] == "record")
    val main = fxCoreFile("cmd/madshield-fx/main.go") ?: ""
    check("fx split: the core's entry point reads MFX_HELLO_SPLIT and accepts only the core's own names",
        main.contains("MFX_HELLO_SPLIT") && main.contains("hellosplit.Valid(v)") && main.contains("cfg.Network.HelloSplit = v"))
    check("fx split: the relay and the upstream proxy stay forced off", main.contains("cfg.Network.APIRelay = \"\"") && main.contains("cfg.Network.UpstreamProxyEnabled = false"))
}

private fun fxWebTests() {
    val tok = "0123456789abcdef".repeat(4)
    fun msg(command: String, messageId: String = "", data: String = "{}") =
        FxWebChannel.parse("""{"id":"account_updates","message":{"command":"$command","messageId":"$messageId","data":$data}}""")!!
    check("fx web: a WebChannel message is read", msg("fxaccounts:fxa_status", "m1").let { it.command == "fxaccounts:fxa_status" && it.messageId == "m1" })
    check("fx web: junk is not a message", FxWebChannel.parse("") == null && FxWebChannel.parse("[]") == null && FxWebChannel.parse("""{"id":"x"}""") == null &&
        FxWebChannel.parse("""{"message":{"messageId":"1"}}""") == null && FxWebChannel.parse("x".repeat(300_000)) == null)
    check("fx web: the page is told it is not signed in and may link", FxWebChannel.reply(msg("fxaccounts:fxa_status", "m"))!!.second.contains("\"signedInUser\":null") &&
        FxWebChannel.reply(msg("fxaccounts:can_link_account", "m"))!!.second == """{"ok":true}""")
    check("fx web: any other message with an id is acknowledged, one without is not",
        FxWebChannel.reply(msg("fxaccounts:something", "m9"))!!.second == """{"ok":true}""" && FxWebChannel.reply(msg("fxaccounts:something")) == null)
    val ok = FxWebChannel.login(msg("fxaccounts:login", "m", """{"email":"a@b.c","uid":"u","sessionToken":"$tok","verified":true,"keyFetchToken":"k"}"""))
    check("fx web: the login message gives email and session token", ok != null && ok.email == "a@b.c" && ok.sessionToken == tok && ok.verified)
    check("fx web: a login that still needs a code is not verified",
        FxWebChannel.login(msg("fxaccounts:login", "", """{"email":"a@b.c","sessionToken":"$tok","verified":false}"""))!!.verified.not() &&
        FxWebChannel.login(msg("fxaccounts:login", "", """{"email":"a@b.c","sessionToken":"$tok","verificationReason":"login"}"""))!!.verified.not())
    check("fx web: a login without a good token or email is refused",
        FxWebChannel.login(msg("fxaccounts:login", "", """{"email":"a@b.c","sessionToken":"zz"}""")) == null &&
        FxWebChannel.login(msg("fxaccounts:login", "", """{"email":"nobody","sessionToken":"$tok"}""")) == null &&
        FxWebChannel.login(msg("fxaccounts:other", "", """{"email":"a@b.c","sessionToken":"$tok"}""")) == null)
    check("fx web: only Mozilla's account pages may talk to the bridge",
        FxWebChannel.hostAllowed("accounts.firefox.com") && FxWebChannel.hostAllowed("ACCOUNTS.firefox.com.") && !FxWebChannel.hostAllowed("evil.com") &&
        !FxWebChannel.hostAllowed("firefox.com.evil.com") && !FxWebChannel.hostAllowed("notfirefox.com") && !FxWebChannel.hostAllowed(null) &&
        !FxWebChannel.hostAllowed("firefox.com") && !FxWebChannel.hostAllowed("support.firefox.com") && !FxWebChannel.hostAllowed("evil.accounts.firefox.com"))
    check("fx web: the WebView stays on Mozilla over https",
        FxWebChannel.navigationAllowed("https", "accounts.firefox.com") && FxWebChannel.navigationAllowed("https", "support.mozilla.org") &&
        !FxWebChannel.navigationAllowed("http", "accounts.firefox.com") && !FxWebChannel.navigationAllowed("https", "example.com") &&
        !FxWebChannel.navigationAllowed("intent", "accounts.firefox.com") && !FxWebChannel.navigationAllowed("https", "mozilla.org.evil.com"))
    check("fx web: the WebView says it is Firefox for Android",
        FxWebChannel.userAgent("14") == "Mozilla/5.0 (Android 14; Mobile; rv:158.0) Gecko/158.0 Firefox/158.0" &&
        FxWebChannel.userAgent("16.1").contains("Android 16.1;") && FxWebChannel.userAgent("").contains("Android 14;") &&
        FxWebChannel.userAgent("x\"y").contains("Android 14;") && FxWebChannel.userAgent(null).contains("Firefox/"))
    check("fx web: no unescaped apostrophe in the English fx_ strings (aapt rejects it)",
        java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/res/values/strings.xml").readLines()
            .filter { it.contains("name=\"fx_") }
            .none { l -> val body = l.substringAfter(">").substringBeforeLast("</string>"); Regex("(?<!\\\\)'").containsMatchIn(body) })
    val clientSrc = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/core/FxClient.kt").readText()
    val dash = fxCoreFile("internal/service/dashboard.go") ?: ""
    val browser = fxCoreFile("internal/fxa/madshield_browser.go") ?: ""
    check("fx web: the core has our browser sign-in route, Firefox TLS for the control plane, and the app's way of presenting itself",
        clientSrc.contains("/api/ms/signin-browser") && dash.contains("\"POST /api/ms/signin-browser\"") && browser.contains("func BrowserTokens") &&
        (fxCoreFile("internal/controlplane/client.go") ?: "").contains("DialTLSContext") && browser.contains("asApp") && browser.contains("Accept-Encoding\", \"identity"))
    check("fx reauth: the client calls the routes the core has, and the core's token renewal exists",
        listOf("\"POST /api/ms/reauth\"", "\"GET /api/ms/reauth\"", "\"POST /api/ms/reauth/answer\"", "\"DELETE /api/ms/reauth\"").all { dash.contains(it) } &&
            clientSrc.contains("\"/api/ms/reauth\"") && clientSrc.contains("\"/api/ms/reauth/answer\"") &&
            (fxCoreFile("internal/proxy/madshield_reauth.go") ?: "").contains("RenewAccessToken"))
    val screen = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/ui/FxWebSignIn.kt").readText()
    check("fx web: the bridge checks the page's host; the core sign-in is cancelled and cookies cleared at the end",
        screen.contains("FxWebChannel.userAgent") && screen.contains("FxWebChannel.hostAllowed") && screen.contains("cancelRunning()") && screen.contains("removeAllCookies") && screen.contains("navigationAllowed"))
    check("fx web: R8 keeps the bridge methods",
        java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/proguard-rules.pro").readText().contains("FxBridge { @android.webkit.JavascriptInterface"))
}

private fun fxLocationTests() {
    check("fx flag: a country code becomes the two symbols", flagEmoji("de") == "\uD83C\uDDE9\uD83C\uDDEA" && flagEmoji(" CA ") == "\uD83C\uDDE8\uD83C\uDDE6")
    check("fx flag: anything else is empty", listOf("", "D", "DEU", "1A", "é", "\u00DF\u00DF").all { flagEmoji(it) == "" })
    val all = listOf(
        FxLocation("CA", "Canada", "Vancouver", false, 90), FxLocation("DE", "Germany", "Berlin", false, 40),
        FxLocation("FR", "France", "Paris", true, 55), FxLocation("US", "United States", "New York", false, 120)
    )
    check("fx locations: blank search shows all", filterLocations(all, "  ").size == 4)
    check("fx locations: search by name, city, code", filterLocations(all, "ger").map { it.code } == listOf("DE") &&
        filterLocations(all, "VANC").map { it.code } == listOf("CA") && filterLocations(all, "fr").map { it.code } == listOf("FR"))
    check("fx locations: a code matches only whole, so \"u\" is not every country with a u", filterLocations(all, "us").map { it.code } == listOf("US"))
    check("fx locations: nothing found is empty", filterLocations(all, "zzz").isEmpty())
}

/** Ports Mozilla's proxy refuses: the gate, the setting, and a real front that blocks, slows retries down, or sends direct. */
private fun fxPortTests() {
    val allowed = FxVpn.ALLOWED_TCP_PORTS
    check("fx ports: only the four web ports go to Mozilla", allowed == setOf(80, 443, 8080, 8443))
    val block = PortGate(allowed, RouteAction.BLOCK)
    val direct = PortGate(allowed, RouteAction.DIRECT)
    check("fx ports: a web port keeps the VPN route", listOf(80, 443, 8080, 8443).all { block.decide(RouteAction.PROXY, it) == RouteAction.PROXY })
    check("fx ports: another port is blocked or sent direct as chosen",
        block.decide(RouteAction.PROXY, 9339) == RouteAction.BLOCK && direct.decide(RouteAction.PROXY, 9339) == RouteAction.DIRECT)
    check("fx ports: a rule's own block or direct answer is never changed",
        block.decide(RouteAction.DIRECT, 9339) == RouteAction.DIRECT && direct.decide(RouteAction.BLOCK, 9339) == RouteAction.BLOCK)
    check("fx ports: the setting defaults to block and survives bad values",
        EngineConfig().fxPortPolicy == FxPortPolicy.BLOCK && FxPortPolicy.fromStored(null) == FxPortPolicy.BLOCK &&
            FxPortPolicy.fromStored("junk") == FxPortPolicy.BLOCK && FxPortPolicy.fromStored("direct") == FxPortPolicy.DIRECT)
    run {
        val up = FakeUpstream()
        val port = freePort()
        val f = RouteFront(port, up.port, RouteMatcher.parse(""), RouteFront.Options(portGate = block, backoff = RefusalBackoff(nameThreshold = 2, holdMs = 700))) { }
        f.start()
        fun timed(name: String, p: Int): Pair<Int, Long> {
            val t0 = System.nanoTime(); val (c, sk) = socks(port, reqName(name, p)); sk.close()
            return c to (System.nanoTime() - t0) / 1_000_000
        }
        val a = timed("game.example", 9339); val b = timed("game.example", 9339)
        check("fx ports e2e: a refused port is answered 0x02 at once the first time", a.first == 2 && a.second < 500)
        check("fx ports e2e: a retry of the same host and port is answered late", b.first == 2 && b.second >= 600)
        val other = timed("game.example", 3724)
        check("fx ports e2e: another port of the same host is not held", other.first == 2 && other.second < 500)
        check("fx ports e2e: Mozilla's proxy was never asked about those ports", up.requests.none { it.endsWith(":9339") || it.endsWith(":3724") })
        val web = timed("web.example", 443)
        check("fx ports e2e: a web port still goes through the VPN", web.first == 0 && up.requests.contains("CONNECT web.example:443"))
        f.stop(); up.close()
    }
    run {
        val up = FakeUpstream(); val echo = EchoServer()
        val port = freePort()
        val f = RouteFront(port, up.port, RouteMatcher.parse(""), RouteFront.Options(portGate = direct)) { }
        f.start()
        val (code, sk) = socks(port, reqName("localhost", echo.port))
        check("fx ports e2e: with Direct the connection leaves outside the VPN and works", code == 0 && echoOk(sk))
        check("fx ports e2e: and Mozilla's proxy never sees it", up.requests.isEmpty())
        sk.close(); f.stop(); up.close(); echo.close()
    }
}

/**
 * A file of the Foxy core (the project's own core repository, fetched by scripts/fetch-fxcore.sh into native/fxcore-src, or the
 * folder in MADSHIELD_FXCORE). [rel] is relative to its `core/` folder. Null when the core is not there.
 */
private fun fxCoreFile(rel: String): String? {
    val root = System.getenv("MADSHIELD_ROOT") ?: "."
    val dir = System.getenv("MADSHIELD_FXCORE")?.takeIf { it.isNotBlank() } ?: "$root/native/fxcore-src"
    return java.io.File(dir, "core/$rel").takeIf { it.isFile }?.readText()
}

/** The guards that keep the Firefox VPN core to Mozilla: they live in Go, so the tests read the core's files. */
private fun fxHardeningTests() {
    val root = System.getenv("MADSHIELD_ROOT") ?: "."
    fun read(path: String): String? = java.io.File(root, path).takeIf { it.isFile }?.readText()
    val main = fxCoreFile("cmd/madshield-fx/main.go")
    val allow = fxCoreFile("cmd/madshield-fx/allow.go")
    val resolverSrc = fxCoreFile("internal/resolver/resolver.go")
    val ci = read(".github/workflows/build.yml")
    if (main == null || allow == null || resolverSrc == null || ci == null) { check("fx hardening: files present (the core is fetched by scripts/fetch-fxcore.sh)", false); return }
    check("fx hardening: the name guard is installed", main.contains("resolver.HostGuard = hostGuard"))
    check("fx hardening: the connectivity checks outside the tunnel are off", main.contains("netcheck.Check = ") && main.contains("netcheck.InsideVPN = "))
    check("fx hardening: the account password is not kept", main.contains("service.RememberPassword = false"))
    check("fx hardening: only the system CA store, never the user's", main.contains("SSL_CERT_DIR\", store)") && !main.contains("certs-added"))
    check("fx hardening: Guardian endpoint and server are forced", main.contains("cfg.Network.GuardianEndpoint = guardian.DefaultEndpoint") && main.contains("cfg.Proxy.Server = \"\""))
    val domains = Regex("""allowedDomains = \[]string\{([^}]*)\}""").find(allow)?.groupValues?.get(1)
        ?.let { Regex("\"([^\"]+)\"").findAll(it).map { m -> m.groupValues[1] }.toList() } ?: emptyList()
    check("fx hardening: the allowlist is exactly Mozilla's domains and Fastly's masque names",
        domains.sorted() == listOf("firefox.com", "fastly-masque.net", "mozilla.com", "mozilla.net", "mozilla.org").sorted())
    check("fx hardening: the core guards both lookup and dial and gates the password",
        resolverSrc.contains("guardHost(host)") && resolverSrc.contains("guardHost(h)") && (fxCoreFile("internal/service/madshield.go") ?: "").contains("RememberPassword") &&
            (fxCoreFile("internal/service/daemon.go") ?: "").contains("RememberPassword"))
    check("fx hardening: old stored passwords are scrubbed at start and the scrub is tested",
        main.contains("scrubStoredPasswords(paths.Dir)") && fxCoreFile("cmd/madshield-fx/scrub.go")?.contains("\"password\"") == true &&
            fxCoreFile("cmd/madshield-fx/scrub_test.go")?.contains("TestScrubRemovesOldPasswordsAndKeepsTokens") == true)
    check("fx hardening: fixed versions of the two libraries are enforced in CI",
        ci.contains("klauspost/compress@v1.20.2") && ci.contains("quic-go/quic-go@v0.59.1"))
    val nsc = read("app/src/main/res/xml/network_security_config.xml")
    check("fx hardening: cleartext is denied except for loopback (the core's API)",
        nsc != null && nsc.contains("<base-config cleartextTrafficPermitted=\"false\"") &&
            Regex("""<domain-config cleartextTrafficPermitted="true">\s*<domain includeSubdomains="false">127\.0\.0\.1</domain>\s*<domain includeSubdomains="false">localhost</domain>\s*</domain-config>""").containsMatchIn(nsc))
    check("fx hardening: CI fetches the project's core at the pin and tests the allowlist",
        ci.contains("scripts/fetch-fxcore.sh") && ci.contains("go test ./cmd/madshield-fx") && read("scripts/fetch-fxcore.sh")?.contains("native/fxvpn.pin") == true)
}

/** A one-connection SOCKS5 server on loopback that wants a login. [seen] receives what the client sent. */
private class FakeSocksServer(private val user: String, private val pass: String, private val replyCode: Int = 0) : AutoCloseable {
    val server = java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
    val port: Int get() = server.localPort
    @Volatile var methods: List<Int> = emptyList()
    @Volatile var loginOk = false
    @Volatile var target: String = ""
    private val t = Thread {
        try {
            server.accept().use { s ->
                val i = s.getInputStream(); val o = s.getOutputStream()
                i.read() // version
                val n = i.read(); methods = List(n) { i.read() }
                if (2 !in methods) { o.write(byteArrayOf(5, 0xff.toByte())); return@use }
                o.write(byteArrayOf(5, 2)); o.flush()
                i.read() // 1
                val u = ByteArray(i.read()).also { b -> var g = 0; while (g < b.size) g += i.read(b, g, b.size - g) }
                val p = ByteArray(i.read()).also { b -> var g = 0; while (g < b.size) g += i.read(b, g, b.size - g) }
                loginOk = String(u) == user && String(p) == pass
                o.write(byteArrayOf(1, if (loginOk) 0 else 1)); o.flush()
                if (!loginOk) return@use
                // request: 05 01 00 atyp ...
                val head = ByteArray(4).also { b -> var g = 0; while (g < 4) g += i.read(b, g, 4 - g) }
                target = when (head[3].toInt()) {
                    1 -> { val a = ByteArray(4).also { b -> var g = 0; while (g < 4) g += i.read(b, g, 4 - g) }; a.joinToString(".") { (it.toInt() and 0xff).toString() } }
                    3 -> { val l = i.read(); String(ByteArray(l).also { b -> var g = 0; while (g < l) g += i.read(b, g, l - g) }) }
                    else -> "?"
                }
                val pt = (i.read() shl 8) or i.read()
                target += ":$pt"
                o.write(byteArrayOf(5, replyCode.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
                i.read()
            }
        } catch (_: Exception) {}
    }.also { it.isDaemon = true; it.start() }
    override fun close() { runCatching { server.close() } }
}

private fun fxSocksTests() {
    // greeting without a login: the old behaviour, byte for byte
    check("socks: no-login greeting is 05 01 00", run {
        val out = java.io.ByteArrayOutputStream()
        Socks5Handshake.greet(java.io.ByteArrayInputStream(byteArrayOf(5, 0)), out, null)
        out.toByteArray().contentEquals(byteArrayOf(5, 1, 0))
    })
    check("socks: no-login greeting refused when the server wants a login", runCatching {
        Socks5Handshake.greet(java.io.ByteArrayInputStream(byteArrayOf(5, 2)), java.io.ByteArrayOutputStream(), null)
    }.isFailure)
    check("socks: login greeting is 05 01 02 then RFC 1929 bytes", run {
        val out = java.io.ByteArrayOutputStream()
        Socks5Handshake.greet(java.io.ByteArrayInputStream(byteArrayOf(5, 2, 1, 0)), out, SocksAuth("ab", "xyz"))
        out.toByteArray().contentEquals(byteArrayOf(5, 1, 2, 1, 2, 'a'.code.toByte(), 'b'.code.toByte(), 3, 'x'.code.toByte(), 'y'.code.toByte(), 'z'.code.toByte()))
    })
    check("socks: refused login throws", runCatching {
        Socks5Handshake.greet(java.io.ByteArrayInputStream(byteArrayOf(5, 2, 1, 1)), java.io.ByteArrayOutputStream(), SocksAuth("a", "b"))
    }.isFailure)
    check("socks: server without login support throws when a login is given", runCatching {
        Socks5Handshake.greet(java.io.ByteArrayInputStream(byteArrayOf(5, 0)), java.io.ByteArrayOutputStream(), SocksAuth("a", "b"))
    }.isFailure)
    check("socks: SocksAuth never prints its values", SocksAuth("secretuser", "secretpass").toString().let { !it.contains("secret") })
    check("socks: empty or over-long login rejected", listOf({ SocksAuth("", "x") }, { SocksAuth("x", "") }, { SocksAuth("a".repeat(256), "x") }).all { runCatching(it).isFailure })

    // UpstreamLogin: only the engine's own port gets a login
    UpstreamLogin.set(1823, SocksAuth("u", "p"))
    check("upstream login: right port", UpstreamLogin.forPort(1823) != null)
    check("upstream login: other ports (WARP core, chain, public) get none", listOf(1819, 1824, 0).all { UpstreamLogin.forPort(it) == null })
    UpstreamLogin.clear()
    check("upstream login: cleared", UpstreamLogin.forPort(1823) == null)

    // a real handshake against a loopback server
    FakeSocksServer("mfxabc", "s3cret").use { srv ->
        check("probe: right login accepted", SocksProbe.handshakeOk("127.0.0.1", srv.port, 1000, 1000, SocksAuth("mfxabc", "s3cret")))
        check("probe: server saw the login-only method list", srv.methods == listOf(2))
    }
    FakeSocksServer("mfxabc", "s3cret").use { srv ->
        check("probe: wrong login rejected", !SocksProbe.handshakeOk("127.0.0.1", srv.port, 1000, 1000, SocksAuth("mfxabc", "wrong")))
    }
    FakeSocksServer("mfxabc", "s3cret").use { srv ->
        check("probe: no login against a login server is not healthy", !SocksProbe.handshakeOk("127.0.0.1", srv.port, 1000, 1000))
    }
    FakeSocksServer("u", "p").use { srv ->
        val ok = runCatching {
            LoginSocksSocket(srv.port, SocksAuth("u", "p")).use { it.connect(java.net.InetSocketAddress(java.net.InetAddress.getByAddress(byteArrayOf(1, 2, 3, 4)), 443), 2000) }
        }.isSuccess
        check("LoginSocksSocket: CONNECT to a resolved address through a login server", ok && srv.loginOk && srv.target == "1.2.3.4:443")
    }
    FakeSocksServer("u", "p").use { srv ->
        runCatching {
            LoginSocksSocket(srv.port, SocksAuth("u", "p")).use { it.connect(java.net.InetSocketAddress.createUnresolved("example.org", 8443), 2000) }
        }
        check("LoginSocksSocket: unresolved names travel as names", srv.target == "example.org:8443")
    }
    FakeSocksServer("u", "p", replyCode = 5).use { srv ->
        check("LoginSocksSocket: a refused request throws", runCatching {
            LoginSocksSocket(srv.port, SocksAuth("u", "p")).use { it.connect(java.net.InetSocketAddress(java.net.InetAddress.getByAddress(byteArrayOf(1, 2, 3, 4)), 443), 2000) }
        }.isFailure)
    }
}

private fun fxModelTests() {
    // credentials and environment
    val r1 = FxCredentials.generate(java.util.Random(1)); val r2 = FxCredentials.generate(java.util.Random(2))
    check("fx creds: user is mfx + 6 hex, password 32 hex", Regex("mfx[0-9a-f]{6}").matches(r1.user) && Regex("[0-9a-f]{32}").matches(r1.password))
    check("fx creds: differ between starts", r1 != r2 && r1.password != r2.password)
    check("fx creds: toString hides them", !r1.toString().contains(r1.password) && !r1.toString().contains(r1.user))
    check("fx creds: login accepted by SocksAuth", runCatching { r1.toAuth() }.isSuccess)
    val env = FxEnvironment.build(1823, 40123, r1, listOf("https://1.1.1.1/dns-query", " 8.8.8.8 ", "bad,entry", "", "https://1.1.1.1/dns-query"), "/cache")
    check("fx env: ports, login and caps", env["MFX_SOCKS_PORT"] == "1823" && env["MFX_API_PORT"] == "40123" && env["MFX_SOCKS_USER"] == r1.user &&
        env["MFX_SOCKS_PASS"] == r1.password && env["GOMAXPROCS"] == "2" && env["TMPDIR"] == "/cache")
    check("fx env: dns cleaned (trimmed, deduplicated, bad entries dropped)", env["MFX_DNS"] == "https://1.1.1.1/dns-query,8.8.8.8")
    check("fx env: no dns given means the variable is absent", "MFX_DNS" !in FxEnvironment.build(1823, 40123, r1, emptyList(), "/c"))
    check("fx env: phone dns is handed over, cleaned (loopback, link-local, junk, duplicates dropped)",
        FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", listOf("185.51.200.2", "127.0.0.53", "fe80::1%wlan0", " 10.202.10.10 ", "junk", "185.51.200.2", "2001:4860:4860::8888"))["MFX_SYSTEM_DNS"] == "185.51.200.2,10.202.10.10,2001:4860:4860::8888")
    check("fx env: no usable phone dns means the variable is absent", "MFX_SYSTEM_DNS" !in FxEnvironment.build(1823, 40123, r1, emptyList(), "/c", listOf("127.0.0.1", "::1", "0.0.0.0")))
    check("fx env: at most four phone dns servers", FxVpn.cleanSystemDns((1..9).map { "8.8.8.$it" }).size == FxVpn.MAX_SYSTEM_DNS)
    check("fx env: same port twice or a low port is refused", listOf({ FxEnvironment.build(1823, 1823, r1, emptyList(), "/c") }, { FxEnvironment.build(80, 40000, r1, emptyList(), "/c") }).all { runCatching(it).isFailure })
    check("fx env: login keys are secret for the log", FxEnvironment.isSecret("MFX_SOCKS_PASS") && FxEnvironment.isSecret("MFX_SOCKS_USER") && !FxEnvironment.isSecret("MFX_API_PORT"))
    check("fx env: shell metacharacters never pass the dns filter", FxVpn.cleanDns(listOf("1.1.1.1;rm -rf /", "a b", "\$(x)", "udp://9.9.9.9:53")) == listOf("udp://9.9.9.9:53"))

    // engine kind
    check("engine kind: stored values round trip, unknown means WARP", EngineKind.entries.all { EngineKind.fromStored(it.stored) == it } && EngineKind.fromStored("x") == EngineKind.WARP && EngineKind.fromStored(null) == EngineKind.WARP)

    // status
    val st = FxJson.status("""{"state":{"phase":"running","message":"ok"},"proxy":{"listen":"127.0.0.1:1823","login_required":true},"selection":"DE","selection_name":"Germany",
        "exit":{"ipv4":"5.6.7.8","country_code":"DE","city":"Frankfurt"},"active_account":{"email":"a@b.c"},"traffic":{"up":10,"down":2000,"up_rate":1,"down_rate":99}}""")!!
    check("fx status: running, proxy up, awake", st.phase == "running" && st.proxyUp && !st.sleeping && st.connectFailure.isEmpty())
    check("fx status: exit and traffic", st.exitCountry == "DE" && st.exitIp == "5.6.7.8" && st.exitCity == "Frankfurt" && st.downBytes == 2000L && st.downRate == 99L && st.activeEmail == "a@b.c")
    val sl = FxJson.status("""{"state":{"phase":"running"},"proxy":{"sleeping_since":"2026-11-03T10:00:00Z"}}""")!!
    check("fx status: sleeping_since means no session yet", sl.proxyUp && sl.sleeping)
    check("fx status: proxy off has no proxy object", !FxJson.status("""{"state":{"phase":"off"}}""")!!.proxyUp)
    check("fx status: garbage is null, never a crash", FxJson.status("not json") == null && FxJson.status("[]") == null)

    // accounts
    val acc = FxJson.accounts("""{"accounts":[{"id":"a1","email":"x@y.z","enabled":true,"active":true,"status":"ok","used_percent":12.5,
        "usage":{"limit_bytes":53687091200,"remaining_bytes":47000000000,"reset_at":"2026-12-01T00:00:00Z"},"has_password":true},{"email":"no-id"}]}""")!!
    check("fx accounts: one valid account (entries without id dropped)", acc.size == 1 && acc[0].id == "a1" && acc[0].email == "x@y.z")
    check("fx accounts: quota and used bytes", acc[0].limitBytes == 53687091200L && acc[0].usedBytes == 53687091200L - 47000000000L && acc[0].usedPercent == 12.5 && !acc[0].unlimited)
    check("fx accounts: empty list", FxJson.accounts("""{"accounts":[]}""") == emptyList<FxAccount>())
    check("fx accounts: unlimited has no used bytes", FxJson.accounts("""{"accounts":[{"id":"u","usage":{"unlimited":true}}]}""")!![0].usedBytes == 0L)

    // sign-in
    val si = FxJson.signIn("""{"id":"s1","email":"a@b.c","step":"need_email_code","message":"Enter the code","error":"","captcha":"","updated":"x"}""")!!
    check("fx signin: step needs input", si.step == FxStep.EMAIL_CODE && si.step.needsInput && !si.step.finished)
    check("fx signin: steps and finish flags", FxStep.fromWire("done").finished && FxStep.fromWire("failed").finished && FxStep.fromWire("cancelled").finished &&
        !FxStep.fromWire("working").needsInput && !FxStep.fromWire("need_email_link").needsInput && FxStep.fromWire("need_captcha").needsInput)
    check("fx signin: unknown step is working", FxStep.fromWire("future_step") == FxStep.WORKING)
    check("fx signin: no id is null", FxJson.signIn("""{"step":"done"}""") == null)
    check("fx captcha: data url decoded, junk is null", FxJson.dataUrlBytes("data:image/png;base64,AQID")!!.contentEquals(byteArrayOf(1, 2, 3)) &&
        FxJson.dataUrlBytes("http://x/y.png") == null && FxJson.dataUrlBytes("data:image/png;base64,@@@") == null)

    // The Foxy core's origin is named only where the license needs it (THIRD_PARTY_NOTICES.md and the one-line source file
    // while it still names it); nowhere in the app, its docs or its build files.
    run {
        val root = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".")
        val name = "ar" + "man"
        val allowed = listOf("THIRD_PARTY_NOTICES.md", "native/fxvpn.source")
        val offenders = root.walkTopDown()
            .onEnter { it.name != ".git" && it.name != "build" && it.name != ".gradle" && it.name != "fxcore-src" }
            .filter { it.isFile && it.length() < 4_000_000 && !it.name.endsWith(".png") && !it.name.endsWith(".ttf") && !it.name.endsWith(".webp") }
            .filter { f -> val rel = f.relativeTo(root).path.replace('\\', '/'); allowed.none { rel == it || rel.startsWith(it) } }
            .filter { f -> runCatching { f.readText().contains(name, ignoreCase = true) }.getOrDefault(false) }
            .map { it.relativeTo(root).path }.toList()
        check("foxy independence: the upstream author is named only where the license needs it (found in: $offenders)", offenders.isEmpty())
        check("foxy independence: CI takes the core from the repository in native/fxvpn.source, not from an address in the workflow",
            java.io.File(root, "native/fxvpn.source").readText().trim().matches(Regex("https://github\\.com/[^/\\s]+/[^/\\s]+")) &&
            java.io.File(root, ".github/workflows/build.yml").readText().let { y -> y.contains("native/fxvpn.source") && !Regex("fetch[^\\n]*github\\.com/" + name).containsMatchIn(y) })
    }

    // the CAPTCHA renewal of the core
    fun rv(state: String, op: String = "op1", id: String = "", image: String = "", round: Int = 0, cause: String = "", code: String = "", error: String = "", renewed: Boolean = false) =
        FxReauth(state = state, op = op, id = id, image = image, round = round, cause = cause, error = error, code = code, renewed = renewed)
    val pic = "data:image/png;base64,AQID"
    val rc = FxJson.reauth("""{"state":"waiting_for_captcha","op":"o9","id":"o9.1","image":"data:image/png;base64,AQID","round":1,"cause":"","error":"","code":"","http":0,"renewed":false}""")!!
    check("fx reauth: a waiting picture is parsed with its operation and picture id", rc.waitingCaptcha && !rc.finished && rc.id == "o9.1" && rc.op == "o9" && rc.round == 1)
    check("fx reauth: an additional challenge is a waiting picture, with its cause",
        FxJson.reauth("""{"state":"additional_challenge","op":"o9","id":"o9.2","image":"data:image/png;base64,AQID","round":2,"cause":"asked_again"}""")!!.let { it.waitingCaptcha && it.cause == "asked_again" && it.round == 2 })
    check("fx reauth: a picture without id or image is not waiting",
        !FxJson.reauth("""{"state":"waiting_for_captcha","op":"o","id":"","image":"data:image/png;base64,AQID"}""")!!.waitingCaptcha &&
        !FxJson.reauth("""{"state":"waiting_for_captcha","op":"o","id":"c2","image":""}""")!!.waitingCaptcha)
    check("fx reauth: only the four ending states are finished",
        listOf("completed", "failed", "cancelled", "timed_out").all { FxJson.reauth("""{"state":"$it","op":"o"}""")!!.finished } &&
        listOf("idle", "starting", "waiting_for_captcha", "submitting", "verifying", "additional_challenge").none { FxJson.reauth("""{"state":"$it","op":"o"}""")!!.finished })
    val rf = FxJson.reauth("""{"state":"failed","op":"o","error":"Fastly refused","code":"answer_rejected","http":403,"round":2}""")!!
    check("fx reauth: a failure keeps its word, text and HTTP status", rf.code == "answer_rejected" && rf.http == 403 && rf.error == "Fastly refused" && rf.finished)
    check("fx reauth: completed says whether it renewed", FxJson.reauth("""{"state":"completed","op":"o","renewed":true}""")!!.renewed)
    check("fx reauth: no state or junk is null", FxJson.reauth("""{"id":"c1"}""") == null && FxJson.reauth("not json") == null)
    check("fx reauth: the core's refusal word is read next to its text",
        FxJson.errorCode("""{"error":"that picture is no longer the one waiting","code":"stale_challenge"}""") == "stale_challenge" && FxJson.errorCode("""{"error":"x"}""") == "" && FxJson.errorCode("junk") == "")

    // the flow of one renewal as the dialog sees it
    run {
        val f = FxRenewFlow()
        check("fx renew flow: starting shows connecting and names the operation",
            f.started(rv("starting")) == FxRenewUi.Connecting && f.op == "op1" && f.polling && f.cancelTarget() == "op1")
        val c1 = f.apply(rv("waiting_for_captcha", id = "op1.1", image = pic, round = 1))
        check("fx renew flow: a picture is shown", c1 is FxRenewUi.Captcha && c1.id == "op1.1" && !c1.another)
        check("fx renew flow: nothing to send, a different picture and an empty answer are refused",
            !f.beginSubmit("op1.1", "  ") && !f.beginSubmit("op1.9", "abc") && f.ui is FxRenewUi.Captcha)
        check("fx renew flow: the first answer goes out and locks the picture", f.beginSubmit("op1.1", "abc") && f.ui == FxRenewUi.Submitting)
        check("fx renew flow: a second tap on the same picture is refused", !f.beginSubmit("op1.1", "abc"))
        check("fx renew flow: a view that still shows the picture does not bring the field back (polling does not race the answer)",
            f.apply(rv("waiting_for_captcha", id = "op1.1", image = pic, round = 1)) == FxRenewUi.Submitting)
        check("fx renew flow: the core's submitting and verifying are shown as such",
            f.apply(rv("submitting")) == FxRenewUi.Submitting && f.apply(rv("verifying")) == FxRenewUi.Verifying)
        val c2 = f.apply(rv("additional_challenge", id = "op1.2", image = pic, round = 2, cause = "more_rounds"))
        check("fx renew flow: another picture is another challenge, never an incorrect answer", c2 is FxRenewUi.Captcha && c2.another && c2.round == 2 && c2.cause == "more_rounds")
        check("fx renew flow: the answer for the old picture is refused now, the new picture takes one", !f.beginSubmit("op1.1", "abc") && f.beginSubmit("op1.2", "xyz"))
        check("fx renew flow: completed ends it", f.apply(rv("completed", renewed = true)) == FxRenewUi.Success(true) && !f.polling && f.cancelTarget() == null)
        check("fx renew flow: once final it never changes", f.apply(rv("waiting_for_captcha", id = "op1.3", image = pic)) == FxRenewUi.Success(true) && !f.beginSubmit("op1.3", "q"))
    }
    run {
        val f = FxRenewFlow(); f.started(rv("starting"))
        f.apply(rv("waiting_for_captcha", id = "op1.1", image = pic, round = 1))
        val other = f.apply(rv("waiting_for_captcha", op = "op2", id = "op2.1", image = pic, round = 1))
        check("fx renew flow: a view of another operation ends this one as superseded, and shows no picture of it",
            other == FxRenewUi.Failed(FxRenewFlow.SUPERSEDED, "") && f.cancelTarget() == null && !f.beginSubmit("op2.1", "abc"))
        val g = FxRenewFlow(); g.started(rv("starting"))
        check("fx renew flow: an idle core means this operation is gone", g.apply(rv("idle", op = "")) == FxRenewUi.Failed(FxRenewFlow.LOST, ""))
        check("fx renew flow: a start without an operation is lost", FxRenewFlow().started(rv("starting", op = "")) == FxRenewUi.Failed(FxRenewFlow.LOST, ""))
    }
    run {
        val f = FxRenewFlow(); f.started(rv("starting"))
        f.apply(rv("waiting_for_captcha", id = "op1.1", image = pic, round = 1))
        f.beginSubmit("op1.1", "abc")
        val back = f.submitFailed("op1.1", "", "connection reset")
        check("fx renew flow: a send that did not get through gives the same picture back with the reason, and may be sent again",
            back is FxRenewUi.Captcha && back.id == "op1.1" && back.notice == "connection reset" && f.beginSubmit("op1.1", "abc"))
        check("fx renew flow: the reason stays while the same picture is read again",
            run { f.submitFailed("op1.1", "busy", "try later"); (f.apply(rv("waiting_for_captcha", id = "op1.1", image = pic, round = 1)) as FxRenewUi.Captcha).notice == "try later" })
        f.beginSubmit("op1.1", "abc")
        check("fx renew flow: a refusal that says the picture is stale or taken changes nothing here (the next view decides)",
            listOf("stale_challenge", "already_submitted", "stale_operation", "no_challenge").all { f.submitFailed("op1.1", it, "x") == FxRenewUi.Submitting })
        check("fx renew flow: a failure for a picture that is not the one sent is ignored", f.submitFailed("op1.0", "", "x") == FxRenewUi.Submitting)
    }
    run {
        val f = FxRenewFlow(); f.started(rv("starting"))
        var shown: FxRenewUi = f.ui
        for (i in 1 until FxRenewFlow.MAX_POLL_FAILURES) shown = f.pollFailed("down")
        check("fx renew flow: a few failed reads in a row are not the end", shown == FxRenewUi.Connecting && f.polling)
        f.apply(rv("starting"))
        for (i in 1 until FxRenewFlow.MAX_POLL_FAILURES) f.pollFailed("down")
        check("fx renew flow: a good read starts the count again", f.polling)
        check("fx renew flow: enough failures in a row end it with the reason", f.pollFailed("down") == FxRenewUi.Failed(FxRenewFlow.REQUEST, "down") && !f.polling)
    }
    run {
        fun end(v: FxReauth): FxRenewUi { val f = FxRenewFlow(); f.started(rv("starting")); return f.apply(v) }
        check("fx renew flow: failed shows the core's word and text, a missing word is a generic one",
            end(rv("failed", code = "answer_rejected", error = "Fastly refused")) == FxRenewUi.Failed("answer_rejected", "Fastly refused") &&
            end(rv("failed")) == FxRenewUi.Failed("challenge_failed", ""))
        check("fx renew flow: cancelled and timed out are their own steps", end(rv("cancelled")) == FxRenewUi.Cancelled && end(rv("timed_out", code = "timeout")) == FxRenewUi.TimedOut)
        check("fx renew flow: a state the app does not know yet is just waiting", end(rv("something_new")) == FxRenewUi.Connecting)
        check("fx renew flow: a start the core refused because another account is renewing is its own step",
            FxRenewFlow().startFailed("busy", "x") == FxRenewUi.Failed("busy", "") && FxRenewFlow().startFailed("", "no token").let { it is FxRenewUi.Failed && it.code == FxRenewFlow.REQUEST && it.detail == "no token" })
        check("fx renew flow: a dialog that never got an operation has nothing to cancel", FxRenewFlow().cancelTarget() == null && !FxRenewFlow().polling)
    }
    run {
        val root = System.getenv("MADSHIELD_ROOT") ?: "."
        val en = java.io.File(root, "app/src/main/res/values/strings.xml").readText()
        val fa = java.io.File(root, "app/src/main/res/values-fa/strings.xml").readText()
        val missing = FxRenewFlow.allFailureWords.filter { w -> !en.contains("name=\"fx_renew_err_$w\"") || !fa.contains("name=\"fx_renew_err_$w\"") }
        check("fx renew: every failure word has a text in English and Persian (missing: $missing)", missing.isEmpty())
        val ui = java.io.File(root, "app/src/main/java/com/madshield/app/ui/FxRenew.kt").readText()
        val unmapped = FxRenewFlow.allFailureWords.filter { w -> !ui.contains("R.string.fx_renew_err_$w") }
        check("fx renew: the dialog maps every failure word to its text (unmapped: $unmapped)", unmapped.isEmpty())
        check("fx renew: the dialog cancels by the operation it started and does not swallow a failed send",
            ui.contains("cancelTarget()") && ui.contains("reauthAnswer(op, id, answer)") && ui.contains("submitFailed(") && !ui.contains("catch (_: Exception)") && !ui.contains("reauthCancel()"))
        val client = java.io.File(root, "app/src/main/java/com/madshield/app/core/FxClient.kt").readText()
        check("fx renew: the client names the operation in an answer and a cancel", client.contains("\"op\" to op") && client.contains("/api/ms/reauth?op="))
    }
    FxReauthGate.release()
    check("fx reauth gate: closed at first, held for five minutes, released at once",
        !FxReauthGate.active(1_000L) && run { FxReauthGate.hold(1_000L); FxReauthGate.active(1_000L + FxReauthGate.HOLD_MS - 1) } &&
        !FxReauthGate.active(1_000L + FxReauthGate.HOLD_MS) && run { FxReauthGate.release(); !FxReauthGate.active(1_001L) })
    check("fx errors: Fastly's image CAPTCHA gets the renew text, others keep theirs",
        FxErrors.english("", "connecting to Mozilla: refresh request: Fastly anti-bot challenge: Fastly requires an image CAPTCHA; sign in from the dashboard to answer it") == FxErrors.CAPTCHA_TEXT &&
        FxErrors.isCaptcha("Fastly requires an image CAPTCHA") && !FxErrors.isCaptcha("Fastly anti-bot challenge did not complete") &&
        FxErrors.english("quota") == "this month's data of the Firefox Account is used up")

    // locations and test
    val loc = FxJson.locations("""{"locations":[{"code":"DE","name":"Germany","recommended":true,"ping_ms":41},{"name":"nocode"}],"pinged_at":null}""")!!
    check("fx locations: parsed, entries without a code dropped", loc.size == 1 && loc[0].code == "DE" && loc[0].recommended && loc[0].pingMs == 41L)
    val ok = FxJson.test("""{"ok":true,"exit_country":"NL","exit_ipv4":"1.2.3.4","total_ms":321}""")!!
    check("fx test: ok result", ok.ok && ok.exitCountry == "NL" && ok.exitIp == "1.2.3.4" && ok.totalMs == 321L)
    check("fx error body", FxJson.errorText("""{"error":"unknown sign-in"}""") == "unknown sign-in" && FxJson.errorText("nope") == null)
}

private fun fxPolicyTests() {
    fun status(json: String) = FxJson.status(json)!!
    check("fx progress: no account is a hard stop", (FxProgress.fromStatus(status("""{"state":{"phase":"waiting","code":"no_accounts","message":"m"}}""")) as? FxVerdict.Failed)?.code == "no_accounts")
    check("fx progress: a given-up connect is a hard stop", (FxProgress.fromStatus(status("""{"state":{"phase":"off"},"connect_failure":"quota"}""")) as? FxVerdict.Failed)?.code == "quota")
    check("fx progress: a lasting wake failure is a hard stop", FxProgress.fromStatus(status("""{"state":{"phase":"running"},"proxy":{"sleeping_since":"x","wake_error_code":"sign_in","wake_error":"expired"}}""")) is FxVerdict.Failed)
    check("fx progress: a transient wake failure keeps waiting", FxProgress.fromStatus(status("""{"state":{"phase":"running"},"proxy":{"sleeping_since":"x","wake_error_code":"unreachable"}}""")) == null)
    check("fx progress: a starting core keeps waiting", FxProgress.fromStatus(status("""{"state":{"phase":"starting"}}""")) == null)
    check("fx progress: test ok = ready", FxProgress.fromTest(FxTestResult(true, "", "", "DE", "", 10)) == FxVerdict.Ready)
    check("fx progress: test failure carries its code", (FxProgress.fromTest(FxTestResult(false, "unreachable", "x", "", "", 0)) as FxVerdict.Failed).code == "unreachable")
    check("fx progress: test failure without a code is 'other'", (FxProgress.fromTest(FxTestResult(false, "", "", "", "", 0)) as FxVerdict.Failed).code == "other")
    // The user's own Guardian relay: only a usable https name of their own, never by default.
    val relayCreds = FxCredentials.generate(java.security.SecureRandom())
    check("fx relay: a Worker address is kept, a trailing slash dropped", FxRelay.clean(" https://mrg.me.workers.dev/ ") == "https://mrg.me.workers.dev" && FxRelay.clean("https://relay.example.com/s3cret/") == "https://relay.example.com/s3cret")
    check("fx relay: a port and a path are fine", FxRelay.clean("https://relay.example.com:8443/abc") == "https://relay.example.com:8443/abc")
    check("fx relay: empty, null, http and no scheme are none", listOf(null, "", "  ", "http://relay.example.com", "relay.example.com", "ftp://relay.example.com", "https://").all { FxRelay.clean(it) == null })
    check("fx relay: an IP address, a bare name, a login, a query or a fragment are refused", listOf("https://1.2.3.4/x", "https://[2606:4700::1]/x", "https://localhost/x", "https://intranet/x", "https://u:p@relay.example.com", "https://relay.example.com/?a=b", "https://relay.example.com/#x", "https://relay.example.com/a b", "https://-.", "https://.example.com").all { FxRelay.clean(it) == null })
    check("fx relay: too long is refused", FxRelay.clean("https://relay.example.com/" + "a".repeat(FxRelay.MAX_LENGTH)) == null)
    check("fx relay: only the host goes to the log", FxRelay.hostOf("https://relay.example.com:8443/s3cret") == "relay.example.com")
    check("fx env: no relay means no variable", "MFX_GUARDIAN_RELAY" !in FxEnvironment.build(1823, 40123, relayCreds, emptyList(), "/c") && "MFX_GUARDIAN_RELAY" !in FxEnvironment.build(1823, 40123, relayCreds, emptyList(), "/c", guardianRelay = "http://x.example.com"))
    check("fx env: a usable relay is handed over", FxEnvironment.build(1823, 40123, relayCreds, emptyList(), "/c", guardianRelay = "https://mrg.me.workers.dev/k")["MFX_GUARDIAN_RELAY"] == "https://mrg.me.workers.dev/k")
    check("fx errors: lasting ones", listOf("no_accounts", "quota", "sign_in", "not_entitled").all { FxErrors.isLasting(it) } && !FxErrors.isLasting("unreachable") && !FxErrors.isLasting("server"))
    check("fx errors: english line names Firefox and keeps the detail short", FxErrors.english("quota", "x".repeat(500)).let { it.contains("Firefox Account") && it.length < 400 })

    // engine config: the Firefox engine is TCP-only, chain-free and never takes the WARP fallbacks
    val fx = EngineConfig(engineKind = EngineKind.FIREFOX, protocol = Protocol.GOOL, privacyChain = PrivacyChain.PSIPHON, udpEnabled = true, ech = true)
    val warp = fx.copy(engineKind = EngineKind.WARP)
    check("fx config: UDP is off whatever the setting says", !fx.udpEffective && warp.udpEffective)
    check("fx config: no chain is ever used", fx.effectiveChain == PrivacyChain.NONE && warp.effectiveChain == PrivacyChain.PSIPHON)
    check("fx config: DNS is hev's mapped DNS (UDP is off)", fx.mappedDnsActive)
    check("fx config: needs the ready wait (Mozilla's test), WARP default does not", fx.needsReadyWait && !EngineConfig().needsReadyWait && warp.needsReadyWait /* chain */)
    check("fx config: the plan always has the front on, core on the underlay port", run {
        val p = FrontPlan.of(fx.effectiveChain, fx.dohActive, false, 1819, fx.udpEffective)
        p.frontOn && p.corePort == Chain.UNDERLAY_PORT && p.upstreamPort == Chain.UNDERLAY_PORT && !p.udpRelay && p.mappedDns
    })
    check("fx policy: no gool/classic/hardened retries for Firefox", !ConnectPolicy.shouldTryGoolH2(fx, "gateway scan failed") && !ConnectPolicy.shouldTryClassicGool(fx, "gateway scan failed") && !ConnectPolicy.shouldTryHardened(fx, "x"))
    check("fx policy: the WARP engine keeps them", ConnectPolicy.shouldTryGoolH2(EngineConfig(protocol = Protocol.GOOL), "gateway scan failed") && ConnectPolicy.shouldTryHardened(EngineConfig(), "x"))
    check("fx policy: time allowance covers start plus connect", ConnectPolicy.firstPassTimeoutMs(fx) == FxVpn.START_ALLOWANCE_MS + FxVpn.CONNECT_ALLOWANCE_MS)
    check("fx policy: WARP timing unchanged", ConnectPolicy.firstPassTimeoutMs(EngineConfig()) == ConnectPolicy.SCANNED_PASS_MS && ConnectPolicy.firstPassTimeoutMs(EngineConfig(protocol = Protocol.WIREGUARD)) == ConnectPolicy.SIMPLE_PASS_MS)
    check("fx policy: Firefox failures use the slow retry schedule", ConnectPolicy.isChainFailure(FxErrors.english("quota")) && ConnectPolicy.isChainFailure("the Foxy core stopped"))
    check("fx policy: WARP transport failures still do not", !ConnectPolicy.isChainFailure("no answer from the engine after 90s"))
    check("fx config: default config is the WARP engine", EngineConfig().engineKind == EngineKind.WARP)
}

// update39: Foxy speed options (parallel sessions, transport)
private fun fxSpeedTests() {
    val creds = FxCredentials("u", "p")
    val env = FxEnvironment.build(1823, 44827, creds, emptyList(), "/tmp", emptyList(), FxHelloSplit.DEFAULT)
    check("fx speed: one session and HTTP/2 are said by default (the core keeps them in a file)",
        env["MFX_UPSTREAM_CONNS"] == "1" && env["MFX_TRANSPORT"] == "h2")
    val fast = FxEnvironment.build(1823, 44827, creds, emptyList(), "/tmp", emptyList(), FxHelloSplit.DEFAULT, 2, FxTransport.H3)
    check("fx speed: the choice reaches the core", fast["MFX_UPSTREAM_CONNS"] == "2" && fast["MFX_TRANSPORT"] == "h3")
    check("fx speed: sessions stay within 1 to 2 (a stored 3 or 4 becomes 2)", FxSessions.clean(0) == 1 && FxSessions.clean(9) == 2 && FxSessions.clean(4) == 2 && FxSessions.clean(null) == 1 && FxSessions.clean(2) == 2)
    check("fx idle: the idle keepalive interval reaches the core", env["MFX_IDLE_KEEPALIVE_SECS"] == "25")
    val rt = FxJson.runtimeLines("""{"goroutines":42,"heap_inuse":10485760,"heap_sys":20971520,"sys":31457280,"num_gc":7,"pause_total_ns":2500000,"gc_cpu_fraction":0.0012,"max_procs":2,"memory_limit":201326592,"keepalive_idle":true}""")
    check("fx runtime: the core's numbers become readable lines",
        rt.size == 9 && rt[0] == "Goroutines: 42" && rt[1] == "Heap in use: 10.0 MiB" && rt[4] == "GC pauses in total: 2.5 ms" &&
            rt[7] == "Memory limit: 192.0 MiB" && rt[8] == "Idle keepalive: on (phone idle)")
    check("fx runtime: anything else gives no lines", FxJson.runtimeLines("{\"state\":{}}").isEmpty() && FxJson.runtimeLines("nope").isEmpty())
    check("fx speed: an unknown stored transport falls back to HTTP/2", FxTransport.fromStored("quic") == FxTransport.H2 && FxTransport.fromStored("h3") == FxTransport.H3)
    val h1env = FxEnvironment.build(1823, 44827, creds, emptyList(), "/tmp", emptyList(), FxHelloSplit.DEFAULT, 1, FxTransport.H1)
    check("fx speed: HTTP/1.1 is stored as h1, reaches the core, and is never the default",
        FxTransport.H1.stored == "h1" && FxTransport.fromStored("h1") == FxTransport.H1 && h1env["MFX_TRANSPORT"] == "h1" && FxTransport.DEFAULT == FxTransport.H2)
    check("fx speed: each transport is the stability layer's own",
        FxTransport.H2.wire == WireTransport.H2 && FxTransport.H3.wire == WireTransport.H3 && FxTransport.H1.wire == WireTransport.H1)
    val host = fxCoreFile("cmd/madshield-fx/main.go") ?: ""
    check("fx speed: the entry point reads and bounds both", host.contains("MFX_UPSTREAM_CONNS") && host.contains("maxUpstreamConns") && host.contains("MFX_TRANSPORT") &&
        host.contains("v == \"h2\" || v == \"h3\""))
}


// update41: exit address (trace parsing), sleep timer arithmetic, backup file
private fun exitIpTests() {
    val trace = "fl=1f1\nh=1.1.1.1\nip=104.28.162.109\nts=1731100000.1\nvisit_scheme=https\nuag=MadShield\ncolo=FRA\nsni=off\nhttp=http/1.1\nloc=DE\ntls=TLSv1.3\nwarp=on\n"
    val ok = ExitTrace.parse(trace)
    check("exit: address, country and data center are read", ok != null && ok.ip == "104.28.162.109" && ok.country == "DE" && ok.colo == "FRA" && !ok.isV6)
    val v6 = ExitTrace.parse("ip=2a09:bac1:1234::7\nloc=nl\ncolo=AMS\n")
    check("exit: an IPv6 answer is recognised and the country is upper-cased", v6 != null && v6.isV6 && v6.country == "NL")
    check("exit: no ip line is no answer", ExitTrace.parse("loc=DE\ncolo=FRA\n") == null)
    check("exit: a bad address is no answer", ExitTrace.parse("ip=999.1.1.1\n") == null && ExitTrace.parse("ip=<script>\n") == null && ExitTrace.parse("ip=\n") == null)
    check("exit: unknown countries become null", ExitTrace.country("XX") == null && ExitTrace.country("T1") == null && ExitTrace.country("") == null && ExitTrace.country("DEU") == null && ExitTrace.country(null) == null)
    val withHeaders = "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"; ma=86400\r\nContent-Type: text/plain\r\n\r\n1b\r\nip=1.2.3.4\nloc=SE\n\r\n0\r\n"
    val h = ExitTrace.parse(withHeaders)
    check("exit: header lines and chunk sizes do not confuse the reader", h != null && h.ip == "1.2.3.4" && h.country == "SE")
    check("exit: the first ip line wins", ExitTrace.parse("ip=1.1.1.1\nip=2.2.2.2\n")?.ip == "1.1.1.1")
    val src = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/core/ExitIp.kt").readText()
    check("exit: the probe names the server by address (no name lookup) and checks its certificate",
        src.contains("\"1.1.1.1\"") && src.contains("\"2606:4700:4700::1111\"") && src.contains("getDefaultHostnameVerifier().verify") && !src.contains("www.cloudflare.com"))
}

private fun sleepTimerTests() {
    val t0 = 1_000_000_000L
    check("sleep: ends after the chosen minutes", SleepTimerPlan.endAt(t0, 60) == t0 + 3_600_000L)
    check("sleep: minutes are kept within 1 and the maximum", SleepTimerPlan.endAt(t0, 0) == t0 + 60_000L && SleepTimerPlan.endAt(t0, 100_000) == t0 + SleepTimerPlan.MAX_MINUTES * 60_000L)
    check("sleep: extend adds 15 minutes to the planned end", SleepTimerPlan.extend(t0 + 600_000L, t0) == t0 + 600_000L + 900_000L)
    check("sleep: extend after the end counts from now", SleepTimerPlan.extend(t0 - 5_000L, t0) == t0 + 900_000L)
    check("sleep: extend never passes the maximum", SleepTimerPlan.extend(t0 + SleepTimerPlan.MAX_MINUTES * 60_000L, t0) == t0 + SleepTimerPlan.MAX_MINUTES * 60_000L)
    check("sleep: time left is never negative", SleepTimerPlan.remainingMs(t0, t0 + 5) == 0L && SleepTimerPlan.remainingMs(t0 + 1000, t0) == 1000L)
    check("sleep: the time left is shown as hours:minutes, rounded up",
        SleepTimerPlan.format(3_600_000L) == "1:00" && SleepTimerPlan.format(59_000L) == "0:01" && SleepTimerPlan.format(0L) == "0:00" &&
        SleepTimerPlan.format(6_300_000L) == "1:45" && SleepTimerPlan.format(-5L) == "0:00" && SleepTimerPlan.format(36_000_000L) == "10:00")
    check("sleep: a saved end only counts while it is ahead", SleepTimerPlan.stillAhead(t0 + 1, t0) && !SleepTimerPlan.stillAhead(t0, t0) && !SleepTimerPlan.stillAhead(t0 - 1, t0))
    check("sleep: every preset is within the maximum", SleepTimerPlan.PRESET_MINUTES.all { it in 1..SleepTimerPlan.MAX_MINUTES } && SleepTimerPlan.DEFAULT_MINUTES in SleepTimerPlan.PRESET_MINUTES)
    val svc = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/core/SleepTimer.kt").readText()
    check("sleep: one inexact alarm, no timers or wake locks of ours",
        svc.contains("setAndAllowWhileIdle") && !svc.contains("setExact") && !svc.contains("WakeLock") && !svc.contains("Handler(") && !svc.contains("Timer("))
}

private fun backupTests() {
    fun entries() = listOf(
        PrefEntry("mode", PrefType.STRING, "VPN"), PrefEntry("kill_switch", PrefType.BOOL, false), PrefEntry("mtu", PrefType.INT, 1380),
        PrefEntry("direct_rules", PrefType.SET, listOf("a.example", "10.0.0.0/8")), PrefEntry("ui_theme_id", PrefType.STRING, "aurora"),
        PrefEntry("selected_packages", PrefType.SET, listOf("com.x.y"))
    )
    check("backup: settings are sorted into parts by name",
        BackupKeys.partOf("mode") == BackupPart.SETTINGS && BackupKeys.partOf("dns_resolvers") == BackupPart.SETTINGS &&
        BackupKeys.partOf("direct_rules") == BackupPart.ROUTING && BackupKeys.partOf("block_rules") == BackupPart.ROUTING &&
        BackupKeys.partOf("app_selection_mode") == BackupPart.ROUTING && BackupKeys.partOf("selected_packages") == BackupPart.ROUTING &&
        BackupKeys.partOf("ui_dark_mode") == BackupPart.APPEARANCE && BackupKeys.partOf("storage_max_age_days") == BackupPart.SETTINGS)
    val encoded = BackupKeys.encode(entries())
    val back = BackupKeys.decode(MiniJson.parse(MiniJson.write(encoded)))
    check("backup: entries survive writing and reading, with their types",
        back.size == 6 && back[0].value == "VPN" && back[1].value == false && back[2].value == 1380 && (back[3].value as List<*>).size == 2 && back[3].type == PrefType.SET)
    val hostile = MiniJson.parse("""[{"k":"Bad Key!","t":"s","v":"x"},{"k":"mtu","t":"s","v":9},{"k":"dns_resolvers","t":"ss","v":[1,2]},{"k":"mtu","t":"i","v":99999999999},{"k":"x","t":"zz","v":1},{"k":"mode","t":"s","v":"VPN"},"junk",{"k":"direct_rules","t":"ss","v":["ok"]}]""")
    val clean = BackupKeys.decode(hostile)
    check("backup: malformed or mistyped entries are dropped, good ones kept", clean.size == 2 && clean[0].key == "mode" && clean[0].value == "VPN" && clean[1].key == "direct_rules")
    check("backup: a value that is not a list of texts is dropped", BackupKeys.decode(MiniJson.parse("""[{"k":"direct_rules","t":"ss","v":"a"}]""")).isEmpty())

    val usage = "v1\n2026-11-07,1,2,3,4,5,6,7,8,9\n2026-11-08,10,20,30,40,50,60,70,80,90\n"
    val secrets = linkedMapOf<String, Any?>("links" to LinkProfiles.encode(LinkProfileBook(listOf(LinkProfile("a", "Mine", "vless://u@h:1#x")), "a")), "ztSecret" to "s3cret")
    val doc = BackupDoc(1_731_100_000_000L, "1.16.0", linkedMapOf(
        BackupPart.SETTINGS to BackupKeys.encode(entries().filter { BackupKeys.partOf(it.key) == BackupPart.SETTINGS }),
        BackupPart.USAGE to usage, BackupPart.SECRETS to secrets))

    val plain = BackupFile.write(doc, null)
    val rp = BackupFile.read(plain, null)
    check("backup: a plain file reads back with every chosen part",
        rp is BackupRead.Ok && rp.doc.createdMs == doc.createdMs && rp.doc.appVersion == "1.16.0" && rp.doc.parts.keys == doc.parts.keys &&
        UsageLedger.parse(rp.doc.parts[BackupPart.USAGE] as String).all().size == 2)
    check("backup: a plain file is not marked encrypted", !BackupFile.isEncrypted(plain))

    val enc = BackupFile.write(doc, "correct horse", iterations = 1_000)
    // Markers must not turn up in random base64 by chance: a bare "VPN" did, about once in a hundred runs.
    check("backup: an encrypted file shows none of its content", BackupFile.isEncrypted(enc) && !enc.contains("s3cret") && !enc.contains("vless://") && !enc.contains("2026-11-08") && plain.contains("\"VPN\"") && !enc.contains("\"VPN\""))
    check("backup: an encrypted file asks for the password", BackupFile.read(enc, null) is BackupRead.NeedsPassword && BackupFile.read(enc, "") is BackupRead.NeedsPassword)
    check("backup: the wrong password opens nothing", BackupFile.read(enc, "wrong") is BackupRead.WrongPasswordOrDamaged)
    val re = BackupFile.read(enc, "correct horse")
    check("backup: the right password gives the same content",
        re is BackupRead.Ok && re.doc.parts.keys == doc.parts.keys && (re.doc.parts[BackupPart.SECRETS] as Map<*, *>)["ztSecret"] == "s3cret" &&
        BackupKeys.decode(re.doc.parts[BackupPart.SETTINGS]).any { it.key == "mode" && it.value == "VPN" })
    check("backup: two files of the same content differ (fresh salt and nonce)", enc != BackupFile.write(doc, "correct horse", iterations = 1_000))
    val dataAt = enc.indexOf("\"data\": \"") + 9
    val tampered = enc.substring(0, dataAt + 5) + (if (enc[dataAt + 5] == 'A') 'B' else 'A') + enc.substring(dataAt + 6)
    check("backup: a changed file is refused even with the right password", BackupFile.read(tampered, "correct horse") is BackupRead.WrongPasswordOrDamaged)
    check("backup: an absurd iteration count is refused (no free CPU burn)",
        BackupFile.read(enc.replace("\"iter\": 1000", "\"iter\": 2000000000"), "correct horse") is BackupRead.Invalid)

    check("backup: other files are refused", BackupFile.read("hello", null) is BackupRead.Invalid && BackupFile.read("{}", null) is BackupRead.Invalid &&
        BackupFile.read("""{"app":"other","format":1,"parts":{}}""", null) is BackupRead.Invalid &&
        BackupFile.read("""{"app":"madshield-backup","format":99,"parts":{}}""", null) is BackupRead.Invalid)
    val newer = BackupFile.read("""{"app":"madshield-backup","format":1,"created":5,"parts":{"settings":[],"hologram":{"x":1}}}""", null)
    check("backup: a part this version does not know is skipped, the rest still restores", newer is BackupRead.Ok && newer.doc.parts.keys == setOf(BackupPart.SETTINGS))
    check("backup: a file that is far too big is not even parsed", BackupFile.read("x".repeat(BackupFile.MAX_FILE_BYTES + 1), null) is BackupRead.Invalid)

    val cur = listOf(DayUsage("2026-11-06", wifiUp = 1), DayUsage("2026-11-08", wifiUp = 5))
    val inc = listOf(DayUsage("2026-11-08", wifiUp = 9), DayUsage("2026-11-09", wifiUp = 2))
    val merged = UsageMerge.merge(cur, inc)
    check("backup: usage days of the file replace the same days, others stay, nothing is added twice",
        merged.map { it.day } == listOf("2026-11-06", "2026-11-08", "2026-11-09") && merged[1].wifiUp == 9L && merged[0].wifiUp == 1L)
    check("backup: restoring the same usage twice changes nothing", UsageMerge.merge(merged, inc) == merged)

    val have = LinkProfileBook(listOf(LinkProfile("a", "Mine", "vless://one"), LinkProfile("b", "Other", "vless://two")), "b")
    val inb = LinkProfileBook(listOf(LinkProfile("a", "Mine copy", "vless://three"), LinkProfile("c", "Same as b", "vless://two"), LinkProfile("d", "New", "vless://four")), "a")
    val m = LinkBookMerge.merge(have, inb)
    check("backup: restored links are added, a link already saved is not doubled, ids never clash",
        m.profiles.size == 4 && m.profiles.map { it.id }.toSet().size == 4 && m.profiles.count { it.link == "vless://two" } == 1 && m.profiles.any { it.link == "vless://three" })
    check("backup: the active link stays what it was", m.activeId == "b")
    val none = LinkBookMerge.merge(LinkProfileBook(), inb)
    check("backup: with none active the backup's active link takes over", none.active?.link == "vless://three")
    check("backup: restoring the same links twice adds nothing", LinkBookMerge.merge(m, inb).profiles.size == m.profiles.size)

    val store = java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/core/SettingsStore.kt").readText()
    check("backup: a restore writes only keys the app knows, each with its own type", store.contains("backupStringKeys[e.key]") && store.contains("backupSetKeys[e.key]") && store.contains("PrefType.LONG -> Unit"))
    check("backup: the usage-running check keeps the service's file safe", java.io.File(System.getenv("MADSHIELD_ROOT") ?: ".", "app/src/main/java/com/madshield/app/core/BackupStore.kt").readText().contains("if (!allowUsage)"))

}

// update59: UdpProbe against a fake SOCKS5 server (loopback only): answers, refuses, or swallows the datagrams.
fun udpProbeTests() {
    class Fake(val mode: String) : AutoCloseable {
        val tcp = java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
        val udp = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        @Volatile var datagrams = 0
        init {
            Thread {
                try {
                    while (true) {
                        val c = tcp.accept()
                        Thread {
                            try {
                                val i = c.getInputStream(); val o = c.getOutputStream()
                                val g = ByteArray(3); i.read(g); o.write(byteArrayOf(5, 0)); o.flush()
                                val req = ByteArray(10); var n = 0
                                while (n < 10) { val r = i.read(req, n, 10 - n); if (r < 0) return@Thread; n += r }
                                if (mode == "refuse") { o.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush(); c.close(); return@Thread }
                                val pt = udp.localPort
                                o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (pt shr 8).toByte(), (pt and 0xff).toByte())); o.flush()
                                while (i.read() >= 0) { }
                            } catch (_: Exception) { }
                        }.start()
                    }
                } catch (_: Exception) { }
            }.apply { isDaemon = true }.start()
            Thread {
                try {
                    val buf = ByteArray(1500)
                    while (true) {
                        val p = java.net.DatagramPacket(buf, buf.size); udp.receive(p)
                        datagrams++
                        if (mode != "answer") continue
                        val payload = UdpProbe.payloadOf(buf, p.length) ?: continue
                        val resp = payload.copyOf()
                        resp[2] = (resp[2].toInt() or 0x80).toByte()       // QR
                        resp[7] = 1                                          // ANCOUNT = 1
                        val back = UdpProbe.datagram(byteArrayOf(1, 1, 1, 1), 53, resp)
                        udp.send(java.net.DatagramPacket(back, back.size, p.socketAddress))
                    }
                } catch (_: Exception) { }
            }.apply { isDaemon = true }.start()
        }
        override fun close() { runCatching { tcp.close() }; runCatching { udp.close() } }
    }

    check("udp probe: request and datagram bytes",
        UdpProbe.associateRequest().toList() == listOf<Byte>(5, 3, 0, 1, 0, 0, 0, 0, 0, 0) &&
        UdpProbe.datagram(byteArrayOf(1, 1, 1, 1), 53, byteArrayOf(9)).toList() == listOf<Byte>(0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 9))
    check("udp probe: payload of a datagram, fragments and junk are refused",
        UdpProbe.payloadOf(UdpProbe.datagram(byteArrayOf(1, 1, 1, 1), 53, byteArrayOf(7, 8)), 12)!!.toList() == listOf<Byte>(7, 8) &&
        UdpProbe.payloadOf(byteArrayOf(0, 0, 1, 1, 1, 1, 1, 1, 0, 53, 7), 11) == null && UdpProbe.payloadOf(byteArrayOf(1, 2, 3), 3) == null)
    check("udp probe: relay address, 'any' means the SOCKS host",
        UdpProbe.relayAddress(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0x30, 0x39), "127.0.0.1")?.let { it.hostString == "127.0.0.1" && it.port == 12345 } == true &&
        UdpProbe.relayAddress(byteArrayOf(5, 0, 0, 1, 10, 0, 0, 2, 0, 80), "127.0.0.1")?.hostString == "10.0.0.2" &&
        UdpProbe.relayAddress(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0), "127.0.0.1") == null)

    Fake("answer").use { f ->
        val r = UdpProbe.run("127.0.0.1", f.tcp.localPort, null, 800)
        check("udp probe: an answered query is OK with the first resolver", r.kind == UdpProbe.Kind.OK && r.resolver == "1.1.1.1" && r.line().startsWith("UDP works"))
    }
    Fake("refuse").use { f ->
        val r = UdpProbe.run("127.0.0.1", f.tcp.localPort, null, 800)
        check("udp probe: code 7 is REFUSED and explains itself", r.kind == UdpProbe.Kind.REFUSED && r.code == 7 && r.line().contains("UDP is off"))
    }
    Fake("silent").use { f ->
        val r = UdpProbe.run("127.0.0.1", f.tcp.localPort, null, 300)
        check("udp probe: accepted but never answered is NO_REPLY after 4 datagrams", r.kind == UdpProbe.Kind.NO_REPLY && f.datagrams == 4)
    }
    val dead = java.net.ServerSocket(0).use { it.localPort }
    check("udp probe: nothing listening is ERROR", UdpProbe.run("127.0.0.1", dead, null, 300).kind == UdpProbe.Kind.ERROR)
}

/** update60: the MTU test, against a fake SOCKS5 server that answers only datagrams up to a size, or only some kinds of query. */
fun mtuProbeTests() {
    class Fake(val mode: String, val maxLen: Int = 5000) : AutoCloseable {
        val tcp = java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
        val udp = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        init {
            Thread {
                try {
                    while (true) {
                        val c = tcp.accept()
                        Thread {
                            try {
                                val i = c.getInputStream(); val o = c.getOutputStream()
                                val g = ByteArray(3); i.read(g); o.write(byteArrayOf(5, 0)); o.flush()
                                val req = ByteArray(10); var n = 0
                                while (n < 10) { val r = i.read(req, n, 10 - n); if (r < 0) return@Thread; n += r }
                                if (mode == "refuse") { o.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush(); c.close(); return@Thread }
                                val pt = udp.localPort
                                o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (pt shr 8).toByte(), (pt and 0xff).toByte())); o.flush()
                                while (i.read() >= 0) { }
                            } catch (_: Exception) { }
                        }.start()
                    }
                } catch (_: Exception) { }
            }.apply { isDaemon = true }.start()
            Thread {
                try {
                    val buf = ByteArray(1600)
                    while (true) {
                        val p = java.net.DatagramPacket(buf, buf.size); udp.receive(p)
                        if (mode == "silent") continue
                        val payload = UdpProbe.payloadOf(buf, p.length) ?: continue
                        if (payload.size > maxLen) continue
                        val hasOpt = payload[11].toInt() == 1
                        var qEnd = 12; while (payload[qEnd].toInt() != 0) qEnd += 1 + (payload[qEnd].toInt() and 0xff)
                        val optCode = if (hasOpt) ((payload[qEnd + 1 + 4 + 11].toInt() and 0xff) shl 8) or (payload[qEnd + 1 + 4 + 12].toInt() and 0xff) else 0
                        if (mode == "plain-only" && hasOpt) continue
                        if (mode == "local-only" && optCode == 12) continue
                        val resp = payload.copyOf()
                        resp[2] = (resp[2].toInt() or 0x80).toByte()
                        resp[7] = 1
                        val back = UdpProbe.datagram(byteArrayOf(1, 1, 1, 1), 53, resp)
                        udp.send(java.net.DatagramPacket(back, back.size, p.socketAddress))
                    }
                } catch (_: Exception) { }
            }.apply { isDaemon = true }.start()
        }
        override fun close() { runCatching { tcp.close() }; runCatching { udp.close() } }
    }

    val q = MtuProbe.paddedQuery("cloudflare.com", 0x1234, 900)
    check("mtu probe: a padded query has exactly the asked size, an OPT record and the same id",
        q.size == 900 && q[11].toInt() == 1 && q[0].toInt() == 0x12 && q[1].toInt() == 0x34 && MtuProbe.paddedQuery("cloudflare.com", 1, 10).size == DnsProbe.buildQuery("cloudflare.com", 1).size + 15)
    check("mtu probe: the OPT record's lengths add up",
        run {
            val plain = DnsProbe.buildQuery("cloudflare.com", 1).size
            val rdlen = ((q[plain + 9].toInt() and 0xff) shl 8) or (q[plain + 10].toInt() and 0xff)
            val optLen = ((q[plain + 13].toInt() and 0xff) shl 8) or (q[plain + 14].toInt() and 0xff)
            plain + 11 + rdlen == q.size && rdlen == optLen + 4 && ((q[plain + 11].toInt() and 0xff) shl 8 or (q[plain + 12].toInt() and 0xff)) == 12
        })
    check("mtu probe: the search finds the edge, a ceiling and a floor",
        MtuProbe.search(600, 1252) { it <= 1100 }.let { it in 1096..1100 } &&
        MtuProbe.search(600, 1252) { true } == 1252 && MtuProbe.search(600, 1252) { false } in 600..604)
    check("mtu probe: limits and the WireGuard MTU that fits",
        MtuProbe.limitFor(1280) == 1252 && MtuProbe.limitFor(1500) == 1472 && MtuProbe.limitFor(1600) == 1472 &&
        MtuProbe.wgMtuFor(1472) == 1420 && MtuProbe.wgMtuFor(1252) == 1200 && MtuProbe.wgMtuFor(1100) == 1040 && MtuProbe.wgMtuFor(1000) == 0)

    Fake("answer", maxLen = 1300).use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1500, null, 300)
        check("mtu probe: finds the largest size that is answered", r.kind == MtuProbe.Kind.OK && r.maxPayload in 1296..1300 && !r.ceiling && r.wgMtu == 1240)
    }
    Fake("answer").use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1280, null, 300)
        check("mtu probe: reaching the tunnel's own limit is a ceiling", r.kind == MtuProbe.Kind.OK && r.maxPayload == 1252 && r.ceiling && r.wgMtu == 1200)
    }
    Fake("local-only", maxLen = 1100).use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1500, null, 300)
        check("mtu probe: when the padding option is not answered a local-use option is tried", r.kind == MtuProbe.Kind.OK && r.maxPayload in 1096..1100)
    }
    Fake("plain-only").use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1500, null, 300)
        check("mtu probe: plain DNS answered but padded queries not is NOT_PADDABLE", r.kind == MtuProbe.Kind.NOT_PADDABLE)
    }
    Fake("silent").use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1500, null, 200)
        check("mtu probe: nothing answered is NO_UDP", r.kind == MtuProbe.Kind.NO_UDP)
    }
    Fake("refuse").use { f ->
        val r = MtuProbe.run("127.0.0.1", f.tcp.localPort, 1500, null, 300)
        check("mtu probe: code 7 is REFUSED", r.kind == MtuProbe.Kind.REFUSED && r.code == 7)
    }
    val dead = java.net.ServerSocket(0).use { it.localPort }
    check("mtu probe: nothing listening is ERROR, a tiny tunnel MTU is ERROR", MtuProbe.run("127.0.0.1", dead, 1500, null, 200).kind == MtuProbe.Kind.ERROR &&
        MtuProbe.run("127.0.0.1", dead, 500, null, 200).kind == MtuProbe.Kind.ERROR)

    // the WireGuard MTU setting
    val h2 = EngineConfig(engineKind = EngineKind.WARP, protocol = Protocol.MASQUE_H2, mtu = 1500)
    check("wg mtu: MASQUE over HTTP/2 may use 1500, over HTTP/3 it stays capped at 1400",
        h2.effectiveMtu == 1500 && h2.copy(protocol = Protocol.MASQUE_H3).effectiveMtu == 1400)
    val sb = h2.copy(privacyChain = PrivacyChain.SINGBOX)
    check("wg mtu: it asks for a reconnect with a custom chain only", sb.restartKey() != sb.copy(wgMtu = 1420).restartKey() && h2.restartKey() == h2.copy(wgMtu = 1420).restartKey())
}

// update62: handshake from abroad, SNI check, several SNIs, opener, certificate check, Gool through NAT64
fun handshakeTests() {
    val h3 = EngineConfig(protocol = Protocol.MASQUE_H3)
    fun env(c: EngineConfig, url: String? = null) = EngineEnvironment.build(
        c, "/x/aether.toml", "/tmp", null, emptyMap(), "/n/libpsiphon.so", "/d",
        FrontPlan.of(c.effectiveChain, c.dohActive, false, c.socksPort), url, "/n/libpsiphon.so"
    )
    val newKeys = setOf("AETHER_HANDSHAKE_VIA", "AETHER_NAT64", "AETHER_OPENER", "AETHER_TLS_VERIFY", "AETHER_INSECURE", "AETHER_SNI_CHECK")
    check("update62: defaults add no new variable for any protocol", Protocol.entries.all { p -> env(EngineConfig(protocol = p)).keys.none { it in newKeys } })

    val nat = h3.copy(handshakeVia = HandshakeVia.NAT64)
    check("handshake: NAT64 any country, or one", env(nat)["AETHER_HANDSHAKE_VIA"] == "nat64" &&
        env(nat.copy(handshakeNat64 = "DE"))["AETHER_HANDSHAKE_VIA"] == "nat64:DE" && env(nat.copy(handshakeNat64 = "XX"))["AETHER_HANDSHAKE_VIA"] == "nat64")
    check("handshake: needs HTTP/3", listOf(Protocol.MASQUE_H2, Protocol.WIREGUARD, Protocol.SMART, Protocol.GOOL_CLASSIC).all {
        env(nat.copy(protocol = it)).containsKey("AETHER_HANDSHAKE_VIA").not()
    })
    check("handshake: Gool only when its outer hop is HTTP/3",
        !env(nat.copy(protocol = Protocol.GOOL, masqueHttp2 = true)).containsKey("AETHER_HANDSHAKE_VIA") &&
            env(nat.copy(protocol = Protocol.GOOL, masqueHttp2 = false))["AETHER_HANDSHAKE_VIA"] == "nat64")
    check("handshake: never with the Foxy engine", Handshake.effective(nat.copy(engineKind = EngineKind.FIREFOX)) == HandshakeVia.OFF)
    check("handshake: IPv6-only is turned into IPv4", env(nat.copy(ipMode = "v6"))["AETHER_IP"] == "v4" &&
        env(h3.copy(ipMode = "v6"))["AETHER_IP"] == "v6" && env(nat.copy(ipMode = "both"))["AETHER_IP"] == "both")
    val psi = env(h3.copy(handshakeVia = HandshakeVia.PSIPHON, handshakeRegion = "nl"))
    check("handshake: Psiphon gets the country, the binary and the Go limits", psi["AETHER_HANDSHAKE_VIA"] == "NL" &&
        psi["AETHER_PSIPHON_BIN"] == "/n/libpsiphon.so" && psi["GOMAXPROCS"] == Chain.GO_MAX_PROCS && psi.containsKey("AETHER_PSIPHON").not())
    val link = h3.copy(handshakeVia = HandshakeVia.LINK)
    check("handshake: a link or proxy is passed as its address, and nothing without one",
        env(link, "socks5://u:p@127.0.0.1:4000")["AETHER_HANDSHAKE_VIA"] == "socks5://u:p@127.0.0.1:4000" &&
            env(link).containsKey("AETHER_HANDSHAKE_VIA").not())

    check("handshake: the hardened retry keeps HTTP/3", nat.hardened().let { it.protocol == Protocol.MASQUE_H3 && !it.fragment && it.noizeProfile == "firewall" } &&
        h3.hardened().protocol == Protocol.MASQUE_H2)
    val gool = EngineConfig(protocol = Protocol.GOOL, masqueHttp2 = false, handshakeVia = HandshakeVia.NAT64)
    check("handshake: no classic-Gool or HTTP/2 fallback while it is on",
        !ConnectPolicy.shouldTryClassicGool(gool, "gateway scan failed") && !ConnectPolicy.shouldTryGoolH2(gool, "gateway scan failed") &&
            ConnectPolicy.shouldTryClassicGool(gool.copy(handshakeVia = HandshakeVia.OFF), "gateway scan failed"))
    check("handshake: a first connection gets more time", ConnectPolicy.firstPassTimeoutMs(nat) == ConnectPolicy.firstPassTimeoutMs(h3) + 60_000L &&
        ConnectPolicy.firstPassTimeoutMs(link) == ConnectPolicy.firstPassTimeoutMs(h3) + 45_000L)

    val natDe = nat.copy(handshakeNat64 = "DE")
    check("update63: NAT64 in Germany also gets Psiphon, its Go limits and more time", env(natDe)["AETHER_PSIPHON_BIN"] == "/n/libpsiphon.so" &&
        env(natDe)["GOMAXPROCS"] == Chain.GO_MAX_PROCS &&
        ConnectPolicy.firstPassTimeoutMs(natDe) == ConnectPolicy.firstPassTimeoutMs(h3) + ConnectPolicy.PSIPHON_ALLOWANCE_MS + 60_000L)
    check("update63: the other NAT64 choices do not", listOf("", "NL", "FI", "GB", "US", "SI").all {
        !env(nat.copy(handshakeNat64 = it)).containsKey("AETHER_PSIPHON_BIN")
    })
    check("update63: every listed NAT64 country reaches the core", Handshake.NAT64_COUNTRIES.all {
        env(nat.copy(handshakeNat64 = it))["AETHER_HANDSHAKE_VIA"] == "nat64:$it"
    } && Handshake.NAT64_COUNTRIES.containsAll(Handshake.NAT64_UNSURE))

    val two = nat.copy(engineKind = EngineKind.MASQUE2, protocol = Protocol.WIREGUARD)
    check("handshake: MASQUE-2 moves too, whatever the WARP protocol says", Handshake.effective(two) == HandshakeVia.NAT64 &&
        Handshake.envValue(two.copy(handshakeNat64 = "DE"), null) == "nat64:DE" &&
        Handshake.envValue(two.copy(handshakeVia = HandshakeVia.LINK), "socks5://u:p@127.0.0.1:1") == "socks5://u:p@127.0.0.1:1")
    check("handshake: MASQUE-2 has no Psiphon, neither as a way nor standing by",
        HandshakeVia.PSIPHON !in Handshake.choices(EngineKind.MASQUE2) && HandshakeVia.PSIPHON in Handshake.choices(EngineKind.WARP) &&
            Handshake.effective(two.copy(handshakeVia = HandshakeVia.PSIPHON)) == HandshakeVia.OFF &&
            !Handshake.psiphonStandsBy(two.copy(handshakeNat64 = "DE")))
    check("handshake: MASQUE-2 gets the same extra time",
        ConnectPolicy.firstPassTimeoutMs(two) == ConnectPolicy.firstPassTimeoutMs(two.copy(handshakeVia = HandshakeVia.OFF)) + 60_000L &&
            ConnectPolicy.firstPassTimeoutMs(two.copy(handshakeNat64 = "DE")) == ConnectPolicy.firstPassTimeoutMs(two))

    check("handshake: proxy forms", Handshake.normalizeProxy("127.0.0.1:1080") == "socks5://127.0.0.1:1080" &&
        Handshake.normalizeProxy(" HTTP://u:p%40ss@example.com:8080/ ") == "http://u:p%40ss@example.com:8080" &&
        Handshake.normalizeProxy("socks5://[2001:db8::1]:1080") == "socks5://[2001:db8::1]:1080")
    check("handshake: bad proxies are refused", listOf("", "example.com", "https://a:1", "ftp://a:1", "a:0", "a:70000", "a b:1", "2001:db8::1:1080", "socks5://:1080")
        .all { Handshake.normalizeProxy(it) == null })
    check("handshake: the login never reaches a log", Handshake.redact("socks5://user:secret@127.0.0.1:1") == "socks5://***@127.0.0.1:1" &&
        Handshake.redact("nat64:DE") == "nat64:DE" && !HandshakeSecrets(link = "vless://secret", proxy = "a:b@c:1").toString().contains("secret"))

    check("handshake: a change asks for a reconnect only where it is used",
        nat.restartKey() != h3.restartKey() && nat.restartKey() != nat.copy(handshakeNat64 = "DE").restartKey() &&
            h3.restartKey() == h3.copy(handshakeNat64 = "DE", handshakeRegion = "NL", handshakeProxyRev = 3, goolNat64 = "NL").restartKey() &&
            EngineConfig(protocol = Protocol.WIREGUARD).let { it.restartKey() == it.copy(handshakeVia = HandshakeVia.NAT64, opener = "stun").restartKey() })

    check("opener: sent for HTTP/3 only", env(h3.copy(opener = "stun"))["AETHER_OPENER"] == "stun" &&
        !env(h3.copy(protocol = Protocol.MASQUE_H2, opener = "stun")).containsKey("AETHER_OPENER") &&
        !env(h3.copy(opener = "nonsense")).containsKey("AETHER_OPENER"))
    check("gool exit: sent for Gool only", env(EngineConfig(protocol = Protocol.GOOL, goolNat64 = "NL"))["AETHER_NAT64"] == "NL" &&
        env(EngineConfig(protocol = Protocol.GOOL, goolNat64 = "off"))["AETHER_NAT64"] == "off" && !env(h3.copy(goolNat64 = "NL")).containsKey("AETHER_NAT64"))
    check("certificate check: on, off, or left to the core", env(h3.copy(certCheck = CertCheck.ON))["AETHER_TLS_VERIFY"] == "1" &&
        env(h3.copy(certCheck = CertCheck.OFF)).let { it["AETHER_TLS_VERIFY"] == "0" && it["AETHER_INSECURE"] == "1" })

    check("sni list: written with commas, spaces or lines", MasqueSni.normalizeList("A.example.com, b.example.com\nc.example.com a.example.com") ==
        "a.example.com,b.example.com,c.example.com")
    check("sni list: one bad piece refuses the whole list", MasqueSni.normalizeList("a.example.com, 1.1.1.1") == null && MasqueSni.normalizeList(" ") == null &&
        MasqueSni.normalizeList((1..17).joinToString(",") { "h$it.example.com" }) == null)
    check("sni list: reaches the core joined", env(h3.copy(masqueSni = "a.example.com,b.example.com"))["AETHER_MASQUE_SNI"] == "a.example.com,b.example.com" &&
        MasqueSni.kindOf("a.example.com,b.example.com") == MasqueSni.Kind.CUSTOM)

    val names = SniCheck.candidates("example.org,www.cloudflare.com")
    check("sni check: the core's names, WARP's and the user's, once each", names.size == SniCheck.POOL.size + 2 && names.distinct() == names &&
        MasqueSni.WARP_CLIENT in names && "example.org" in names && names.all { MasqueSni.normalize(it) == it })
    var st = SniCheck.State(running = true)
    for (line in listOf("[t INFO  aether] Aether v2.5.0", "[t INFO  aether::modes::snicheck] [sni-check] start 3",
        "[t INFO  x] [sni-check] ok b.example.com 900", "[t INFO  x] [sni-check] fail c.example.com", "[t INFO  x] [sni-check] ok a.example.com 450")) st = SniCheck.feed(st, line)
    check("sni check: lines are read and ranked fastest first, failures last", st.total == 3 && st.running && !st.finished &&
        st.ranked.map { it.name } == listOf("a.example.com", "b.example.com", "c.example.com") && st.fastest?.ms == 450L)
    st = SniCheck.feed(st, "[t INFO  x] [sni-check] done")
    check("sni check: done ends it", st.finished && !st.running)
    val ce = SniCheck.env(EngineConfig(protocol = Protocol.GOOL, masqueHttp2 = true, masqueSni = "x.example.com", handshakeVia = HandshakeVia.NAT64,
        privacyChain = PrivacyChain.PSIPHON, opener = "stun", certCheck = CertCheck.ON), "/x/aether.toml", "/tmp", emptyMap(), listOf("a.example.com", "b.example.com"))
    check("sni check: a plain MASQUE run over the chosen carrier", ce["AETHER_PROTOCOL"] == "masque" && ce["AETHER_MASQUE_HTTP2"] == "1" &&
        ce["AETHER_SNI_CHECK"] == "a.example.com,b.example.com" && ce["AETHER_TLS_VERIFY"] == "1" &&
        listOf("AETHER_MASQUE_SNI", "AETHER_HANDSHAKE_VIA", "AETHER_PSIPHON", "AETHER_ROUTES_FILE", "AETHER_EXIT_LOC").none { it in ce })

    // the helper: no WARP under it, a login, its own resolver for a server name
    val vless = ProxyLink.parse("vless://11111111-2222-3333-4444-555555555555@server.example.com:443?type=ws&security=tls&sni=server.example.com&path=%2Fw#h") as LinkParse.Ok
    val helper = MiniJson.parseObject(SingBoxConfig.buildHelper(vless, 4000, "u", "p", "192.0.2.53"))!!
    val out = (helper["outbounds"] as List<*>).map { it as Map<*, *> }
    val inbound = (helper["inbounds"] as List<*>).single() as Map<*, *>
    check("helper: one outbound straight from the line, behind a login on localhost", out.size == 1 && out[0]["tag"] == "proxy" && !out[0].containsKey("detour") &&
        out[0]["domain_resolver"] == "dns-direct" && inbound["listen"] == "127.0.0.1" && (inbound["users"] as List<*>).size == 1)
    val root = System.getenv("MADSHIELD_ROOT") ?: "."
    val wg = ProxyLink.parse("wireguard://${"A".repeat(43)}%3D@wg.example.com:51820?publickey=${"B".repeat(43)}%3D&address=10.0.0.2%2F32&keepalive=25#w")
    check("helper: the fake WireGuard link parses", wg is LinkParse.Ok)
    if (wg is LinkParse.Ok) {
        val text = SingBoxConfig.buildHelper(wg, 4000, "u", "p", "192.0.2.53")
        check("helper: WireGuard is an endpoint without keepalive", text.contains("\"endpoints\"") && !text.contains("persistent_keepalive_interval"))
    }
    for ((name, link) in listOf("helper-vless.json" to vless, "helper-wireguard.json" to wg as? LinkParse.Ok)) {
        if (link == null) continue
        val text = SingBoxConfig.buildHelper(link, 4000, "0123456789abcdef", "fedcba9876543210", "192.0.2.53")
        val f = java.io.File(java.io.File(root, "tests/pure/golden"), name)
        if (System.getenv("UPDATE_GOLDEN") == "1") f.writeText(text)
        check("golden: $name matches the builder", f.isFile && f.readText() == text)
    }
}
