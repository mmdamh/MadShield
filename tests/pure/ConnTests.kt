import com.madshield.app.core.*

/** Tests of the Connections page's pure parts: per-row rates, TCP and UDP rows merged, refused requests per protocol. */
fun connectionViewTests() {
    fun row(id: Long, up: Long, down: Long, proto: ConnProto = ConnProto.TCP, route: RouteAction = RouteAction.PROXY, age: Long = 1000L) =
        ConnView(id, "h$id.example", true, 443, route, age, up, down, 1, proto)

    // ---------------------------------------------------------------- ConnRates
    val r = ConnRates()
    val first = r.update(listOf(row(1, 1000, 5000)), 10_000L)
    check("rates: the first snapshot has no rate yet", first[ConnRates.key(row(1, 0, 0))] == ConnRates.Rate(0, 0))
    val second = r.update(listOf(row(1, 3000, 15000), row(2, 500, 0)), 12_000L)
    check("rates: bytes since the last snapshot per second (2000 B up and 10000 B down in 2 s)", second[ConnRates.key(row(1, 0, 0))] == ConnRates.Rate(1000, 5000))
    check("rates: a row that is new has no rate yet", second[ConnRates.key(row(2, 0, 0))] == ConnRates.Rate(0, 0))
    check("rates: TCP id 1 and UDP id 1 are different rows", ConnRates.key(row(1, 0, 0)) != ConnRates.key(row(1, 0, 0, ConnProto.UDP)))
    val third = r.update(listOf(row(1, 100, 100)), 13_000L)
    check("rates: a total that went down (counters restarted) is 0, never negative", third[ConnRates.key(row(1, 0, 0))] == ConnRates.Rate(0, 0))
    r.reset()
    val afterReset = r.update(listOf(row(1, 9000, 9000)), 20_000L)
    check("rates: after reset the next snapshot starts again", afterReset[ConnRates.key(row(1, 0, 0))] == ConnRates.Rate(0, 0))
    val same = r.update(listOf(row(1, 9000, 9000)), 20_000L)
    check("rates: two snapshots at the same instant do not divide by zero", same[ConnRates.key(row(1, 0, 0))] == ConnRates.Rate(0, 0))

    // ---------------------------------------------------------------- withFlows
    val tcp = ConnSnapshot(
        active = listOf(row(1, 0, 0, age = 5000), row(2, 0, 0, route = RouteAction.DIRECT, age = 100)),
        blocked = emptyList(), vpnCount = 1, directCount = 1, blockedTotal = 3
    )
    check("flows: with no UDP flow the snapshot is the same object", tcp.withFlows(emptyList()) === tcp)
    val merged = tcp.withFlows(listOf(row(1L shl 40, 10, 20, ConnProto.UDP, age = 800), row((1L shl 40) + 1, 1, 1, ConnProto.UDP, RouteAction.DIRECT, age = 30)))
    check("flows: TCP and UDP rows are listed together, newest first", merged.active.map { it.ageMs } == listOf(30L, 100L, 800L, 5000L))
    check("flows: the route counts include the UDP flows", merged.vpnCount == 2 && merged.directCount == 2)
    check("flows: the refused total is unchanged", merged.blockedTotal == 3L)
    check("flows: protocols survive the merge", merged.active.count { it.proto == ConnProto.UDP } == 2 && merged.active.count { it.proto == ConnProto.TCP } == 2)

    // ---------------------------------------------------------------- refused requests per protocol
    val t = ConnTracker()
    t.blocked("ads.example", true, 443)
    t.blocked("ads.example", true, 443, ConnProto.UDP)
    t.blocked("ads.example", true, 443, ConnProto.UDP)
    val snap = t.snapshot()
    check("blocked: the same name and port over TCP and UDP are two rows", snap.blocked.size == 2)
    check("blocked: identical UDP requests fold into one row with a count", snap.blocked.first { it.proto == ConnProto.UDP }.repeat == 2 && snap.blocked.first { it.proto == ConnProto.TCP }.repeat == 1)
    check("blocked: all three are counted in the total", snap.blockedTotal == 3L)

    // ---------------------------------------------------------------- the list while connections come and go
    val busy = ConnTracker()
    val stop = java.util.concurrent.atomic.AtomicBoolean(false)
    val churn = Thread { while (!stop.get()) busy.close(busy.open("h.example", true, 443, RouteAction.PROXY) { }) }
    churn.start()
    val failure = runCatching { repeat(400_000) { busy.snapshot() } }.exceptionOrNull()
    stop.set(true); churn.join()
    check("tracker: reading the list while a connection closes never fails", failure == null)
}
