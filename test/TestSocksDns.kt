package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Rules
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.HealthCheck
import io.github.veerway.transport.Socks5
import io.github.veerway.tunnel.FlowHandler
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.ServerSocket
import java.net.Socket

/** The Socks5 / DnsResolver sections of the old Test.main() (13., 15.-15h., 16.-16c.).
 *  Checks and order verbatim from test/Test.java; the stub helpers live in TestFixtures and the
 *  source pins read through TestSources. */
object TestSocksDns {

    /** (15b) the SOCKS5 happy-path stub - extracted from the Java Runnable because a
     *  Kotlin lambda cannot do the non-local early returns the Java one used. */
    private fun socksHappyPathServer(stub: ServerSocket, socksName: Array<String?>) {
        try {
            val peer = stub.accept()
            val di = DataInputStream(peer.getInputStream())
            val po = peer.getOutputStream()
            if (di.readByte().toInt() != 5) return                                     // VER=5
            val offerN = di.readByte().toInt() and 0xff                                  // NMETHODS
            val offered = ByteArray(offerN); di.readFully(offered)           // 0x00
            if (offerN == 0 || offered[0].toInt() != 0) return                         // must be first
            po.write(byteArrayOf(5, 0)); po.flush()                                     // NOAUTH chosen
            if (di.readByte().toInt() != 5 || di.readByte().toInt() != 1 || di.readByte().toInt() != 0) return  // VER, CONNECT, RESV
            if ((di.readByte().toInt() and 0xff) != 3) return                                     // ATYP = domain
            val nlen = di.readByte().toInt() and 0xff
            val name = ByteArray(nlen)
            di.readFully(name)
            socksName[0] = String(name, Charsets.US_ASCII)
            di.readByte(); di.readByte()                                                // port
            po.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
            po.flush()
        } catch (ignored: Exception) {
        }
    }

    /** (15d) the shared diag responder - extracted from the Java Runnable for the same
     *  non-local-return reason (the catch clause returns out of the loop). */
    private fun diagResponder(front: ServerSocket, hangupFront: ServerSocket,
                              pinnedFrontPeers: MutableList<Socket>) {
        while (true) {                                        // silentFront is reused by 15e
            try {
                val peer = front.accept()
                pinnedFrontPeers.add(peer)
                val po = peer.getOutputStream()
                po.write(byteArrayOf(5, 0))                                       // NOAUTH chosen
                po.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 4, 43))           // CONNECT ok, IPv4
                po.flush()
                if (front === hangupFront) peer.close()   // silent front keeps the pipe open
            } catch (ignored: Exception) { return }
        }
    }

    /** (15j) raw-forwarder probe stub: reads the ClientHello the probe writes, then
     *  answers with `reply`; `split > 0` sends the first `split` bytes, pauses, then
     *  sends the rest - the probe's read loop must reassemble the header. */
    private fun rawProbeFront(reply: ByteArray, split: Int = 0): ServerSocket {
        val front = ServerSocket(0)
        val t = Thread {
            try {
                val peer = front.accept()
                peer.getInputStream().read(ByteArray(4096))          // the ClientHello
                val po = peer.getOutputStream()
                val head = if (split in 1..reply.size - 1) split else reply.size
                po.write(reply, 0, head)
                po.flush()
                if (head < reply.size) {
                    Thread.sleep(500)    // the probe's first read() must see only the head
                    po.write(reply, head, reply.size - head)
                    po.flush()
                }
                Thread.sleep(500)        // hold the peer until the probe closes its side
                peer.close()
            } catch (ignored: Exception) {
            }
        }
        t.isDaemon = true
        t.start()
        return front
    }

    @JvmStatic
    fun run(ctx: TestCtx) {
        // 13. AAAA/HTTPS queries must get an empty NOERROR - never an A
        //     record, never SERVFAIL - so the client retries over IPv4.
        val aaaa = DnsResolver.buildQuery("claude.ai", 28, 0x1234)!!
        TCheck.check("AAAA query type parsed", DnsResolver.queryType(aaaa) == 28, "type=" + DnsResolver.queryType(aaaa))
        TCheck.check("AAAA query name parsed", "claude.ai" == DnsResolver.queryName(aaaa),
            "name=" + DnsResolver.queryName(aaaa))
        val rep = DnsResolver.emptyReply(aaaa)
        TCheck.check("AAAA reply NOERROR", (rep[3].toInt() and 0x0f) == 0, "rcode=" + (rep[3].toInt() and 0x0f))
        TCheck.check("AAAA reply QR set", (rep[2].toInt() and 0x80) != 0, "qr=" + (rep[2].toInt() and 0x80))
        TCheck.check("AAAA reply answer count 0",
            ((rep[6].toInt() and 0xff) shl 8 or (rep[7].toInt() and 0xff)) == 0,
            "ancount=" + ((rep[6].toInt() and 0xff) shl 8 or (rep[7].toInt() and 0xff)))
        TCheck.check("AAAA reply has no A record", DnsResolver.parseARecord(rep, rep.size) == null,
            "parsed=" + DnsResolver.parseARecord(rep, rep.size))
        TCheck.check("AAAA reply echoes txid", ((rep[0].toInt() and 0xff) shl 8 or (rep[1].toInt() and 0xff)) == 0x1234,
            "txid=" + ((rep[0].toInt() and 0xff) shl 8 or (rep[1].toInt() and 0xff)))
        val https = DnsResolver.buildQuery("discord.com", 65, 0x0009)!!
        TCheck.check("HTTPS(65) also empty NOERROR",
            (DnsResolver.emptyReply(https)[3].toInt() and 0x0f) == 0 && DnsResolver.queryType(https) == 65,
            "type=" + DnsResolver.queryType(https))
        TCheck.check("servFail is SERVFAIL", (DnsResolver.servFail(aaaa)[3].toInt() and 0x0f) == 2,
            "rcode=" + (DnsResolver.servFail(aaaa)[3].toInt() and 0x0f))
        val areply = DnsResolver.buildReply(DnsResolver.buildQuery("claude.ai", 1, 0x9999)!!, "203.0.113.7")
        TCheck.check("A reply parses", "203.0.113.7" == DnsResolver.parseARecord(areply, areply.size),
            "ip=" + DnsResolver.parseARecord(areply, areply.size))

        // 13b. buildReply IP validation: "1.2" used to throw IndexOutOfBounds (swallowed
        //      upstream as a silent DNS FAIL, no reply at all) and "999.1.1.1" wrapped
        //      through toByte() to 231.1.1.1. A non-quad IP now yields the empty-packet
        //      shape (the copyHeader precedent); the 0/255 octet boundaries stay valid.
        val brQuery = DnsResolver.buildQuery("claude.ai", 1, 0x9999)!!
        val brBad = listOf("1.2", "999.1.1.1", "1.2.3.4.5", "abc", "").map { DnsResolver.buildReply(brQuery, it).size }
        TCheck.check("buildReply rejects non-quad / out-of-range IPs with an empty packet, not a crash or a wrapped byte",
            brBad.all { it == 0 }, "sizes=" + brBad)
        val brLo = DnsResolver.buildReply(brQuery, "0.0.0.0")
        val brHi = DnsResolver.buildReply(brQuery, "255.255.255.255")
        TCheck.check("buildReply keeps the 0..255 octet boundaries (0.0.0.0 and 255.255.255.255 answer)",
            DnsResolver.parseARecord(brLo, brLo.size) == "0.0.0.0"
                && DnsResolver.parseARecord(brHi, brHi.size) == "255.255.255.255",
            "lo=" + DnsResolver.parseARecord(brLo, brLo.size) + " hi=" + DnsResolver.parseARecord(brHi, brHi.size))

        // 13c. loadStubs: rows whose value is not a dotted quad 0..255 are skipped (the
        //      loose regex used to accept "999.1.1.1" and "1.2"), and a load REPLACES
        //      the table - stale rows from an earlier load must not survive.
        val lsA = DnsResolver()
        lsA.loadStubs("""{"bad1.example":"999.1.1.1","bad2.example":"1.2","ok.example":"203.0.113.9"}""")
        lsA.loadStubs("""{"only.example":"198.51.100.7"}""")
        TCheck.check("loadStubs skips invalid IP rows and a reload clears stale stubs",
            lsA.stubCount() == 1 && lsA.stubFor("only.example") == "198.51.100.7"
                && lsA.stubFor("ok.example") == null && lsA.stubFor("bad1.example") == null,
            "count=" + lsA.stubCount() + " only=" + lsA.stubFor("only.example")
                + " ok=" + lsA.stubFor("ok.example") + " bad1=" + lsA.stubFor("bad1.example"))

        // 13d. stubFor longest match: with overlapping suffixes (.com AND .b.com) the old
        //      loop returned whichever key ConcurrentHashMap happened to iterate first;
        //      the longest matching suffix wins, an exact key still beats any suffix.
        val sf = DnsResolver()
        sf.loadStubs("""{".com":"198.51.100.1",".b.com":"203.0.113.2","x.a.b.com":"192.0.2.9"}""")
        TCheck.check("stubFor picks the longest dot-suffix match, exact key still wins",
            sf.stubFor("a.b.com") == "203.0.113.2" && sf.stubFor("x.a.b.com") == "192.0.2.9"
                && sf.stubFor("other.com") == "198.51.100.1",
            "a.b.com=" + sf.stubFor("a.b.com") + " x.a.b.com=" + sf.stubFor("x.a.b.com")
                + " other.com=" + sf.stubFor("other.com"))

        // 13e. queryName truncation: a label whose octets run past the end of the packet,
        //      or a name with no terminator label, must be null - the old break returned
        //      the partial name ("abc"), routing stubs/rules under a truncated name.
        val qnHead = ByteArray(12)
        qnHead[5] = 1   // QDCOUNT, the name starts at 12
        val qnTrunc = qnHead + byteArrayOf(5, 0x61, 0x62, 0x63)    // label promises 5, only 3 bytes left
        val qnNoTerm = qnHead + byteArrayOf(3, 0x61, 0x62, 0x63)   // full label, no 0 terminator
        TCheck.check("queryName returns null on a truncated label and on a missing terminator",
            DnsResolver.queryName(qnTrunc) == null && DnsResolver.queryName(qnNoTerm) == null,
            "trunc=" + DnsResolver.queryName(qnTrunc) + " noTerm=" + DnsResolver.queryName(qnNoTerm))

        // 13f. buildQuery wire limits (RFC 1035): a label of at most 63 octets, a total
        //      name of at most 255. Over the limit the packet cannot go on the wire
        //      (a 64+ label length byte carries the pointer bits) -> null.
        val bqLongLabel = "a".repeat(64) + ".com"
        val bqMaxLabel = "a".repeat(63) + ".com"
        val bqLongName = (1..5).joinToString(".") { "n".repeat(60) }   // 5 x 61 + 1 = 306 > 255
        val bqOkName = (1..4).joinToString(".") { "n".repeat(60) }     // 4 x 61 + 1 = 245 <= 255
        val bqRound = DnsResolver.buildQuery(bqMaxLabel, 1, 0x1234)
        TCheck.check("buildQuery rejects a >63-byte label and a >255-byte total name, keeps the boundaries",
            DnsResolver.buildQuery(bqLongLabel, 1, 1) == null
                && DnsResolver.buildQuery(bqLongName, 1, 1) == null
                && bqRound != null
                && DnsResolver.buildQuery(bqOkName, 1, 1) != null,
            "longLabel=" + (DnsResolver.buildQuery(bqLongLabel, 1, 1) == null)
                + " longName=" + (DnsResolver.buildQuery(bqLongName, 1, 1) == null)
                + " maxLabel=" + (bqRound != null) + " okName=" + (DnsResolver.buildQuery(bqOkName, 1, 1) != null))
        TCheck.check("buildQuery 63-byte label round-trips through queryName",
            bqRound != null && DnsResolver.queryName(bqRound) == bqMaxLabel,
            "name=" + bqRound?.let { DnsResolver.queryName(it) })

        // 13g. parseARecord len bound: len past msg.size used to index into the array
        //      (AIOOBE in the question-skip loop) - an oversized len is rejected like a runt one.
        val prRunt = ByteArray(12) + byteArrayOf(3, 0x61, 0x62, 0x63)   // name with no terminator, size 16
        TCheck.check("parseARecord rejects len > msg.size instead of indexing past the array",
            DnsResolver.parseARecord(prRunt, 30) == null
                && DnsResolver.parseARecord(areply, areply.size + 16) == null,
            "runt30=" + DnsResolver.parseARecord(prRunt, 30)
                + " over16=" + DnsResolver.parseARecord(areply, areply.size + 16))

        // 15. A SOCKS handshake that fails must close the socket it opened.
        val opened = mutableListOf<Socket>()
        val oldHook = Socks5.protectHook
        Socks5.protectHook = { s -> opened.add(s) }
        val leakProbe = ServerSocket(0)
        val probe = Thread {
            try {
                val peer = leakProbe.accept()
                peer.getOutputStream().write(byteArrayOf(0x09, 0x00)) // invalid SOCKS greeting
                peer.getOutputStream().flush()
            } catch (ignored: Exception) {
            }
        }
        probe.start()
        var threw = false
        try {
            Socks5("127.0.0.1", leakProbe.localPort).connect("example.com", 80)
        } catch (e: Exception) {
            threw = true
        }
        probe.join(5000)
        leakProbe.close()
        Socks5.protectHook = oldHook
        val leaked = opened.isNotEmpty() && !opened[0].isClosed()
        TCheck.check("failed socks handshake closes the socket", threw && !leaked,
            "threw=$threw socketsOpened=" + opened.size + " leaked=$leaked")

        // 15b. The SOCKS5 happy path (greeting, CONNECT with a lowercase
        // domain, full reply read) and the soTimeout cleared before the socket is
        // handed back - the only Socks5 path covered above is the failing one.
        val socksStub = ServerSocket(0)
        val socksName = arrayOfNulls<String>(1)
        val socksServer = Thread { socksHappyPathServer(socksStub, socksName) }
        socksServer.start()
        val via = Socks5("127.0.0.1", socksStub.localPort).connect("Example.COM", 80)
        TCheck.check("socks5 CONNECT uses a lowercase domain and clears soTimeout",
            "example.com" == socksName[0] && via.soTimeout == 0,
            "name=" + socksName[0] + " soTimeout=" + via.soTimeout)
        via.close()
        socksServer.join(5000)
        socksStub.close()

        // 15c. readReply has no branch for an ATYP it cannot parse, so a reply
        // with ATYP=2 must be an explicit error - and the socket must still be closed.
        val atypStub = ServerSocket(0)
        val atypOpened = mutableListOf<Socket>()
        val atypPeers = mutableListOf<Socket>()   // Ping against Cleaner-RST
        val atypServer = Thread {
            try {
                val peer = atypStub.accept()
                atypPeers.add(peer)
                val po = peer.getOutputStream()
                po.write(byteArrayOf(5, 0))                    // NOAUTH chosen
                po.write(byteArrayOf(5, 0, 0, 2))              // CONNECT ok, ATYP=2: nobody knows it
                po.flush()
            } catch (ignored: Exception) {
            }
        }
        atypServer.start()
        val atypPrevHook = Socks5.protectHook
        Socks5.protectHook = { s -> atypOpened.add(s) }
        var atypError: String? = null
        try {
            Socks5("127.0.0.1", atypStub.localPort).connect("example.com", 80)
        } catch (e: Exception) {
            atypError = e.message
        } finally {
            atypStub.close()
        }
        val atypSocketClosed = atypOpened.isNotEmpty() && atypOpened[0].isClosed()
        TCheck.check("unknown ATYP is an error, not a silent connect",
            atypError != null && atypError.contains("ATYP") && atypSocketClosed,
            "error=$atypError closed=$atypSocketClosed")
        Socks5.protectHook = atypPrevHook

        // 15d. A diagnostics probe that throws must close the SOCKS socket it
        // opened, and a relay that accepts TCP but never answers must not hang the
        // diagnostics thread forever. Both fronts are loopback stubs: the first hangs up
        // before saying any TLS, the second stays silent after the CONNECT reply.
        val hangupFront = ServerSocket(0)
        val silentFront = ServerSocket(0)
        val probeSockets = mutableListOf<Socket>()
        val probeHook = Socks5.protectHook
        Socks5.protectHook = { s -> probeSockets.add(s) }
        // Accepted peers are pinged - the JDK17 socket Cleaner closes
        // unreachable sockets; after the last read the responder's local slot
        // dies, and the "silent" peer is closed with an unread ClientHello
        // inside -> RST -> the probe gets "Connection reset" instead of a read timeout
        // (a race from the moment of GC). shared between two responder threads.
        val pinnedFrontPeers = java.util.Collections.synchronizedList(mutableListOf<Socket>())
        for (front in arrayOf(hangupFront, silentFront)) {
            val responder = Thread { diagResponder(front, hangupFront, pinnedFrontPeers) }
            responder.isDaemon = true
            responder.start()
        }
        // ports 1/1/1 are closed on loopback: refused at once, so nothing else in run() stalls
        val diag = Config("127.0.0.1", hangupFront.localPort, silentFront.localPort,
            1, 1, 1, 1, "", "", "127.0.0.1")
        val probeStart = System.currentTimeMillis()
        val diagOut = HealthCheck.run(diag, BuiltinClientHello.get())
        val probeMs = System.currentTimeMillis() - probeStart
        hangupFront.close()
        Socks5.protectHook = probeHook
        // The raw-forwarder probes (relay Tor / relay tpws, ports 1 = refused) open
        // through the same hook now, so their sockets ride the list too: all four
        // sockets the run opened must be closed.
        TCheck.check("a failed diagnostics probe closes every socket it opened - SOCKS fronts and raw branch alike",
            probeSockets.size == 4 && probeSockets.all { it.isClosed() },
            "opened=" + probeSockets.size + " closed=" + probeSockets.map { it.isClosed() })
        // shortcut: 2 * PROBE_TIMEOUT_MS + 10 s slack (connect + the DnsResolver reply budget);
        // a silent relay used to keep run() blocked forever.
        val tpwsLine = diagOut.split("\n")[1]
        TCheck.check("a silent relay times the probe out instead of hanging it",
            tpwsLine.contains("FAIL") && tpwsLine.contains("timed out") && probeMs < 2 * HealthCheck.PROBE_TIMEOUT_MS + 10000,
            "$tpwsLine | run=$probeMs ms")

        // 15e. Follow-up: the same silent front in the Tor slot proves the TLS probe
        // (HealthCheck.tlsThroughSocks) is bounded by its read timeout too - before the fix it
        // read with soTimeout = 0 and a relay that answered CONNECT then nothing, hanging
        // runHeavy forever. Only the probe's own window is timed: the UDP DnsResolver budget
        // is spent after it, so the bound is the timeout itself, not the whole run().
        val tlsSockets = mutableListOf<Socket>()
        Socks5.protectHook = { s -> tlsSockets.add(s) }
        val torLine = arrayOf("")
        val tlsRun = Thread {
            torLine[0] = HealthCheck.run(
                Config("127.0.0.1", silentFront.localPort, 1, 1, 1, 1, 1, "", "", "127.0.0.1"),
                BuiltinClientHello.get()).split("\n")[0]
        }
        tlsRun.start()
        val tlsStart = System.currentTimeMillis()
        // shortcut: 2 * PROBE_TIMEOUT_MS is only the hang net; the loop leaves as soon as the
        // probe closes the socket the hook saw, which is the end of the probe.
        while ((tlsSockets.isEmpty() || !tlsSockets[0].isClosed())
            && System.currentTimeMillis() - tlsStart < 2 * HealthCheck.PROBE_TIMEOUT_MS) Thread.sleep(50)
        val tlsMs = System.currentTimeMillis() - tlsStart
        tlsRun.join(30000)
        silentFront.close()
        Socks5.protectHook = probeHook
        TCheck.check("the TLS probe through a silent relay is bounded by its read timeout",
            torLine[0].contains("FAIL") && torLine[0].contains("timed out")
                && tlsMs > HealthCheck.PROBE_TIMEOUT_MS - 1000 && tlsMs < HealthCheck.PROBE_TIMEOUT_MS + 2000
                && tlsSockets.isNotEmpty() && tlsSockets[0].isClosed(),
            torLine[0] + " | tlsProbe=$tlsMs ms closed=" + (if (tlsSockets.isEmpty()) "n/a" else tlsSockets[0].isClosed()))

        // 15f. Socks5.kt paid 20 s for the TCP connect and another
        //      20 s for the SOCKS greeting (40 s tail per flow, nothing is reused). Both are
        //      now 8000 ms - the ceiling FlowHandler already uses for DIRECT. The bounds are
        //      measured, so reverting either literal to 20000 goes red: the stub really sees
        //      the greeting, really times out and the socket is released. the responder's
        //      soTimeout = 0 after a SUCCESSFUL handshake stays (check 15b still pins it).
        val kfGreetingPeers = mutableListOf<Socket>()
        val kfSilentSocks = TestFixtures.silentFront(kfGreetingPeers, false)
        var kfGreetingErr = ""
        var kfGreetingMs = 0L
        try {
            val kfG0 = System.currentTimeMillis()
            try {
                Socks5("127.0.0.1", kfSilentSocks.localPort).connect("example.com", 80)
            } catch (greetingNeverCame: Exception) {
                kfGreetingErr = greetingNeverCame.toString()
            }
            kfGreetingMs = System.currentTimeMillis() - kfG0
        } finally {
            kfSilentSocks.close()
        }
        val kfGreetingFrontSawClose = kfGreetingPeers.isNotEmpty() && TestFixtures.frontSawClose(kfGreetingPeers[0])
        TCheck.check("a SOCKS front that never answers the greeting is released in ~8 s, not 20 s",
            kfGreetingErr.lowercase().contains("timed out") && kfGreetingMs > 6000
                && kfGreetingMs < 12000 && kfGreetingFrontSawClose,
            "err=$kfGreetingErr ms=$kfGreetingMs frontSawClose=$kfGreetingFrontSawClose")

        // 15g. The connect to the SOCKS/tpws port is bounded by the same 8 s
        //      (was 20 s). shortcut: 192.0.2.1 is TEST-NET-1 (RFC 3330), no host behind it,
        //      so in the oracle container connect() sits until the timeout fires exactly at
        //      the timeout. A NAT that RSTs TEST-NET fails the connect at once with
        //      "Connection refused" instead, so the floor is only asserted when the socket really
        //      black-holed; the < 12000 ceiling is what catches a revert to 20 s either way.
        var kfConnectErr = ""
        val kfC0 = System.currentTimeMillis()
        try {
            Socks5("192.0.2.1", 9).connect("example.com", 80)   // 9 = discard
        } catch (connectStuck: Exception) {
            kfConnectErr = connectStuck.toString()
        }
        val kfConnectMs = System.currentTimeMillis() - kfC0
        val kfConnectErrLc = kfConnectErr.lowercase()
        val kfConnectBlackHoled = kfConnectErrLc.contains("timed out")
        val kfConnectFailedFast = kfConnectErrLc.contains("refused") || kfConnectErrLc.contains("reset")
            || kfConnectErrLc.contains("unreachable")
        TCheck.check("a black-holed SOCKS connect is released in ~8 s, not 20 s",
            (if (kfConnectBlackHoled) kfConnectMs > 6000 else kfConnectFailedFast) && kfConnectMs < 12000,
            "err=$kfConnectErr ms=$kfConnectMs blackHoled=$kfConnectBlackHoled")

        // 15h. Source guard (precedent: check 25e): the 8 s bound now lives in ONE
        //      constant. A companion-object constant is not reachable from the oracle by name at
        //      run time, so the shipped value and the fact that both sites use it are pinned by
        //      text. "8000" must appear exactly once in the file: a literal at either site is the
        //      drift this ticket was asked to remove. The change dropped `private` (the tpws front
        //      gives up on exactly this bound), so the declaration line must stay un-privatised:
        //      a second, private-only timeout would be the drift to avoid.
        val kfSocksSrc = TestSources.kfSocksSrc
        TCheck.check("Socks5 names its handshake bound once, nameable by the tpws path: HANDSHAKE_TIMEOUT_MS = 8000 at both sites",
            kfSocksSrc.lines().any { l -> l.trim().startsWith("const val HANDSHAKE_TIMEOUT_MS = 8000") }
                && kfSocksSrc.contains("connect(InetSocketAddress(host, port), HANDSHAKE_TIMEOUT_MS)")
                && kfSocksSrc.contains("s.soTimeout = HANDSHAKE_TIMEOUT_MS")
                && kfSocksSrc.indexOf("8000") == kfSocksSrc.lastIndexOf("8000"),
            "constant=" + kfSocksSrc.contains("HANDSHAKE_TIMEOUT_MS = 8000")
                + " 8000s=" + kfSocksSrc.lines().filter { l -> l.contains("8000") }.count())

        // 15i. CONNECT request validation: RFC1928 spells namelen as ONE byte and the port as
        //      two, so toByte() silently wrapped them - a 256-byte host went out with namelen 0
        //      and the trailing bytes corrupting the stream, port 65536 went out as 0. The
        //      guard must reject before the write, and the socket opened for the call must
        //      still be closed (the check-15 contract). The stub answers the greeting like
        //      socksHappyPathServer, then records what arrives instead of a CONNECT: -1 (EOF)
        //      proves nothing was written.
        val guardStub = ServerSocket(0)
        val guardFirstByte = mutableListOf<Int>()
        val guardServer = Thread {
            try {
                repeat(2) {
                    val peer = guardStub.accept()
                    val di = DataInputStream(peer.getInputStream())
                    val po = peer.getOutputStream()
                    di.readByte()                                        // VER=5
                    val offerN = di.readByte().toInt() and 0xff          // NMETHODS
                    di.readFully(ByteArray(offerN))
                    po.write(byteArrayOf(5, 0)); po.flush()              // NOAUTH chosen
                    guardFirstByte.add(peer.getInputStream().read())     // -1 = no CONNECT
                }
            } catch (ignored: Exception) {
            }
        }
        guardServer.start()
        val guardOpened = mutableListOf<Socket>()
        val guardPrevHook = Socks5.protectHook
        Socks5.protectHook = { s -> guardOpened.add(s) }
        var guardNameErr = ""
        try {
            Socks5("127.0.0.1", guardStub.localPort).connect("h".repeat(256), 80)
        } catch (e: Exception) {
            guardNameErr = e.message ?: ""
        }
        var guardPortErr = ""
        try {
            Socks5("127.0.0.1", guardStub.localPort).connect("example.com", 65536)
        } catch (e: Exception) {
            guardPortErr = e.message ?: ""
        }
        guardServer.join(5000)
        guardStub.close()
        Socks5.protectHook = guardPrevHook
        TCheck.check("an over-long CONNECT host and an out-of-range port are rejected before the write, socket closed",
            guardNameErr.contains("255") && guardPortErr.contains("65535")
                && guardOpened.size == 2 && guardOpened.all { it.isClosed() }
                && guardFirstByte == listOf(-1, -1),
            "name=$guardNameErr port=$guardPortErr opened=${guardOpened.size}"
                + " closed=${guardOpened.map { it.isClosed() }} frontFirstBytes=$guardFirstByte")

        // 15j. The raw-forwarder probe branch (relay Tor / relay tpws lines) built a plain
        //      Socket() - protectHook never saw it, so with the tun up the probe looped
        //      back into the VPN - and helloProbe PASSed ANY non-empty reply from a single
        //      read(): a TLS alert, HTTP, or a cut-off 2-byte segment all counted as PASS,
        //      the header check running on the zero-initialised tail of a short read. The
        //      raw branch now opens through Socks5.openTcp (hook before connect) and reads
        //      a full 3-byte header before the 0x16 0x03 check. The stubs answer the raw
        //      line only: every other port is 1 (refused at once, per 15d), so the other
        //      three opens fail fast and never reach the reply check.
        val shReply = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x00, 0x02)   // 16 03 01 + a 2-byte body
        val rawFront = rawProbeFront(shReply)
        val rawSaw = mutableListOf<Pair<Socket, Boolean>>()   // socket, isConnected AT hook time
        val rawPrevHook = Socks5.protectHook
        Socks5.protectHook = { s -> rawSaw.add(s to s.isConnected) }
        val rawLine = HealthCheck.run(
            Config("127.0.0.1", 1, 1, rawFront.localPort, 1, 1, 1, "", "", "127.0.0.1"),
            BuiltinClientHello.get()).split("\n")[2]
        rawFront.close()
        Socks5.protectHook = rawPrevHook
        val rawConnected = rawSaw.filter { it.first.isConnected }
        TCheck.check("the raw-forwarder probe opens through protectHook before connect and releases the socket",
            rawSaw.size == 4 && rawSaw.all { !it.second } && rawConnected.size == 1
                && rawConnected[0].first.isClosed && rawLine.contains("PASS ServerHello"),
            "opened=" + rawSaw.size + " connectedAtHook=" + rawSaw.count { it.second }
                + " line=$rawLine")

        val alertFront = rawProbeFront(byteArrayOf(0x15, 0x03, 0x01, 0x02))   // TLS alert record
        val alertLine = HealthCheck.run(
            Config("127.0.0.1", 1, 1, alertFront.localPort, 1, 1, 1, "", "", "127.0.0.1"),
            BuiltinClientHello.get()).split("\n")[2]
        alertFront.close()
        TCheck.check("a TLS alert reply FAILs the raw probe - any non-empty reply used to PASS",
            alertLine.contains("FAIL") && !alertLine.contains("PASS"),
            "line=$alertLine")

        val splitFront = rawProbeFront(shReply, split = 2)
        val splitLine = HealthCheck.run(
            Config("127.0.0.1", 1, 1, splitFront.localPort, 1, 1, 1, "", "", "127.0.0.1"),
            BuiltinClientHello.get()).split("\n")[2]
        splitFront.close()
        TCheck.check("a ServerHello header split across reads still PASSes - the read loops to 3 bytes",
            splitLine.contains("PASS ServerHello"),
            "line=$splitLine")

        // 16. The shared UDP resolver round-trips (query -> canned A reply).
        val fakeDns = DatagramSocket(0)
        val fakeServer = Thread {
            try {
                val fb = ByteArray(512)
                val din = DatagramPacket(fb, fb.size)
                fakeDns.receive(din)
                val query = java.util.Arrays.copyOf(din.data, din.length)
                val reply = DnsResolver.buildReply(query, "93.184.216.34")
                fakeDns.send(DatagramPacket(reply, reply.size, din.address, din.port))
            } catch (ignored: Exception) {
            }
        }
        fakeServer.start()
        val answered = DnsResolver.queryDns("127.0.0.1", fakeDns.localPort, "example.com")
        fakeServer.join(5000)
        fakeDns.close()
        TCheck.check("udp dns round trip", "93.184.216.34" == answered, "got=$answered")

        // 16a. A query to a closed port never answers: it either hits the 8 s
        //      timeout or surfaces the ICMP port-unreachable as an exception.
        //      Either way queryDns must return null (not throw) and release the
        //      socket it opened - a leaked socket keeps one fd per failed call.
        //      The fd count is the release proof: /proc/self/fd is readable in
        //      the oracle container; where it is not, only the null/no-throw
        //      half is asserted.
        val closedProbe = DatagramSocket(0)
        val closedPort = closedProbe.localPort
        closedProbe.close()
        val fdBefore = java.io.File("/proc/self/fd").list()?.size
        val dead: String? = try {
            DnsResolver.queryDns("127.0.0.1", closedPort, "example.com")
        } catch (e: Exception) {
            "THREW:" + e
        }
        val fdAfter = java.io.File("/proc/self/fd").list()?.size
        TCheck.check("udp dns to a closed port returns null and releases its socket",
            dead == null && (fdBefore == null || fdAfter == null || fdAfter <= fdBefore),
            "got=$dead fds=$fdBefore->$fdAfter")

        // 16b. A silent Tor DNSPort used to burn 2 x 3000 ms before the provider
        //      fallback. The fix keeps the cheaper 2 s per-try window but restores the second
        //      attempt: askTorDns(q, 2000, 2) - a Tor miss is ~4 s before provider DNS answers
        //      (old ~7 s), and one lost UDP datagram on cellular is no longer a SERVFAIL when
        //      Tor DNS is the only resolver. shortcut: dns == null is the configuration where
        //      the TOR-route branch of handleDns runs at all - with a stub resolver every
        //      non-DIRECT name gets a fake IP and never reaches askTorDns. Reverting either
        //      number moves the measured reply out of the [3 s, 5.5 s] window.
        //      The fix also de-couples this from the box it runs on: udp/53 is privileged, so a
        //      non-root CI user gets Permission denied and a host where
        //      systemd-resolved/dnsmasq owns 127.0.0.1:53 gets BindException. Neither is a
        //      product failure, so the whole assertion SKIPs when the port cannot be bound.
        val kfTorDns = DatagramSocket(0)   // Tor DNSPort: never answers
        val kfTorIdle = Thread {
            val idle = ByteArray(512)
            try {
                while (true) kfTorDns.receive(DatagramPacket(idle, idle.size))
            } catch (closed: Exception) {   // close() ends the idle loop
            }
        }
        kfTorIdle.isDaemon = true
        kfTorIdle.start()
        var kfBind53 = ""
        var kfProvider: DatagramSocket? = null
        try {
            kfProvider = DatagramSocket(53)   // nothing listens on :53 in the container
        } catch (portBusy: Exception) {
            kfBind53 = portBusy.toString()
        }
        val kfDns53 = kfProvider   // the answering thread's handle
        val kfDnsOut = mutableListOf<ByteArray>()
        val kfQuery = DnsResolver.buildQuery("claude.ai", 1, 0x2b1e)!!
        val kfExpected = DnsResolver.buildReply(kfQuery, "93.184.216.34")
        var kfDnsMs = -1L
        val kfPrevFallback = FlowHandler.fallbackDns   // static: restore it when done
        FlowHandler.fallbackDns = arrayOf("127.0.0.1")
        try {
            if (kfProvider != null) {
                val kfAnswer = Thread {
                    val qb = ByteArray(512)
                    try {
                        val din = DatagramPacket(qb, qb.size)
                        kfDns53.receive(din)
                        val back = DnsResolver.buildReply(
                            java.util.Arrays.copyOf(din.data, din.length), "93.184.216.34")
                        kfDns53.send(DatagramPacket(back, back.size, din.address, din.port))
                    } catch (ignored: Exception) {
                    }
                }
                kfAnswer.isDaemon = true
                kfAnswer.start()
            }
            val kfHandler = FlowHandler(Rules.builtin(), null,
                Config("127.0.0.1", 1, 1, 1, 1, kfTorDns.localPort, 1, "", "", "127.0.0.1"))
            val kfD0 = System.currentTimeMillis()
            kfHandler.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 53000, 53, kfQuery),
                object : FlowHandler.Writer {
                    override fun write(packet: ByteArray) { kfDnsOut.add(packet) }
                })
            while (kfDnsOut.isEmpty() && System.currentTimeMillis() - kfD0 < 12000) Thread.sleep(20)
            kfDnsMs = System.currentTimeMillis() - kfD0
            kfHandler.closeAll()
        } finally {
            FlowHandler.fallbackDns = kfPrevFallback
            kfTorDns.close()
            if (kfProvider != null) kfProvider.close()
        }
        var kfProviderAnswered = false
        for (kfPacket in kfDnsOut) {
            if (kfPacket.size >= kfExpected.size && java.util.Arrays.equals(
                    java.util.Arrays.copyOfRange(kfPacket, kfPacket.size - kfExpected.size, kfPacket.size),
                    kfExpected)) {
                kfProviderAnswered = true
            }
        }
        if (kfProvider == null) {
            println("SKIP a silent Tor DNSPort gets two 2 s tries before provider DNS :: "
                + "cannot bind udp/53 (privileged port): $kfBind53")
        } else {
            TCheck.check("a silent Tor DNSPort gets two 2 s tries, then provider DNS (~4 s, not ~2 s or ~7 s)",
                kfProviderAnswered && kfDnsMs > 3000 && kfDnsMs < 5500,
                "ms=$kfDnsMs providerAnswer=$kfProviderAnswered"
                    + " replies=" + kfDnsOut.size + " bind53=$kfBind53")
        }

        // 16c. Source guard (precedent: check 25e): the attempt count is a private call
        //      argument, measurable only through 16b's wall clock - and 16b SKIPs where :53 is
        //      unavailable. Pin the shipped call sites in the text instead: DIRECT must still be
        //      provider-first with a ONE-try Tor fallback, the routed branch must be the one that
        //      asks Tor twice. File order does the routing job here: the DIRECT branch precedes
        //      the else branch, so provider-first < tor(1) < tor(2) iff the numbers sit in the
        //      branch that reviewer P2 was about. FlowHandler migrated to Kotlin -
        //      the guard now reads the .kt and pins the Kotlin call-site spelling (no semicolons).
        val kfFhSrc = TestSources.kfFhSrc
        val kfProviderFirst = kfFhSrc.indexOf("reply = askPlainAll(q)")
        val kfTorOnce = kfFhSrc.indexOf("reply = askTorDns(q, 2000, 1)")
        val kfTorTwice = kfFhSrc.indexOf("reply = askTorDns(q, 2000, 2)")
        TCheck.check("FlowHandler: DIRECT stays provider-first, the routed branch asks Tor DNS twice (2 x 2 s)",
            kfTorOnce >= 0 && kfTorOnce == kfFhSrc.lastIndexOf("reply = askTorDns(q, 2000, 1)")
                && kfTorTwice >= 0 && kfTorTwice == kfFhSrc.lastIndexOf("reply = askTorDns(q, 2000, 2)")
                && kfProviderFirst >= 0 && kfProviderFirst < kfTorOnce && kfTorOnce < kfTorTwice,
            "providerFirst=$kfProviderFirst torOnce=$kfTorOnce torTwice=$kfTorTwice")

        // 16d. queryDns accepted the FIRST datagram that arrived, from any port: an on-path
        //      forger could spray replies at the querying socket inside the 8 s window.
        //      The impersonator here carries a VALID A reply with the right TXID from a
        //      foreign port - it must be skipped, and the real reply (sent 2nd) returned.
        val dpServer = DatagramSocket(0)
        val dpFake = DatagramSocket(0)
        val dpThread = Thread {
            try {
                val din = DatagramPacket(ByteArray(512), 512)
                dpServer.receive(din)
                val query = java.util.Arrays.copyOf(din.data, din.length)
                val bogus = DnsResolver.buildReply(query, "203.0.113.108")
                dpFake.send(DatagramPacket(bogus, bogus.size, din.address, din.port))
                Thread.sleep(150)
                val real = DnsResolver.buildReply(query, "93.184.216.34")
                dpServer.send(DatagramPacket(real, real.size, din.address, din.port))
            } catch (ignored: Exception) {
            }
        }
        dpThread.start()
        val dpAnswer = DnsResolver.queryDns("127.0.0.1", dpServer.localPort, "example.com")
        dpThread.join(5000)
        dpServer.close()
        dpFake.close()
        TCheck.check("queryDns skips a datagram whose source port is not the server's and takes the real reply",
            "93.184.216.34" == dpAnswer, "got=$dpAnswer")

        // 16e. The same for the TXID: both datagrams below come from the server's port,
        //      the first carries a foreign TXID (a high byte XORed) - it must be skipped.
        val dtServer = DatagramSocket(0)
        val dtThread = Thread {
            try {
                val din = DatagramPacket(ByteArray(512), 512)
                dtServer.receive(din)
                val query = java.util.Arrays.copyOf(din.data, din.length)
                val bogus = DnsResolver.buildReply(query, "203.0.113.108")
                bogus[0] = (bogus[0].toInt() xor 0x55).toByte()   // foreign TXID
                dtServer.send(DatagramPacket(bogus, bogus.size, din.address, din.port))
                Thread.sleep(150)
                val real = DnsResolver.buildReply(query, "93.184.216.34")
                dtServer.send(DatagramPacket(real, real.size, din.address, din.port))
            } catch (ignored: Exception) {
            }
        }
        dtThread.start()
        val dtAnswer = DnsResolver.queryDns("127.0.0.1", dtServer.localPort, "example.com")
        dtThread.join(5000)
        dtServer.close()
        TCheck.check("queryDns skips a datagram whose TXID is not the request's and takes the real reply",
            "93.184.216.34" == dtAnswer, "got=$dtAnswer")
    }
}