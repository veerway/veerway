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

/** tic-1923: the Socks5 / DnsResolver sections of the old Test.main() (13., 15.-15h., 16.-16c.).
 *  Checks and order verbatim from test/Test.java; the stub helpers live in TestFixtures and the
 *  source pins read through TestSources. */
object TestSocksDns {

    /** qva-a1h5 (15b): the SOCKS5 happy-path stub - extracted from the Java Runnable because a
     *  Kotlin lambda cannot do the non-local early returns the Java one used. */
    private fun socksHappyPathServer(stub: ServerSocket, socksName: Array<String?>) {
        try {
            val peer = stub.accept()
            val di = DataInputStream(peer.getInputStream())
            val po = peer.getOutputStream()
            if (di.readByte().toInt() != 5) return                                     // VER=5
            val offerN = di.readByte().toInt() and 0xff                                  // NMETHODS
            val offered = ByteArray(offerN); di.readFully(offered)           // qva-wkf1: 0x00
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

    /** qva-3s5j (15d): the shared diag responder - extracted from the Java Runnable for the same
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

    @JvmStatic
    fun run(ctx: TestCtx) {
        // 13. tic-0013: AAAA/HTTPS queries must get an empty NOERROR - never an A
        //     record, never SERVFAIL - so the client retries over IPv4.
        val aaaa = DnsResolver.buildQuery("claude.ai", 28, 0x1234)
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
        val https = DnsResolver.buildQuery("discord.com", 65, 0x0009)
        TCheck.check("HTTPS(65) also empty NOERROR",
            (DnsResolver.emptyReply(https)[3].toInt() and 0x0f) == 0 && DnsResolver.queryType(https) == 65,
            "type=" + DnsResolver.queryType(https))
        TCheck.check("servFail is SERVFAIL", (DnsResolver.servFail(aaaa)[3].toInt() and 0x0f) == 2,
            "rcode=" + (DnsResolver.servFail(aaaa)[3].toInt() and 0x0f))
        val areply = DnsResolver.buildReply(DnsResolver.buildQuery("claude.ai", 1, 0x9999), "203.0.113.7")
        TCheck.check("A reply parses", "203.0.113.7" == DnsResolver.parseARecord(areply, areply.size),
            "ip=" + DnsResolver.parseARecord(areply, areply.size))

        // 15. tic-0017: a SOCKS handshake that fails must close the socket it opened.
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

        // 15b. qva-a1h5: the SOCKS5 happy path (greeting, CONNECT with a lowercase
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

        // 15c. qva-3s5j: readReply has no branch for an ATYP it cannot parse, so a reply
        // with ATYP=2 must be an explicit error - and the socket must still be closed.
        val atypStub = ServerSocket(0)
        val atypOpened = mutableListOf<Socket>()
        val atypPeers = mutableListOf<Socket>()   // qva-fau1: ping against Cleaner-RST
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

        // 15d. qva-3s5j: a diagnostics probe that throws must close the SOCKS socket it
        // opened, and a relay that accepts TCP but never answers must not hang the
        // diagnostics thread forever. Both fronts are loopback stubs: the first hangs up
        // before saying any TLS, the second stays silent after the CONNECT reply.
        val hangupFront = ServerSocket(0)
        val silentFront = ServerSocket(0)
        val probeSockets = mutableListOf<Socket>()
        val probeHook = Socks5.protectHook
        Socks5.protectHook = { s -> probeSockets.add(s) }
        // qva-fau1: accepted peers are pinged - the JDK17 socket Cleaner closes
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
        TCheck.check("a failed TLS probe closes the SOCKS socket it opened",
            probeSockets.size == 2 && probeSockets[0].isClosed() && probeSockets[1].isClosed(),
            "opened=" + probeSockets.size + " firstClosed=" + (if (probeSockets.isEmpty()) "n/a" else probeSockets[0].isClosed()))
        // shortcut: 2 * PROBE_TIMEOUT_MS + 10 s slack (connect + the DnsResolver reply budget);
        // a silent relay used to keep run() blocked forever.
        val tpwsLine = diagOut.split("\n")[1]
        TCheck.check("a silent relay times the probe out instead of hanging it",
            tpwsLine.contains("FAIL") && tpwsLine.contains("timed out") && probeMs < 2 * HealthCheck.PROBE_TIMEOUT_MS + 10000,
            "$tpwsLine | run=$probeMs ms")

        // 15e. qva-3s5j follow-up: the same silent front in the Tor slot proves the TLS probe
        // (HealthCheck.tlsThroughSocks) is bounded by its read timeout too - before qva-3s5j it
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

        // 15f. qva-kf8v "time diet": Socks5.kt paid 20 s for the TCP connect and another
        //      20 s for the SOCKS greeting (40 s tail per flow, nothing is reused). Both are
        //      now 8000 ms - the ceiling FlowHandler already uses for DIRECT. The bounds are
        //      measured, so reverting either literal to 20000 goes red: the stub really sees
        //      the greeting, really times out and the socket is released. qva-3s5j's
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

        // 15g. qva-kf8v: the connect to the SOCKS/tpws port is bounded by the same 8 s
        //      (was 20 s). shortcut: 192.0.2.1 is TEST-NET-1 (RFC 3330), no host behind it,
        //      so in the oracle container connect() sits until the timeout fires exactly at
        //      the timeout. qva-vsra: a NAT that RSTs TEST-NET fails the connect at once with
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

        // 15h. qva-vsra source guard (precedent: check 25e): the 8 s bound now lives in ONE
        //      constant. A companion-object constant is not reachable from the oracle by name at
        //      run time, so the shipped value and the fact that both sites use it are pinned by
        //      text. "8000" must appear exactly once in the file: a literal at either site is the
        //      drift this ticket was asked to remove. qva-421d dropped `private` (the tpws front
        //      gives up on exactly this bound), so the declaration line must stay un-privatised:
        //      a second, private-only timeout would be the drift qva-421d had to avoid.
        val kfSocksSrc = TestSources.kfSocksSrc
        TCheck.check("Socks5 names its handshake bound once, nameable by the tpws path: HANDSHAKE_TIMEOUT_MS = 8000 at both sites",
            kfSocksSrc.lines().any { l -> l.trim().startsWith("const val HANDSHAKE_TIMEOUT_MS = 8000") }
                && kfSocksSrc.contains("connect(InetSocketAddress(host, port), HANDSHAKE_TIMEOUT_MS)")
                && kfSocksSrc.contains("s.soTimeout = HANDSHAKE_TIMEOUT_MS")
                && kfSocksSrc.indexOf("8000") == kfSocksSrc.lastIndexOf("8000"),
            "constant=" + kfSocksSrc.contains("HANDSHAKE_TIMEOUT_MS = 8000")
                + " 8000s=" + kfSocksSrc.lines().filter { l -> l.contains("8000") }.count())

        // 16. tic-0018: the shared UDP resolver round-trips (query -> canned A reply).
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

        // 16b. qva-kf8v: a silent Tor DNSPort used to burn 2 x 3000 ms before the provider
        //      fallback. qva-vsra keeps the cheaper 2 s per-try window but restores the second
        //      attempt: askTorDns(q, 2000, 2) - a Tor miss is ~4 s before provider DNS answers
        //      (old ~7 s), and one lost UDP datagram on cellular is no longer a SERVFAIL when
        //      Tor DNS is the only resolver. shortcut: dns == null is the configuration where
        //      the TOR-route branch of handleDns runs at all - with a stub resolver every
        //      non-DIRECT name gets a fake IP and never reaches askTorDns. Reverting either
        //      number moves the measured reply out of the [3 s, 5.5 s] window.
        //      qva-vsra also de-couples this from the box it runs on: udp/53 is privileged, so a
        //      non-root CI user (qva-nz3g) gets Permission denied and a host where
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
        val kfQuery = DnsResolver.buildQuery("claude.ai", 1, 0x2b1e)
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

        // 16c. qva-vsra source guard (precedent: check 25e): the attempt count is a private call
        //      argument, measurable only through 16b's wall clock - and 16b SKIPs where :53 is
        //      unavailable. Pin the shipped call sites in the text instead: DIRECT must still be
        //      provider-first with a ONE-try Tor fallback, the routed branch must be the one that
        //      asks Tor twice. File order does the routing job here: the DIRECT branch precedes
        //      the else branch, so provider-first < tor(1) < tor(2) iff the numbers sit in the
        //      branch that reviewer P2 was about. qva-nz3g: FlowHandler migrated to Kotlin -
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
    }
}