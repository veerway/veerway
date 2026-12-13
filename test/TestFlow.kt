package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.transport.Socks5
import io.github.veerway.tunnel.FlowHandler
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/** tic-1923: the FlowHandler / packet / relay-port area of the old Test.main() - sections 5, 6,
 *  12 (qva-4lxl + tic-0012), 14 (qva-0isd + tic-0008), 14b, 29..29g (qva-421d) and 36 (qva-3fay).
 *  Check names, order and log needles are verbatim from test/Test.java; the only changes are
 *  Kotlin spelling and moving the cross-area state through [TestCtx] (`r` read in, `t`/`u` written
 *  out for the Tunnel section). The `b -> {}` / `sink::add` Writer seams became [nullWriter] /
 *  [listWriter]; the inline FlowHandler.kt source read became [TestSources.fhSrc]. */
object TestFlow {
    /** No-op Writer - the old `b -> {}` seam of handle(packet, out). */
    private val nullWriter = object : FlowHandler.Writer {
        override fun write(packet: ByteArray) {}
    }

    /** Writer that appends every packet to [sink] - the old `sink::add` seam. */
    private fun listWriter(sink: MutableList<ByteArray>) = object : FlowHandler.Writer {
        override fun write(packet: ByteArray) {
            sink.add(packet)
        }
    }

    @JvmStatic
    fun run(ctx: TestCtx) {
        val r = ctx.r

        // 12. qva-4lxl: DPI kills the DIRECT socket — the flow must be retried ONCE
        //     through the Tor SOCKS path, and a dead Tor must not turn into a retry loop.
        val socksPeers = mutableListOf<Socket>()
        val socksLive = TestFixtures.stubSocks(socksPeers, true)
        val socksDead = TestFixtures.stubSocks(mutableListOf<Socket>(), false)
        val free = ServerSocket(0)
        val refused = free.localPort
        free.close()   // nothing listens here: the DIRECT attempt really fails
        val fh = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", socksLive.localPort, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val retry = fh.probeFallback("ad.adriver.ru", refused, 0x7F000001)
        val flowLog = Log.dump()
        TCheck.check("a refused DIRECT is retried once via the Tor socks and the flow opens",
            retry.contains("attempts=2") && retry.contains("route=TOR") && retry.contains("pipe=TOR-OK")
                && socksPeers.size == 1
                && flowLog.contains("FLOW DIRECT FAIL ad.adriver.ru")
                && flowLog.contains("FLOW fallback TOR ad.adriver.ru"),
            retry + " socks_accepts=" + socksPeers.size)
        socksLive.close()

        // 13. qva-4lxl: both paths dead -> exactly ONE fallback attempt, then RST as before
        val fhDead = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", socksDead.localPort, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val deadRetry = fhDead.probeFallback("buzzoola-sync.rutarget.ru", refused, 0x7F000001)
        TCheck.check("DIRECT + dead Tor: exactly one fallback attempt, then the flow gives up",
            deadRetry.contains("attempts=2") && deadRetry.contains("failed:"), deadRetry)
        socksDead.close()

        // 14. qva-0isd (regression of qva-64f3): read() == 0 on the tun fd means "no data
        //      right now" — a quiet but alive idle tunnel must survive. Only EOF (-1) or a
        //      thrown IOException counts as a dead fd.
        val idleReads = AtomicInteger()
        val idleZeroFd = object : java.io.InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                idleReads.incrementAndGet()
                return 0
            }
        }
        val idleIsDead = FlowHandler.tunReadLoop(idleZeroFd, { }, { idleReads.get() < 120 })
        val idleLog = Log.dump()
        // qva-cihi #7: this "fd мёртв" ABSENCE is provably in-window - tunReadLoop logs at most one
        // line here (FlowHandler.kt, "пусто 1" on the first empty read) and the death line it
        // must not contain would be logged on read 100 of the very loop whose return value is checked
        // (FlowHandler.kt, tunReadLoop), i.e. 1-2 lines before this dump, so Log's 300-line ring
        // (core/Log.kt:13) cannot make this pass by evicting the bug's line.
        TCheck.check("an fd that returns 0 forever is idle, not dead (120 idle reads survive)",
            !idleIsDead && idleReads.get() == 120 && !idleLog.contains("fd мёртв")
                && idleLog.contains("tunnel read вернул 0 (пусто 1)"),
            "idleReads=" + idleReads.get() + " loop_returned=" + idleIsDead)
        val eofReads = AtomicInteger()
        val eofFd = object : java.io.InputStream() {
            override fun read(): Int = -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {   // EOF: the fd really is gone
                eofReads.incrementAndGet()
                return -1
            }
        }
        val tDead = System.currentTimeMillis()
        val deadExit = FlowHandler.tunReadLoop(eofFd, { }, { true })
        val took = System.currentTimeMillis() - tDead
        TCheck.check("read loop stops on an EOF fd after DEAD_EMPTY_READS (100) reads",
            deadExit && took < 6000,
            "stopped=" + deadExit + " in " + took + " ms, reads=" + eofReads.get())
        TCheck.check("an EOF fd logs the death with the exact read count",
            Log.dump().contains("tunnel fd мёртв: 100 пустых read подряд без пакетов — loop остановлен")
                && eofReads.get() == 100, "eofReads=" + eofReads.get())
        val excReads = AtomicInteger()
        val throwFd = object : java.io.InputStream() {
            override fun read(): Int {
                throw java.io.IOException("fd closed")
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                throw java.io.IOException("fd closed")
            }
        }
        val excExit = FlowHandler.tunReadLoop(throwFd, { }, { excReads.get() < 1000 })
        TCheck.check("a read() that throws IOException is a death signal, not idle",
            excExit && Log.dump().contains("tunnel fd мёртв: 100"), "excExit=" + excExit)
        val rd = AtomicInteger()
        val pk = AtomicInteger()
        val idleFd = object : java.io.InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val i = rd.incrementAndGet()
                return if (i % 40 == 0) Math.min(len, 64) else 0   // quiet, but alive
            }
        }
        val idleExit = FlowHandler.tunReadLoop(idleFd, { pk.incrementAndGet() }, { rd.get() < 160 })
        TCheck.check("an idle fd with packets every 40 reads is NOT declared dead",
            !idleExit && pk.get() == 4, "packets=" + pk.get() + " loop_returned=" + idleExit)

        // qva-967e follow-up: Log.kt keeps only the last 300 lines, prints the "[veerway] "
        // prefix on stdout and dump() ends every line with \n (String.split drops the trailing
        // empty part, so 300 lines -> 300 parts).
        val realOut = System.out
        val outCap = java.io.ByteArrayOutputStream()
        System.setOut(java.io.PrintStream(outCap))
        for (i in 0 until 310) Log.log("cap$i")
        System.setOut(realOut)
        val ring = Log.dump()
        // Kotlin split keeps the trailing "" that java.lang.String.split drops - reproduce Java.
        val ringParts = ring.split("\n").let { if (it.isNotEmpty() && it.last().isEmpty()) it.dropLast(1) else it }
        TCheck.check("Log keeps the last 300 lines and the [veerway] prefix",
            ringParts.size == 300 && ring.endsWith("\n")
                && ring.contains("cap309") && !ring.contains("cap0")
                && outCap.toString().startsWith("[veerway] cap0"),
            "lines=" + ringParts.size + " firstOutLine=" + outCap.toString().split("\n")[0] +
                " lastInRing=" + ringParts[299])

        // 14b. qva-64f3 follow-up: a DEAD tun fd must tear the tunnel down (stopVpn), not
        //      just set running=false — otherwise AutoPilot raises a second tunnel over an
        //      interface nobody closed. TunnelService is a Service subclass, and android.jar
        //      stubs LOAD fine on the oracle's runtime classpath but their methods throw
        //      RuntimeException("Stub!"), so the oracle cannot execute them; this mirrors
        //      tunReadLoop(...) -> handler.closeAll().
        val tunPeers = mutableListOf<Socket>()
        val tunFront = ServerSocket(0)
        val tunFrontThread = Thread {
            try {
                val peer = tunFront.accept()
                tunPeers.add(peer)
                peer.getOutputStream().write("TUN-FRONT".toByteArray(Charsets.ISO_8859_1))
                peer.getOutputStream().flush()
            } catch (ignored: Exception) {
            }
        }
        tunFrontThread.isDaemon = true
        tunFrontThread.start()
        val tunPort = tunFront.localPort
        val tunHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        tunHandler.handle(Ip.tcpPacket(0x0A000001, 0x7F000001, 53000, tunPort, ByteArray(0), 0x02, 1000, 1),
            nullWriter)
        tunHandler.handle(Ip.tcpPacket(0x0A000001, 0x7F000001, 53000, tunPort,
            "GET / HTTP/1.1\r\n".toByteArray(Charsets.ISO_8859_1), 0x18, 1001, 1), nullWriter)
        val openDeadline = System.currentTimeMillis() + 5000   // the conn must really be open first
        while (tunPeers.isEmpty() && System.currentTimeMillis() < openDeadline) Thread.sleep(50)
        val fdDead = FlowHandler.tunReadLoop(eofFd, { }, { true })
        tunHandler.closeAll()       // exactly what TunnelService.stopVpn() does
        val tunLog = Log.dump()
        TCheck.check("a dead tun fd releases the conns the handler opened (the stopVpn path)",
            fdDead && !tunPeers.isEmpty() && TestFixtures.frontSawClose(tunPeers[0])
                && tunLog.contains("conn закрыт 127.0.0.1"),
            "fdDead=" + fdDead + " conns=" + tunPeers.size +
                " closeLogged=" + tunLog.contains("conn закрыт 127.0.0.1"))
        tunFront.close()

        // 5. building an IPv4/TCP packet: header and checksums must be valid
        val p = Ip.tcpPacket(0x0A000001, 0x0A000002, 443, 53000, "GET / HTTP/1.1\r\n".toByteArray(), 0x18, 1, 1)
        TCheck.check("ip header", (p[0].toInt() and 0xff) == 0x45, "ver_ihl=" + (p[0].toInt() and 0xff))
        TCheck.check("ip checksum zero after verify", Ip.checksum(p, 0, 20) == 0,
            "chk=" + Ip.checksum(p, 0, 20))
        val u = Ip.udpPacket(0x0A000001, 0x0A000002, 53, 53000, byteArrayOf(1, 2, 3, 4))
        TCheck.check("udp len",
            (((u[2].toInt() and 0xff) shl 8) or (u[3].toInt() and 0xff)) == 20 + 8 + 4,
            "tot=" + ((u[2].toInt() and 0xff) shl 8 or (u[3].toInt() and 0xff)))
        ctx.u = u

        // 6. tic-0002: an RST must carry OUR current sSeq (the number the client
        //    expects next), not 0 — a reset below rcvNext is dropped by the kernel.
        val rst = Ip.tcpPacket(0x0A000002, 0x0A000001, 443, 53000, ByteArray(0), 0x14, 1001, 5000)
        val rseq = ((rst[24].toLong() and 0xffL) shl 24) or ((rst[25].toLong() and 0xffL) shl 16) or
            ((rst[26].toLong() and 0xffL) shl 8) or (rst[27].toLong() and 0xffL)
        val rack = ((rst[28].toLong() and 0xffL) shl 24) or ((rst[29].toLong() and 0xffL) shl 16) or
            ((rst[30].toLong() and 0xffL) shl 8) or (rst[31].toLong() and 0xffL)
        TCheck.check("rst seq = sSeq", rseq == 1001L, "seq=" + rseq)
        TCheck.check("rst ack = rcvNext", rack == 5000L, "ack=" + rack)
        TCheck.check("rst flags RST|ACK", (rst[33].toInt() and 0xff) == 0x14,
            "flags=" + (rst[33].toInt() and 0xff))

        // 12. tic-0012: IPv4 header byte math — src 12..15, dst 16..19, the TCP
        //     data offset reflects the options, checksum verified.
        val t = Ip.tcpPacket(0x0A000001, 0x0A000002, 443, 53000, ByteArray(0), 0x12, 1000, 1)
        ctx.t = t
        TCheck.check("ipv4 src at 12..15", Ip.ip(t, 12) == 0x0A000001, "src=" + Ip.ipStr(Ip.ip(t, 12)))
        TCheck.check("ipv4 dst at 16..19", Ip.ip(t, 16) == 0x0A000002, "dst=" + Ip.ipStr(Ip.ip(t, 16)))
        TCheck.check("tcp data offset 5 (no opts)", ((t[32].toInt() and 0xff) shr 4) == 5,
            "off=" + (((t[32].toInt() and 0xff) shr 4) * 4))
        val topts = Ip.tcpPacketOpt(0x0A000001, 0x0A000002, 443, 53000, ByteArray(0), 0x12, 1000, 1,
            byteArrayOf(2, 4, (1360 shr 8).toByte(), 1360.toByte(), 1, 1, 1, 1))
        TCheck.check("tcp data offset 7 with MSS+sacks", ((topts[32].toInt() and 0xff) shr 4) == 7,
            "off=" + (((topts[32].toInt() and 0xff) shr 4) * 4))
        TCheck.check("packet length with opts", topts.size == 48, "len=" + topts.size)
        TCheck.check("ip checksum of built packet is 0", Ip.checksum(topts, 0, 20) == 0,
            "chk=" + Ip.checksum(topts, 0, 20))
        TCheck.check("transport header len recognised",
            Ip.transportHeaderLen(topts) == 28 && Ip.transportHeaderLen(u) == 8,
            "tcp=" + Ip.transportHeaderLen(topts) + " udp=" + Ip.transportHeaderLen(u))
        val withPay = Ip.tcpPacket(1, 2, 80, 8080, "HELLO".toByteArray(), 0x18, 5, 3)
        TCheck.check("payload sits after the header",
            String(withPay, Ip.payloadOffset(withPay), 5) == "HELLO", "total=" + withPay.size)
        TCheck.check("ipv4 total length field",
            (((withPay[2].toInt() and 0xff) shl 8) or (withPay[3].toInt() and 0xff)) == withPay.size,
            "tot=" + ((withPay[2].toInt() and 0xff) shl 8 or (withPay[3].toInt() and 0xff)))

        // 14. tic-0008: relay ports come from Config, not from literals in FlowHandler.
        val d = Config.defaults()
        TCheck.check("defaults expose http relay ports",
            d.relayHttpTorPort == 8444 && d.relayHttpTpwsPort == 8446,
            "http=" + d.relayHttpTorPort + "/" + d.relayHttpTpwsPort)
        val custom = d.withRelayHttpPorts(18444, 18446).withTorPort(9150)
        TCheck.check("http relay ports survive a withTorPort copy",
            custom.relayHttpTorPort == 18444 && custom.relayHttpTpwsPort == 18446,
            "http=" + custom.relayHttpTorPort + "/" + custom.relayHttpTpwsPort)
        TCheck.check("https to relayTorPort", custom.relayPortFor(443, false) == 8443,
            "p=" + custom.relayPortFor(443, false))
        TCheck.check("http to relayHttpTorPort", custom.relayPortFor(80, false) == 18444,
            "p=" + custom.relayPortFor(80, false))
        TCheck.check("8080 to relayHttpTpwsPort", custom.relayPortFor(8080, true) == 18446,
            "p=" + custom.relayPortFor(8080, true))
        TCheck.check("cookie copy keeps ports", custom.withCookie("x").relayHttpTorPort == 18444,
            "p=" + custom.withCookie("x").relayHttpTorPort)

        // 29. qva-421d: a TPWS-marked flow must really traverse the tpws SOCKS front, tor is
        //     only the bounded fallback (one attempt each), and the FLOW line must name the
        //     front that carried it. Every front below is a loopback stub - no internet.
        val d1TpwsPeers = mutableListOf<Socket>()
        val d1TorPeers = mutableListOf<Socket>()
        val tpwsLive = TestFixtures.stubSocks(d1TpwsPeers, true)
        val torLive = TestFixtures.stubSocks(d1TorPeers, true)
        // relayHost is loopback too: cfg.tpwsPort is the front the tunnel must dial FIRST.
        val tpwsFirst = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torLive.localPort, tpwsLive.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d1 = tpwsFirst.probeFallback("qva421d-discord.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d1Log = Log.dump()
        TCheck.check("qva-421d D1: a TPWS flow is carried by the tpws front first, tor never dialed",
            d1.contains("attempts=1") && d1.contains("route=TPWS")
                && d1.contains("front=tpws@127.0.0.1:" + tpwsLive.localPort)
                && d1.contains("pipe=TOR-OK")
                && d1TpwsPeers.size == 1 && d1TorPeers.isEmpty(),
            d1 + " tpws_front_accepts=" + d1TpwsPeers.size + " tor_front_accepts=" + d1TorPeers.size)
        tpwsLive.close()
        torLive.close()

        // 29b. D2a: a front that swallows the SOCKS greeting is given up on the ONE named bound
        //      (Socks5.HANDSHAKE_TIMEOUT_MS = 8000, qva-vsra), not on a second literal timeout.
        val d2Peers = mutableListOf<Socket>()
        val d2TorPeers = mutableListOf<Socket>()
        val tpwsSilent = TestFixtures.silentFront(d2Peers, false)   // TCP ok, never answers SOCKS
        val torForD2 = TestFixtures.stubSocks(d2TorPeers, true)
        val deadFront = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD2.localPort, tpwsSilent.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d2Start = System.currentTimeMillis()
        val d2a = deadFront.probeFallback("qva421d-cdn.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d2Ms = System.currentTimeMillis() - d2Start
        val d2FrontSawClose = !d2Peers.isEmpty() && TestFixtures.frontSawClose(d2Peers[0])
        val d2Log = Log.dump()
        TCheck.check("qva-421d D2a: a silent tpws front costs ONE bounded attempt (~8 s), then tor carries the flow",
            d2Ms > 6000 && d2Ms < 12000 && d2a.contains("attempts=2") && d2a.contains("route=TOR")
                && d2a.contains("front=tor@127.0.0.1:" + torForD2.localPort)
                && d2a.contains("pipe=TOR-OK") && d2Peers.size == 1 && d2FrontSawClose,
            "tpws_attempt_ms=" + d2Ms + " " + d2a + " frontSawClose=" + d2FrontSawClose)

        // 29c. D2b: the 30 s cooldown — the next TPWS flow on the SAME tunnel must not pay the
        //      8 s tax again; it skips the front and goes straight to tor.
        val d2bStart = System.currentTimeMillis()
        val d2b = deadFront.probeFallback("qva421d-cdn2.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d2bMs = System.currentTimeMillis() - d2bStart
        TCheck.check("qva-421d D2b: after a real front failure the front is marked down 30 s — the next flow skips it",
            d2bMs < 1500 && d2b.contains("route=TOR") && d2b.contains("front=tor@")
                && Log.dump().contains("FLOW tpws-skip cooldown qva421d-cdn2.example:443")
                && d2Peers.size == 1,   // the front was not even dialed again
            "second_flow_ms=" + d2bMs + " " + d2b + " front_accepts=" + d2Peers.size)
        tpwsSilent.close()

        // 29d. D3: both fronts dead -> exactly one tpws attempt and ONE tor attempt, then RST.
        val d3TorPeers = mutableListOf<Socket>()
        val torRefused = TestFixtures.stubSocks(d3TorPeers, false)   // CONNECT refused
        val spare3 = ServerSocket(0)
        val tpwsRefused = spare3.localPort
        spare3.close()   // nothing listens here: the tpws attempt is refused at once
        val bothDead = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torRefused.localPort, tpwsRefused, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d3 = bothDead.probeFallback("qva421d-both.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        TCheck.check("qva-421d D3: tpws dead + tor dead = one tpws attempt and exactly one tor attempt, then the flow gives up",
            d3.contains("attempts=2") && d3.contains("failed:") && d3TorPeers.size == 1,
            d3 + " tor_accepts=" + d3TorPeers.size)
        torRefused.close()

        // 29e. D4: TPWS_MAX_FRONT_SOCKETS caps LIVE front tunnels (SOCKS carries one tunnel per
        //      TCP connection, so reuse is impossible) — the overflow flow goes to tor, not to a
        //      queue. `holdMs` keeps the 8 accepted tunnels open long enough to count them.
        val d4Peers = mutableListOf<Socket>()
        val d4TorPeers = mutableListOf<Socket>()
        val tpwsHolding = TestFixtures.stubSocks(d4Peers, true, 3000)
        val torForD4 = TestFixtures.stubSocks(d4TorPeers, true)
        val stampede = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD4.localPort, tpwsHolding.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d4res = arrayOfNulls<String>(9)
        val d4th = Array(9) { i ->
            Thread {
                try {
                    d4res[i] = stampede.probeFallback("qva421d-stampede.example", 443,
                        0xC6120000.toInt(), Rules.Route.TPWS)
                } catch (e: Exception) {
                    d4res[i] = "throw:" + e
                }
            }.apply {
                isDaemon = true
                start()
            }
        }
        for (th in d4th) {
            try {
                th.join(15000)
            } catch (ignored: Exception) {
            }
        }
        var d4Tpws = 0
        var d4Tor = 0
        var d4Other = 0
        for (s in d4res) {
            if (s != null && s.contains("route=TPWS")) d4Tpws++
            else if (s != null && s.contains("route=TOR")) d4Tor++
            else d4Other++
        }
        val d4Log = Log.dump()
        TCheck.check("qva-421d D4: 9 concurrent TPWS flows never put more than TPWS_MAX_FRONT_SOCKETS=8 live tunnels on the front",
            d4Peers.size <= 8 && d4Tpws == 8 && d4Tor == 1 && d4Other == 0
                && d4Log.contains("FLOW tpws-skip cap qva421d-stampede.example:443"),
            "front_accepts=" + d4Peers.size + " tpws=" + d4Tpws + " tor=" + d4Tor +
                " other=" + d4Other + " res=" + java.util.Arrays.toString(d4res))
        // two flows, one front connection each: a future "pool" that reuses a tunnel dies here
        val d4bPeers = mutableListOf<Socket>()
        val tpwsTwo = TestFixtures.stubSocks(d4bPeers, true)
        val d4bTorPeers = mutableListOf<Socket>()
        val torForD4b = TestFixtures.stubSocks(d4bTorPeers, true)
        val twoFlows = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD4b.localPort, tpwsTwo.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d4b1 = twoFlows.probeFallback("qva421d-two-a.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d4b2 = twoFlows.probeFallback("qva421d-two-b.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        TCheck.check("qva-421d D4b: two TPWS flows get two front connections — front tunnels are never pooled or reused",
            d4bPeers.size == 2 && d4b1.contains("route=TPWS") && d4b2.contains("route=TPWS")
                && d4bTorPeers.isEmpty(),
            "front_accepts=" + d4bPeers.size + " " + d4b1 + " | " + d4b2)
        tpwsHolding.close()
        tpwsTwo.close()
        torForD4.close()
        torForD4b.close()

        // 29e2. D4c: the DECREMENT half of the cap. Every TPWS probe above runs through
        //       probeFallback, which owns its Conn and frees the slot in its own finally - so
        //       none of them ever reaches closeConn, the only place a SHIPPED flow gives the slot
        //       back. Nine flows on one handler go through the real packet path
        //       (handle -> openWithFallback -> closeConn), each client-RST-ed before the next one
        //       starts. Delete the release in closeConn and flow 9 finds 8 live slots: it logs
        //       "FLOW tpws-skip cap" and lands on TOR.
        val d4cPeers = mutableListOf<Socket>()
        val d4cTorPeers = mutableListOf<Socket>()
        val tpwsNine = TestFixtures.stubSocks(d4cPeers, true)   // the tunnel stays open: only the client RST ends it
        val torForD4c = TestFixtures.stubSocks(d4cTorPeers, true)
        val nineFlows = FlowHandler(
            Rules.parseJson("[{\"route\":\"tpws\",\"domain\":\"qva421d-flow.example\"}]"),
            DnsResolver(),
            Config("127.0.0.1", torForD4c.localPort, tpwsNine.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d4cLine = Array(9) { "never-opened" }   // one flow more than TPWS_MAX_FRONT_SOCKETS = 8
        var d4cTpws = 0
        var d4cSkip = ""
        for (i in 0 until 9) {
            val seqHost = "f" + (i + 1) + ".qva421d-flow.example"
            val seqSport = 53000 + i
            // port 80 + Host: so guessHost names the flow and the rule picks TPWS; loopback stubs only
            nineFlows.handle(Ip.tcpPacket(0x0A000001, 0xC6120000.toInt(), seqSport, 80,
                ByteArray(0), 0x02, 1000L + 3 * i, 1), nullWriter)
            nineFlows.handle(Ip.tcpPacket(0x0A000001, 0xC6120000.toInt(), seqSport, 80,
                ("GET / HTTP/1.1\r\nHost: " + seqHost + "\r\n").toByteArray(Charsets.ISO_8859_1),
                0x18, 1001L + 3 * i, 1), nullWriter)
            // the conn must be OPEN before the RST: a flow that never took a slot has nothing to free
            // qva-cihi #7: both Log reads here are bounded by the scenario, not by the 300-line ring
            // (core/Log.kt:13): the line the poll waits for belongs to the flow this iteration just
            // started and each iteration logs only ~4 lines (FLOW open, conn закрыт after the RST), so
            // nine iterations are ~40 lines - the needle can neither be evicted before the poll nor
            // disappear from the scan that fills d4cSkip (assigned per iteration, so a later eviction
            // cannot clear a skip line that was really logged).
            val d4cDeadline = System.currentTimeMillis() + 8000
            while (!Log.dump().contains("FLOW " + seqHost + ":80 -> ")
                && System.currentTimeMillis() < d4cDeadline) Thread.sleep(20)
            d4cLine[i] = "never-opened"
            for (line in Log.dump().split("\n")) {
                if (line.startsWith("FLOW " + seqHost + ":80 -> ")) d4cLine[i] = line
                else if (line.startsWith("FLOW tpws-skip ") && line.contains(seqHost)) d4cSkip = line
            }
            if (d4cLine[i].contains(" -> TPWS ")) d4cTpws++
            // handleTcp takes the RST inline -> closeConn -> releaseTpwsFront, so the next flow starts clean
            nineFlows.handle(Ip.tcpPacket(0x0A000001, 0xC6120000.toInt(), seqSport, 80,
                ByteArray(0), 0x14, 1002L + 3 * i, 1), nullWriter)
        }
        val d4cLog = Log.dump()
        TCheck.check("qva-421d D4c: nine SEQUENTIAL packet-driven TPWS flows each free their front slot in closeConn, so the 9th still gets TPWS",
            d4cTpws == 9 && d4cPeers.size == 9 && d4cTorPeers.isEmpty() && d4cSkip.isEmpty()
                && d4cLog.contains("conn закрыт f9.qva421d-flow.example"),
            "tpws=" + d4cTpws + " front_accepts=" + d4cPeers.size +
                " tor_accepts=" + d4cTorPeers.size + " skip=[" + d4cSkip + "]" +
                " flows=" + java.util.Arrays.toString(d4cLine))
        nineFlows.closeAll()
        tpwsNine.close()
        torForD4c.close()

        val fhSrc = TestSources.fhSrc
        // qva-nz3g: Kotlin spelling of the same two shipped constants (const val in the companion).
        TCheck.check("qva-421d D4 guard: the cap and the cooldown are shipped constants, each spelled once",
            fhSrc.contains("const val TPWS_MAX_FRONT_SOCKETS = 8")
                && fhSrc.contains("const val TPWS_COOLDOWN_MS = 30000L")
                && fhSrc.indexOf("TPWS_MAX_FRONT_SOCKETS = 8")
                    == fhSrc.lastIndexOf("TPWS_MAX_FRONT_SOCKETS = 8")
                && fhSrc.indexOf("TPWS_COOLDOWN_MS = 30000")
                    == fhSrc.lastIndexOf("TPWS_COOLDOWN_MS = 30000"),
            "cap=" + fhSrc.contains("TPWS_MAX_FRONT_SOCKETS = 8") +
                " cooldown=" + fhSrc.contains("TPWS_COOLDOWN_MS = 30000"))

        // 29f. D5: the FLOW line names the front that actually carried the flow, and the
        //      pre-qva-421d wording of the DIRECT failure + fallback lines survives unchanged.
        val d5TorPeers = mutableListOf<Socket>()
        val torForD5 = TestFixtures.stubSocks(d5TorPeers, true)
        val spare5 = ServerSocket(0)
        val d5Refused = spare5.localPort
        spare5.close()
        // relayHost is loopback; relayTpwsPort and the DIRECT target are stubs that accept TCP and
        // hang up, which is a successful connect for the tunnel.
        val d5Direct = TestFixtures.silentFront(mutableListOf<Socket>(), true)
        val d5Relay = TestFixtures.silentFront(mutableListOf<Socket>(), true)
        val frontLog = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD5.localPort, d5Refused,
                1, d5Relay.localPort, 1, 1, "", "", "127.0.0.1"))
        val legacy = frontLog.probeFallback("ad.adriver.ru", d5Refused, 0x7F000001)   // 3-arg seam = DIRECT
        val directProbe = frontLog.probeFallback("qva421d-direct.example",
            d5Direct.localPort, 0x7F000001, Rules.Route.DIRECT)
        val relayProbe = frontLog.probeFallback("qva421d-relay.example", 443,
            0xC6120000.toInt(), Rules.Route.RELAY_TPWS)
        val d5Log = Log.dump()
        TCheck.check("qva-421d D5: the log names the front that carried the flow (tpws/tor/direct/relay-tpws) and keeps the pinned DIRECT-fail and fallback wording",
            d1Log.contains("FLOW qva421d-discord.example:443 -> TPWS")
                && d1Log.contains("front=tpws@127.0.0.1:" + tpwsLive.localPort)
                && d2Log.contains("FLOW TPWS FAIL qva421d-cdn.example:443 ::")
                && d2Log.contains("FLOW fallback TOR qva421d-cdn.example:443")
                && d2Log.contains("FLOW qva421d-cdn.example:443 -> TOR")
                && d2Log.contains("front=tor@127.0.0.1:" + torForD2.localPort)
                && legacy.contains("route=TOR") && legacy.contains("pipe=TOR-OK")
                && d5Log.contains("FLOW DIRECT FAIL ad.adriver.ru:" + d5Refused + " ::")
                && d5Log.contains("FLOW fallback TOR ad.adriver.ru:" + d5Refused)
                && d5Log.contains("FLOW ad.adriver.ru:" + d5Refused + " -> TOR")
                && d5Log.contains("front=tor@127.0.0.1:" + torForD5.localPort)
                && directProbe.contains("route=DIRECT") && !directProbe.contains("tpws")
                && directProbe.contains("front=direct@127.0.0.1:" + d5Direct.localPort)
                && d5Log.contains("FLOW qva421d-direct.example:" + d5Direct.localPort + " -> DIRECT")
                && relayProbe.contains("route=RELAY_TPWS")
                && relayProbe.contains("front=relay-tpws@127.0.0.1:" + d5Relay.localPort)
                && !relayProbe.contains("front=tpws@")
                && d5Log.contains("FLOW qva421d-relay.example:443 -> RELAY_TPWS")
                && d5Log.contains("front=relay-tpws@127.0.0.1:" + d5Relay.localPort),
            legacy + " | " + directProbe + " | " + relayProbe)
        torForD5.close()
        d5Direct.close()
        d5Relay.close()

        // 29g. D6: a tpws-marked Telegram DC has no hostname, so the front gets the IP literal as
        //      a domain-form name (ATYP=3) — measured: tpws accepts that form and then hangs. The
        //      flow must end on tor (attempts=2), not in an RST, and the shipped DC rows stay tor.
        val d6Rules = Rules.parseJson("[{\"route\":\"tpws\",\"domain\":\"149.154.160.0/20\"}]")
        val d6Cidr = d6Rules.routeFor("149.154.167.99") == Rules.Route.TPWS
            && d6Rules.routeFor("149.154.176.0") == Rules.Route.DIRECT   // outside the /20
        val d6TorPeers = mutableListOf<Socket>()
        val torForD6 = TestFixtures.stubSocks(d6TorPeers, true)
        val spare6 = ServerSocket(0)
        val d6Refused = spare6.localPort
        spare6.close()
        val dcFlow = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD6.localPort, d6Refused, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d6probe = dcFlow.probeFallback("149.154.167.99", 443, 0x959AA763.toInt(), Rules.Route.TPWS)
        // what the front actually receives for an IP-only target (pattern reused from check 15c)
        val socksReader = ServerSocket(0)
        val rdAtyp = intArrayOf(-1)
        val rdName = arrayOf("")
        val rdPort = intArrayOf(-1)
        val readerServer = Thread {
            try {
                val rdPeer = socksReader.accept()
                val rdIn = java.io.DataInputStream(rdPeer.getInputStream())
                rdIn.readByte()                                     // VER
                val rdN = rdIn.readByte().toInt() and 0xff          // NMETHODS (qva-wkf1)
                rdIn.readFully(ByteArray(rdN))                       // the method list
                rdPeer.getOutputStream().write(byteArrayOf(5, 0))  // NOAUTH chosen
                val rdHdr = ByteArray(5)
                rdIn.readFully(rdHdr)                            // VER CMD RESV ATYP namelen
                val rdNm = ByteArray(rdHdr[4].toInt() and 0xff)
                rdIn.readFully(rdNm)
                val rdPt = ByteArray(2)
                rdIn.readFully(rdPt)
                rdAtyp[0] = rdHdr[3].toInt() and 0xff
                rdName[0] = String(rdNm, 0, rdNm.size, Charsets.US_ASCII)
                rdPort[0] = ((rdPt[0].toInt() and 0xff) shl 8) or (rdPt[1].toInt() and 0xff)
                val rdOut = rdPeer.getOutputStream()
                rdOut.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 80))   // CONNECT ok, zero-filled addr
                rdOut.flush()
                rdPeer.close()
            } catch (ignored: Exception) {
            }
        }
        readerServer.isDaemon = true
        readerServer.start()
        var readerErr = ""
        var tunnelEof = -2
        try {
            val dcTunnel = Socks5("127.0.0.1", socksReader.localPort)
                .connect("149.154.167.99", 443)
            tunnelEof = dcTunnel.getInputStream().read()   // the stub closes after its CONNECT reply
            dcTunnel.close()
        } catch (e: Exception) {
            readerErr = e.toString()
        }
        socksReader.close()
        TCheck.check("qva-421d D6: an IP-literal TPWS flow (Telegram DC) ends on tor after ONE front attempt, the front is sent the IP as a name (ATYP=3), and the shipped DC rows stay on tor",
            d6Cidr && Rules.builtin().routeFor("149.154.167.99") == Rules.Route.TOR
                && d6probe.contains("attempts=2") && d6probe.contains("route=TOR")
                && d6probe.contains("pipe=TOR-OK") && !d6probe.contains("failed:")
                && d6TorPeers.size == 1
                && readerErr.isEmpty() && tunnelEof == -1 && rdAtyp[0] == 3
                && rdName[0] == "149.154.167.99" && rdPort[0] == 443,
            "cidrRule=" + d6Cidr + " " + d6probe + " tor_accepts=" + d6TorPeers.size +
                " socks_atyp=" + rdAtyp[0] + " socks_name=" + rdName[0] +
                ":" + rdPort[0] + " eof=" + tunnelEof + " readerErr=" + readerErr)
        torForD6.close()

        // 36. qva-3fay: UDP must obey the RULES TABLE when ipRoute is empty. udpBlocked is a
        //     private counter, so it is read by reflection (the same seam 31/32a use for
        //     TorLibProcess.runMainDone); "forwarded" is proved by a loopback UDP listener,
        //     "refused" by the ICMP datagram the collector receives instead.
        val f3BlockedField = FlowHandler::class.java.getDeclaredField("udpBlocked")
        f3BlockedField.setAccessible(true)
        val f3Cfg = Config("127.0.0.1", 1, 1, 1, 1, 1, 1, "", "", "127.0.0.1")
        val f3Payload = "qva-3fay".toByteArray(Charsets.ISO_8859_1)

        // 36a. A raw-IP UDP destination covered by a DIRECT CIDR rule: relayed, not blocked,
        //      and named in the log (without the rules fallback the packet is relayed anyway,
        //      so the line is what makes this check bite).
        val f3GotA = mutableListOf<ByteArray>()
        val f3BackA = TestFixtures.udpListener(f3GotA)
        val f3OutA = mutableListOf<ByteArray>()
        val f3Direct = FlowHandler(
            Rules.parseJson("[{\"route\":\"direct\",\"domain\":\"127.0.0.1/32\",\"note\":\"raw-IP rule\"}]"),
            DnsResolver(), f3Cfg)
        val f3A0 = System.currentTimeMillis()
        f3Direct.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 51001, f3BackA.localPort, f3Payload),
            listWriter(f3OutA))
        while (f3GotA.isEmpty() && System.currentTimeMillis() - f3A0 < 8000) Thread.sleep(20)
        val f3BlockedA = (f3BlockedField.get(f3Direct) as AtomicInteger).get()
        val f3LineA = "UDP 127.0.0.1:" + f3BackA.localPort + " -> direct по таблице правил"
        TCheck.check("qva-3fay: a UDP destination whose IP matches a DIRECT CIDR rule is NAT-relayed, never counted in udpBlocked, and named in the log",
            !f3GotA.isEmpty() && f3BlockedA == 0 && TestFixtures.icmpCount(f3OutA) == 0
                && Log.dump().contains(f3LineA),
            "recv=" + f3GotA.size + " udpBlocked=" + f3BlockedA + " icmp=" + TestFixtures.icmpCount(f3OutA) +
                " line=[" + f3LineA + "]")
        f3Direct.closeAll()
        f3BackA.close()

        // 36b. The same destination under a TOR CIDR rule: SOCKS5 CONNECT cannot carry UDP, so
        //      the refusal must stay ICMP type 3 code 13 AND be attributable to that datagram.
        val f3GotB = mutableListOf<ByteArray>()
        val f3BackB = TestFixtures.udpListener(f3GotB)
        val f3OutB = mutableListOf<ByteArray>()
        val f3Tor = FlowHandler(
            Rules.parseJson("[{\"route\":\"tor\",\"domain\":\"127.0.0.1/32\",\"note\":\"raw-IP rule\"}]"),
            DnsResolver(), f3Cfg)
        f3Tor.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 51002, f3BackB.localPort, f3Payload),
            listWriter(f3OutB))
        Thread.sleep(300)   // a relayed datagram would have landed long before now
        val f3BlockedB = (f3BlockedField.get(f3Tor) as AtomicInteger).get()
        val f3IcmpB = if (f3OutB.isEmpty()) ByteArray(0) else f3OutB[0]
        // the ICMP echoes the first 28 bytes of the datagram: embedded dst IP at 44..47,
        // embedded UDP header right after it, so the destination port sits at 50..51.
        val f3EchoPort =
            if (f3IcmpB.size >= 52) ((f3IcmpB[50].toInt() and 0xff) shl 8) or (f3IcmpB[51].toInt() and 0xff)
            else -1
        TCheck.check("qva-3fay: a UDP destination the rules table puts in TOR is still refused with ICMP type 3 code 13 echoing that destination's port, and never relayed",
            f3BlockedB == 1 && f3GotB.isEmpty() && TestFixtures.icmpCount(f3OutB) == 1
                && f3IcmpB.size > 28 && f3IcmpB[20].toInt() == 3 && f3IcmpB[21].toInt() == 13
                && Ip.ip(f3IcmpB, 16) == 0x0A000001 && Ip.ip(f3IcmpB, 44) == 0x7F000001
                && f3EchoPort == f3BackB.localPort,
            "udpBlocked=" + f3BlockedB + " recv=" + f3GotB.size + " icmp=" + TestFixtures.icmpCount(f3OutB) +
                " type=" + (if (f3IcmpB.size > 21) f3IcmpB[20].toInt() and 0xff else -1) +
                "/" + (if (f3IcmpB.size > 21) f3IcmpB[21].toInt() and 0xff else -1) +
                " echoPort=" + f3EchoPort + " wantPort=" + f3BackB.localPort)
        f3Tor.closeAll()
        f3BackB.close()

        // 36c. A verdict learned from our OWN DNS answer (ipRoute) must still beat the rules
        //      table: known flows keep their behaviour. The stub resolver hands out 127.0.0.1
        //      while only a DIRECT hostname rule exists, then a TOR CIDR on that same IP is
        //      added - if the ipRoute hit lost, the flow would now be refused.
        val f3GotC = mutableListOf<ByteArray>()
        val f3BackC = TestFixtures.udpListener(f3GotC)
        val f3OutC = mutableListOf<ByteArray>()
        val f3WinRules = Rules.parseJson(
            "[{\"route\":\"direct\",\"domain\":\"ipwin.qva3fay.test\",\"note\":\"learned first\"}]")
        val f3Stubs = DnsResolver()
        f3Stubs.loadStubs("{\"ipwin.qva3fay.test\":\"127.0.0.1\"}")
        val f3Win = FlowHandler(f3WinRules, f3Stubs, f3Cfg)
        val f3C0 = System.currentTimeMillis()
        f3Win.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 51003, 53,
            DnsResolver.buildQuery("ipwin.qva3fay.test", 1, 0x3f4a)), listWriter(f3OutC))
        while (f3OutC.isEmpty() && System.currentTimeMillis() - f3C0 < 8000) Thread.sleep(20)
        f3WinRules.add(Rules.Route.TOR, "127.0.0.1/32", "the table turns TOR after the answer")
        f3Win.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 51004, f3BackC.localPort, f3Payload),
            listWriter(f3OutC))
        while (f3GotC.isEmpty() && System.currentTimeMillis() - f3C0 < 8000) Thread.sleep(20)
        val f3BlockedC = (f3BlockedField.get(f3Win) as AtomicInteger).get()
        TCheck.check("qva-3fay: an ipRoute verdict learned from our own DNS answer still wins over a CIDR rule added afterwards - a known DIRECT flow keeps being relayed",
            f3WinRules.routeFor("127.0.0.1") == Rules.Route.TOR
                && !f3GotC.isEmpty() && f3BlockedC == 0 && TestFixtures.icmpCount(f3OutC) == 0,
            "ruleNow=" + f3WinRules.routeFor("127.0.0.1") + " recv=" + f3GotC.size +
                " udpBlocked=" + f3BlockedC + " icmp=" + TestFixtures.icmpCount(f3OutC) +
                " dnsReply=" + f3OutC.size)
        f3Win.closeAll()
        f3BackC.close()

        // 36d. The diagnostic line exists, names the destination and the verdict, and is written
        //      AT MOST ONCE PER DESTINATION: 400 datagrams to 200 distinct IPs must produce
        //      exactly 200 lines, not 400 (deleting the once-per-IP guard doubles the count).
        val f3Flood = FlowHandler(
            Rules.parseJson("[{\"route\":\"tor\",\"domain\":\"10.0.0.0/8\",\"note\":\"flood test\"}]"),
            DnsResolver(), f3Cfg)
        val f3OutD = mutableListOf<ByteArray>()
        val f3Dests = 200
        var f3Lines1 = -1L
        for (pass in 0 until 2) {
            for (i in 0 until f3Dests) {
                f3Flood.handle(Ip.udpPacket(0x0A000001, 0x0A000001 + i, 51100 + i, 443, f3Payload),
                    listWriter(f3OutD))
            }
            if (pass == 0) f3Lines1 = TestFixtures.logLinesWith("UDP 10.0.")
        }
        val f3Lines2 = TestFixtures.logLinesWith("UDP 10.0.")
        TCheck.check("qva-3fay: the per-destination UDP line names the destination and its verdict and is bounded - 400 datagrams over 200 IPs log exactly 200 lines, one per destination",
            f3Lines1 == f3Dests.toLong() && f3Lines2 == f3Dests.toLong()
                && Log.dump().contains("UDP 10.0.0.7:443 -> tor по таблице правил")
                && f3OutD.size == 2 * f3Dests,
            "packets=" + (2 * f3Dests) + " icmp=" + TestFixtures.icmpCount(f3OutD) +
                " linesAfterPass1=" + f3Lines1 + " linesAfterPass2=" + f3Lines2)
        f3Flood.closeAll()
    }
}