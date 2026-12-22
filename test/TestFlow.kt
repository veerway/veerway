package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.Socks5
import io.github.veerway.tunnel.FlowHandler
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/** The FlowHandler / packet / relay-port area of the old Test.main() - sections 5, 6,
 *  12, 14, 14b, 29..29g and 36.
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

        // 12. DPI kills the DIRECT socket — the flow must be retried ONCE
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

        // 13. Both paths dead -> exactly ONE fallback attempt, then RST as before
        val fhDead = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", socksDead.localPort, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val deadRetry = fhDead.probeFallback("buzzoola-sync.rutarget.ru", refused, 0x7F000001)
        TCheck.check("DIRECT + dead Tor: exactly one fallback attempt, then the flow gives up",
            deadRetry.contains("attempts=2") && deadRetry.contains("failed:"), deadRetry)
        socksDead.close()

        // 14. read() == 0 on the tun fd means "no data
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
        // This "fd мёртв" ABSENCE is provably in-window - tunReadLoop logs at most one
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

        // Follow-up: Log.kt keeps only the last 300 lines, prints the "[veerway] "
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

        // 14b. A DEAD tun fd must tear the tunnel down (stopVpn), not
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

        // 14c. Stop a QUIET tunnel: the TUN thread can sit blocked in read() when
        //      stopVpn() runs; stopVpn() must retire it (running=false, close the fd,
        //      interrupt + bounded join) so a following startVpn() never finds the old
        //      thread alive. The oracle JVM cannot run a VpnService (14b precedent), so
        //      mirror the stop sequence on a real thread blocked in read() on a quiet
        //      socket fd - the same shape as a quiet tun fd. tunReadLoop re-checks the
        //      keepAlive flag at the top of each iteration, so after the close wakes the
        //      read the thread must be gone within one 20 ms sleep cycle, far inside the
        //      window. The production sequence itself is pinned in UnitTest.
        val quietServer = ServerSocket(0)
        val quietClient = Socket("127.0.0.1", quietServer.localPort)
        val quietPeer = quietServer.accept()   // accepts and stays silent: a quiet tunnel
        val quietRunning = java.util.concurrent.atomic.AtomicBoolean(true)
        val quietLoopDead = java.util.concurrent.atomic.AtomicBoolean(false)
        val quietTun = Thread({
            quietLoopDead.set(FlowHandler.tunReadLoop(quietClient.getInputStream(),
                { }, { quietRunning.get() }))
        }, "veerway-tun-mirror")
        quietTun.start()
        Thread.sleep(100)   // let it reach the blocked read()
        val quietT0 = System.currentTimeMillis()
        quietRunning.set(false)       // stopVpn(): running = false
        quietPeer.close()             // stopVpn(): tun?.close() - wakes the blocked read
        quietTun.interrupt()          // stopVpn(): interrupt()
        quietTun.join(1000)           // stopVpn(): the bounded join window
        val quietTook = System.currentTimeMillis() - quietT0
        TCheck.check("stop a quiet tunnel: the TUN thread blocked in read() is retired inside the join window, not leaked for the next startVpn()",
            !quietTun.isAlive && !quietLoopDead.get() && quietTook < 600,
            "alive=" + quietTun.isAlive + " loopDead=" + quietLoopDead.get()
                + " took=" + quietTook + " ms")
        quietClient.close()
        quietServer.close()

        // Pre-open buffer overflow: more than PRE_MAX (8192) bytes before the route opens
        // must RST, never ACK-and-drop - ACKed bytes can never be retransmitted. The
        // destination is TEST-NET (192.0.2.1): the async open black-holes in connect(), so
        // the connection stays unopened while the segments arrive. A pure ACK (flags 0x10)
        // past 1001 + 6*1360 would mean the overflow segment was ACKed, not stored.
        val preSink = mutableListOf<ByteArray>()
        val preHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        preHandler.handle(Ip.tcpPacket(0x0A000001, 0xC0000201.toInt(), 53100, 443,
            ByteArray(0), 0x02, 1000, 1), listWriter(preSink))
        var preSeq = 1001L
        repeat(7) {   // 6 x 1360 = 8160 fits PRE_MAX; the 7th segment overflows it
            preHandler.handle(Ip.tcpPacket(0x0A000001, 0xC0000201.toInt(), 53100, 443,
                ByteArray(1360), 0x18, preSeq, 1), listWriter(preSink))
            preSeq += 1360
        }
        val preLast = preSink.last()
        val preAckedBeyondStored = preSink.any { pkt ->
            (pkt[33].toInt() and 0xff) == 0x10 &&
                (((pkt[28].toLong() and 0xff) shl 24) or ((pkt[29].toLong() and 0xff) shl 16) or
                    ((pkt[30].toLong() and 0xff) shl 8) or (pkt[31].toLong() and 0xff)) > 1001L + 6 * 1360
        }
        TCheck.check("pre-open overflow past PRE_MAX closes (RST) instead of ACKing dropped bytes",
            preSink.size >= 2 && (preLast[33].toInt() and 0xff) == 0x14 && !preAckedBeyondStored,
            "packets=" + preSink.size + " lastFlags=" + (preLast[33].toInt() and 0xff) +
                " ackedBeyondStored=" + preAckedBeyondStored)
        preHandler.closeAll()

        // Retransmitted client SYN (the first SYN-ACK was lost): the answer must carry
        // the SAME server ISN as the first SYN-ACK - the client pins the server seq from
        // the first answer and drops a SYN-ACK at ISN+1.
        val synSink = mutableListOf<ByteArray>()
        val synHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val synDst = 0xC0000201.toInt()   // TEST-NET: the async open black-holes, conn stays in SYN state
        repeat(2) {   // same 5-tuple: the second SYN hits the retransmit branch
            synHandler.handle(Ip.tcpPacket(0x0A000001, synDst, 53200, 443,
                ByteArray(0), 0x02, 1000, 1), listWriter(synSink))
        }
        fun synSeqOf(pkt: ByteArray) = ((pkt[24].toLong() and 0xff) shl 24) or
            ((pkt[25].toLong() and 0xff) shl 16) or ((pkt[26].toLong() and 0xff) shl 8) or
            (pkt[27].toLong() and 0xff)
        val synSeqs = synSink.map { synSeqOf(it) }
        TCheck.check("a retransmitted SYN is answered with the original SYN-ACK seq, not ISN+1",
            synSink.size == 2 && synSink.all { (it[33].toInt() and 0xff) == 0x12 } &&
                synSeqs[0] == synSeqs[1] && synSeqs[0] == 2000L,
            "packets=" + synSink.size + " seqs=" + synSeqs)
        synHandler.closeAll()

        // A client window that stays closed must not lose the bytes the pump already
        // consumed from the server socket: sendData parks them in unacked (sSeq moves with
        // them) and the retransmit thread delivers them - the whole payload must arrive at
        // the sink contiguously. The 15 s deadline is the private sendWndDeadlineMs seam,
        // shortened here by reflection (the udpBlocked / TorLibProcess.runMainDone style).
        val stallFront = ServerSocket(0)
        val stallPayload = ByteArray(8000) { (it % 251).toByte() }
        val stallThread = Thread {
            try {
                val p = stallFront.accept()
                val os = p.getOutputStream()
                var off = 0
                while (off < stallPayload.size) {
                    val n = minOf(FlowHandler.MSS, stallPayload.size - off)
                    os.write(stallPayload, off, n)
                    os.flush()
                    off += n
                    Thread.sleep(60)   // the pump reads each piece as its own segment
                }
                Thread.sleep(15000)   // keep the peer open until the check is done
                p.close()
            } catch (ignored: Exception) {
            }
        }
        stallThread.isDaemon = true
        stallThread.start()
        val stallSink = java.util.Collections.synchronizedList(mutableListOf<ByteArray>())
        val stallHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val seamField = FlowHandler::class.java.getDeclaredField("sendWndDeadlineMs")
        seamField.setAccessible(true)
        seamField.setLong(stallHandler, 100L)
        val stallSport = 55500
        // window 100 on the opening segment itself: the threshold stays 2048, so after the
        // first two segments the window is closed for the whole check
        stallHandler.handle(Ip.tcpPacket(0x0A000001, 0x7F000063, stallSport, stallFront.localPort,
            ByteArray(0), 0x02, 1000, 1), listWriter(stallSink))
        stallHandler.handle(Ip.tcpPacketWin(0x0A000001, 0x7F000063, stallSport, stallFront.localPort,
            ByteArray(2100), 0x18, 1001, 2001, 100), listWriter(stallSink))
        // The first-fit segments go out on the window; the rest park in unacked and the
        // retransmit thread pushes them. Poll until the sink covers the whole payload.
        var stallCovered = false
        var stallSegsText = "no segments yet"
        val stallEnd = System.currentTimeMillis() + 10000
        while (!stallCovered && System.currentTimeMillis() < stallEnd) {
            val segs = java.util.TreeMap<Long, ByteArray>()
            synchronized(stallSink) {
                for (pkt in stallSink) {
                    val off = Ip.payloadOffset(pkt)
                    if (off < pkt.size) segs[synSeqOf(pkt)] = pkt.copyOfRange(off, pkt.size)
                }
            }
            var seq = 2001L
            val merged = java.io.ByteArrayOutputStream()
            for ((s, b) in segs) {
                if (s == seq) {
                    merged.write(b)
                    seq += b.size
                }
            }
            stallCovered = merged.size() == stallPayload.size &&
                merged.toByteArray().contentEquals(stallPayload)
            stallSegsText = "segs=" + segs.keys + " covered=" + merged.size()
            if (!stallCovered) Thread.sleep(50)
        }
        TCheck.check("A client window that stays closed never loses the bytes the pump consumed - they park in unacked and the retransmit thread delivers the whole payload contiguously",
            stallCovered, stallSegsText)
        stallHandler.closeAll()
        stallFront.close()
        // The park path is bounded: past the house queue cap (OUTQ_MAX, the mirror of
        // enqueueToServer) the conn is RST-ed instead of unacked growing without bound.
        // Source pin - a behavioural overflow would need ~190 parked 1360 B chunks.
        TCheck.check("The parked-bytes path is capped at OUTQ_MAX and the overflow closes the conn with the house wording",
            TestSources.fhSrc.contains("(seq - c.sUna) + data.size > Conn.OUTQ_MAX")
                && TestSources.fhSrc.contains("FLOW UNACKED переполнен"),
            "cap=" + TestSources.fhSrc.contains("(seq - c.sUna) + data.size > Conn.OUTQ_MAX"))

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

        // 6. An RST must carry OUR current sSeq (the number the client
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

        // 12. IPv4 header byte math — src 12..15, dst 16..19, the TCP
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

        // 14. Relay ports come from Config, not from literals in FlowHandler.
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

        // 29. A TPWS-marked flow must really traverse the tpws SOCKS front, tor is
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
        TCheck.check("A TPWS flow is carried by the tpws front first, tor never dialed",
            d1.contains("attempts=1") && d1.contains("route=TPWS")
                && d1.contains("front=tpws@127.0.0.1:" + tpwsLive.localPort)
                && d1.contains("pipe=TOR-OK")
                && d1TpwsPeers.size == 1 && d1TorPeers.isEmpty(),
            d1 + " tpws_front_accepts=" + d1TpwsPeers.size + " tor_front_accepts=" + d1TorPeers.size)
        tpwsLive.close()
        torLive.close()

        // 29b. D2a: a front that swallows the SOCKS greeting is given up on the ONE named bound
        //      (Socks5.HANDSHAKE_TIMEOUT_MS = 8000), not on a second literal timeout.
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
        TCheck.check("A silent tpws front costs ONE bounded attempt (~8 s), then tor carries the flow",
            d2Ms > 6000 && d2Ms < 12000 && d2a.contains("attempts=2") && d2a.contains("route=TOR")
                && d2a.contains("front=tor@127.0.0.1:" + torForD2.localPort)
                && d2a.contains("pipe=TOR-OK") && d2Peers.size == 1 && d2FrontSawClose,
            "tpws_attempt_ms=" + d2Ms + " " + d2a + " frontSawClose=" + d2FrontSawClose)

        // 29c. D2b: the 30 s cooldown — the next TPWS flow on the SAME tunnel must not pay the
        //      8 s tax again; it skips the front and goes straight to tor.
        val d2bStart = System.currentTimeMillis()
        val d2b = deadFront.probeFallback("qva421d-cdn2.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d2bMs = System.currentTimeMillis() - d2bStart
        TCheck.check("After a real front failure the front is marked down 30 s — the next flow skips it",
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
        TCheck.check("TPWS dead + tor dead = one tpws attempt and exactly one tor attempt, then the flow gives up",
            d3.contains("attempts=2") && d3.contains("failed:") && d3TorPeers.size == 1,
            d3 + " tor_accepts=" + d3TorPeers.size)
        torRefused.close()

        // 29e. D4: TPWS_MAX_FRONT_SOCKETS caps LIVE front tunnels (SOCKS carries one tunnel per
        //      TCP connection, so reuse is impossible) — the overflow flow goes to tor, not to a
        //      queue. `holdMs` keeps the 8 accepted tunnels open long enough to count them.
        //      Stress-run: 3 rounds, all 9 threads released by one latch so the cap is hit
        //      under contention every round, not whenever thread startup happened to overlap.
        var d4AllOk = true
        var d4Detail = ""
        for (round in 1..3) {
            val d4Peers = mutableListOf<Socket>()
            val d4TorPeers = mutableListOf<Socket>()
            val tpwsHolding = TestFixtures.stubSocks(d4Peers, true, 3000)
            val torForD4 = TestFixtures.stubSocks(d4TorPeers, true)
            val stampede = FlowHandler(r, DnsResolver(),
                Config("127.0.0.1", torForD4.localPort, tpwsHolding.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
            val gate = java.util.concurrent.CountDownLatch(1)
            val d4res = arrayOfNulls<String>(9)
            val d4th = Array(9) { i ->
                Thread {
                    try {
                        gate.await()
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
            gate.countDown()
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
            val d4Ok = d4Peers.size <= 8 && d4Tpws == 8 && d4Tor == 1 && d4Other == 0
                && Log.dump().contains("FLOW tpws-skip cap qva421d-stampede.example:443")
            if (!d4Ok) {
                d4AllOk = false
                d4Detail = "round=" + round + " front_accepts=" + d4Peers.size +
                    " tpws=" + d4Tpws + " tor=" + d4Tor + " other=" + d4Other +
                    " res=" + java.util.Arrays.toString(d4res)
            }
            tpwsHolding.close()
            torForD4.close()
        }
        TCheck.check("9 concurrent TPWS flows never put more than TPWS_MAX_FRONT_SOCKETS=8 live tunnels on the front",
            d4AllOk, d4Detail)
        // two flows, one front connection each: a future "pool" that reuses a tunnel dies here
        val d4bPeers = mutableListOf<Socket>()
        val tpwsTwo = TestFixtures.stubSocks(d4bPeers, true)
        val d4bTorPeers = mutableListOf<Socket>()
        val torForD4b = TestFixtures.stubSocks(d4bTorPeers, true)
        val twoFlows = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", torForD4b.localPort, tpwsTwo.localPort, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val d4b1 = twoFlows.probeFallback("qva421d-two-a.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        val d4b2 = twoFlows.probeFallback("qva421d-two-b.example", 443, 0xC6120000.toInt(), Rules.Route.TPWS)
        TCheck.check("Two TPWS flows get two front connections — front tunnels are never pooled or reused",
            d4bPeers.size == 2 && d4b1.contains("route=TPWS") && d4b2.contains("route=TPWS")
                && d4bTorPeers.isEmpty(),
            "front_accepts=" + d4bPeers.size + " " + d4b1 + " | " + d4b2)
        tpwsTwo.close()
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
            // Both Log reads here are bounded by the scenario, not by the 300-line ring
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
        TCheck.check("Nine SEQUENTIAL packet-driven TPWS flows each free their front slot in closeConn, so the 9th still gets TPWS",
            d4cTpws == 9 && d4cPeers.size == 9 && d4cTorPeers.isEmpty() && d4cSkip.isEmpty()
                && d4cLog.contains("conn закрыт f9.qva421d-flow.example"),
            "tpws=" + d4cTpws + " front_accepts=" + d4cPeers.size +
                " tor_accepts=" + d4cTorPeers.size + " skip=[" + d4cSkip + "]" +
                " flows=" + java.util.Arrays.toString(d4cLine))
        nineFlows.closeAll()
        tpwsNine.close()
        torForD4c.close()

        val fhSrc = TestSources.fhSrc
        // Kotlin spelling of the same two shipped constants (const val in the companion).
        TCheck.check("The cap and the cooldown are shipped constants, each spelled once",
            fhSrc.contains("const val TPWS_MAX_FRONT_SOCKETS = 8")
                && fhSrc.contains("const val TPWS_COOLDOWN_MS = 30000L")
                && fhSrc.indexOf("TPWS_MAX_FRONT_SOCKETS = 8")
                    == fhSrc.lastIndexOf("TPWS_MAX_FRONT_SOCKETS = 8")
                && fhSrc.indexOf("TPWS_COOLDOWN_MS = 30000")
                    == fhSrc.lastIndexOf("TPWS_COOLDOWN_MS = 30000"),
            "cap=" + fhSrc.contains("TPWS_MAX_FRONT_SOCKETS = 8") +
                " cooldown=" + fhSrc.contains("TPWS_COOLDOWN_MS = 30000"))

        // 29f. D5: the FLOW line names the front that actually carried the flow, and the
        //      shipped wording of the DIRECT failure + fallback lines survives unchanged.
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
        TCheck.check("The log names the front that carried the flow (tpws/tor/direct/relay-tpws) and keeps the pinned DIRECT-fail and fallback wording",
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
                val rdN = rdIn.readByte().toInt() and 0xff          // NMETHODS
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
        TCheck.check("An IP-literal TPWS flow (Telegram DC) ends on tor after ONE front attempt, the front is sent the IP as a name (ATYP=3), and the shipped DC rows stay on tor",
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

        // 36. UDP must obey the RULES TABLE when ipRoute is empty. udpBlocked is a
        //     private counter, so it is read by reflection (the same seam 31/32a use for
        //     TorLibProcess.runMainDone); "forwarded" is proved by a loopback UDP listener,
        //     "refused" by the ICMP datagram the collector receives instead.
        val f3BlockedField = FlowHandler::class.java.getDeclaredField("udpBlocked")
        f3BlockedField.setAccessible(true)
        val f3Cfg = Config("127.0.0.1", 1, 1, 1, 1, 1, 1, "", "", "127.0.0.1")
        val f3Payload = "udp-probe-payload".toByteArray(Charsets.ISO_8859_1)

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
        TCheck.check("A UDP destination whose IP matches a DIRECT CIDR rule is NAT-relayed, never counted in udpBlocked, and named in the log",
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
        TCheck.check("A UDP destination the rules table puts in TOR is still refused with ICMP type 3 code 13 echoing that destination's port, and never relayed",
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
            DnsResolver.buildQuery("ipwin.qva3fay.test", 1, 0x3f4a)!!), listWriter(f3OutC))
        while (f3OutC.isEmpty() && System.currentTimeMillis() - f3C0 < 8000) Thread.sleep(20)
        f3WinRules.add(Rules.Route.TOR, "127.0.0.1/32", "the table turns TOR after the answer")
        f3Win.handle(Ip.udpPacket(0x0A000001, 0x7F000001, 51004, f3BackC.localPort, f3Payload),
            listWriter(f3OutC))
        while (f3GotC.isEmpty() && System.currentTimeMillis() - f3C0 < 8000) Thread.sleep(20)
        val f3BlockedC = (f3BlockedField.get(f3Win) as AtomicInteger).get()
        TCheck.check("An ipRoute verdict learned from our own DNS answer still wins over a CIDR rule added afterwards - a known DIRECT flow keeps being relayed",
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
            Rules.parseJson("[{\"route\":\"tor\",\"domain\":\"198.51.100.0/24\",\"note\":\"flood test\"}]"),
            DnsResolver(), f3Cfg)
        val f3OutD = mutableListOf<ByteArray>()
        val f3Dests = 200
        var f3Lines1 = -1L
        for (pass in 0 until 2) {
            for (i in 0 until f3Dests) {
                f3Flood.handle(Ip.udpPacket(0xC6336401.toInt(), 0xC6336401.toInt() + i, 51100 + i, 443, f3Payload),
                    listWriter(f3OutD))
            }
            if (pass == 0) f3Lines1 = TestFixtures.logLinesWith("UDP 198.51.")
        }
        val f3Lines2 = TestFixtures.logLinesWith("UDP 198.51.")
        TCheck.check("The per-destination UDP line names the destination and its verdict and is bounded - 400 datagrams over 200 IPs log exactly 200 lines, one per destination",
            f3Lines1 == f3Dests.toLong() && f3Lines2 == f3Dests.toLong()
                && Log.dump().contains("UDP 198.51.100.7:443 -> tor по таблице правил")
                && f3OutD.size == 2 * f3Dests,
            "packets=" + (2 * f3Dests) + " icmp=" + TestFixtures.icmpCount(f3OutD) +
                " linesAfterPass1=" + f3Lines1 + " linesAfterPass2=" + f3Lines2)
        f3Flood.closeAll()

        // The pre-open flush orderings, raced on purpose. pre (>= PRE_OPEN_TRIGGER, so the
        // open fires on the very segment that carries it) must reach the front BEFORE any
        // post-open segment, and a client FIN landing during the connect must not
        // half-close the socket before pre is flushed. Each round sends the post-open
        // packet the instant its FLOW line appears - open happened, the flush has not
        // necessarily - on a distinct loopback destination, 20 rounds so a single
        // scheduler hiccup cannot hide a violation. The front record is the witness.
        val otRecords = mutableListOf<TestFixtures.FrontRecord>()
        val otFront = TestFixtures.recordFront(otRecords)
        val otHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        var otViolations = 0
        var otDetail = ""
        for (i in 0 until 20) {
            val dstIp = 0x7F000002 + i          // 127.0.0.2..21: no earlier check's destination
            val sport = 54100 + i
            val preMark = "PREMARK$i"
            val postMark = "POSTMARK$i"
            val preBody = ByteArray(2100)
            preMark.toByteArray(Charsets.ISO_8859_1).copyInto(preBody)
            otHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, otFront.localPort,
                ByteArray(0), 0x02, 1000, 1), nullWriter)
            otHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, otFront.localPort,
                preBody, 0x18, 1001, 1), nullWriter)
            val needle = "FLOW 127.0.0." + (i + 2) + ":" + otFront.localPort + " -> "
            val needleAt = System.currentTimeMillis()
            while (!Log.dump().contains(needle) &&
                System.currentTimeMillis() - needleAt < 2000) {}
            otHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, otFront.localPort,
                postMark.toByteArray(Charsets.ISO_8859_1), 0x18, 1001L + preBody.size, 1), nullWriter)
            val gotAt = System.currentTimeMillis()
            var gotAll = false
            while (!gotAll && System.currentTimeMillis() - gotAt < 1500) {
                val rec = synchronized(otRecords) {
                    if (i < otRecords.size) otRecords[i] else null
                }
                gotAll = rec != null && rec.size() >= preBody.size + postMark.length
                if (!gotAll) Thread.sleep(2)
            }
            val rec = synchronized(otRecords) {
                if (i < otRecords.size) otRecords[i] else null
            }
            val text = rec?.text() ?: ""
            // The RST ends the flow even when the front never saw the bytes.
            otHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, otFront.localPort,
                ByteArray(0), 0x14, 1001L + preBody.size + postMark.length, 1), nullWriter)
            val preAt = text.indexOf(preMark)
            val postAt = text.indexOf(postMark)
            if (preAt < 0 || postAt < 0 || preAt >= postAt) {
                otViolations++
                if (otDetail.isEmpty()) otDetail = "round=$i preAt=$preAt postAt=$postAt len=" + text.length
            }
        }

        val finRecords = mutableListOf<TestFixtures.FrontRecord>()
        val finFront = TestFixtures.recordFront(finRecords)
        val finHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        var finViolations = 0
        var finDetail = ""
        for (i in 0 until 20) {
            val dstIp = 0x7F000002 + i
            val sport = 54200 + i
            val mark = "FINMARK$i"
            val body = ByteArray(2100)
            mark.toByteArray(Charsets.ISO_8859_1).copyInto(body)
            val want = String(body, Charsets.ISO_8859_1)
            finHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, finFront.localPort,
                ByteArray(0), 0x02, 1000, 1), nullWriter)
            // data + FIN in ONE packet: the FIN flag is processed on the tun thread
            // synchronously while the pool task is still in connect(), so clientFin
            // is set before the writer can even exist.
            finHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, finFront.localPort,
                body, 0x11, 1001, 1), nullWriter)
            val eofAt = System.currentTimeMillis()
            var eof = false
            while (!eof && System.currentTimeMillis() - eofAt < 1500) {
                synchronized(finRecords) {
                    if (finRecords.size > i) eof = finRecords[i].eof
                }
                if (!eof) Thread.sleep(2)
            }
            val rec = synchronized(finRecords) {
                if (i < finRecords.size) finRecords[i] else null
            }
            val text = rec?.text() ?: ""
            // The front must see exactly the pre bytes and THEN the EOF: a writer that
            // honoured the FIN before the flush half-closed with pre stranded in outq.
            if (!eof || text != want) {
                finViolations++
                if (finDetail.isEmpty()) finDetail = "round=$i eof=$eof len=" + text.length
            }
        }
        otFront.close()
        finFront.close()
        otHandler.closeAll()
        finHandler.closeAll()
        TCheck.check("A post-open segment never overtakes the buffered pre bytes on the wire (20 raced rounds)",
            otViolations == 0, "violations=" + otViolations + " " + otDetail)
        TCheck.check("A client FIN during the connect half-closes only after the pre bytes were flushed (20 raced rounds)",
            finViolations == 0, "violations=" + finViolations + " " + finDetail)

        // The maybeOpen claim, raced on purpose: the SYN timer and the tun thread can both
        // reach maybeOpen for one Conn, so an unlocked check-then-set lets two of them
        // through - two sockets (the first leaks), two writers/pumps, openAttempts doubled
        // (which would suppress the DIRECT->TOR fallback). Rivals release together with the
        // SAME ClientHello segment: every call gets to maybeOpen (the rcvNext winner through
        // the new-data branch, the rest through the dup branch). 5 rivals x ~1603 bytes keep
        // pre under PRE_MAX (8192) no matter how many win the rcvNext race. Witness per
        // round: the front accepted exactly ONE peer and the host got exactly ONE FLOW line.
        val moRecords = mutableListOf<TestFixtures.FrontRecord>()
        val moFront = TestFixtures.recordFront(moRecords)
        val moHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        var moViolations = 0
        var moDetail = ""
        for (i in 0 until 32) {
            val dstIp = 0x7F000064 + i          // 127.0.0.100..131: no earlier check's dst
            val sport = 55000 + i
            val host = "racehost$i.example"
            // data[0] == 0x16 makes guessHost parse the SNI on ANY port, so the open fires
            // on the segment itself and the conn needs no 250 ms give-up wait.
            val hello = BuiltinClientHello.withSni(BuiltinClientHello.get(), host)
            moHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, moFront.localPort,
                ByteArray(0), 0x02, 1000, 1), nullWriter)
            val acceptsBefore = synchronized(moRecords) { moRecords.size }
            val gate = java.util.concurrent.CountDownLatch(1)
            val rivals = Array(5) {
                Thread {
                    try {
                        gate.await()
                        moHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, moFront.localPort,
                            hello, 0x18, 1001, 1), nullWriter)
                    } catch (ignored: Exception) {
                    }
                }.apply {
                    isDaemon = true
                    start()
                }
            }
            gate.countDown()
            val needle = "FLOW " + host + ":"
            val flowAt = System.currentTimeMillis()
            while (!Log.dump().contains(needle) &&
                System.currentTimeMillis() - flowAt < 2000) { Thread.sleep(1) }
            Thread.sleep(50)   // a second (buggy) open's accept/flow line would land by now
            val flowLines = Log.dump().split(needle).size - 1
            val accepts = synchronized(moRecords) { moRecords.size } - acceptsBefore
            if (accepts != 1 || flowLines != 1) {
                moViolations++
                if (moDetail.isEmpty()) moDetail = "round=$i accepts=$accepts flowLines=$flowLines"
            }
            for (th in rivals) {
                try {
                    th.join(2000)
                } catch (ignored: Exception) {
                }
            }
            // The RST ends the flow; the socket close gives the front its EOF.
            moHandler.handle(Ip.tcpPacket(0x0A000001, dstIp, sport, moFront.localPort,
                ByteArray(0), 0x14, 1002, 1), nullWriter)
        }
        moFront.close()
        moHandler.closeAll()
        TCheck.check("Concurrent maybeOpen rivals open a flow exactly once (32 raced rounds)",
            moViolations == 0, "violations=" + moViolations + " " + moDetail)

        // The FIN close path, three pins: a retransmitted FIN must not drift rcvNext,
        // the server EOF after a client FIN must end with the owed FIN and no RST,
        // and the client FIN landing during the pump grace must not stack a second FIN.
        // A retransmitted FIN (its ACK was lost) carries the same seq: rcvNext must
        // not move again, otherwise every retransmit pushes the ACK to seq+2, +3...
        val finRtxSink = mutableListOf<ByteArray>()
        val finRtxHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val finRtxDst = 0xC0000202.toInt()   // TEST-NET 192.0.2.2: the async open black-holes
        fun finRtx(seq: Long) =
            finRtxHandler.handle(Ip.tcpPacket(0x0A000001, finRtxDst, 55300, 443,
                ByteArray(0), 0x11, seq, 1), listWriter(finRtxSink))
        finRtxHandler.handle(Ip.tcpPacket(0x0A000001, finRtxDst, 55300, 443,
            ByteArray(0), 0x02, 1000, 1), listWriter(finRtxSink))
        finRtx(1001L)   // the SYN consumed 1000, the FIN consumes 1001
        finRtx(1001L)   // retransmit: the first ACK was lost
        finRtxHandler.closeAll()
        fun tcpAckOf(pkt: ByteArray) = ((pkt[28].toLong() and 0xff) shl 24) or
            ((pkt[29].toLong() and 0xff) shl 16) or ((pkt[30].toLong() and 0xff) shl 8) or
            (pkt[31].toLong() and 0xff)
        val finRtxAcks = finRtxSink.filter { (it[33].toInt() and 0xff) == 0x10 }.map { tcpAckOf(it) }
        TCheck.check("A retransmitted FIN is re-ACKed at the same number, rcvNext does not drift",
            finRtxAcks == listOf(1002L, 1002L), "acks=" + finRtxAcks)

        // Server EOF after a client FIN (both sides done) must end with the FIN owed
        // to the client - never a FIN followed by RST: stacks tear down on RST and may
        // discard the client's unread tail. The front hangs up only after it saw the
        // tunnel's half-close, so clientFin is set before the pump's EOF branch runs.
        val cleanSink = mutableListOf<ByteArray>()
        val cleanW = listWriter(cleanSink)
        val cleanFront = ServerSocket(0)
        val cleanPeers = mutableListOf<Socket>()
        val cleanFrontThread = Thread {
            try {
                val p = cleanFront.accept()
                synchronized(cleanPeers) { cleanPeers.add(p) }
                val b = ByteArray(4096)
                while (p.inputStream.read(b) > 0) {}   // ends on the tunnel's half-close
                p.close()                              // server EOF for the pump
            } catch (ignored: Exception) {
            }
        }
        cleanFrontThread.isDaemon = true
        cleanFrontThread.start()
        val cleanHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val cleanDst = 0x7F0000E7          // 127.0.0.231: no earlier check's destination
        cleanHandler.handle(Ip.tcpPacket(0x0A000001, cleanDst, 55400, cleanFront.localPort,
            ByteArray(0), 0x02, 1000, 1), cleanW)
        cleanHandler.handle(Ip.tcpPacket(0x0A000001, cleanDst, 55400, cleanFront.localPort,
            "PING".toByteArray(Charsets.ISO_8859_1), 0x18, 1001, 1), cleanW)
        val cleanOpenAt = System.currentTimeMillis()
        while (System.currentTimeMillis() - cleanOpenAt < 3000) {
            if (synchronized(cleanPeers) { cleanPeers.isNotEmpty() }) break
            Thread.sleep(5)
        }
        // data + FIN: clientFin is set on the tun thread synchronously
        cleanHandler.handle(Ip.tcpPacket(0x0A000001, cleanDst, 55400, cleanFront.localPort,
            ByteArray(0), 0x11, 1005, 1), cleanW)
        val cleanAt = System.currentTimeMillis()
        var cleanFinSeen = false
        while (!cleanFinSeen && System.currentTimeMillis() - cleanAt < 3000) {
            cleanFinSeen = synchronized(cleanW) {
                cleanSink.any { (it[33].toInt() and 0xff) == 0x11 }
            }
            if (!cleanFinSeen) Thread.sleep(5)
        }
        Thread.sleep(300)   // a wrong RST would land right behind the FIN
        cleanFront.close()
        cleanHandler.closeAll()
        val cleanFins = synchronized(cleanW) {
            cleanSink.count { (it[33].toInt() and 0xff) and 0x01 != 0 }
        }
        val cleanRsts = synchronized(cleanW) {
            cleanSink.count { (it[33].toInt() and 0xff) and 0x04 != 0 }
        }
        TCheck.check("Server EOF after a client FIN ends with the owed FIN, never a FIN followed by RST",
            cleanFinSeen && cleanFins == 1 && cleanRsts == 0,
            "finSeen=" + cleanFinSeen + " fins=" + cleanFins + " rsts=" + cleanRsts)

        // The reverse order: the front hangs up FIRST (the pump sends its FIN, then
        // waits out its 1.5 s grace), then the client FIN lands. The client-FIN close
        // must not stack a second FIN on top of the pump's - sendFin honours finSent.
        val onceSink = mutableListOf<ByteArray>()
        val onceW = listWriter(onceSink)
        val onceFront = ServerSocket(0)
        val oncePeers = mutableListOf<Socket>()
        val onceFrontThread = Thread {
            try {
                val p = onceFront.accept()
                synchronized(oncePeers) { oncePeers.add(p) }
                val b = ByteArray(4096)
                while (p.inputStream.read(b) > 0) {}
            } catch (ignored: Exception) {
            }
        }
        onceFrontThread.isDaemon = true
        onceFrontThread.start()
        val onceHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val onceDst = 0x7F0000E8          // 127.0.0.232: no earlier check's destination
        onceHandler.handle(Ip.tcpPacket(0x0A000001, onceDst, 55410, onceFront.localPort,
            ByteArray(0), 0x02, 1000, 1), onceW)
        onceHandler.handle(Ip.tcpPacket(0x0A000001, onceDst, 55410, onceFront.localPort,
            "PING".toByteArray(Charsets.ISO_8859_1), 0x18, 1001, 1), onceW)
        val onceOpenAt = System.currentTimeMillis()
        while (System.currentTimeMillis() - onceOpenAt < 3000) {
            if (synchronized(oncePeers) { oncePeers.isNotEmpty() }) break
            Thread.sleep(5)
        }
        val oncePeer = synchronized(oncePeers) { oncePeers.getOrNull(0) }
        oncePeer?.shutdownOutput()   // server EOF while clientFin is still false
        val onceAt = System.currentTimeMillis()
        var onceFinSeen = false
        while (!onceFinSeen && System.currentTimeMillis() - onceAt < 3000) {
            onceFinSeen = synchronized(onceW) {
                onceSink.any { (it[33].toInt() and 0xff) == 0x11 }
            }
            if (!onceFinSeen) Thread.sleep(5)
        }
        // The client FIN inside the pump's grace: the close must not stack a second FIN.
        onceHandler.handle(Ip.tcpPacket(0x0A000001, onceDst, 55410, onceFront.localPort,
            ByteArray(0), 0x11, 1005, 1), onceW)
        Thread.sleep(300)
        onceFront.close()
        onceHandler.closeAll()
        val onceFins = synchronized(onceW) {
            onceSink.count { (it[33].toInt() and 0xff) and 0x01 != 0 }
        }
        val onceRsts = synchronized(onceW) {
            onceSink.count { (it[33].toInt() and 0xff) and 0x04 != 0 }
        }
        TCheck.check("The client FIN landing during the pump grace does not stack a second FIN",
            onceFinSeen && onceFins == 1 && onceRsts == 0,
            "finSeen=" + onceFinSeen + " fins=" + onceFins + " rsts=" + onceRsts)

        // closeAll() during an in-flight connect: shutdownNow() cannot interrupt a thread
        // already inside Socket.connect, so the worker finishes after the teardown. The
        // protect() hook parks it INSIDE openWithFallback (before the connect), which makes
        // the interleaving deterministic instead of a race against the 8 s connect timeout.
        val resHost = "resurrect-race.example"
        val resFront = ServerSocket(0)
        val resEof = java.util.concurrent.atomic.AtomicBoolean(false)
        val resFrontThread = Thread {
            try {
                val p = resFront.accept()
                val b = ByteArray(4096)
                while (p.inputStream.read(b) > 0) {}
                resEof.set(true)   // the tunnel closed its side of the accepted socket
            } catch (ignored: Exception) {
            }
        }
        resFrontThread.isDaemon = true
        resFrontThread.start()
        val resEnter = java.util.concurrent.CountDownLatch(1)
        val resRelease = java.util.concurrent.CountDownLatch(1)
        val resPark = java.util.concurrent.atomic.AtomicBoolean(false)
        val resPrevProtect = FlowHandler.socketProtector
        FlowHandler.socketProtector = object : FlowHandler.Protect {
            override fun protect(s: Socket) {
                if (!resPark.compareAndSet(true, false)) return   // one-shot: only this flow parks
                resEnter.countDown()
                // shutdownNow() interrupts the pool thread: keep parking until the test lets
                // go, so closeAll() really completes while the connect is still in flight.
                val deadline = System.currentTimeMillis() + 5000
                while (resRelease.count > 0 && System.currentTimeMillis() < deadline) {
                    try {
                        resRelease.await(50, java.util.concurrent.TimeUnit.MILLISECONDS)
                    } catch (ignored: InterruptedException) {
                    }
                }
            }

            override fun protect(s: java.net.DatagramSocket) {}
        }
        try {
            val resHandler = FlowHandler(Rules.parseJson("[]"), DnsResolver(),
                Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
            val resDst = 0x7F0000EA          // 127.0.0.234: no earlier check's destination
            val resHello = BuiltinClientHello.withSni(BuiltinClientHello.get(), resHost)
            resHandler.handle(Ip.tcpPacket(0x0A000001, resDst, 55440, resFront.localPort,
                ByteArray(0), 0x02, 1000, 1), nullWriter)
            resPark.set(true)
            resHandler.handle(Ip.tcpPacket(0x0A000001, resDst, 55440, resFront.localPort,
                resHello, 0x18, 1001, 1), nullWriter)
            val resParked = resEnter.await(5, java.util.concurrent.TimeUnit.SECONDS)
            val resFlowBefore = Log.dump().split("FLOW " + resHost + ":").size - 1
            resHandler.closeAll()
            resRelease.countDown()
            // A dropped socket gives the front its EOF; a resurrected one would sit open.
            val resAt = System.currentTimeMillis()
            while (!resEof.get() && System.currentTimeMillis() - resAt < 3000) {
                Thread.sleep(5)
            }
            val resFlowAfter = Log.dump().split("FLOW " + resHost + ":").size - 1
            TCheck.check("closeAll() during an in-flight connect drops the socket instead of " +
                    "resurrecting the handler",
                resParked && resEof.get() && resFlowAfter == resFlowBefore,
                "parked=" + resParked + " eof=" + resEof.get() +
                        " flowBefore=" + resFlowBefore + " flowAfter=" + resFlowAfter)
        } finally {
            FlowHandler.socketProtector = resPrevProtect
            resFront.close()
        }

        // qva-thr6 шаг 1: бюджет живых соединений - fail fast. Стаб, SYN-ящий
        // соединения сверх бюджета, должен получить немедленный RST (connection
        // refused), а tun-обработчик не падает и не зависает; SYNs в пределах
        // бюджета получают обычный SYN-ACK. Бюджет урезан через тот же reflection
        // seam, что и sendWndDeadlineMs: без сида (докс-фикс код) проверка
        // честно падает с именем отсутствующего сида, а не роняет раннер.
        val budgetSink = mutableListOf<ByteArray>()
        val budgetHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", 0, 0, 0, 0, 0, 0, "", "", "127.0.0.1"))
        val budgetSeam = try {
            val bf = FlowHandler::class.java.getDeclaredField("maxTotalConns")
            bf.setAccessible(true)
            bf.setInt(budgetHandler, 3)
            true
        } catch (e: ReflectiveOperationException) {
            false
        }
        val budgetDst = 0xC0000201.toInt()   // TEST-NET: async open black-holes, conns stay SYN-state
        repeat(4) {   // 4 разных src-порта = 4 разных Conn, бюджет 3
            budgetHandler.handle(Ip.tcpPacket(0x0A000001, budgetDst, 54300 + it, 443,
                ByteArray(0), 0x02, 1000, 1), listWriter(budgetSink))
        }
        val budgetSynAck = budgetSink.count { (it[33].toInt() and 0xff) == 0x12 }
        val budgetRst = budgetSink.count { (it[33].toInt() and 0xff) == 0x14 }
        val budgetLog = Log.dump()
        TCheck.check("SYNs beyond the live-conn budget get an immediate RST (fail fast), " +
                "in-budget SYNs still get SYN-ACK",
            budgetSeam && budgetSink.size == 4 && budgetSynAck == 3 && budgetRst == 1 &&
                budgetLog.contains("FLOW лимит соединений (3) достигнут"),
            "seam=" + budgetSeam + " packets=" + budgetSink.size +
                " synAck=" + budgetSynAck + " rst=" + budgetRst)
        budgetHandler.closeAll()
    }
}