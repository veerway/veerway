package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.transport.TorControlClient
import io.github.veerway.transport.TorProbe
import io.github.veerway.transport.TorLibProcess
import io.github.veerway.transport.Torrc
import io.github.veerway.transport.WebtunnelProxy
import java.io.File
import java.net.ServerSocket

/** The TorLibProcess/Torrc/TorProbe sections of the old Test.main()
 *  (10., 27b, 28., 28b, 28c2). Checks and order verbatim from test/Test.java; the shared
 *  state (lib, wtLines, guardMsgDone) lives in TestCtx exactly where the local variables of
 *  the giant main() used to live. */
object TestTorLib {
    @JvmStatic
    fun run(ctx: TestCtx) {
        // 10. One torrc builder and one readiness probe.
        val torrc = Torrc.build(Config.defaults(), listOf(
            "obfs4 127.0.0.1:9130 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "127.0.0.1:9201 BBBB"), 9050, "/tmp/tor-data", null)
        // Audit F-2 mutation pin: all three ports bound explicitly to 127.0.0.1 -
        // dropping the loopback address back out must fail this check.
        TCheck.check("torrc binds socks/dns/control to 127.0.0.1 explicitly",
            torrc.contains("SocksPort 127.0.0.1:9050") && torrc.contains("DNSPort 127.0.0.1:5353")
                && torrc.contains("ControlPort 127.0.0.1:9051"),
            torrc.replace("\n", " | ").trim())
        TCheck.check("torrc UseBridges + bridges",
            torrc.contains("UseBridges 1") && torrc.contains("Bridge obfs4"), "bridges present")
        val librc = Torrc.build(Config.defaults(), emptyList(), 9150,
            "/tmp/t", listOf("ClientTransportPlugin webtunnel exec /x"))
        // Audit F-2: cookie auth is on for libtor too (the old "no cookie for libtor"
        // claim was about Orbot's JNI unix ControlSocket, not this TCP ControlPort).
        TCheck.check("libtor torrc: cookie auth on, no bridges, chosen port, loopback",
            librc.contains("CookieAuthentication 1") && !librc.contains("CookieAuthentication 0")
                && !librc.contains("UseBridges")
                && librc.contains("SocksPort 127.0.0.1:9150") && librc.contains("ClientTransportPlugin"),
            librc.replace("\n", " | ").trim())
        // Audit F-2: the control client must authenticate with the CookieAuthFile hex
        // digest - a fake ControlPort records the AUTHENTICATE line a foreign app
        // (or we) would send.
        val cookieBytes = ByteArray(32) { ((it * 7 + 3) and 0xFF).toByte() }
        val expectedHex = cookieBytes.joinToString("") { "%02x".format(it) }
        val cookieTmp = File.createTempFile("qva-torc-cookie", ".bin")
        cookieTmp.writeBytes(cookieBytes)
        val fakeCtl = ServerSocket(0)
        val fakeCtlPort = fakeCtl.localPort
        val seenAuth = java.util.concurrent.atomic.AtomicReference("")
        val ctlServer = Thread {
            try {
                fakeCtl.accept().use { c ->
                    val r = c.getInputStream().bufferedReader()
                    val w = c.getOutputStream()
                    var line = r.readLine()
                    while (line != null && !line.startsWith("GETINFO")) {
                        seenAuth.set(line)
                        w.write("250 OK\r\n".toByteArray())
                        w.flush()
                        line = r.readLine()
                    }
                    w.write("250 version=t 0.4.9.17\r\n".toByteArray())
                    w.flush()
                }
            } catch (ignored: Exception) {
            }
        }
        ctlServer.isDaemon = true
        ctlServer.start()
        val ctlAnswer = TorControlClient("127.0.0.1", fakeCtlPort, "", cookieTmp.absolutePath).info("version")
        fakeCtl.close()
        ctlServer.join(5000)
        cookieTmp.delete()
        TCheck.check("control client sends AUTHENTICATE <cookie-file hex> (F-2)",
            seenAuth.get() == "AUTHENTICATE $expectedHex" && ctlAnswer.contains("version=t"),
            "auth=${seenAuth.get()} answer=$ctlAnswer")
        // Audit F-2 / ticket qva-hd1s: the cookie-less status path (SOCKS-alive probe)
        // must be DISCRIMINATING. The old check asserted only the "Tor SOCKS" prefix -
        // which BOTH the open and the refused answer satisfy - and probed the default
        // cfg.torPort (9050, closed on the oracle host), so it passed in every state of
        // the world. Now both directions are pinned against a live loopback port:
        // open -> "открыт", closed -> "недоступен".
        val liveSocks = ServerSocket(0)
        val livePort = liveSocks.localPort
        val noCredClient = TorControlClient("127.0.0.1", livePort, "")
        val openStatus = noCredClient.status(Config.defaults().withTorPort(livePort))
        liveSocks.close()
        val closedStatus = noCredClient.status(Config.defaults().withTorPort(livePort))
        TCheck.check("qva-hd1s: cookie-less status is discriminating (live port -> открыт, closed -> недоступен)",
            openStatus.startsWith("Tor SOCKS") && openStatus.contains("открыт")
                && closedStatus.contains("недоступен") && !closedStatus.contains("открыт"),
            "open=$openStatus closed=$closedStatus")

        // qva-wxvv regression 1: a fake ControlPort answering AUTHENTICATE with 515 -
        // the auth failure must be surfaced, not discarded while the command answer
        // masks it (the old code consumed the 515 block and returned the 250 below).
        val fake515 = ServerSocket(0)
        val port515 = fake515.localPort
        val auth515Seen = java.util.concurrent.atomic.AtomicReference("")
        val srv515 = Thread {
            try {
                fake515.accept().use { c ->
                    val r = c.getInputStream().bufferedReader()
                    val w = c.getOutputStream()
                    var line = r.readLine()
                    while (line != null) {
                        if (line.startsWith("AUTHENTICATE")) {
                            auth515Seen.set(line)
                            w.write("515 Bad credentials\r\n".toByteArray())
                        } else {
                            // what the old bug hid behind: the client kept writing the
                            // command anyway and swallowed this answer as its result.
                            w.write("250 masked-response\r\n".toByteArray())
                        }
                        w.flush()
                        line = r.readLine()
                    }
                }
            } catch (ignored: Exception) {
            }
        }
        srv515.isDaemon = true
        srv515.start()
        val answer515 = TorControlClient("127.0.0.1", port515, "bad-cookie").info("version")
        fake515.close()
        srv515.join(5000)
        TCheck.check("qva-wxvv: AUTHENTICATE 515 is surfaced, not discarded by the command answer",
            auth515Seen.get() == "AUTHENTICATE bad-cookie"
                && answer515.contains("515") && !answer515.contains("masked-response"),
            "auth=${auth515Seen.get()} answer=$answer515")

        // qva-wxvv regression 2: the CookieAuthFile growing 0 -> 16 -> 32 bytes - a
        // partially written cookie must NOT be hex-encoded and used; the client keeps
        // waiting inside the attempt budget (~3 s) and sends only the full 32-byte digest.
        val growFile = File.createTempFile("qva-torc-grow", ".bin")   // starts at 0 bytes
        val growCookie = ByteArray(32) { ((it * 11 + 5) and 0xFF).toByte() }
        val growWriter = Thread {
            try {
                Thread.sleep(200); growFile.writeBytes(growCookie.copyOf(16))  // 16 bytes
                Thread.sleep(200); growFile.writeBytes(growCookie)             // 32 bytes
            } catch (ignored: Exception) {
            }
        }
        growWriter.isDaemon = true
        val fakeGrow = ServerSocket(0)
        val portGrow = fakeGrow.localPort
        val authGrowSeen = java.util.concurrent.atomic.AtomicReference("")
        val srvGrow = Thread {
            try {
                fakeGrow.accept().use { c ->
                    val r = c.getInputStream().bufferedReader()
                    val w = c.getOutputStream()
                    var line = r.readLine()
                    while (line != null && !line.startsWith("GETINFO")) {
                        authGrowSeen.set(line)
                        w.write("250 OK\r\n".toByteArray())
                        w.flush()
                        line = r.readLine()
                    }
                    w.write("250 version=g 0.4.9.17\r\n".toByteArray())
                    w.flush()
                }
            } catch (ignored: Exception) {
            }
        }
        srvGrow.isDaemon = true
        growWriter.start()
        srvGrow.start()
        val growAnswer = TorControlClient("127.0.0.1", portGrow, "", growFile.absolutePath).info("version")
        fakeGrow.close()
        growWriter.join(5000)
        srvGrow.join(5000)
        growFile.delete()
        val growHex = growCookie.joinToString("") { "%02x".format(it) }
        TCheck.check("qva-wxvv: a cookie file growing 0->16->32 is only used at 32 bytes",
            authGrowSeen.get() == "AUTHENTICATE $growHex" && growAnswer.contains("version=g"),
            "auth=${authGrowSeen.get()} answer=$growAnswer")
        val listener = ServerSocket(0)
        val lp = listener.localPort
        TCheck.check("portFree sees a bound port", !TorProbe.portFree(lp), "port=" + lp)
        TCheck.check("plain socket is not tor SOCKS", !TorProbe.socksLooksLikeTor(lp), "no SOCKS reply")
        listener.close()
        TCheck.check("portFree after close", TorProbe.portFree(lp), "port=" + lp)

        // qva-xfvc. the probe must speak real SOCKS5: well-formed greeting 05 01 00,
        // expect the 2-byte reply 05 00 read in a loop (a reply split across two writes
        // must still assemble), and readiness rides on that answer - a plain TCP accept
        // is NOT ready.
        fun socksStub(reply: ByteArray, splitAt: Int): Pair<Int, Thread> {
            val srv = ServerSocket(0)
            val stubPort = srv.localPort
            val t = Thread({
                try {
                    srv.accept().use { c ->
                        val r = c.getInputStream()
                        val g = ByteArray(3)
                        var got = 0
                        while (got < 3) {
                            val n = r.read(g, got, 3 - got)
                            if (n < 0) break
                            got += n
                        }
                        if (got == 3) {
                            val w = c.getOutputStream()
                            w.write(reply, 0, splitAt)
                            w.flush()
                            if (splitAt < reply.size) {
                                Thread.sleep(50)
                                w.write(reply, splitAt, reply.size - splitAt)
                                w.flush()
                            }
                        }
                    }
                } catch (ignored: Exception) {
                }
            }, "socks5-stub")
            t.isDaemon = true
            t.start()
            return stubPort to t
        }
        val (greetPort, greetThread) = socksStub(byteArrayOf(0x05, 0x00), 2)
        TCheck.check("qva-xfvc: a SOCKS5 05 00 greeting answer makes socksLooksLikeTor true",
            TorProbe.socksLooksLikeTor(greetPort), "port=$greetPort")
        val (splitPort, splitThread) = socksStub(byteArrayOf(0x05, 0x00), 1)
        TCheck.check("qva-xfvc: a reply split into two writes (05 | 00) still answers the probe",
            TorProbe.socksLooksLikeTor(splitPort), "port=$splitPort")
        val (noAuthPort, noAuthThread) = socksStub(byteArrayOf(0x05, 0x02), 2)
        TCheck.check("qva-xfvc: a 05 02 (method not NO-AUTH) reply is not a ready SOCKS answer",
            !TorProbe.socksLooksLikeTor(noAuthPort), "port=$noAuthPort")
        val plainSrv = ServerSocket(0)
        val plainWaitPort = plainSrv.localPort
        val plainWait = TorProbe.waitReady(plainWaitPort, 1,
            java.util.function.BooleanSupplier { true })
        plainSrv.close()
        TCheck.check("qva-xfvc: a plain ServerSocket (TCP accept only) does NOT make waitReady true",
            !plainWait, "port=$plainWaitPort ret=$plainWait")
        val (wrStubPort, wrStubThread) = socksStub(byteArrayOf(0x05, 0x00), 2)
        val wrWait = TorProbe.waitReady(wrStubPort, 3,
            java.util.function.BooleanSupplier { true })
        TCheck.check("qva-xfvc: a greeting-answering stub DOES make waitReady true",
            wrWait, "port=$wrStubPort ret=$wrWait")

        // 27b. start() must report a missing Context through lastError, not NPE
        //      on ctx!! - the UI can call start() before the service has a Context.
        TCheck.check("start() with a null Context returns false and sets lastError, no NPE",
            !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && "нет Context — libtor не может создать каталог tor-data" == ctx.lib.lastError(),
            "lastError=" + ctx.lib.lastError())
        // The oracle host has no libtor (x86_64 container), so the thread itself cannot
        // run here - pin the wiring it must have, or that regression regrows.
        val libSrc = TestSources.libSrc
        val torThread = libSrc.substring(libSrc.indexOf("Thread(\"tor-lib\")"),
            libSrc.indexOf("libThread.start()"))
        val finAt = torThread.indexOf("finally {")
        val freeAt = torThread.indexOf("mainConfigurationFree")
        val inFinally = if (finAt < 0 || freeAt <= finAt) ""
            else torThread.substring(finAt, freeAt)   // Only the finally body counts
        TCheck.check("the tor-lib thread releases the proxies inside its finally, not only in stop()",
            finAt >= 0 && inFinally.contains("stopProxies()"),
            "stopProxies inside finally=" + inFinally.contains("stopProxies()"))
        TCheck.check("stopProxies() is not moved before the finally block (ports held on the throw path)",
            finAt >= 0 && torThread.indexOf("stopProxies()") >= finAt,
            "stopProxies at " + torThread.indexOf("stopProxies()") + ", finally at " + finAt)
        // Audit F-2: libtor runs with cookie auth and its ControlPort callers
        // authenticate with the CookieAuthFile.
        val authAt = libSrc.indexOf("add(\"--CookieAuthentication\")")
        val afterAuth = if (authAt >= 0) libSrc.substring(authAt + "add(\"--CookieAuthentication\")".length).trimStart() else ""
        TCheck.check("libtor argv enables CookieAuthentication 1 and callers pass the cookie file",
            afterAuth.startsWith("base.add(\"1\")") && libSrc.contains("controlCookieFile()"),
            "afterAuth=${afterAuth.take(40)} cookieFile=${libSrc.contains("controlCookieFile()")}")
        // 28. Reference device root cause (worker 4702961c) - the FIRST stop of libtor is
        //     clean (exit 0), a SECOND runMain() bootstraps to 100% and SIGABRTs in
        //     tor_cond_wait when it is stopped: runMain's exit destroyed libtor's own
        //     global mutex/cond. So the app must never re-enter runMain() in one process.
        //     The oracle host has no libtor (x86_64 container, JNI link fails), so the
        //     tor thread cannot actually run here: the wiring is pinned by source text and
        //     the start() gate is proven behaviourally by flipping the @Volatile flag.
        val flagSetAt = torThread.indexOf("runMainDone = true")
        val releaseAt = torThread.indexOf("stopProxies()")   // release, inside the finally
        TCheck.check("runMainDone is set in the tor-lib thread's finally, BEFORE the proxies are released",
            finAt >= 0 && flagSetAt >= finAt && flagSetAt < releaseAt,
            "finally=$finAt flagSet=$flagSetAt stopProxies=$releaseAt"
                + " (flag set outside the finally = second runMain is reachable)")
        val startBody = libSrc.substring(libSrc.indexOf("fun start(cfg: Config"),
            libSrc.indexOf("libThread.start()"))
        val gateAt = startBody.indexOf("if (runMainDone)")
        TCheck.check("start() consults runMainDone before it can reach runMain()",
            gateAt >= 0 && gateAt < startBody.indexOf("service!!.runMain()"),
            "gate at $gateAt, runMain at " + startBody.indexOf("service!!.runMain()"))
        // 28b. the user-facing text is pinned: rewording it silently would leave the user
        //      tapping "Запустить Tor" on a tor that can never come back in this process.
        //      Two variants - "уже завершила" only when runMain() actually returned,
        //      "уже запускала" when just the one-shot claim/finally fired (a JNI reject before
        //      runMain()); both end with the same restart-app instruction.
        val guardTail = " — второй запуск tor внутри приложения небезопасен: " +
            "перезапустите приложение (полностью закройте Veerway и откройте заново)"
        val guardMsgDone = "libtor уже завершила runMain() в этом процессе" + guardTail
        val guardMsgNever = "libtor уже запускала runMain() в этом процессе" + guardTail
        ctx.guardMsgDone = guardMsgDone
        TCheck.check("the guard names runMain() and the restart-app fix in both pinned Russian variants",
            libSrc.contains("libtor уже завершила runMain() в этом процессе")
                && libSrc.contains("libtor уже запускала runMain() в этом процессе")
                && libSrc.contains("перезапустите приложение"),
            "message=" + (libSrc.lines()
                .filter { l -> l.contains("уже завершила runMain")
                    || l.contains("уже запускала runMain") }
                .firstOrNull() ?: "(no message)"))
        // 28c. behavioural: with the claim up, start() must NOT fall through to the
        //      Context/port path - that path ends in runMain(). ctx is still null here,
        //      so reaching the ctx branch would prove the guard is after it (and a
        //      re-entrant runMain on device). setAccessible is the only way to raise the
        //      flags without libtor.
        // 28c2. runMainStarted is what selects the wording, so the pair is raised
        //      here by reflection: (done,started) = the state runMain() leaves behind,
        //      (done,true claim only, started=false) = a pre-runMain JNI reject.
        var doneField: java.lang.reflect.Field? = null
        var startedField: java.lang.reflect.Field? = null
        var flipFail = ""
        try {
            val done = TorLibProcess::class.java.getDeclaredField("runMainDone")
            done.setAccessible(true)
            val started = TorLibProcess::class.java.getDeclaredField("runMainStarted")
            started.setAccessible(true)
            doneField = done
            startedField = started
        } catch (e: Throwable) {   // NoClassDefFoundError is an Error, not an Exception
            flipFail = e.toString()
        }
        var doneWording = false
        var claimWording = false
        if (doneField != null && startedField != null) {
            startedField.setBoolean(ctx.lib, true)   // runMain() really ran and returned
            doneField.setBoolean(ctx.lib, true)
            doneWording = !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && guardMsgDone == ctx.lib.lastError() && Log.dump().contains(guardMsgDone)
            startedField.setBoolean(ctx.lib, false)  // claim only: runMain() was never reached
            doneField.setBoolean(ctx.lib, true)
            val claimBefore = TestFixtures.logCount(guardMsgNever)
            claimWording = !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && guardMsgNever == ctx.lib.lastError()
                && TestFixtures.logCount(guardMsgNever) - claimBefore == 1L
        }
        TCheck.check("a start() after the one-shot claim returns false with no re-entry, and runMainStarted picks the truthful variant",
            doneWording && claimWording,
            "flip=$flipFail runMain-done-variant=$doneWording"
                + " claim-only-variant=$claimWording lastError=" + ctx.lib.lastError())
        // 28d. stop() must not report success when the ControlPort rejects the SIGNAL,
        //      and must not kill the bridge proxies under a tor that keeps running.
        //      A fake ControlPort answers 512 to SIGNAL: stop() returns false, the stub
        //      thread is untouched and the bound WebtunnelProxy stays bound. With a 250
        //      ACK and the thread exiting inside the join window, stop() returns true
        //      and releases the proxy after the join loop. No libtor on this host, so
        //      the running state is raised by reflection exactly like 28c.
        val ctlReject = ServerSocket(0)
        val ctlAccept = ServerSocket(0)
        val wtSlot = ServerSocket(0)
        val rejectPort = ctlReject.localPort
        val acceptPort = ctlAccept.localPort
        val wtPort = wtSlot.localPort
        wtSlot.close()

        // A fake ControlPort answering 250 to everything but SIGNAL, which gets
        // signalReply (the control protocol: the client sends the first command).
        fun fakeCtl(listener: ServerSocket, signalReply: String) {
            val t = Thread {
                try {
                    listener.accept().use { c ->
                        val r = c.getInputStream().bufferedReader()
                        val w = c.getOutputStream()
                        var line = r.readLine()
                        while (line != null) {
                            w.write((if (line.startsWith("SIGNAL")) signalReply else "250 OK\r\n").toByteArray())
                            w.flush()
                            line = r.readLine()
                        }
                    }
                } catch (ignored: Exception) {
                }
            }
            t.isDaemon = true
            t.start()
        }
        fakeCtl(ctlReject, "512 Unrecognized signal \"TERM\"\r\n")
        fakeCtl(ctlAccept, "250 OK\r\n")
        val libStop = TorLibProcess(null)
        val stopStub = Thread({ Thread.sleep(30_000) }, "stop-stub")
        stopStub.isDaemon = true
        val torRunningF = TorLibProcess::class.java.getDeclaredField("torRunning")
        torRunningF.setAccessible(true)
        val stopThreadF = TorLibProcess::class.java.getDeclaredField("thread")
        stopThreadF.setAccessible(true)
        val wtProxiesF = TorLibProcess::class.java.getDeclaredField("wtProxies")
        wtProxiesF.setAccessible(true)
        stopStub.start()
        torRunningF.setBoolean(libStop, true)
        stopThreadF.set(libStop, stopStub)
        val wtProxy = WebtunnelProxy("front.invalid", "/x", wtPort)
        val wtBound = wtProxy.start()
        val wtList = ArrayList<WebtunnelProxy>()
        wtList.add(wtProxy)
        wtProxiesF.set(libStop, wtList)   // Field.set sees the erased ArrayList, no cast needed
        val cfgReject = Config(Config.DEFAULT_RELAY_HOST, Config.DEFAULT_TOR_PORT,
            Config.DEFAULT_TPWS_PORT, Config.DEFAULT_RELAY_TOR_PORT, Config.DEFAULT_RELAY_TOR_PORT,
            Config.DEFAULT_TOR_DNS_PORT, rejectPort, "", "", Config.DEFAULT_RELAY_HOST)
        val stoppedRejected = libStop.stop(cfgReject)
        // Snapshot the state right after the call: a later stop() would change it.
        val proxyHeldAfterReject = !TorProbe.portFree(wtPort)
        val rejectedUntouched = !stoppedRejected && stopStub.isAlive && proxyHeldAfterReject
        // 250 ACK + a stub thread that exits inside the join window: true, proxies released.
        val quickStub = Thread({ Thread.sleep(300) }, "stop-quick-stub")
        quickStub.isDaemon = true
        stopThreadF.set(libStop, quickStub)
        quickStub.start()
        val cfgAccept = Config(Config.DEFAULT_RELAY_HOST, Config.DEFAULT_TOR_PORT,
            Config.DEFAULT_TPWS_PORT, Config.DEFAULT_RELAY_TOR_PORT, Config.DEFAULT_RELAY_TOR_PORT,
            Config.DEFAULT_TOR_DNS_PORT, acceptPort, "", "", Config.DEFAULT_RELAY_HOST)
        val stoppedAccepted = libStop.stop(cfgAccept)
        val acceptedClean = stoppedAccepted && TorProbe.portFree(wtPort)
        ctlReject.close()
        ctlAccept.close()
        TCheck.check("stop() returns false on a rejected SIGNAL and leaves the thread and the proxies untouched",
            wtBound && rejectedUntouched,
            "bound=$wtBound stopped=$stoppedRejected stubAlive=${stopStub.isAlive}"
                + " proxyHeldAfterReject=$proxyHeldAfterReject")
        TCheck.check("stop() returns true when SIGNAL is ACKed and the tor thread exits, and releases the proxies",
            acceptedClean,
            "stopped=$stoppedAccepted proxyReleased=${TorProbe.portFree(wtPort)}")
        // 28e. behavioural: a waitReady timeout must not turn into "second tor run is
        //      unsafe". State after the first start()'s wait timed out: the one-shot
        //      claim is up, the tor thread is still alive (slow bootstrap), the SOCKS
        //      port is not answering yet. A second start() must re-enter the WAIT -
        //      not runMain, not the reject - and return true once the port answers.
        val libWait = TorLibProcess(null)
        val socksSlot = ServerSocket(0)
        val waitPort = socksSlot.localPort
        socksSlot.close()
        val slowTor = Thread({
            Thread.sleep(2500)   // slow bootstrap: the port stays refused this long
            try {
                ServerSocket(waitPort).use { srv ->
                    // qva-xfvc: waitReady now requires a real SOCKS5 answer, not just a
                    // TCP accept - the stub must reply to the 05 01 00 greeting with 05 00.
                    val c = srv.accept()
                    val g = ByteArray(3)
                    var got = 0
                    while (got < 3) {
                        val n = c.getInputStream().read(g, got, 3 - got)
                        if (n < 0) break
                        got += n
                    }
                    if (got == 3) {
                        c.getOutputStream().write(byteArrayOf(0x05, 0x00))
                        c.getOutputStream().flush()
                    }
                    c.close()
                    Thread.sleep(4000)   // answering window until start() saw it
                }
            } catch (ignored: Exception) {
            }
        }, "slow-tor-stub")
        slowTor.isDaemon = true
        val waitDoneF = TorLibProcess::class.java.getDeclaredField("runMainDone")
        waitDoneF.setAccessible(true)
        val waitThreadF = TorLibProcess::class.java.getDeclaredField("thread")
        waitThreadF.setAccessible(true)
        val waitSocksF = TorLibProcess::class.java.getDeclaredField("socksPort")
        waitSocksF.setAccessible(true)
        waitDoneF.setBoolean(libWait, true)   // the claim the first start() took
        waitThreadF.set(libWait, slowTor)
        waitSocksF.setInt(libWait, waitPort)
        slowTor.start()
        val waitT0 = System.currentTimeMillis()
        val secondStart = libWait.start(Config.defaults(), null)
        val waitedMs = System.currentTimeMillis() - waitT0
        TCheck.check("a second start() while the tor thread is still bootstrapping re-enters the wait and returns true",
            secondStart && waitedMs >= 1000,
            "ret=$secondStart waitedMs=$waitedMs lastError=" + libWait.lastError())
    }
}