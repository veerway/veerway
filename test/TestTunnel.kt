package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.TorLibProcess
import io.github.veerway.transport.WebtunnelProxy
import java.io.ByteArrayInputStream
import java.net.ServerSocket
import java.net.Socket

/** tic-1923: the WebtunnelProxy / BridgeStore / core-helper sections of the old Test.main()
 *  (7., 7b., 8., 11., 17., 19.-26.). Checks and order verbatim from test/Test.java; the stub
 *  helpers live in TestFixtures and the source pins read through TestSources. Cross-area state
 *  (lib, wtLines) is published on TestCtx for TestTorLib / TestAutoPilot. */
object TestTunnel {

    @JvmStatic
    fun run(ctx: TestCtx) {
        // 7. tic-0004: only the status line may accept the upgrade.
        TCheck.check("101 status accepted",
            WebtunnelProxy.upgradeAccepted("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
            "front agreed")
        TCheck.check("101 inside a header rejected",
            !WebtunnelProxy.upgradeAccepted("HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n"),
            "no false positive")
        TCheck.check("front error rejected",
            !WebtunnelProxy.upgradeAccepted("HTTP/1.1 500 Internal Server Error\r\n\r\n"), "front error")
        TCheck.check("garbage rejected", !WebtunnelProxy.upgradeAccepted("\r\n"), "empty headers")

        // 7b. qva-a1h5: kotlinc's String.split(String) treats the argument as a LITERAL
        // delimiter, not a regex like Java. The status-line split must stay Regex("\\s+"):
        // a literal "\\s+" would leave "HTTP/1.1\t101 ..." unsplit and reject a real 101.
        TCheck.check("status line split on real whitespace (kotlinc split is literal)",
            WebtunnelProxy.upgradeAccepted("HTTP/1.1\t101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                && WebtunnelProxy.upgradeAccepted("HTTP/1.1  101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
            "tab- and double-space-separated 101 accepted")
        TCheck.check("only the status line decides, case-insensitively",
            WebtunnelProxy.upgradeAccepted("http/1.1 101 Switching Protocols\r\nUpgrade: Websocket\r\n\r\n")
                && !WebtunnelProxy.upgradeAccepted("GET / HTTP/1.1 101\r\nUpgrade: websocket\r\n\r\n"),
            "lowercase http/1.1 accepted, a first line that is not a status line rejected")

        // 8. tic-0005: a front that never terminates its headers cannot pin the reader,
        //    and stop() must release every accepted tunnel.
        val flood = ByteArray(9000)
        java.util.Arrays.fill(flood, 'A'.code.toByte())
        TCheck.check("header flood bounded",
            WebtunnelProxy.readHeaders(ByteArrayInputStream(flood)) == null, "readHeaders bounded")
        val goodHeader = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\ntrailing body"
        val good = goodHeader.toByteArray(Charsets.ISO_8859_1)
        val hdr = WebtunnelProxy.readHeaders(ByteArrayInputStream(good))
        TCheck.check("headers stop at blank line",
            hdr != null && hdr.endsWith("\r\n\r\n") && !hdr.contains("trailing"),
            if (hdr == null) "null" else "len=" + hdr.length)
        val proxy = WebtunnelProxy("127.0.0.1", "/test", 0)
        proxy.start()
        proxy.stop()
        TCheck.check("stop releases live tunnels", proxy.liveSockets() == 0, "live=" + proxy.liveSockets())

        // 11. tic-0014: webtunnel front host/path parsing, case-sensitive secret.
        val wt = "webtunnel [2001:db8:715b:f70c:e96d:2bfe:d8d1:f3ce]:443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 " +
            "url=https://creeper.sbs/EJUv2XVQkHdMHwXJCwNUfGip ver=0.0.4"
        TCheck.check("webtunnel front host", "creeper.sbs" == BridgeStore.frontHost(wt),
            "host=" + BridgeStore.frontHost(wt))
        TCheck.check("webtunnel path case preserved",
            "/EJUv2XVQkHdMHwXJCwNUfGip" == BridgeStore.frontPath(wt),
            "path=" + BridgeStore.frontPath(wt))
        TCheck.check("webtunnel front port is 443", BridgeStore.frontPort(wt) == 443, "port=" + BridgeStore.frontPort(wt))
        TCheck.check("fingerprint normalised",
            "47719009237699fb6dc7b52de5f487b4d244d9f9" == BridgeStore.fingerprint(wt),
            "fp=" + BridgeStore.fingerprint(wt))
        val ob = "obfs4 192.0.2.1:9130 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA " +
            "cert=abcd ikey=deadbeef"
        TCheck.check("obfs4 host/port", "192.0.2.1" == BridgeStore.frontHost(ob)
            && BridgeStore.frontPort(ob) == 9130,
            BridgeStore.frontHost(ob) + ":" + BridgeStore.frontPort(ob))
        TCheck.check("no path for obfs4", BridgeStore.frontPath(ob).isEmpty(), "path=" + BridgeStore.frontPath(ob))
        // qva-xkld: the obfs4 fingerprint must be valid 40-hex now (was 40 "B", which is
        // not hex) - the check itself still pins comment-line dropping + summary counts.
        val parsed = Bridges.parse(wt + "\n# just a comment\n\nBridge=obfs4 1.2.3.4:9130 " +
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        TCheck.check("comment lines dropped", parsed.size == 2, "count=" + parsed.size)
        TCheck.check("summary counts the transports", "мосты: 2 (obfs4=1, snowflake=0, webtunnel=1)" == Bridges.summary(parsed),
            Bridges.summary(parsed))

        // 17. tic-0019: the front port comes from the URL / bridge line, not a
        // hardcoded 443, and it reaches the proxy that actually connects.
        val wtPortUrl = "webtunnel [2001:db8::1]:443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://front.example:8443/SecretPath"
        TCheck.check("webtunnel port from url", BridgeStore.frontPort(wtPortUrl) == 8443,
            "port=" + BridgeStore.frontPort(wtPortUrl))
        val wtPortLine = "webtunnel front.example:8443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://front.example/SecretPath"
        TCheck.check("webtunnel port from bridge line", BridgeStore.frontPort(wtPortLine) == 8443,
            "port=" + BridgeStore.frontPort(wtPortLine))
        val wtNoPort = "webtunnel front.example " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://front.example/SecretPath"
        TCheck.check("webtunnel default port is 443", BridgeStore.frontPort(wtNoPort) == 443,
            "port=" + BridgeStore.frontPort(wtNoPort))
        val wp = WebtunnelProxy("front.example", "/SecretPath", 0,
            BridgeStore.frontPort(wtPortUrl))
        TCheck.check("proxy carries the front port", wp.frontPort() == 8443, "frontPort=" + wp.frontPort())
        TCheck.check("proxy default front port is 443",
            WebtunnelProxy("front.example", "/p", 0).frontPort() == 443,
            "default=" + WebtunnelProxy("front.example", "/p", 0).frontPort())

        // 19. tic-0022: "порт открыт" is not "мост доступен" - the webtunnel probe
        //     must read the upgrade response. Loopback stub fronts drive the decision.
        val ready = TestFixtures.stubFront("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
        TCheck.check("front accepts the upgrade -> READY", ready == BridgeStore.ProbeState.READY, "state=" + ready)
        val notFound = TestFixtures.stubFront("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        TCheck.check("front answers 404 -> REJECTS", notFound == BridgeStore.ProbeState.REJECTS, "state=" + notFound)
        val forbidden = TestFixtures.stubFront("HTTP/1.1 403 Forbidden\r\n\r\n")
        TCheck.check("front answers 403 -> REJECTS", forbidden == BridgeStore.ProbeState.REJECTS, "state=" + forbidden)
        val silent = TestFixtures.stubFront(null)
        TCheck.check("front closes without an answer -> UNREACHABLE",
            silent == BridgeStore.ProbeState.UNREACHABLE, "state=" + silent)

        // 20. qva-qvc5: the TLS fallback used to open an unbounded connection. A
        //     front that accepts TCP and stays silent stalled the probe for ~2 min.
        // 20. qva-qvc5: probeHandshake's TLS branch - a front that opens the port and
        //     never says a word must be reported as unreachable, and the probe must
        //     not hang on it (the serial loop would stall the whole bridge list).
        val silentPeers = mutableListOf<Socket>()
        val blackHole = TestFixtures.silentFront(silentPeers, false)
        try {
            val silentPort = blackHole.localPort
            var t0 = System.currentTimeMillis()
            val blackholed = BridgeStore.probeHandshake(
                "webtunnel [127.0.0.1]:" + silentPort + " 47719009237699FB6DC7B52DE5F487B4D244D9F9")
            var spent = System.currentTimeMillis() - t0
            TCheck.check("front that accepts TCP but never speaks TLS -> UNREACHABLE, bounded",
                blackholed == BridgeStore.ProbeState.UNREACHABLE && spent < 30000,
                "state=" + blackholed + " spent=" + spent + "ms")
            // 21. the reconnect fallback (wrapTls's third attempt) with a front that
            //     never answers the handshake: bounded connect+handshake, and the
            //     socket it opened is closed, so the front sees EOF.
            val raw = Socket("127.0.0.1", silentPort)
            raw.close()   // nothing to wrap any more -> the fallback reconnects
            val acceptedBefore = silentPeers.size
            t0 = System.currentTimeMillis()
            var fallbackFailed = false
            try { WebtunnelProxy.wrapTls(raw, "127.0.0.1", silentPort) } catch (e: Exception) { fallbackFailed = true }
            spent = System.currentTimeMillis() - t0
            // the fallback really opened its own connection (old code never reached it)
            val frontPeer = if (silentPeers.size > acceptedBefore) silentPeers[silentPeers.size - 1] else null
            var peerSawClose = false
            if (frontPeer != null) {
                frontPeer.soTimeout = 5000
                try {
                    while (frontPeer.getInputStream().read() != -1) {}
                    peerSawClose = true
                } catch (ignored: Exception) {
                }
            }
            TCheck.check("the TLS reconnect is bounded and closes its socket",
                fallbackFailed && spent < 15000 && peerSawClose,
                "spent=" + spent + "ms newConnection=" + (frontPeer != null))
            // 22. a front that hangs up the moment it is accepted: no handshake, no hang
            val hungUp = TestFixtures.silentFront(silentPeers, true)
            try {
                t0 = System.currentTimeMillis()
                val closedFront = BridgeStore.probeHandshake(
                    "webtunnel [127.0.0.1]:" + hungUp.localPort + " 47719009237699FB6DC7B52DE5F487B4D244D9F9")
                TCheck.check("front that accepts and closes at once -> UNREACHABLE",
                    closedFront == BridgeStore.ProbeState.UNREACHABLE
                        && System.currentTimeMillis() - t0 < 30000,
                    "state=" + closedFront)
            } finally {
                hungUp.close()
            }
        } finally {
            blackHole.close()
        }
        val dead = ServerSocket(0)
        val deadPort = dead.localPort
        dead.close()
        TCheck.check("nothing listens on the front port -> UNREACHABLE",
            BridgeStore.probeHandshake("webtunnel 127.0.0.1:" + deadPort + " "
                + "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://127.0.0.1:" + deadPort + "/Path")
                == BridgeStore.ProbeState.UNREACHABLE,
            "port " + deadPort + " refused")
        TCheck.check("the status text tells the three states apart",
            BridgeStore.stateLabel(BridgeStore.ProbeState.READY) == " — доступен"
                && BridgeStore.stateLabel(BridgeStore.ProbeState.REJECTS)
                    == " — порт открыт, handshake отвергнут"
                && BridgeStore.stateLabel(BridgeStore.ProbeState.UNREACHABLE) == " — НЕдоступен",
            BridgeStore.stateLabel(BridgeStore.ProbeState.REJECTS))
        // obfs4 has no HTTP handshake: the TCP check is still the whole probe
        val obfsFront = ServerSocket(0)
        val report = BridgeStore.probe(listOf(
            "obfs4 127.0.0.1:" + obfsFront.localPort + " AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "obfs4 127.0.0.1:" + deadPort + " BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"))
        obfsFront.close()
        TCheck.check("probe() reports both states",
            report.contains(" — доступен") && report.contains(" — НЕдоступен"), report.replace("\n", "; "))

        // 23. qva-mfmd: a front that hangs up AFTER a successful upgrade must be
        //     RE-handshaked on the same host/port/path, not silently dropped.
        val frontPeers = mutableListOf<Socket>()
        val ok101 = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        var freePort = ServerSocket(0)
        val local = freePort.localPort
        freePort.close()   // the proxy binds the port we just released
        val dyingFront = TestFixtures.tlsFront(arrayOf(ok101, ok101), 1, "DOWN-PIPE", frontPeers)
        val reconnectProxy = WebtunnelProxy("localhost", "/SecretPath", local, dyingFront.localPort)
        reconnectProxy.start()
        val torSide = Socket("127.0.0.1", local)   // tor side of the tunnel
        torSide.soTimeout = 10000
        val torIn = torSide.getInputStream()
        val pipe = ByteArray(32)
        val pipeText = StringBuilder()
        for (i in 0 until 10) {
            if (pipeText.indexOf("DOWN-PIPE") >= 0) break
            val got: Int
            try {
                got = torIn.read(pipe)
            } catch (readStuck: java.io.IOException) {
                // qva-mmrj: a front whose TLS wrapper never finished used to throw out of main
                // here and silence the ~20 checks that follow. Report it as a failed pipe instead.
                pipeText.append("(read: ").append(readStuck).append(')')
                break
            }
            if (got <= 0) break   // handle() gave up and hung up the tor side
            pipeText.append(String(pipe, 0, got, Charsets.ISO_8859_1))
        }
        var mfmdLog = Log.dump()
        TCheck.check("a front that closes mid-session is re-handshaked and the pipe is live again",
            pipeText.indexOf("DOWN-PIPE") >= 0 && frontPeers.size == 2
                && mfmdLog.contains("фронт закрылся посреди сессии, переподключение (попытка 1/3)")
                // the handshaked-but-dead front's raw+tls sockets are gone, only
                // tor + the new raw + the new tls remain
                && reconnectProxy.liveSockets() == 3,
            "handshakes=" + frontPeers.size + " pipe=" + pipeText + " live=" + reconnectProxy.liveSockets())

        // 23b. qva-mmrj: the port in the line is the only visible proof that reflection found
        //      createSocket(Socket,String,int,boolean). A boxed Class in that getMethod makes it
        //      throw NoSuchMethodException, wrapTls drops to createSocket(Socket,host) -
        //      autoHandshake=false - and the primary TLS path (and the qva-qvc5 reconnect
        //      fallback) becomes unreachable on device. No I/O here, so no other check moves.
        val tlsOverload = mfmdLog.lines()
            .filter { l -> l.contains("TLS через factory(Socket,host,") }
            .firstOrNull() ?: "(no 'TLS через factory(Socket,host,' line: 5-arg createSocket not found)"
        TCheck.check("wrapTls uses the primitive createSocket(Socket,host,port,autoHandshake), not the 2-arg fallback",
            tlsOverload.contains(",true)"), tlsOverload)
        torSide.close()
        reconnectProxy.stop()
        for (peer in frontPeers) { try { peer.close() } catch (ignored: Exception) {} }
        dyingFront.close()
        TCheck.check("stop() releases the reconnected tunnel", reconnectProxy.liveSockets() == 0,
            "live=" + reconnectProxy.liveSockets())

        // 24. qva-mfmd: the retry is BOUNDED - 1 handshake + 3 reconnects, then
        //     handle() returns: no infinite loop, and every socket it opened is closed
        //     (aliveFrom=0: the front keeps its side open, so the client's close is visible).
        val deadPeers = mutableListOf<Socket>()
        val refusingFront = TestFixtures.tlsFront(
            arrayOf("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
            0, "", deadPeers)
        freePort = ServerSocket(0)
        val deadLocal = freePort.localPort
        freePort.close()
        val deadProxy = WebtunnelProxy("localhost", "/SecretPath", deadLocal, refusingFront.localPort)
        deadProxy.start()
        val torDead = Socket("127.0.0.1", deadLocal)
        torDead.soTimeout = 12000
        val deadIn = torDead.getInputStream()
        val t0b = System.currentTimeMillis()
        try {
            while (deadIn.read(pipe) > 0) {}   // handle() hangs up the tor side when it gives up
        } catch (e: Exception) {
            println("STALL: " + e + " after " + (System.currentTimeMillis() - t0b)
                + "ms handshakes=" + deadPeers.size + " live=" + deadProxy.liveSockets())
        }
        var deadFrontsClosed = true
        for (peer in deadPeers) deadFrontsClosed = deadFrontsClosed and TestFixtures.frontSawClose(peer)
        mfmdLog = Log.dump()
        // qva-cihi #7: the "попытка 4/3" ABSENCE is provably in-window - this proxy logs exactly
        // one HTTP line + one reconnect line per attempt and hangs up the tor side when it gives up,
        // so a 4th attempt would sit 1-2 lines above this dump, never 300 (Log.kt:13 keeps the last
        // 300 lines). If the bound were ever raised so far that eviction could hide the needle,
        // deadPeers.size() == 4 reddens the same check anyway, so the absence is not the only witness.
        TCheck.check("a front that never accepts the upgrade is retried exactly 3 times, then dropped",
            deadPeers.size == 4 && deadFrontsClosed && deadProxy.liveSockets() == 0
                && mfmdLog.contains("фронт недоступен (не согласился на upgrade (HTTP/1.1 404 Not Found)), переподключение (попытка 1/3)")
                && mfmdLog.contains("переподключение (попытка 2/3)")
                && mfmdLog.contains("переподключение (попытка 3/3)")
                && mfmdLog.contains("переподключения исчерпаны, мост брошен")
                && !mfmdLog.contains("переподключение (попытка 4/3)"),
            "handshakes=" + deadPeers.size + " leaked=" + deadProxy.liveSockets()
                + " frontSawClose=" + deadFrontsClosed)
        torDead.close()
        deadProxy.stop()
        refusingFront.close()

        // 24c. qva-pwnc: a front that answered 101 and then closes EVERY connection is a
        //      flapping cellular front (the reference device log: creeper.sbs served 101 at 00:26:38 and
        //      died with "Socket closed" a minute later), not a dead one. Until this check the
        //      whole reconnect budget (0.5+1+2 s) was spent in ~3.5 s and the proxy logged
        //      "мост брошен"; AutoPilot then saw a stalled bootstrap and stopped libtor, which
        //      is irreversible in one process (qva-pwnc/qva-jq8h). Past the fast budget the
        //      tor-side bridge is held and the SAME front is re-handshaked every 5 s.
        //      shortcut: placed before the qva-kf8v block so that proxy's black-holed front
        //      cannot log its own "мост брошен" line inside the window measured below.
        val slowPeers = mutableListOf<Socket>()
        // tlsFront hangs up only while i < aliveFrom, so aliveFrom=1000 makes EVERY attempt
        // answer 101 plus its 9 payload bytes (baked into the answer) and then close the fd.
        val slowFront = TestFixtures.tlsFront(arrayOf(ok101 + "SLOW-ECHO"), 1000, "",
            slowPeers)
        freePort = ServerSocket(0)
        val slowLocal = freePort.localPort
        freePort.close()   // the proxy binds the port we just released
        val slowProxy = WebtunnelProxy("localhost", "/SecretPath", slowLocal,
            slowFront.localPort)
        slowProxy.start()
        val slowTorSide = Socket("127.0.0.1", slowLocal)   // tor side stays open
        val droppedBefore = TestFixtures.logCount(", мост брошен")
        val slowT0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - slowT0 < 13000 && slowPeers.size < 5) Thread.sleep(50)
        val slowMs = System.currentTimeMillis() - slowT0
        val slowLine = Log.dump().lines()
            .filter { l -> l.contains("держим мост: медленное переподключение") }
            .firstOrNull() ?: ""
        val droppedAfter = TestFixtures.logCount(", мост брошен")
        val slowLive = slowProxy.liveSockets()
        TCheck.check("qva-pwnc: a front that closed every connection is still re-handshaked after the 3 fast " +
            "retries - 5th front handshake within ~8 s, 'держим мост' logged, no 'мост " +
            "брошен' for this proxy, no socket leak",
            slowPeers.size >= 5 && slowMs < 11000 && !slowLine.isEmpty()
                && droppedAfter == droppedBefore && slowLive >= 1 && slowLive <= 3,
            "handshakes=" + slowPeers.size + " in " + slowMs + "ms live=" + slowLive
                + " droppedLines=" + (droppedAfter - droppedBefore)
                + " slowLine=" + slowLine.replace("\n", " "))
        // qva-cihi P2: the slow loop now has TWO intended exits - torClosed (below) and the capped
        // give-up break at WebtunnelProxy.kt:241-243, which needs 12 x 5 s of holds and is out of
        // reach of this 13 s window, so 25f pins that give-up as text only (not exercised).
        slowTorSide.close()   // tor hanging up is the exit this scenario can reach in 13 s
        val cleanT0 = System.currentTimeMillis()
        while (slowProxy.liveSockets() != 0 && System.currentTimeMillis() - cleanT0 < 12000) Thread.sleep(50)
        val slowLeaked = slowProxy.liveSockets()
        slowProxy.stop()      // handle() already released its sockets; this closes the listener
        for (peer in slowPeers) { try { peer.close() } catch (ignored: Exception) {} }
        slowFront.close()
        TCheck.check("qva-pwnc: the slow-retry loop exits by itself when tor hangs up - handle() releases the " +
            "tor-side socket instead of hanging on the bridge",
            slowLeaked == 0,
            "live=" + slowLeaked + " waited=" + (System.currentTimeMillis() - cleanT0) + "ms")

        // 24d. qva-cihi #6: the up thread - tor -> front (WebtunnelProxy.kt:124-151) - was never
        //      exercised: 24c's slowTorSide connects the tor side but sends it no byte, so the
        //      write/flush at :143-144, the "hold tor's bytes while the front is re-handshaked" wait
        //      at :133-141 and the `if (f == null) break` at :142 all ran zero times. That break is
        //      the difference between a held bridge and torClosed (:151) -> :218 break -> :261
        //      close(tor): slow budget unused, next dial on a fresh fast budget. The stub front here
        //      never hangs up by itself (aliveFrom=0), so the oracle times the flap and the two
        //      payloads are unique strings: the byte written while a front IS handshaked must land
        //      on THAT front, the byte written while NONE is must land on the NEXT one - and the
        //      second write is itself the alive-probe for the bridge, because a handle() that gave
        //      up hangs up the tor side (:261) and the flush would throw.
        //      Mutations: delete :143-144 -> payload A never reaches the front; delete the wait at
        //      :133-141 (the pre-qva-pwnc "front is gone, nowhere to write") -> the bridge is torn
        //      down and payload B never arrives.
        //      shortcut: the exact race the ticket names - a front write already in flight when the
        //      finally at :208 clears `front` - cannot be forced from the harness (nothing can pause
        //      the up thread or make the stub die on cue), so the write-exception teardown itself
        //      stays an accepted limit; see .tickets/qva-cihi.md part B item 6.
        val upPeers = mutableListOf<Socket>()
        val upFront = TestFixtures.tlsFront(arrayOf(ok101), 0, "", upPeers)   // 101, then silent
        freePort = ServerSocket(0)
        val upLocal = freePort.localPort
        freePort.close()   // the proxy binds the port we just released
        val upProxy = WebtunnelProxy("localhost", "/UpDirPath", upLocal, upFront.localPort)
        upProxy.start()
        val upT0 = System.currentTimeMillis()
        val upTor = Socket("127.0.0.1", upLocal)   // the tor side, silent until below
        while (upPeers.isEmpty() && System.currentTimeMillis() - upT0 < 6000) Thread.sleep(20)
        // A front peer can only receive the proxy's GET after the TLS handshake, so this also proves
        // the front is handshaked before tor starts sending.
        val upReq = if (upPeers.isEmpty()) "" else TestFixtures.drainUntil(upPeers[0], "GET /UpDirPath HTTP/1.1", 6000)
        upTor.getOutputStream().write("UP-LIVE-CELLS".toByteArray(Charsets.ISO_8859_1))   // tor -> front
        upTor.getOutputStream().flush()
        val upPeer0 = if (upPeers.isEmpty()) "" else TestFixtures.drainUntil(upPeers[0], "UP-LIVE-CELLS", 6000)
        TCheck.check("qva-cihi: a byte the tor side writes really travels the up thread to the handshaked " +
            "front - the tor->фронт direction the oracle never exercised (24c's " +
            "slowTorSide sends no byte, so the write at WebtunnelProxy.kt:143 ran zero times)",
            upPeer0.contains("UP-LIVE-CELLS"),
            "frontSaw=[" + upPeer0.replace("\n", " ") + "] frontSawRequest=" + upReq.contains("GET /UpDirPath")
                + " live=" + upProxy.liveSockets())
        // front.set(null) is the FIRST statement of the finally (:208) and the reconnect then sleeps
        // RECONNECT_BACKOFF_MS[0] = 500 ms, so 250 ms after the peer hangs up no front is handshaked
        // and the next byte tor sends has nowhere to go: it must be held (:133-141).
        if (upPeers.isNotEmpty()) upPeers[0].close()
        Thread.sleep(250)
        var upGapErr = ""
        try {
            upTor.getOutputStream().write("UP-HELD-CELLS".toByteArray(Charsets.ISO_8859_1))
            upTor.getOutputStream().flush()
        } catch (bridgeTornDown: Exception) {
            upGapErr = bridgeTornDown.toString()   // torClosed -> close(tor): the bridge is gone
        }
        val upGapT0 = System.currentTimeMillis()
        while (upPeers.size < 2 && System.currentTimeMillis() - upGapT0 < 8000) Thread.sleep(20)
        val upPeer1 = if (upPeers.size < 2) "" else TestFixtures.drainUntil(upPeers[1], "UP-HELD-CELLS", 8000)
        TCheck.check("qva-cihi: a tor-side byte written while NO front is handshaked is held by the up thread and " +
            "delivered on the next handshake - the bridge is not torn down and the tor side " +
            "is still open (torClosed at :151 would break :218, hang up the tor side at :261 " +
            "and leave the whole slow budget unused)",
            upGapErr.isEmpty() && upPeer1.contains("UP-HELD-CELLS"),
            "torFlush=" + (if (upGapErr.isEmpty()) "ok" else upGapErr) + " fronts=" + upPeers.size
                + " nextFrontSaw=[" + upPeer1.replace("\n", " ") + "] live=" + upProxy.liveSockets())
        upTor.close()   // tor hanging up is the only intended exit of this tunnel
        for (upPeer in upPeers) { try { upPeer.close() } catch (ignored: Exception) {} }
        upProxy.stop()
        upFront.close()

        // 24b. qva-kf8v: the tunnel's front connect used to be a hard-coded 15 s while the
        //      file already shipped CONNECT_TIMEOUT_MS = 5000 for the bridge probe and the
        //      wrapTls fallback. A black-holed front now reports its first reconnect attempt
        //      after ~5 s; with the literal back the poll gives up at 11 s and never sees the
        //      line. Only the front CONNECT changed: tls.soTimeout = 15000 (the TLS read of
        //      the upgrade answer) is deliberately left alone.
        //      qva-vsra: the 4 s floor only means something when the connect really black-holed.
        //      A NAT that RSTs or ICMP-unreachables TEST-NET fails with "Connection refused" at
        //      once, so that wording is accepted too and the floor is skipped; the ceiling (and the
        //      11 s poll, which never sees the line at all while the literal is 15 s) is what still
        //      catches a revert.
        val kfWtFree = ServerSocket(0)
        val kfWtLocal = kfWtFree.localPort
        kfWtFree.close()   // the proxy binds the port we just released
        val kfProxy = WebtunnelProxy("192.0.2.1", "/Path", kfWtLocal, 9)
        val kfProxyStarted = kfProxy.start()
        val kfTorSide = Socket("127.0.0.1", kfWtLocal)   // tor dials the bridge
        var kfRetryLine = ""
        var kfFrontMs = -1L
        val kfF0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - kfF0 < 11000) {
            kfRetryLine = Log.dump().lines()
                .filter { l -> l.contains("192.0.2.1") && l.contains("попытка 1/3)") }
                .firstOrNull() ?: ""
            if (!kfRetryLine.isEmpty()) {
                kfFrontMs = System.currentTimeMillis() - kfF0
                break
            }
            Thread.sleep(50)
        }
        kfTorSide.close()
        kfProxy.stop()   // stop() closes the listener, so the remaining attempts never run
        val kfRetryLc = kfRetryLine.lowercase()
        val kfFrontBlackHoled = kfRetryLc.contains("timed out")
        val kfFrontFailedFast = kfRetryLc.contains("refused") || kfRetryLc.contains("reset")
            || kfRetryLc.contains("unreachable")
        TCheck.check("a black-holed webtunnel front is re-handshaked after ~5 s, not 15 s",
            kfProxyStarted && !kfRetryLine.isEmpty() && kfFrontMs < 9000
                && (if (kfFrontBlackHoled) kfFrontMs > 4000 else kfFrontFailedFast),
            "frontConnect=" + kfFrontMs + " ms blackHoled=" + kfFrontBlackHoled
                + " line=" + kfRetryLine.replace("\n", " "))

        // 25. qva-rvkn follow-up: the core helpers the oracle never exercised.
        // P2a: FlowHandler sends buildQuery(...).length, so the array size IS the packet.
        // A trailing dot used to size the array over the empty label and leave a stray
        // zero byte (or, worse, throw) on the wire.
        val dotted = DnsResolver.buildQuery("claude.ai.", 1, 0x1234)
        val plain = DnsResolver.buildQuery("claude.ai", 1, 0x1234)
        TCheck.check("buildQuery skips empty labels (trailing dot keeps the packet size)",
            dotted.size == plain.size && dotted[dotted.size - 5].toInt() == 0 && dotted[dotted.size - 1].toInt() == 1
                && "claude.ai" == DnsResolver.queryName(dotted),
            "dotted=" + dotted.size + " plain=" + plain.size + " tail="
                + java.util.Arrays.toString(java.util.Arrays.copyOfRange(dotted, dotted.size - 5, dotted.size)))
        // P2b: a runt query threw inside copyHeader; FlowHandler swallowed it as
        // "DNS FAIL" and the client got no reply at all.
        TCheck.check("servFail/emptyReply on a runt query return an empty packet, not an exception",
            DnsResolver.emptyReply(byteArrayOf(1, 2, 3)).size == 0 && DnsResolver.servFail(ByteArray(0)).size == 0,
            "emptyReply len=" + DnsResolver.emptyReply(byteArrayOf(1, 2, 3)).size
                + " servFail len=" + DnsResolver.servFail(ByteArray(0)).size)
        // Ip.icmpUnreachable / icmpv6Unreachable: length and the RFC 1071 sums.
        val icmp = Ip.icmpUnreachable(0x0A000001, 0x0A000002, ctx.t)   // t = the 48-byte TCP packet
        TCheck.check("icmp unreachable: length, type 3 code 13, IP and ICMP checksums zero",
            icmp.size == 20 + 8 + 28 && (icmp[20].toInt() and 0xff) == 3 && (icmp[21].toInt() and 0xff) == 13
                && Ip.checksum(icmp, 0, 20) == 0 && Ip.checksum(icmp, 20, 8 + 28) == 0,
            "len=" + icmp.size + " ipchk=" + Ip.checksum(icmp, 0, 20) + " icmpchk=" + Ip.checksum(icmp, 20, 36))
        val v6src = ByteArray(16)
        val v6dst = ByteArray(16)
        v6src[0] = 0x20; v6src[1] = 1; v6dst[0] = 0xff.toByte(); v6dst[1] = 0xfe.toByte()
        val icmp6 = Ip.icmpv6Unreachable(v6src, v6dst, ctx.u)          // u = the udp packet
        val icmpLen = icmp6.size - 40                               // 8-byte ICMP header + copied packet
        val pseudo = ByteArray(16 + 16 + 2 + 2 + icmpLen)           // RFC 1071 pseudo-header + ICMP
        System.arraycopy(v6src, 0, pseudo, 0, 16)
        System.arraycopy(v6dst, 0, pseudo, 16, 16)
        // shortcut: the word order here mirrors Ip.icmp6Checksum (58 in the high byte of
        // its word, then the ICMP length); if the kernel ever disagrees, this is where it shows.
        pseudo[32] = 58; pseudo[34] = (icmpLen shr 8).toByte(); pseudo[35] = icmpLen.toByte()
        System.arraycopy(icmp6, 40, pseudo, 36, icmpLen)
        val icmp6SumOk = Ip.checksum(pseudo, 0, pseudo.size) == 0
        pseudo[36] = (pseudo[36].toInt() xor 1).toByte()   // flip a bit in the copied packet: the sum must stop being zero
        val icmp6TamperSeen = Ip.checksum(pseudo, 0, pseudo.size) != 0
        TCheck.check("icmpv6 unreachable: length, type 1 code 1, next header 58, checksum covers the copied packet",
            icmp6.size == 40 + icmpLen && icmpLen == 8 + ctx.u.size && (icmp6[6].toInt() and 0xff) == 58
                && (icmp6[40].toInt() and 0xff) == 1 && (icmp6[41].toInt() and 0xff) == 1
                && icmp6SumOk && icmp6TamperSeen,
            "len=" + icmp6.size + " sumZero=" + icmp6SumOk + " tamperDetected=" + icmp6TamperSeen)
        TCheck.check("srcPort/dstPort/isTcp/isUdp read the fixture packets",
            Ip.srcPort(ctx.t) == 443 && Ip.dstPort(ctx.t) == 53000 && Ip.isTcp(ctx.t) && !Ip.isUdp(ctx.t)
                && Ip.srcPort(ctx.u) == 53 && Ip.dstPort(ctx.u) == 53000 && Ip.isUdp(ctx.u) && !Ip.isTcp(ctx.u),
            "tcp=" + Ip.srcPort(ctx.t) + "->" + Ip.dstPort(ctx.t) + " udp=" + Ip.srcPort(ctx.u) + "->" + Ip.dstPort(ctx.u))
        // the odd-length branch pads the last byte as the high half of a 16-bit word
        TCheck.check("checksum odd length: 0x12 alone folds to 0xEDFF",
            Ip.checksum(byteArrayOf(0x12, 0x34), 0, 1) == 0xEDFF && Ip.checksum(byteArrayOf(0x12, 0x34), 0, 2) == 0xEDCB,
            "len1=" + java.lang.Integer.toHexString(Ip.checksum(byteArrayOf(0x12, 0x34), 0, 1))
                + " len2=" + java.lang.Integer.toHexString(Ip.checksum(byteArrayOf(0x12, 0x34), 0, 2)))
        val stubs = DnsResolver()
        stubs.loadStubs("{ \".claude.ai\" : \"203.0.113.9\" }")
        TCheck.check("loadStubs/stubFor: a leading-dot stub covers subdomains and is case-insensitive",
            stubs.stubCount() == 1 && "203.0.113.9" == stubs.stubFor("api.claude.ai")
                && "203.0.113.9" == stubs.stubFor("CLAUDE.AI") && stubs.stubFor("evil.example") == null,
            "count=" + stubs.stubCount() + " api.claude.ai=" + stubs.stubFor("api.claude.ai"))

        // 25e. qva-g6oo: the shipped host->IP table (assets/stubs.json, consulted FIRST
        //      in FlowHandler.handleDns) must carry real-IP rows, must never carry the
        //      LAN relay alias 192.0.2.162/.163 (hairpin + dead off-LAN), and the
        //      webtunnel front ladder must hit its baked table before ANY network DNS.
        val stubAsset = TestSources.stubAsset
        val shipped = DnsResolver()
        shipped.loadStubs(stubAsset)
        TCheck.check("shipped stubs.json pins discord/deepseek/LAN hosts with no DNS query at all",
            shipped.stubCount() > 1
                && "162.159.134.234" == shipped.stubFor("discord.gg")
                && "162.159.129.233" == shipped.stubFor("CDN.DISCORDAPP.COM")
                && "104.18.52.172" == shipped.stubFor("dl.discordapp.net")
                && "108.138.0.100" == shipped.stubFor("api.deepseek.com")
                && "192.0.2.161" == shipped.stubFor("nextcloud.example.com")
                && "162.159.136.232" == shipped.stubFor("status.discord.com")
                && shipped.stubFor("nope.invalid") == null,
            "count=" + shipped.stubCount() + " discord.gg=" + shipped.stubFor("discord.gg"))
        TCheck.check("no shipped stub row points at the LAN relay alias 192.0.2.162/.163",
            !stubAsset.contains("192.0.2.162") && !stubAsset.contains("192.0.2.163"),
            "alias in asset: " + (if (stubAsset.contains("192.0.2.162")) ".162 " else "")
                + (if (stubAsset.contains("192.0.2.163")) ".163" else "none"))
        val wtSrc = TestSources.wtSrc
        val resolveBody = wtSrc.substring(wtSrc.indexOf("private fun resolve(host: String)"),
            wtSrc.indexOf("private fun dohLookup"))
        val staticAt = resolveBody.indexOf("staticFrontIp(")
        val plainAt = resolveBody.indexOf("DnsResolver.queryDns(\"8.8.8.8\"")
        TCheck.check("resolve() consults the baked front IPs BEFORE system DNS/UDP 8.8.8.8/DoH",
            staticAt >= 0
                && staticAt < resolveBody.indexOf("InetAddress.getByName(host)")
                && staticAt < plainAt
                && staticAt < resolveBody.indexOf("ip = dohLookup(host)"),
            "static=" + staticAt + " getByName="
                + resolveBody.indexOf("InetAddress.getByName(host)") + " udp8.8.8.8=" + plainAt)

        // 25f. qva-cihi #1: the slow retry (the branch past the 3-reconnect budget that holds the
        //      tor-side bridge open) was open-ended, so a front that answered 101 ONCE pinned that
        //      bridge for the rest of the libtor process - qva-pwnc A2 deliberately removed every
        //      other way to stop libtor - so this proxy's give-up line could never fire and its
        //      socket/log budget stayed unbounded. Pinned from source INSIDE the
        //      `reconnects >= MAX_RECONNECTS` brace body: the counter increment must precede the cap
        //      test, that test must compare `slowRetries > SLOW_RETRY_MAX` - the `>` is on purpose,
        //      13 slow dials run (12 that log "держим мост" and sleep + the 13th that trips the cap,
        //      logs the give-up and breaks) - reuse the same "переподключения исчерпаны, мост брошен"
        //      wording and break, and the constant must be DECLARED INSIDE the companion object (a
        //      bare whole-file contains() was satisfied by any unrelated mention of the name).
        //      Mutations m1a (drop `slowRetries++`) and m1b (delete the cap if) redden it, as does
        //      m1c (flip `>` to `>=`, which drops the bridge one slow dial earlier).
        val cihiGateAt = wtSrc.indexOf("if (reconnects >= MAX_RECONNECTS) {")
        val cihiGateOpen = if (cihiGateAt < 0) -1 else wtSrc.indexOf("{", cihiGateAt)
        val cihiGateClose = if (cihiGateOpen < 0) -1 else TestFixtures.braceClose(wtSrc, cihiGateOpen)
        val cihiIncAt = if (cihiGateClose < 0) -1 else wtSrc.indexOf("slowRetries++", cihiGateOpen)
        val cihiSlowBody = if (cihiIncAt < 0 || cihiGateClose < 0) ""
            else wtSrc.substring(cihiIncAt, cihiGateClose)
        val cihiCapAt = cihiSlowBody.indexOf("if (slowRetries")
        // qva-cihi P2: scope the declaration pin to the companion object that actually holds it,
        // and pin the comparison itself, not just the name of the constant.
        val wtCompanionAt = wtSrc.indexOf("companion object {")
        val wtCompanionOpen = if (wtCompanionAt < 0) -1 else wtSrc.indexOf("{", wtCompanionAt)
        val wtCompanionClose = if (wtCompanionOpen < 0) -1 else TestFixtures.braceClose(wtSrc, wtCompanionOpen)
        val wtCompanionBody = if (wtCompanionOpen < 0 || wtCompanionClose < 0) ""
            else wtSrc.substring(wtCompanionOpen + 1, wtCompanionClose)
        val cihiCapExpr = "slowRetries > SLOW_RETRY_MAX)"
        TCheck.check("qva-cihi: the slow retry is capped - SLOW_RETRY_MAX = 12 is declared inside the companion " +
            "object with the other retry constants, slowRetries++ runs BEFORE the cap " +
            "test, that test compares `slowRetries > SLOW_RETRY_MAX` (the `>` is on " +
            "purpose: 12 holds plus the 13th dial that trips the cap), it sits in the " +
            "same brace body as the increment, reuses the give-up wording 'переподключения " +
            "исчерпаны, мост брошен' and breaks, so a front that once answered 101 can no " +
            "longer pin a bridge - or its log lines - for the whole process",
            cihiGateAt >= 0 && cihiIncAt >= 0 && cihiCapAt > 0
                && cihiSlowBody.contains(cihiCapExpr)
                && wtCompanionBody.contains("private const val SLOW_RETRY_MAX = 12")
                && cihiCapAt > "slowRetries++".length
                && cihiSlowBody.indexOf("break", cihiCapAt) > 0
                && cihiSlowBody.contains("переподключения исчерпаны, мост брошен"),
            "gate=" + cihiGateAt + " inc=" + cihiIncAt + " capIf=" + cihiCapAt
                + " capExpr=" + cihiSlowBody.contains(cihiCapExpr)
                + " giveUpInCapBody=" + cihiSlowBody.contains("переподключения исчерпаны, мост брошен")
                + " declInCompanion=" + wtCompanionBody.contains("private const val SLOW_RETRY_MAX = 12")
                + " bodyLen=" + cihiSlowBody.length)
        TCheck.check("Config.toString carries the relay address",
            Config.defaults().toString().contains("relay=192.0.2.161"), Config.defaults().toString())
        val noted = Rules.parseJson(Rules.builtin().toJson())
        TCheck.check("toJson round trip keeps the non-ASCII note",
            noted.find(".claude.ai") != null && "геоблок Anthropic -> Tor" == noted.find(".claude.ai")!!.note,
            "note=" + (if (noted.find(".claude.ai") == null) "null" else noted.find(".claude.ai")!!.note))

        // 26. qva-bkky: the webtunnel proxies must give their local ports back when the
        //     tor thread ends (tor exit / SIGABRT - stop() is not called then). If they do
        //     not, the next tor start cannot bind 127.0.0.1:9201.. and every webtunnel
        //     bridge is silently dropped: tor runs with ZERO bridges (qva-jq8h symptom).
        ctx.wtLines = listOf(
            "webtunnel 127.0.0.1:443 47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://127.0.0.1:443/SecretPath",
            "webtunnel 127.0.0.1:443 5AD81C16B0C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4 url=https://127.0.0.1:443/OtherPath")
        TCheck.check("9201/9202 are free before the tor-restart cycle",
            TestFixtures.canBind(9201) && TestFixtures.canBind(9202),
            "9201=" + TestFixtures.canBind(9201) + " 9202=" + TestFixtures.canBind(9202))
        val lib = TorLibProcess(null)   // usableBridges needs no Context, no JNI
        ctx.lib = lib
        val rewritten = lib.usableBridges(ctx.wtLines)
        TCheck.check("webtunnel bridges become local plain bridges tor can use",
            rewritten == listOf(
                "127.0.0.1:9201 47719009237699fb6dc7b52de5f487b4d244d9f9",
                "127.0.0.1:9202 5ad81c16b0c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"),
            rewritten.toString())
        TCheck.check("a running proxy holds its port: a second bind fails (the drop mechanism)",
            !TestFixtures.canBind(9201) && !TestFixtures.canBind(9202),
            "9201=" + TestFixtures.canBind(9201) + " 9202=" + TestFixtures.canBind(9202))
        val orphaned = lib.usableBridges(ctx.wtLines)   // same call the next start makes
        TCheck.check("without the cleanup the next start gets ZERO bridges",
            orphaned.isEmpty() && Log.dump().contains("не смог слушать 127.0.0.1:9201"),
            "usable=" + orphaned)
        lib.stopProxies()   // exactly what the tor thread's finally now calls
        // qva-k0of: the port release can lag the probe under load (the same ephemeral-port
        // race as the WebtunnelProxy.stop() check above - the oracle passed this instantly,
        // the loaded build run read portsFree=false usable=[]). Both the free-check and the
        // rewrite are bounded-retried with a cleanup between attempts; a genuinely leaked
        // listener never frees 9201/9202 within the budget, so the qva-bkky bug still goes red.
        var portsFree = false
        var again: List<String> = emptyList()
        for (i in 0 until 20) {
            portsFree = TestFixtures.canBind(9201) && TestFixtures.canBind(9202)
            again = lib.usableBridges(ctx.wtLines)
            if (portsFree && again.size == 2) break
            lib.stopProxies()   // release whatever this attempt bound before retrying
            try { Thread.sleep(100) } catch (ignored: InterruptedException) { }
        }
        TCheck.check("stopProxies() frees the ports, so the bridges are rewritten again",
            portsFree && again.size == 2 && again[0].startsWith("127.0.0.1:9201 "),
            "portsFree=" + portsFree + " usable=" + again)
        lib.stopProxies()
    }
}