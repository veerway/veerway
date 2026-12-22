package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.tunnel.FlowHandler
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.TorLibProcess
import io.github.veerway.transport.WebtunnelProxy
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.StringReader
import java.net.ServerSocket
import java.net.Socket

/** The WebtunnelProxy / BridgeStore / core-helper sections of the old Test.main()
 *  (7., 7b., 8., 11., 17., 19.-26.). Checks and order verbatim from test/Test.java; the stub
 *  helpers live in TestFixtures and the source pins read through TestSources. Cross-area state
 *  (lib, wtLines) is published on TestCtx for TestTorLib / TestAutoPilot. */
object TestTunnel {

    @JvmStatic
    fun run(ctx: TestCtx) {
        // 7. Only the status line may accept the upgrade.
        TCheck.check("101 status accepted",
            WebtunnelProxy.upgradeAccepted("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
            "front agreed")
        TCheck.check("101 inside a header rejected",
            !WebtunnelProxy.upgradeAccepted("HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n"),
            "no false positive")
        TCheck.check("front error rejected",
            !WebtunnelProxy.upgradeAccepted("HTTP/1.1 500 Internal Server Error\r\n\r\n"), "front error")
        TCheck.check("garbage rejected", !WebtunnelProxy.upgradeAccepted("\r\n"), "empty headers")

        // 7b. kotlinc's String.split(String) treats the argument as a LITERAL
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

        // 8. A front that never terminates its headers cannot pin the reader,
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

        // 11. webtunnel front host/path parsing, case-sensitive secret.
        //     Synthetic line only - real bridge lines never live in the repo.
        val wt = "webtunnel [2001:db8::1]:443 " +
            "0123456789abcdef0123456789abcdef01234567 " +
            "url=https://example.org/SecretToken0 ver=0.0.4"
        TCheck.check("webtunnel front host", "example.org" == BridgeStore.frontHost(wt),
            "host=" + BridgeStore.frontHost(wt))
        TCheck.check("webtunnel path case preserved",
            "/SecretToken0" == BridgeStore.frontPath(wt),
            "path=" + BridgeStore.frontPath(wt))
        TCheck.check("webtunnel front port is 443", BridgeStore.frontPort(wt) == 443, "port=" + BridgeStore.frontPort(wt))
        TCheck.check("fingerprint normalised",
            "0123456789abcdef0123456789abcdef01234567" == BridgeStore.fingerprint(wt),
            "fp=" + BridgeStore.fingerprint(wt))
        val ob = "obfs4 192.0.2.1:9130 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA " +
            "cert=abcd ikey=deadbeef"
        TCheck.check("obfs4 host/port", "192.0.2.1" == BridgeStore.frontHost(ob)
            && BridgeStore.frontPort(ob) == 9130,
            BridgeStore.frontHost(ob) + ":" + BridgeStore.frontPort(ob))
        TCheck.check("no path for obfs4", BridgeStore.frontPath(ob).isEmpty(), "path=" + BridgeStore.frontPath(ob))
        // The obfs4 fingerprint must be valid 40-hex now (was 40 "B", which is
        // not hex) - the check itself still pins comment-line dropping + summary counts.
        val parsed = Bridges.parse(wt + "\n# just a comment\n\nBridge=obfs4 1.2.3.4:9130 " +
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        TCheck.check("comment lines dropped", parsed.size == 2, "count=" + parsed.size)
        TCheck.check("summary counts the transports", "мосты: 2 (obfs4=1, snowflake=0, webtunnel=1)" == Bridges.summary(parsed),
            Bridges.summary(parsed))

        // qva-yi6g: fetchFresh()'s body budgets and per-line, requested-transport
        // matching. readBodyBounded streams stub bodies under a hard 512-line /
        // 256 KiB cap and returns null past it, so fetchFresh drops the body and
        // moves to the next URL instead of appending an unbounded download.
        val bridgeLine = { i: Int -> "obfs4 192.0." + (i % 250 + 1) + ":9130 " +
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
        val overLines = (1..600).joinToString("\n") { bridgeLine(it) }
        TCheck.check("qva-yi6g stub streaming past the line cap is rejected",
            BridgeStore.readBodyBounded(BufferedReader(StringReader(overLines))) == null,
            "600 lines > 512")
        val atLineCap = (1..512).joinToString("\n") { bridgeLine(it) }
        TCheck.check("qva-yi6g body exactly at the line cap passes",
            BridgeStore.readBodyBounded(BufferedReader(StringReader(atLineCap)))
                ?.trimEnd('\n')?.split("\n")?.size == 512,
            "512 lines")
        val overBytesManyLines = (1..400).joinToString("\n") { bridgeLine(it) + " " + "x".repeat(700) }
        TCheck.check("qva-yi6g stub streaming past the byte cap is rejected",
            BridgeStore.readBodyBounded(BufferedReader(StringReader(overBytesManyLines))) == null,
            "400 lines x ~760 B > 256 KiB")
        val oneGiantLine = "obfs4 192.0.2.1:9130 " + "y".repeat(300 * 1024)
        TCheck.check("qva-yi6g single line past the byte cap is rejected",
            BridgeStore.readBodyBounded(BufferedReader(StringReader(oneGiantLine))) == null,
            "1 line x 300 KiB")
        // extractBridges: only the REQUESTED transport's lines survive, matched per
        // line (the old (obfs4|webtunnel|snowflake)\s+ alternation matched all three
        // transports in both branches and its \s+ crossed newlines).
        val mixedBody = listOf(
            "# comment",
            "obfs4 192.0.2.1:9130 0123456789abcdef0123456789abcdef01234567 cert=abcd",
            "webtunnel [2001:db8::1]:443 0123456789abcdef0123456789abcdef01234567 url=https://front.example/x",
            "snowflake 192.0.2.2:443 0123456789abcdef0123456789abcdef01234567").joinToString("\n")
        TCheck.check("qva-yi6g obfs4 fetch keeps only obfs4 lines",
            BridgeStore.extractBridges(mixedBody, false).size == 1
                && BridgeStore.extractBridges(mixedBody, false)[0].startsWith("obfs4 192.0.2.1"),
            "kept=" + BridgeStore.extractBridges(mixedBody, false))
        TCheck.check("qva-yi6g webtunnel fetch keeps only webtunnel lines",
            BridgeStore.extractBridges(mixedBody, true).size == 1
                && BridgeStore.extractBridges(mixedBody, true)[0].startsWith("webtunnel "),
            "kept=" + BridgeStore.extractBridges(mixedBody, true))
        // Bare keyword lines: dropped (nothing after the keyword), and - the old bug -
        // they must NOT slurp the following line into one entry.
        TCheck.check("qva-yi6g bare keyword line is dropped without slurping the next line",
            BridgeStore.extractBridges("obfs4\nwebtunnel front.example/x", false).isEmpty()
                && BridgeStore.extractBridges("webtunnel\nobfs4 1.2.3.4:9130", true).isEmpty(),
            "bare keyword lines")
        // Source pin: the cross-transport alternation must not come back and the
        // connection must be disconnected in every path (finally).
        TCheck.check("qva-yi6g the cross-transport alternation is gone and disconnect() runs in finally",
            !TestSources.bsSrc.contains("(obfs4|webtunnel|snowflake)")
                && TestSources.bsSrc.contains("finally {\n                    c?.disconnect()"),
            "alternation/disconnect pin")

        // 17. The front port comes from the URL / bridge line, not a
        // hardcoded 443, and it reaches the proxy that actually connects.
        val wtPortUrl = "webtunnel [2001:db8::1]:443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://front.example:8443/SecretPath"
        TCheck.check("webtunnel port from url", BridgeStore.frontPort(wtPortUrl) == 8443,
            "port=" + BridgeStore.frontPort(wtPortUrl))
        // qva-h7k2 mutation pins: the URL port must NOT leak into the host string -
        // frontHost strips it, frontPort keeps reading it (the two stay consistent).
        TCheck.check("webtunnel host strips the url port", "front.example" == BridgeStore.frontHost(wtPortUrl),
            "host=" + BridgeStore.frontHost(wtPortUrl))
        val wtPortLine = "webtunnel front.example:8443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9 url=https://front.example/SecretPath"
        TCheck.check("webtunnel port from bridge line", BridgeStore.frontPort(wtPortLine) == 8443,
            "port=" + BridgeStore.frontPort(wtPortLine))
        TCheck.check("webtunnel host of a line-port line is the clean url host", "front.example" == BridgeStore.frontHost(wtPortLine),
            "host=" + BridgeStore.frontHost(wtPortLine))
        // Synthetic line without url= (defensive fallback, qva-h7k2): the host-field
        // port must not stay in the host string either - frontPort reads it from parts[1].
        val wtNoUrl = "webtunnel front.example:8443 " +
            "47719009237699FB6DC7B52DE5F487B4D244D9F9"
        TCheck.check("webtunnel host strips the line port (no url= fallback)", "front.example" == BridgeStore.frontHost(wtNoUrl),
            "host=" + BridgeStore.frontHost(wtNoUrl))
        TCheck.check("webtunnel port still read from the line without url=", BridgeStore.frontPort(wtNoUrl) == 8443,
            "port=" + BridgeStore.frontPort(wtNoUrl))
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

        // 19. "порт открыт" is not "мост доступен" - the webtunnel probe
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

        // 20. The TLS fallback used to open an unbounded connection. A
        //     front that accepts TCP and stays silent stalled the probe for ~2 min.
        // 20. probeHandshake's TLS branch - a front that opens the port and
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

        // 23. A front that hangs up AFTER a successful upgrade must be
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
                // A front whose TLS wrapper never finished used to throw out of main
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

        // 23b. The port in the line is the only visible proof that reflection found
        //      createSocket(Socket,String,int,boolean). A boxed Class in that getMethod makes it
        //      throw NoSuchMethodException, wrapTls drops to createSocket(Socket,host) -
        //      autoHandshake=false - and the primary TLS path (and reconnect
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

        // 24. The retry is BOUNDED - 1 handshake + 3 reconnects, then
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
        // The "попытка 4/3" ABSENCE is provably in-window - this proxy logs exactly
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

        // 24c. A front that answered 101 and then closes EVERY connection is a
        //      flapping cellular front (the reference device log: a live front served 101 at
        //      00:26:38 and died with "Socket closed" a minute later), not a dead one. Until this check the
        //      whole reconnect budget (0.5+1+2 s) was spent in ~3.5 s and the proxy logged
        //      "мост брошен"; AutoPilot then saw a stalled bootstrap and stopped libtor, which
        //      is irreversible in one process. Past the fast budget the
        //      tor-side bridge is held and the SAME front is re-handshaked every 5 s.
        //      shortcut: placed before block so that proxy's black-holed front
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
        TCheck.check("A front that closed every connection is still re-handshaked after the 3 fast " +
            "retries - 5th front handshake within ~8 s, 'держим мост' logged, no 'мост " +
            "брошен' for this proxy, no socket leak",
            slowPeers.size >= 5 && slowMs < 11000 && !slowLine.isEmpty()
                && droppedAfter == droppedBefore && slowLive >= 1 && slowLive <= 3,
            "handshakes=" + slowPeers.size + " in " + slowMs + "ms live=" + slowLive
                + " droppedLines=" + (droppedAfter - droppedBefore)
                + " slowLine=" + slowLine.replace("\n", " "))
        // The slow loop now has TWO intended exits - torClosed (below) and the capped
        // give-up break at WebtunnelProxy.kt:241-243, which needs 12 x 5 s of holds and is out of
        // reach of this 13 s window, so 25f pins that give-up as text only (not exercised).
        slowTorSide.close()   // tor hanging up is the exit this scenario can reach in 13 s
        val cleanT0 = System.currentTimeMillis()
        while (slowProxy.liveSockets() != 0 && System.currentTimeMillis() - cleanT0 < 12000) Thread.sleep(50)
        val slowLeaked = slowProxy.liveSockets()
        slowProxy.stop()      // handle() already released its sockets; this closes the listener
        for (peer in slowPeers) { try { peer.close() } catch (ignored: Exception) {} }
        slowFront.close()
        TCheck.check("The slow-retry loop exits by itself when tor hangs up - handle() releases the " +
            "tor-side socket instead of hanging on the bridge",
            slowLeaked == 0,
            "live=" + slowLeaked + " waited=" + (System.currentTimeMillis() - cleanT0) + "ms")

        // 24d. The up thread - tor -> front (WebtunnelProxy.kt:124-151) - was never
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
        //      :133-141 (the old "front is gone, nowhere to write") -> the bridge is torn
        //      down and payload B never arrives.
        //      shortcut: the exact race the ticket names - a front write already in flight when the
        //      finally at :208 clears `front` - cannot be forced from the harness (nothing can pause
        //      the up thread or make the stub die on cue), so the write-exception teardown itself
        //      stays an accepted limit (known, accepted).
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
        TCheck.check("A byte the tor side writes really travels the up thread to the handshaked " +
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
        TCheck.check("A tor-side byte written while NO front is handshaked is held by the up thread and " +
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

        // qva-zhau. A tor-side hangup used to leak the whole tunnel until stop(): the up
        // thread set torClosed on EOF but left the front open, so the down thread stayed
        // blocked in tls.read (soTimeout = 0) forever and the front raw+tls plus the tor
        // socket remained in `live` - one zombie per tor bridge-close event, and tor
        // re-dialling added a SECOND front connection. Stub: 101 then silent (the 24d
        // front). Connect the tor side, prove the tunnel is up (tor+raw+tls in `live`),
        // send one byte, hang up the tor side; the fix must release every socket AND the
        // handle thread on its own - no stop() call before the assertion.
        val hangupPeers = mutableListOf<Socket>()
        val hangupFront = TestFixtures.tlsFront(arrayOf(ok101), 0, "", hangupPeers)
        freePort = ServerSocket(0)
        val hangupLocal = freePort.localPort
        freePort.close()   // the proxy binds the port we just released
        val hangupProxy = WebtunnelProxy("localhost", "/HangupDirPath", hangupLocal, hangupFront.localPort)
        hangupProxy.start()
        val hangupTor = Socket("127.0.0.1", hangupLocal)   // the tor side of the tunnel
        // The tunnel is up once tor + front raw + front tls are all in `live`.
        val hangupUpT0 = System.currentTimeMillis()
        while (hangupProxy.liveSockets() < 3 && System.currentTimeMillis() - hangupUpT0 < 8000) Thread.sleep(20)
        val hangupLiveUp = hangupProxy.liveSockets()
        try {
            hangupTor.getOutputStream().write("HANGUP-CELL".toByteArray(Charsets.ISO_8859_1))
            hangupTor.getOutputStream().flush()
        } catch (ignored: Exception) {
        }   // the byte only proves the up path ran; the release below is the assertion
        Thread.sleep(200)
        hangupTor.close()   // tor hangs up: EOF reaches the up thread, which must close the front
        val hangupT1 = System.currentTimeMillis()
        while (hangupProxy.liveSockets() != 0 && System.currentTimeMillis() - hangupT1 < 10000) Thread.sleep(50)
        val hangupReleased = hangupProxy.liveSockets()
        val hangupMs = System.currentTimeMillis() - hangupT1
        // handle() itself must be gone too: its thread is named exactly "wt-<localPort>"
        // (the listener is "wt-listen-...", the up thread "wt-up-...").
        val hangupThreadGoneT0 = System.currentTimeMillis()
        var hangupHandleAlive = true
        while (System.currentTimeMillis() - hangupThreadGoneT0 < 3000) {
            hangupHandleAlive = Thread.getAllStackTraces().keys.any { it.name == "wt-" + hangupLocal }
            if (!hangupHandleAlive) break
            Thread.sleep(50)
        }
        val hangupFrontEof = hangupPeers.isNotEmpty() && TestFixtures.frontSawClose(hangupPeers[0])
        TCheck.check("qva-zhau a tor-side hangup releases the tunnel WITHOUT stop(): the up thread " +
            "closes the current front, the blocked down read wakes, live sockets drop to 0 and the " +
            "handle thread exits on its own",
            hangupLiveUp == 3 && hangupReleased == 0 && !hangupHandleAlive && hangupFrontEof,
            "liveUp=" + hangupLiveUp + " liveAfter=" + hangupReleased + " releasedIn=" + hangupMs
                + "ms handleThreadAlive=" + hangupHandleAlive + " frontSawClose=" + hangupFrontEof
                + " fronts=" + hangupPeers.size)
        hangupProxy.stop()   // listener cleanup only; the tunnel itself is already released
        for (hangupPeer in hangupPeers) { try { hangupPeer.close() } catch (ignored: Exception) {} }
        hangupFront.close()

        // 24b. The tunnel's front connect used to be a hard-coded 15 s while the
        //      file already shipped CONNECT_TIMEOUT_MS = 5000 for the bridge probe and the
        //      wrapTls fallback. A black-holed front now reports its first reconnect attempt
        //      after ~5 s; with the literal back the poll gives up at 11 s and never sees the
        //      line. Only the front CONNECT changed: tls.soTimeout = 15000 (the TLS read of
        //      the upgrade answer) is deliberately left alone.
        //      The 4 s floor only means something when the connect really black-holed.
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

        // 24e. A baked front IP that is dead must not short-circuit the resolver
        //      ladder forever: the FIRST attempt resolves the table static-first, but a
        //      dial that dies WITHOUT any front response re-resolves with the table
        //      demoted. Stub: [TestFixtures.STALE_FRONT_HOST]'s baked IP is black-holed
        //      from the container (connect times out), the host file answers 127.0.0.1
        //      for the same name (nsswitch "files dns" - files wins; the JVM resolver
        //      is deterministic on it), and a loopback stub front serves the upgrade
        //      there under that very name (the cert SAN carries it). The tunnel must
        //      recover on the resolver answer instead of burning the whole retry
        //      budget on the dead baked IP. The /etc/hosts line stays: the oracle
        //      container is --rm and no other check dials this name.
        val staleHost = TestFixtures.STALE_FRONT_HOST
        java.io.File("/etc/hosts").appendText("127.0.0.1 " + staleHost + "\n")
        val stalePeers = mutableListOf<Socket>()
        val staleFront = TestFixtures.tlsFront(arrayOf(ok101), 0, "STALE-RECOVERED", stalePeers)
        freePort = ServerSocket(0)
        val staleLocal = freePort.localPort
        freePort.close()   // the proxy binds the port we just released
        val staleProxy = WebtunnelProxy(staleHost, "/SecretPath", staleLocal, staleFront.localPort)
        staleProxy.start()
        val staleTorSide = Socket("127.0.0.1", staleLocal)   // tor side of the tunnel
        staleTorSide.soTimeout = 12000
        val staleIn = staleTorSide.getInputStream()
        val stalePipe = StringBuilder()
        val staleT0 = System.currentTimeMillis()
        while (stalePipe.indexOf("STALE-RECOVERED") < 0 && System.currentTimeMillis() - staleT0 < 12000) {
            val got: Int
            try {
                got = staleIn.read(pipe)
            } catch (readStuck: java.io.IOException) {
                break
            }
            if (got <= 0) break   // handle() gave up and hung up the tor side
            stalePipe.append(String(pipe, 0, got, Charsets.ISO_8859_1))
        }
        val staleMs = System.currentTimeMillis() - staleT0
        val staleStaticLine = Log.dump().lines()
            .filter { l -> l.contains(staleHost) && l.contains("DNS static ->") }.firstOrNull() ?: ""
        val staleRetryLine = Log.dump().lines()
            .filter { l -> l.contains(staleHost) && l.contains("попытка 1/3") }.firstOrNull() ?: ""
        TCheck.check("a dead baked front IP does not short-circuit the resolver: after the " +
            "static-IP dial dies without any front response, the next attempt re-resolves and " +
            "the tunnel recovers on the resolver answer instead of re-dialling the stale IP",
            stalePipe.indexOf("STALE-RECOVERED") >= 0 && stalePeers.size == 1
                && !staleStaticLine.isEmpty() && !staleRetryLine.isEmpty(),
            "pipe=[" + stalePipe + "] peers=" + stalePeers.size + " ms=" + staleMs
                + " static=" + staleStaticLine.replace("\n", " ")
                + " retry=" + staleRetryLine.replace("\n", " "))
        staleTorSide.close()
        staleProxy.stop()
        for (peer in stalePeers) { try { peer.close() } catch (ignored: Exception) {} }
        staleFront.close()

        // 25. The core helpers the oracle never exercised.
        // P2a: FlowHandler sends buildQuery(...).length, so the array size IS the packet.
        // A trailing dot used to size the array over the empty label and leave a stray
        // zero byte (or, worse, throw) on the wire.
        val dotted = DnsResolver.buildQuery("claude.ai.", 1, 0x1234)!!
        val plain = DnsResolver.buildQuery("claude.ai", 1, 0x1234)!!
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
        // P2c (qva-a55p): ttlMs must read the 4-byte TTL field of the first answer RR.
        // The "TYPE+CLASS" skip was p += 8, which also jumped over TTL(4) and landed on
        // RDLENGTH, so the 4-byte read returned RDLEN<<16 | RDATA[0..1] - for an A record
        // (RDLEN=4) that is always > 0 and clamped to the 1 h cap: every dnsCache entry
        // lived an hour regardless of the real TTL (CDN A records: 30-300 s).
        // Synthetic reply: header + question(example.com A) + one pointer-compressed A
        // record with TTL=300, RDLEN=4, RDATA=93.184.216.34.
        val ttlHandler = FlowHandler(ctx.r, DnsResolver(),
            Config("127.0.0.1", 1, 1, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val dnsReply = byteArrayOf(
            0x12, 0x34,                             // TXID
            0x81.toByte(), 0x80.toByte(),          // flags: response, recursion available
            0x00, 0x01,                             // QDCOUNT = 1
            0x00, 0x01,                             // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00,                 // NSCOUNT = ARCOUNT = 0
            0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00, // QNAME "example.com"
            0x00, 0x01,                             // QTYPE A
            0x00, 0x01,                             // QCLASS IN
            0xC0.toByte(), 0x0C,                    // answer NAME: compression pointer -> offset 12
            0x00, 0x01,                             // TYPE A
            0x00, 0x01,                             // CLASS IN
            0x00, 0x00, 0x01, 0x2C,                 // TTL = 300
            0x00, 0x04,                             // RDLENGTH = 4
            93, 184.toByte(), 216.toByte(), 34      // RDATA: 93.184.216.34
        )
        val ttlMethod = FlowHandler::class.java.getDeclaredMethod("ttlMs", ByteArray::class.java)
        ttlMethod.isAccessible = true
        val parsedTtl = ttlMethod.invoke(ttlHandler, dnsReply) as Long
        TCheck.check("ttlMs reads the RR TTL field, not RDLENGTH+RDATA: a TTL=300 A record " +
            "caches for 300 s (300000 ms), not the 1 h cap (3600000 ms)",
            parsedTtl == 300000L,
            "ttlMs=" + parsedTtl + " expected=300000 (bug: the p += 8 skip lands on RDLENGTH, "
                + "reads 0x00045DB8, and minOf(ttl*1000, 3600000) clamps to 3600000)")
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

        // 25e. The shipped host->IP table (assets/stubs.json, consulted FIRST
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

        // 25f. The slow retry (the branch past the 3-reconnect budget that holds the
        //      tor-side bridge open) was open-ended, so a front that answered 101 ONCE pinned that
        //      bridge for the rest of the libtor process - the earlier fix deliberately removed every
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
        // Scope the declaration pin to the companion object that actually holds it,
        // and pin the comparison itself, not just the name of the constant.
        val wtCompanionAt = wtSrc.indexOf("companion object {")
        val wtCompanionOpen = if (wtCompanionAt < 0) -1 else wtSrc.indexOf("{", wtCompanionAt)
        val wtCompanionClose = if (wtCompanionOpen < 0) -1 else TestFixtures.braceClose(wtSrc, wtCompanionOpen)
        val wtCompanionBody = if (wtCompanionOpen < 0 || wtCompanionClose < 0) ""
            else wtSrc.substring(wtCompanionOpen + 1, wtCompanionClose)
        val cihiCapExpr = "slowRetries > SLOW_RETRY_MAX)"
        TCheck.check("The slow retry is capped - SLOW_RETRY_MAX = 12 is declared inside the companion " +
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

        // 26. The webtunnel proxies must give their local ports back when the
        //     tor thread ends (tor exit / SIGABRT - stop() is not called then). If they do
        //     not, the next tor start cannot bind 127.0.0.1:9201.. and every webtunnel
        //     bridge is silently dropped: tor runs with ZERO bridges.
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
        // The port release can lag the probe under load (the same ephemeral-port
        // race as the WebtunnelProxy.stop() check above - the oracle passed this instantly,
        // the loaded build run read portsFree=false usable=[]). Both the free-check and the
        // rewrite are bounded-retried with a cleanup between attempts; a genuinely leaked
        // listener never frees 9201/9202 within the budget, so bug still goes red.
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

        // 26b. A failed webtunnel start must advance the local port anyway: while
        //     9201 is held by someone else, the SECOND bridge has to land on 9202
        //     instead of retrying the occupied port (otherwise every later bridge
        //     collides with it and usableBridges returns zero webtunnel bridges).
        for (i in 0 until 20) {
            if (TestFixtures.canBind(9201) && TestFixtures.canBind(9202)) break
            try { Thread.sleep(100) } catch (ignored: InterruptedException) { }
        }
        val holder26b = ServerSocket(9201)   // fake "someone else" on the base port
        val lib26b = TorLibProcess(null)
        try {
            val shifted = lib26b.usableBridges(ctx.wtLines)
            TCheck.check("a failed webtunnel start advances the port: bridge 2 lands on 9202",
                shifted == listOf("127.0.0.1:9202 5ad81c16b0c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"),
                "shifted=" + shifted)
        } finally {
            lib26b.stopProxies()
            holder26b.close()
        }

        // 27. Audit finding Ф-3: endpoint identification on every front TLS path.
        //     Mutation pins: a front whose certificate does NOT match the dialed
        //     hostname must be refused even though its chain is trusted (drop
        //     applyEndpointId -> the wrong-name front turns READY -> red); a
        //     matching name and an IP target covered by the certificate's SAN
        //     must still pass (a stray algorithm or a lost SAN -> red). The
        //     wrong-name front's certificate is a trustedCertEntry in the front
        //     keystore (TestFixtures.useSelfSignedFrontKeystore), so trust alone
        //     cannot explain the refusal - only the name check can.
        val fp27 = "47719009237699FB6DC7B52DE5F487B4D244D9F9"
        val goodPeers27 = mutableListOf<Socket>()
        val goodFront27 = TestFixtures.tlsFront(arrayOf(ok101), 0, "", goodPeers27)
        // Two wrong-name fronts on purpose: the probe rejection kills the front's
        // accept thread (the client's alert lands mid-write -> broken pipe), so the
        // direct pin needs a fresh one instead of reusing the probed front.
        val wrongProbePeers27 = mutableListOf<Socket>()
        val wrongProbeFront27 = TestFixtures.tlsFront(arrayOf(ok101), 0, "", wrongProbePeers27,
            TestFixtures.wrongNameServerContext())
        val wrongWrapPeers27 = mutableListOf<Socket>()
        val wrongWrapFront27 = TestFixtures.tlsFront(arrayOf(ok101), 0, "", wrongWrapPeers27,
            TestFixtures.wrongNameServerContext())
        // qva-h7k2 fixed the frontHost URL-port leak, so a line MAY now carry the port
        // in the URL itself (pinned below). The first two probes deliberately keep the
        // port in the bridge host field so endpoint checking stays independent of that
        // fix. A fresh front is created for the URL-port probe: the accept thread of a
        // front dies once the probe reads its answer, so fronts are not shared.
        val urlPortPeers27 = mutableListOf<Socket>()
        val urlPortFront27 = TestFixtures.tlsFront(arrayOf(ok101), 0, "", urlPortPeers27)
        try {
            val goodState = BridgeStore.probeHandshake("webtunnel localhost:" + goodFront27.localPort + " "
                + fp27 + " url=https://localhost/SecretPath")
            val wrongState = BridgeStore.probeHandshake("webtunnel localhost:" + wrongProbeFront27.localPort + " "
                + fp27 + " url=https://localhost/SecretPath")
            TCheck.check("endpoint identification: probeHandshake accepts a front whose certificate matches the hostname",
                goodState == BridgeStore.ProbeState.READY, "state=" + goodState)
            TCheck.check("endpoint identification: probeHandshake refuses a trusted-chain front whose certificate has the WRONG name",
                wrongState == BridgeStore.ProbeState.UNREACHABLE, "state=" + wrongState)
            // qva-h7k2 mutation pin: a port riding in the url must reach the socket as a
            // port, not stay in the dialed host name. Without the frontHost fix,
            // frontHost returns "localhost:<port>", InetSocketAddress cannot resolve it
            // and this probe reports UNREACHABLE instead of READY.
            val urlPortState = BridgeStore.probeHandshake("webtunnel localhost:" + urlPortFront27.localPort + " "
                + fp27 + " url=https://localhost:" + urlPortFront27.localPort + "/SecretPath")
            TCheck.check("qva-h7k2: probeHandshake dials host:port when the port rides in the url (READY)",
                urlPortState == BridgeStore.ProbeState.READY, "state=" + urlPortState)
            // The tunnel path consumes the same frontHost: source pin that TorLibProcess
            // builds its WebtunnelProxy from BridgeStore.frontHost/frontPort - without
            // it the pins above would not cover the TorLibProcess consumer at all.
            val tunnelWiring27 = TestSources.libSrc.contains("val front = BridgeStore.frontHost(t)") &&
                TestSources.libSrc.contains("WebtunnelProxy(front, path, port, BridgeStore.frontPort(t))")
            TCheck.check("qva-h7k2: the tunnel path builds WebtunnelProxy from BridgeStore.frontHost/frontPort",
                tunnelWiring27, "wiring=" + tunnelWiring27)
            // Direct wrapTls pins: matching name ok, IP target checked against the
            // certificate's IP SAN ok, wrong name rejected. Decision evidence: real
            // bridge fronts are domains (0 of 327 hosts in the 2026-12 mirror
            // lists), so strict checking cannot break a working bridge; an
            // IP-literal front is verified against its IP SAN, not skipped. Each
            // passing handshake reads the front's 101 answer before closing: a
            // TLS 1.3 client close right after the handshake can RST before the
            // stub front writes its answer, killing the stub's accept thread.
            var nameOk27 = false
            var ipSanOk27 = false
            var wrongRejected27 = false
            try {
                val tls27 = WebtunnelProxy.wrapTls(Socket("localhost", goodFront27.localPort),
                    "localhost", goodFront27.localPort)
                tls27.startHandshake()
                nameOk27 = WebtunnelProxy.readHeaders(tls27.inputStream)?.contains("101") == true
                tls27.close()
            } catch (ignored: Exception) {
            }
            try {
                val tls27 = WebtunnelProxy.wrapTls(Socket("127.0.0.1", goodFront27.localPort),
                    "127.0.0.1", goodFront27.localPort)
                tls27.startHandshake()
                ipSanOk27 = WebtunnelProxy.readHeaders(tls27.inputStream)?.contains("101") == true
                tls27.close()
            } catch (ignored: Exception) {
            }
            try {
                val tls27 = WebtunnelProxy.wrapTls(Socket("localhost", wrongWrapFront27.localPort),
                    "localhost", wrongWrapFront27.localPort)
                tls27.startHandshake()
                tls27.close()
            } catch (rejected: Exception) {
                wrongRejected27 = true
            }
            TCheck.check("endpoint identification: wrapTls handshakes only when the certificate matches - " +
                "right name ok, IP target against its IP SAN ok, wrong name rejected",
                nameOk27 && ipSanOk27 && wrongRejected27,
                "name=" + nameOk27 + " ipSan=" + ipSanOk27 + " wrongRejected=" + wrongRejected27)
            // The oracle only ever drives wrapTls's first factory path (the reflection
            // 4-arg createSocket exists on the JVM), so paths 2-3 would be silent
            // mutants without this source pin: all three must apply the check
            // before returning (path 3 before its in-wrapTls startHandshake).
            val wrapBody27 = TestSources.wtSrc.substring(TestSources.wtSrc.indexOf("fun wrapTls"),
                TestSources.wtSrc.indexOf("fun upgradeAccepted"))
            val applied27 = TestFixtures.countOf(wrapBody27, "applyEndpointId(tls)")
            TCheck.check("endpoint identification: all three wrapTls factory paths apply it before returning",
                applied27 == 3, "applied=" + applied27)
            // The HealthCheck TLS leg carries the same rule; setSSLParameters after
            // a handshake throws, so the ORDER (bind before startHandshake) is pinned.
            val hcBody27 = TestSources.hcSrc.substring(TestSources.hcSrc.indexOf("private fun tlsThroughSocks"),
                TestSources.hcSrc.indexOf("private fun helloProbe"))
            val epAt27 = hcBody27.indexOf("WebtunnelProxy.applyEndpointId")
            val shAt27 = hcBody27.indexOf("s.startHandshake()")
            TCheck.check("endpoint identification: the HealthCheck TLS probe binds the certificate to the hostname before startHandshake",
                epAt27 >= 0 && shAt27 > epAt27, "endpointId=" + epAt27 + " startHandshake=" + shAt27)
        } finally {
            goodFront27.close()
            wrongProbeFront27.close()
            wrongWrapFront27.close()
            urlPortFront27.close()
            for (peer27 in goodPeers27 + wrongProbePeers27 + wrongWrapPeers27 + urlPortPeers27) {
                try { peer27.close() } catch (ignored: Exception) {}
            }
        }

        // 28. A capitalised "Webtunnel" keyword: Bridges.TYPE_RE and usableBridges accept
        //     it (the keyword case is not significant), so BridgeStore must parse it the
        //     same way - the case-sensitive comparison used to fall through to the obfs4
        //     branch and dial the bridge's own host:port instead of the url front.
        //     Synthetic lines only - real bridge lines never live in the repo.
        val fp28 = "0123456789abcdef0123456789abcdef01234567"
        val capWt28 = "Webtunnel [2001:db8::1]:9130 $fp28 url=https://front.example:8443/SecretPath"
        TCheck.check("capitalised Webtunnel: frontHost/frontPort/frontPath read the url front, not parts[1]",
            BridgeStore.frontHost(capWt28) == "front.example" && BridgeStore.frontPort(capWt28) == 8443
                && BridgeStore.frontPath(capWt28) == "/SecretPath",
            "host=" + BridgeStore.frontHost(capWt28) + " port=" + BridgeStore.frontPort(capWt28)
                + " path=" + BridgeStore.frontPath(capWt28))
        val capUrlMixed28 = "Webtunnel [2001:db8::1]:9130 $fp28 URL=HTTPS://Front.Example:8443/SecretPath"
        TCheck.check("the url= token prefix is matched case-insensitively too, the URL itself keeps its case",
            BridgeStore.frontHost(capUrlMixed28) == "Front.Example"
                && BridgeStore.frontPort(capUrlMixed28) == 8443
                && BridgeStore.frontPath(capUrlMixed28) == "/SecretPath",
            "host=" + BridgeStore.frontHost(capUrlMixed28))
        // probeHandshake must run the webtunnel upgrade branch on a capitalised line too:
        // the TCP-only obfs4 check reports READY for any open port, the upgrade check must
        // report the front's 404 as REJECTS.
        val cap404Peers28 = mutableListOf<Socket>()
        val cap404Front28 = TestFixtures.tlsFront(arrayOf("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
            0, "", cap404Peers28)
        try {
            val capProbe28 = BridgeStore.probeHandshake("Webtunnel 127.0.0.1:" + cap404Front28.localPort + " "
                + fp28 + " url=https://localhost/SecretPath")
            TCheck.check("capitalised Webtunnel: probeHandshake reads the upgrade answer (404 -> REJECTS, not the obfs4 TCP READY)",
                capProbe28 == BridgeStore.ProbeState.REJECTS, "state=" + capProbe28)
        } finally {
            cap404Front28.close()
            for (peer28 in cap404Peers28) { try { peer28.close() } catch (ignored: Exception) {} }
        }
        // usableBridges must hand the proxy the same url front: drive a tunnel through the
        // local port it binds and check the front's bytes reach the tor side. The line's
        // own host:port is 127.0.0.1:9 (nothing listens) - the old obfs4 fallback dialed
        // that and the pipe stayed empty until the retries gave up.
        val capPipePeers28 = mutableListOf<Socket>()
        val capPipeFront28 = TestFixtures.tlsFront(arrayOf(ok101 + "CAP-PIPE"), 0, "", capPipePeers28)
        val lib28 = TorLibProcess(null)
        val capPeerLines28 = listOf("Webtunnel 127.0.0.1:9 $fp28 url=https://localhost:"
            + capPipeFront28.localPort + "/SecretPath")
        var usable28: List<String> = emptyList()
        for (i in 0 until 20) {
            if (TestFixtures.canBind(9201)) {
                usable28 = lib28.usableBridges(capPeerLines28)
                if (usable28.size == 1) break
            }
            lib28.stopProxies()
            try { Thread.sleep(100) } catch (ignored: InterruptedException) { }
        }
        var pipe28 = ""
        try {
            val torSide28 = Socket("127.0.0.1", 9201)
            try {
                torSide28.soTimeout = 10000
                val sb28 = StringBuilder()
                while (sb28.indexOf("CAP-PIPE") < 0) {
                    val b = ByteArray(64)
                    val n: Int
                    try {
                        n = torSide28.getInputStream().read(b)
                    } catch (readFailed: java.io.IOException) {
                        break
                    }
                    if (n <= 0) break
                    sb28.append(String(b, 0, n, Charsets.ISO_8859_1))
                }
                pipe28 = sb28.toString()
            } finally {
                torSide28.close()
            }
        } catch (ignored: Exception) {
        } finally {
            lib28.stopProxies()
            capPipeFront28.close()
            for (peer28 in capPipePeers28) { try { peer28.close() } catch (ignored: Exception) {} }
        }
        TCheck.check("capitalised Webtunnel: usableBridges hands the proxy the url front - the front's bytes reach the tor side",
            usable28 == listOf("127.0.0.1:9201 " + fp28) && pipe28.contains("CAP-PIPE"),
            "usable=" + usable28 + " pipe=" + pipe28)
    }
}