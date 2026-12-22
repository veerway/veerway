package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Socks5
import io.github.veerway.transport.TorLibProcess
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Paths

/** The stub/socket/keystore helpers that used to live as private static methods in
 *  test/Test.java, ported to Kotlin verbatim (same semantics, same output). The oracle passes
 *  the same arguments and gets the same PASS/FAIL lines - only the host language changed. */
object TestFixtures {

    /** The front host the stale-baked-IP recovery check (TestTunnel 24e) dials: it
     *  MUST stay a FRONT_IPS entry of WebtunnelProxy (the baked table IS the point
     *  of the test) and its name rides in the front certificate's SAN list, because
     *  endpoint identification binds the certificate to the dialed hostname. */
    const val STALE_FRONT_HOST = "mstdn.party"

    /** A fake front on loopback that answers the probe with `response`. */
    fun stubFront(response: String?): BridgeStore.ProbeState {
        val stub = ServerSocket(0)
        try {
            val t = Thread {
                try {
                    val peer = stub.accept()
                    if (response != null) {
                        peer.outputStream.write(response.toByteArray(Charsets.ISO_8859_1))
                        peer.outputStream.flush()
                    }
                    peer.close()   // the stub always hangs up: our socket must be closed too
                } catch (ignored: Exception) {}
            }
            t.start()
            val s = Socket("127.0.0.1", stub.localPort)
            try {
                return BridgeStore.handshake(s, "front.example", "/SecretPath")
            } finally {
                s.close()
            }
        } finally {
            stub.close()   // no leaked listener when the client connect throws
        }
    }

    /** A loopback front that accepts the TCP connection and never speaks
     *  TLS. With `hangUp` it hangs up at once instead of staying silent. The accepted
     *  peers are recorded so a test can check the client closed its side. */
    fun silentFront(peers: MutableList<Socket>, hangUp: Boolean): ServerSocket {
        val front = ServerSocket(0)
        val t = Thread {
            while (true) {
                try {
                    val peer = front.accept()
                    if (hangUp) peer.close() else peers.add(peer)
                } catch (e: Exception) {
                    return@Thread
                }
            }
        }
        t.isDaemon = true   // a dead stub front must never keep the JVM alive
        t.start()
        return front
    }

    /** The tunnel needs a REAL TLS handshake, so the oracle builds a loopback
     *  front that speaks TLS with a throwaway self-signed key generated in /tmp
     *  (test-only, never shipped). `answers[i]` is the upgrade reply for the i-th
     *  connection; connections >= aliveFrom answer, send `echo` and stay open -
     *  earlier ones hang up right after the reply, which is the "Socket closed"
     *  mid-session case. `peers` records every accepted connection so a test can
     *  prove the client closed its own side. `serverCtx` overrides the server-side
     *  SSLContext (null = the default one): the F-3 wrong-name front passes its own
     *  context so it can present the wrong-name certificate. */
    fun tlsFront(answers: Array<String>, aliveFrom: Int, echo: String, peers: MutableList<Socket>,
                 serverCtx: javax.net.ssl.SSLContext? = null): ServerSocket {
        // android.jar has no SSLServerSocketFactory.createSocket(int); the inherited
        // ServerSocketFactory.createServerSocket(int) is the same factory call and is
        // visible to the stub SDK - the same reason wrapTls reaches SNI by reflection.
        val front = (serverCtx ?: javax.net.ssl.SSLContext.getDefault()).serverSocketFactory
            .createServerSocket(0)
        val t = Thread {
            var i = 0
            while (true) {
                try {
                    val peer = front.accept()
                    peers.add(peer)
                    // every attempt gets a reply: a reconnect past the list repeats the last one
                    val answer = if (i < answers.size) answers[i] else answers[answers.size - 1]
                    peer.outputStream.write(answer.toByteArray(Charsets.ISO_8859_1))
                    if (i >= aliveFrom) peer.outputStream.write(echo.toByteArray(Charsets.ISO_8859_1))
                    peer.outputStream.flush()
                    if (i < aliveFrom) peer.close()   // the front dies mid-session
                } catch (e: Exception) {
                    return@Thread
                }
                i++
            }
        }
        t.isDaemon = true
        t.start()
        return front
    }

    /** true when the stub front's pipe is really finished: drain whatever the client
     *  wrote, then the client's close shows up as EOF. If the client leaked the socket
     *  the drain blocks and the timeout makes this false. */
    fun frontSawClose(s: Socket): Boolean {
        return try {
            s.soTimeout = 3000
            val b = ByteArray(256)
            while (s.inputStream.read(b) > 0) {}
            true
        } catch (e: Exception) {
            false
        }
    }

    /** What a [recordFront] front saw on one accepted connection. */
    class FrontRecord {
        private val buf = java.io.ByteArrayOutputStream()

        @Volatile
        var eof = false

        fun append(data: ByteArray, n: Int) {
            synchronized(this) { buf.write(data, 0, n) }
        }

        fun text(): String = synchronized(this) {
            String(buf.toByteArray(), Charsets.ISO_8859_1)
        }

        fun size(): Int = synchronized(this) { buf.size() }
    }

    /** A loopback front that records, per accepted peer in accept order, everything the
     *  tunnel sends until the peer closes (EOF) or resets. The front is the only witness
     *  of the ORDER the writer put bytes in, so byte-order checks read it, not the log. */
    fun recordFront(records: MutableList<FrontRecord>): ServerSocket {
        val front = ServerSocket(0)
        val t = Thread {
            while (true) {
                try {
                    val p = front.accept()
                    val rec = FrontRecord()
                    synchronized(records) { records.add(rec) }
                    val rt = Thread {
                        try {
                            val b = ByteArray(4096)
                            var n = p.inputStream.read(b)
                            while (n > 0) {
                                rec.append(b, n)
                                n = p.inputStream.read(b)
                            }
                        } catch (ignored: Exception) {
                        } finally {
                            rec.eof = true
                            try {
                                p.close()
                            } catch (ignored: Exception) {
                            }
                        }
                    }
                    rt.isDaemon = true
                    rt.start()
                } catch (e: Exception) {
                    return@Thread
                }
            }
        }
        t.isDaemon = true   // a dead stub front must never keep the JVM alive
        t.start()
        return front
    }

    /** Read a stub front peer until it has received `needle` or the deadline
     *  passes. pipeText() above cannot be used: it stops at EOF/120 chars and a front that
     *  never gets the bytes would sit there until the timeout. Returns everything seen, so a
     *  failure detail can show what the front actually received. */
    fun drainUntil(s: Socket, needle: String, deadlineMs: Long): String {
        val got = StringBuilder()
        val b = ByteArray(4096)
        val end = System.currentTimeMillis() + deadlineMs
        s.soTimeout = 1000
        while (got.indexOf(needle) < 0 && System.currentTimeMillis() < end) {
            val n: Int
            try {
                n = s.inputStream.read(b)
            } catch (readFailed: java.io.IOException) {
                got.append("(read: ").append(readFailed).append(')')
                break   // the peer hung up: nothing more can arrive on it
            }
            if (n <= 0) break
            got.append(String(b, 0, n, Charsets.ISO_8859_1))
        }
        return got.toString()
    }

    /** Hand the oracle's throwaway front key pair to the DEFAULT SSLContext,
     *  so both the fake front and wrapTls use
     *  the same keystore as key store and trust store. Must run before the first
     *  SSLContext.getDefault(): shortcut, the oracle only ever handshakes to loopback
     *  stubs - if a real front is ever probed here, restore the system trust store.
     *
     *  The front certificate carries SAN dns:localhost + ip:127.0.0.1 +
     *  [STALE_FRONT_HOST] (endpoint identification checks SANs, not CN), and a
     *  SECOND self-signed pair
     *  CN/SAN=wrong.front.test is generated and imported into the front keystore as
     *  a trustedCertEntry - the default trust store therefore trusts its chain too,
     *  so a handshake against a wrong-name front can only fail on the NAME check
     *  ([wrongNameServerContext] presents it). */
    fun useSelfSignedFrontKeystore() {
        val ks = Paths.get("/tmp/veerway-front-tlsv.jks")
        val wrongKs = Paths.get("/tmp/veerway-front-wrong.jks")
        if (!Files.exists(ks)) {
            val rc = Runtime.getRuntime().exec(arrayOf("keytool", "-genkeypair", "-alias", "front",
                "-keyalg", "RSA", "-keystore", ks.toString(), "-storepass", "veerway",
                "-dname", "CN=localhost", "-validity", "3650",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1,dns:$STALE_FRONT_HOST")).waitFor()
            if (rc != 0) throw IllegalStateException("keytool failed for the test front: $rc")
        }
        if (!Files.exists(wrongKs)) {
            val gen = Runtime.getRuntime().exec(arrayOf("keytool", "-genkeypair", "-alias", "wrong",
                "-keyalg", "RSA", "-keystore", wrongKs.toString(), "-storepass", "veerway",
                "-dname", "CN=wrong.front.test", "-validity", "3650",
                "-ext", "SAN=dns:wrong.front.test")).waitFor()
            if (gen != 0) throw IllegalStateException("keytool failed for the wrong-name front: $gen")
            val certFile = "/tmp/veerway-front-wrong.crt"
            val exp = Runtime.getRuntime().exec(arrayOf("keytool", "-exportcert", "-alias", "wrong",
                "-keystore", wrongKs.toString(), "-storepass", "veerway", "-file", certFile)).waitFor()
            if (exp != 0) throw IllegalStateException("keytool -exportcert failed: $exp")
            // trusted entry in the FRONT keystore: the client's default trust store
            // must trust the wrong-name chain, so only the hostname can reject it.
            val imp = Runtime.getRuntime().exec(arrayOf("keytool", "-importcert", "-noprompt",
                "-alias", "wrong-front", "-keystore", ks.toString(), "-storepass", "veerway",
                "-file", certFile)).waitFor()
            if (imp != 0) throw IllegalStateException("keytool -importcert failed: $imp")
        }
        System.setProperty("javax.net.ssl.keyStore", ks.toString())
        System.setProperty("javax.net.ssl.keyStorePassword", "veerway")
        System.setProperty("javax.net.ssl.trustStore", ks.toString())
        System.setProperty("javax.net.ssl.trustStorePassword", "veerway")
        javax.net.ssl.SSLContext.getDefault()   // force it to pick the keystore up now
    }

    /** An SSLContext whose server key is the wrong-name pair from
     *  [useSelfSignedFrontKeystore] (CN/SAN=wrong.front.test). Its certificate is a
     *  TRUSTED entry in the front keystore, so the client's default context trusts
     *  the chain: a handshake against a front built on this context can only fail
     *  on the certificate-NAME check - exactly the active-MITM shape that endpoint
     *  identification must reject. */
    fun wrongNameServerContext(): javax.net.ssl.SSLContext {
        val ks = java.security.KeyStore.getInstance("JKS")
        java.io.FileInputStream("/tmp/veerway-front-wrong.jks")
            .use { ks.load(it, "veerway".toCharArray()) }
        val kmf = javax.net.ssl.KeyManagerFactory.getInstance(
            javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, "veerway".toCharArray())
        val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, null)
        return ctx
    }

    /** A Config identical to `c` except for the three ports tunnel identity now
     *  compares - one port at a time, so a mutation reddens a single clause. */
    fun withPorts(c: Config, torPort: Int, relayTorPort: Int, relayTpwsPort: Int): Config =
        Config(c.relayHost, c.publicHost, torPort, c.tpwsPort, relayTorPort, relayTpwsPort,
            c.torDnsPort, c.controlPort, c.relayHttpTorPort, c.relayHttpTpwsPort,
            c.torCookie, c.torBinary, c.torHost, c.dnsServers, c.torUser, c.torPass)

    /** Index of the '}' that closes the '{' at `open`. shortcut: TorLibProcess.start()
     *  contains no brace characters inside a string literal or a comment, so plain counting is
     *  exact there; if that ever stops being true the 28f check fails instead of silently passing. */
    fun braceClose(s: String, open: Int): Int {
        var d = 0
        for (i in open until s.length) {
            val c = s[i]
            if (c == '{') d++
            else if (c == '}' && --d == 0) return i
        }
        return -1
    }

    /** How many '{' are still open at index `at`: it separates start()'s own claim
     *  (directly inside synchronized(this)) from the belt store in the tor-lib thread's finally. */
    fun braceDepth(s: String, at: Int): Int {
        var d = 0
        for (i in 0 until at) {
            val c = s[i]
            if (c == '{') d++
            else if (c == '}') d--
        }
        return d
    }

    /** How many log lines contain `needle` (Log is an append-only ring of 300). */
    fun logCount(needle: String): Long = Log.dump().lines().filter { l -> l.contains(needle) }.count().toLong()

    /** How many times `needle` occurs in `hay` - the anti-duplication pins (35f/35g). */
    fun countOf(hay: String, needle: String): Int {
        var n = 0
        var i = hay.indexOf(needle)
        while (i >= 0) { n++; i = hay.indexOf(needle, i + 1) }
        return n
    }

    /** Value of the first integer literal at or after `from` (-1 when there is none),
     *  used by 34j to compare the two TCP-probe timeouts. shortcut: stops at the first non-digit,
     *  so a literal written 6_000 reads as 6; both constants 34j reads are written plain. */
    fun firstIntAt(s: String, from: Int): Int {
        var i = maxOf(0, from)
        while (i < s.length && !s[i].isDigit()) i++
        if (i >= s.length) return -1
        var j = i
        while (j < s.length && s[j].isDigit()) j++
        return s.substring(i, j).toInt()
    }

    /** Two start() calls from two threads on the SAME instance - the shape of an
     *  AutoPilot tick and a MainActivity TOR tap knocking on start() at once. The outcome comes
     *  back as text so a FAIL can be read. shortcut: two callers is the whole invariant ("at
     *  most one runMain()"), so no more threads are needed. */
    fun twoStarts(lib: TorLibProcess, cfg: Config, bridges: List<String>): String {
        val ret = booleanArrayOf(true, true)
        val err = arrayOf("", "")
        val ts = ArrayList<Thread>()
        for (i in 0 until 2) {
            val n = i
            val t = Thread {
                try { ret[n] = lib.start(cfg, bridges) }
                catch (e: Throwable) { err[n] = e.toString() }
            }
            t.isDaemon = true   // a hung start() must never keep the oracle JVM alive
            ts.add(t)
        }
        for (t in ts) t.start()
        var joins = ""
        for (t in ts) {
            try { t.join(10000) } catch (e: Exception) { joins += "join:$e " }
        }
        return "ret=" + java.util.Arrays.toString(ret) +
            " err=" + java.util.Arrays.toString(err) +
            (if (joins.isEmpty()) "" else " " + joins.trim())
    }

    /** Can 127.0.0.1:<port> be bound? A port still held by an orphaned proxy is
     *  exactly what makes usableBridges drop a bridge without saying anything.
     *  shortcut: crun runs these containers with "pasta" loopback forwarding, so this also
     *  sees sockets on the HOST loopback (TIME_WAIT included); a false FAIL on 9201/9202 or
     *  on an ephemeral port means a host process held it, not that stop() leaked. */
    fun canBind(port: Int): Boolean {
        return try {
            val s = ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"))
            s.close()
            true
        } catch (e: Exception) {
            false
        }
    }

    /** A loopback SOCKS5 stub standing in for Tor. `ok` -> the proxy answers
     *  the CONNECT and then pipes "TOR-OK"; otherwise it answers with a SOCKS failure
     *  and hangs up. Every accepted peer is recorded so the test can count attempts. */
    fun stubSocks(peers: MutableList<Socket>, ok: Boolean): ServerSocket = stubSocks(peers, ok, 0)

    /** `holdMs` withholds the pipe bytes after a CONNECT that the client accepted,
     *  so the client keeps its front tunnel open that long. Without it a cap test could not see
     *  several front sockets alive at the same instant (each probe would be over in <1 ms).
     *  Each peer is served on its own thread: SOCKS has no multiplexing, so a real front has one
     *  handshake per connection and never serialises them. */
    fun stubSocks(peers: MutableList<Socket>, ok: Boolean, holdMs: Long): ServerSocket {
        val front = ServerSocket(0)
        val t = Thread {
            while (true) {
                try {
                    val p = front.accept()
                    peers.add(p)
                    val peer = Thread {
                        try {
                            val `in` = java.io.DataInputStream(p.inputStream)
                            val out = p.outputStream
                            // NMETHODS is read, not assumed - the old fixed 3-byte read
                            // desyncs on the two-method offer and desyncs every check below.
                            `in`.readByte()                                   // VER
                            val nOffer = `in`.readByte().toInt() and 0xff      // NMETHODS
                            `in`.readFully(ByteArray(nOffer))                 // the method list
                            out.write(byteArrayOf(5, 0)); out.flush()          // NOAUTH accepted
                            val hdr = ByteArray(5)
                            `in`.read(hdr)                                    // VER CMD RESV ATYP namelen
                            `in`.read(ByteArray((hdr[4].toInt() and 0xff) + 2))   // name + port
                            if (ok) {
                                out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
                                if (holdMs > 0) try { Thread.sleep(holdMs) } catch (ignored: Exception) {}
                                out.write("TOR-OK".toByteArray(Charsets.ISO_8859_1))
                            } else {
                                out.write(byteArrayOf(5, 1, 0, 0, 0, 0, 0, 0))     // connect refused
                            }
                            out.flush()
                            if (!ok) p.close()
                        } catch (ignored: Exception) {
                        }
                    }
                    peer.isDaemon = true   // a stub peer must never keep the oracle JVM alive
                    peer.start()
                } catch (e: Exception) {
                    return@Thread
                }
            }
        }
        t.isDaemon = true   // the stub tor must never keep the oracle JVM alive
        t.start()
        return front
    }

    /** A loopback SOCKS5 front that negotiates the way the measured fronts do, so the
     *  RFC1929 branch is testable without a phone. `mode`: "auth" = socks5-auth-relay.py (it
     *  answers 05 02 whenever 0x02 was offered, then checks the login against wantUser/wantPass);
     *  "noauth" = 05 00 whatever is offered; "only00" = 05 00 only when 0x00 is in the offer and
     *  05 FF otherwise (measured on tpws 9889 and on libtor 9050, whose no-auth method is 0x00,
     *  not the RFC 0x01); "one" = 05 01, RFC1929's own spelling of no-auth; "deny" = the relay's
     *  deny reply to a non-allowlisted peer (05 01 plus a CONNECT-shaped 00 00 ...) and hang up;
     *  "ff" = 05 FF, no method acceptable. A front that gets the CONNECT answers it and pipes an
     *  HTTP-shaped body carrying 203.0.113.7, so TorManager.exitIp() can use the same stub.
     *  Each peer appends one event "offer=<hex> chosen=<hex> [auth=..|auth-reject=..] [connect=<host>:<port>]
     *  when its handler ends, which is what lets a check see the methods the client really sent. */
    fun socksFront(
        mode: String, wantUser: String?, wantPass: String?,
        peers: MutableList<Socket>, events: MutableList<String>
    ): ServerSocket {
        val front = ServerSocket(0)
        val accept = Thread {
            while (true) {
                try {
                    val peer = front.accept()
                    peers.add(peer)
                    val h = Thread { socksFrontHandler(peer, mode, wantUser, wantPass, events) }
                    h.isDaemon = true   // a stub peer must never keep the oracle JVM alive
                    h.start()
                } catch (e: Exception) {
                    return@Thread
                }
            }
        }
        accept.isDaemon = true
        accept.start()
        return front
    }

    /** The per-peer handler of [socksFront], extracted from the Java anonymous
     *  lambda so its early `return`s stay plain returns (Kotlin lambdas cannot return
     *  non-locally). Verbatim semantics: the event line is recorded in `finally`. */
    private fun socksFrontHandler(
        peer: Socket, mode: String, wantUser: String?, wantPass: String?, events: MutableList<String>
    ) {
        val ev = StringBuilder()
        try {
            val `in` = java.io.DataInputStream(peer.inputStream)
            val out = peer.outputStream
            `in`.readByte()                                   // VER
            val n = `in`.readByte().toInt() and 0xff           // NMETHODS
            val offer = ByteArray(n)
            `in`.readFully(offer)
            ev.append("offer=")
            for (b in offer) ev.append(String.format("%02x", b))
            var has00 = false
            for (b in offer) if (b == 0.toByte()) has00 = true
            val chosen: Int
            if ("deny" == mode) {
                out.write(byteArrayOf(5, 1, 0, 0, 0, 0, 0, 0))   // relay.py deny()
                out.flush()
                ev.append(" chosen=01 denied")
                peer.close()
                return
            }
            chosen = when (mode) {
                "auth" -> 2          // 0x02: login/password
                "one" -> 1           // RFC1929's no-auth byte
                "ff" -> 0xff         // nothing acceptable
                "only00" -> if (has00) 0 else 0xff
                else -> 0            // "noauth"
            }
            ev.append(" chosen=").append(String.format("%02x", chosen))
            if (chosen == 0xff) {
                out.write(byteArrayOf(5, 0xff.toByte())); out.flush()
                peer.close()
                return
            }
            out.write(byteArrayOf(5, chosen.toByte())); out.flush()
            if (chosen == 2) {                            // RFC1929 sub-negotiation
                `in`.readByte()                            // VER of the sub-neg = 1
                val ulen = `in`.readByte().toInt() and 0xff
                val u = ByteArray(ulen); `in`.readFully(u)
                val plen = `in`.readByte().toInt() and 0xff
                val pw = ByteArray(plen); `in`.readFully(pw)
                val match = String(u, Charsets.UTF_8) == wantUser
                    && String(pw, Charsets.UTF_8) == wantPass
                out.write(byteArrayOf(1, (if (match) 0 else 1).toByte())); out.flush()
                ev.append(if (match) " auth=ok" else " auth-reject=" + String(u, Charsets.UTF_8)
                    + "/" + plen)
                if (!match) { peer.close(); return }
            }
            val hdr = ByteArray(5)
            `in`.readFully(hdr)                            // VER CMD RESV ATYP namelen
            val nm = ByteArray(hdr[4].toInt() and 0xff)
            `in`.readFully(nm)
            val pt = ByteArray(2)
            `in`.readFully(pt)
            ev.append(" connect=").append(String(nm, Charsets.US_ASCII)).append(':')
                .append(((pt[0].toInt() and 0xff) shl 8) or (pt[1].toInt() and 0xff))
            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
            val body = "203.0.113.7"   // TorManager.exitIp() reads an IPv4 out of this
            out.write(body.toByteArray(Charsets.US_ASCII))
            out.flush()
            peer.close()                                 // EOF ends the client's read
        } catch (ignored: Exception) {                    // truncated/absent request
        } finally {
            events.add(ev.toString())
        }
    }

    /** The peer records its event in its own finally block, a moment after the client
     *  sees EOF, so a check that reads events must wait for the record, not guess. The count is
     *  snapshotted first: waiting for `size() + 1` after the fact would spin on an already-landed
     *  event. */
    fun waitOneEvent(events: MutableList<String>) {
        val before = events.size
        val t0 = System.currentTimeMillis()
        while (events.size < before + 1 && System.currentTimeMillis() - t0 < 5000) {
            try { Thread.sleep(20) } catch (ignored: Exception) {}
        }
    }

    fun lastEvent(events: MutableList<String>): String =
        if (events.isEmpty()) "none" else events[events.size - 1]

    /** Read the stub's short reply to EOF (the front hangs up after its body); the
     *  length cap keeps this bounded if a front ever stays open. */
    fun pipeText(s: Socket): String {
        val sb = StringBuilder()
        val `in` = s.inputStream
        while (true) {
            val c = `in`.read()
            if (c <= 0 || sb.length >= 120) break
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    /** One SOCKS5 CONNECT to `port` with `user`/`pass`; returns {pipe bytes or "",
     *  error message or ""} after the loopback front logged its event. */
    fun socksAttempt(
        port: Int, user: String, pass: String, target: String, events: MutableList<String>
    ): Array<String> {
        val r = arrayOf("", "")
        try {
            val s = Socks5("127.0.0.1", port, user, pass).connect(target, 443)
            r[0] = pipeText(s)
            s.close()
        } catch (e: Exception) {
            r[1] = e.message.toString()
        }
        waitOneEvent(events)
        return r
    }

    /** A loopback UDP listener that records every datagram it receives - the only
     *  way to see "the tunnel relayed this UDP flow" without a phone. close() makes receive
     *  throw, which is the only way out of the daemon reader thread. */
    fun udpListener(got: MutableList<ByteArray>): DatagramSocket {
        val sock = DatagramSocket(0)
        val reader = Thread {
            val b = ByteArray(512)
            try {
                while (true) {
                    val rp = DatagramPacket(b, b.size)
                    sock.receive(rp)
                    got.add(rp.data.copyOf(rp.length))
                }
            } catch (closed: Exception) {   // close() is the only exit
            }
        }
        reader.isDaemon = true   // an idle listener must never keep the oracle JVM alive
        reader.start()
        return sock
    }

    /** How many collected tun packets are IPv4 ICMP (protocol byte 1 at offset 9). */
    fun icmpCount(pkts: List<ByteArray>): Int {
        var n = 0
        for (p in pkts) if (p.size > 9 && (p[9].toInt() and 0xff) == 1) n++
        return n
    }

    /** How many log lines start with `prefix` right now (Log keeps the last 300). */
    fun logLinesWith(prefix: String): Long = Log.dump().lines().filter { l -> l.startsWith(prefix) }.count().toLong()
}

/** SharedPreferences is an INTERFACE in android.jar, so the oracle runs the shipped
 *  reader (Rules.loadSaved / Config.withSavedCreds) against this in-memory store instead of a
 *  text pin alone. shortcut: only the string/boolean paths the app touches are backed; int/long/
 *  float/stringSet answer their default, because no caller in src/ uses them. */
class FakePrefs : android.content.SharedPreferences {
    private val map = HashMap<String, Any?>()

    override fun contains(key: String): Boolean = map.containsKey(key)

    override fun getAll(): MutableMap<String, *> = HashMap(map)

    override fun getString(key: String, def: String?): String? {
        val v = map[key]
        return if (v == null) def else v.toString()
    }

    override fun getStringSet(key: String, def: MutableSet<String>?): MutableSet<String>? = def

    // Numbers must round-trip through the map like strings do - withSavedNet()
    // reads the four proxy ports back with getInt(), and a getInt() that always returned the
    // default made the whole persistence layer untestable for numeric keys.
    override fun getInt(key: String, def: Int): Int {
        val v = map[key]
        return if (v is Number) v.toInt() else def
    }

    override fun getLong(key: String, def: Long): Long {
        val v = map[key]
        return if (v is Number) v.toLong() else def
    }

    override fun getFloat(key: String, def: Float): Float {
        val v = map[key]
        return if (v is Number) v.toFloat() else def
    }

    override fun getBoolean(key: String, def: Boolean): Boolean {
        val v = map[key]
        return if (v == null) def else v == true
    }

    override fun edit(): android.content.SharedPreferences.Editor = FakeEditor()

    override fun registerOnSharedPreferenceChangeListener(
        l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?
    ) {
    }

    override fun unregisterOnSharedPreferenceChangeListener(
        l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?
    ) {
    }

    /** apply() is a no-op here: the map IS the state the next read sees, which is what the
     *  service-side load needs (prefs.write() then prefs.read(), exactly like apply() + reload). */
    private inner class FakeEditor : android.content.SharedPreferences.Editor {
        override fun apply() {}
        override fun clear(): android.content.SharedPreferences.Editor { map.clear(); return this }
        override fun commit(): Boolean = true
        override fun putBoolean(key: String, v: Boolean): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun putFloat(key: String, v: Float): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun putInt(key: String, v: Int): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun putLong(key: String, v: Long): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun putString(key: String, v: String?): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun putStringSet(key: String, v: MutableSet<String>?): android.content.SharedPreferences.Editor { map[key] = v; return this }
        override fun remove(key: String): android.content.SharedPreferences.Editor { map.remove(key); return this }
    }
}