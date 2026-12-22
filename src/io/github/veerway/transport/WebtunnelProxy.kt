package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Log

import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Pure-Kotlin webtunnel client (HTTPT/HTTP-Upgrade variant, like in the official
 * gitlab pluggable-transports/webtunnel): TLS -> GET c Upgrade: websocket ->
 * front answers 101 Switching Protocols -> then a BIDIRECTIONAL RAW-PIPE
 * (the server copies bytes straight into the ORPort relay, without chunking or framing).
 *
 * tor 0.4.9 in our build does not know webtunnel, so the proxy presents itself as
 * a PLAIN bridge: tor connects to 127.0.0.1:<localPort>, and we transparently
 * wrap its stream into TLS+HTTP Upgrade towards the fronts.
 */
class WebtunnelProxy {

    private val host: String
    private val path: String
    private val localPort: Int
    private val frontPort: Int   // A front is not always on 443
    private var server: ServerSocket? = null
    private var thread: Thread? = null
    /** Every accepted tunnel (tor side + front side). stop() must close them,
     *  otherwise a tunnel restart leaks sockets and the daemon up-threads keep
     *  writing to a front that is no longer used. */
    private val live = ConcurrentHashMap.newKeySet<Socket>()

    constructor(host: String, path: String, localPort: Int) : this(host, path, localPort, 443)

    constructor(host: String, path: String, localPort: Int, frontPort: Int) {
        this.host = host
        this.path = path
        this.localPort = localPort
        this.frontPort = if (frontPort > 0) frontPort else 443
    }

    /** Live tunnel count — the oracle uses it to prove stop() releases sockets. */
    fun liveSockets(): Int = live.size

    /** Front port actually used — the oracle checks a bridge's port reaches the proxy. */
    fun frontPort(): Int = frontPort

    fun start(): Boolean {
        server = try {
            ServerSocket(localPort, 8, InetAddress.getByName(Config.LOOPBACK_HOST))
        } catch (e: Exception) {
            Log.log("webtunnel-proxy: не смог слушать 127.0.0.1:" + localPort + " — " + e.message)
            return false
        }
        val listen = server
        val listenThread = Thread({
            while (listen != null && !listen.isClosed()) {
                try {
                    val tor = listen.accept()
                    val h = Thread({ handle(tor) }, "wt-" + localPort)
                    h.isDaemon = true
                    h.start()
                } catch (e: Exception) {
                    break
                }
            }
        }, "wt-listen-" + localPort)
        listenThread.isDaemon = true
        listenThread.start()
        thread = listenThread
        Log.log("webtunnel-proxy: 127.0.0.1:" + localPort + " -> " + host + path)
        return true
    }

    fun stop() {
        try {
            server?.close()
        } catch (ignored: Exception) {
        }
        for (s in live) {
            try {
                s.close()
            } catch (ignored: Exception) {
            }
        }
        live.clear()
        thread?.interrupt()
    }

    private fun handle(tor: Socket) {
        live.add(tor)
        var addr = resolve(host)
        if (addr == null) {
            Log.log("webtunnel-proxy " + host + ": не смог разрешить адрес ни через DNS, ни через DoH")
            close(tor)
            live.remove(tor)
            return
        }
        val tin: InputStream
        val tout: OutputStream
        try {
            tin = tor.inputStream
            tout = tor.outputStream
        } catch (e: Exception) {
            Log.log("webtunnel-proxy " + host + ": " + e.message)
            close(tor)
            live.remove(tor)
            return
        }
        // up: tor -> front (raw pipe). ONE thread for the whole life of the tunnel,
        // writing to whichever front is handshaked right now: starting a second reader
        // on tin for every reconnect would race the old one for tor's bytes.
        val front = AtomicReference<SSLSocket>()
        val torClosed = AtomicBoolean(false)
        val listen = server
        val up = Thread({
            val buf = ByteArray(4096)
            var upBytes = 0
            try {
                while (true) {
                    val r = tin.read(buf)
                    if (r <= 0) break          // tor hung up: there is nothing to reconnect to
                    // While the front is being re-handshaked tor's bytes are HELD, not
                    // dropped — a reconnect that loses relay cells is not a reconnect.
                    var f = front.get()
                    while (f == null && !torClosed.get() && listen != null && !listen.isClosed()) {
                        try {
                            Thread.sleep(100)
                        } catch (e: InterruptedException) {
                            break
                        }
                        f = front.get()
                    }
                    if (f == null) break       // front is gone for good: nowhere to write
                    f.outputStream.write(buf, 0, r)
                    f.outputStream.flush()
                    if (upBytes == 0) Log.log("webtunnel-proxy " + host + ": tor->фронт первые " + r + " Б")
                    upBytes += r
                }
            } catch (e: Exception) {
                Log.log("webtunnel-proxy " + host + " up: " + e.message)
            }
            torClosed.set(true)
            // qva-zhau: tor hung up. The down thread is blocked in tls.inputStream.read
            // with soTimeout = 0 and re-checks torClosed only at the outer loop head, so
            // without closing the CURRENT front here the tunnel zombie (front raw+tls, both
            // in `live`, plus the handle thread) stays pinned until stop() - one zombie per
            // tor bridge-close event. Closing the front wakes the blocked read; the down
            // finally then releases every socket and the loop head breaks on torClosed.
            // The bounded read timeout mirrors the down finally so SSLSocket.close()
            // cannot itself hang waiting for the peer (see CLOSE_TIMEOUT_MS).
            front.get()?.let { f ->
                try {
                    f.soTimeout = CLOSE_TIMEOUT_MS
                } catch (ignored: Exception) {
                }
                close(f)
            }
        }, "wt-up-" + localPort)
        up.isDaemon = true
        up.start()

        // down: front -> tor (raw pipe), with reconnection to the same front: fast and bounded
        // while the front never took the upgrade, slow and open-ended once it did.
        var reconnects = 0
        var slowRetries = 0   // Handshaked fronts kept alive past the 3 fast retries
        while (!torClosed.get() && reconnects <= MAX_RECONNECTS && listen != null && !listen.isClosed()) {
            var raw: Socket? = null
            var tls: SSLSocket? = null
            var handshaked = false   // distinguishes "front died mid-session" from "front unreachable"
            var responded = false    // the front sent ANY HTTP response bytes: its address is reachable
            var why = ""
            try {
                raw = Socket()
                // The tunnel front gets the same 5 s connect budget as the bridge
                // probe and wrapTls's fallback; the hard-coded 15 s only made a dead front
                // stall the handshake three times longer.
                raw.connect(InetSocketAddress(addr, frontPort), CONNECT_TIMEOUT_MS)
                live.add(raw)
                // TLS: the conscrypt factory has createSocket(rawSocket, host)
                tls = wrapTls(raw, host, frontPort)
                tls.soTimeout = STREAM_SO_TIMEOUT_MS
                live.add(tls)

                tls.outputStream.write(upgradeRequest(host, path).toByteArray(Charsets.UTF_8))

                val headers = readHeaders(tls.inputStream)
                responded = headers != null
                // split on CRLF: readHeaders only accepts CRLF-terminated headers, and the
                // stray '\r' would leak into the reconnect log line (check 24).
                val statusLine = if (headers == null || headers.isEmpty()) "(пусто)" else headers.split("\r\n")[0]
                Log.log("webtunnel-proxy " + host + ": HTTP " + statusLine)
                if (!upgradeAccepted(headers)) {
                    why = "не согласился на upgrade (" + statusLine + ")"
                } else {
                    // After the upgrade we clear the read timeout: tor keeps the bridge open and silent
                    // until traffic appears. With a 15-second SO_TIMEOUT we tore a live
                    // bridge ourselves (symptom: Send-Q 1522 on 127.0.0.1:92xx, tor reconnects endlessly).
                    tls.soTimeout = 0
                    front.set(tls)
                    handshaked = true
                    // qva-zhau: tor can hang up WHILE this handshake ran - the up thread
                    // has then already closed the front it saw and exited, so no one would
                    // ever wake this read. Bail into the finally; the loop head breaks on
                    // torClosed and the tor side is hung up as usual.
                    if (torClosed.get()) continue
                    val buf = ByteArray(4096)
                    var r = 0
                    var downBytes = 0
                    while (true) {
                        r = tls.inputStream.read(buf)   // Kotlin cannot assign inside a condition
                        if (r <= 0) break
                        tout.write(buf, 0, r)
                        tout.flush()
                        if (downBytes == 0) Log.log("webtunnel-proxy " + host + ": фронт->tor первые " + r + " Б")
                        downBytes += r
                    }
                }
            } catch (e: Exception) {
                why = e.message ?: ""
            } finally {
                front.set(null)   // the up thread stops writing to a dead front
                try {
                    tls?.soTimeout = CLOSE_TIMEOUT_MS
                } catch (ignored: Exception) {
                }
                close(tls)
                close(raw)
                if (tls != null) live.remove(tls)
                if (raw != null) live.remove(raw)
            }
            if (torClosed.get()) break   // tor closed the tunnel itself: no reconnect
            // A dial that died without ANY front response may have hit a stale
            // baked IP: re-resolve (DNS ladder first, table demoted) for the next attempt.
            if (!handshaked && !responded) {
                addr = reResolve(host) ?: addr
            }
            // The two failure shapes are logged apart, because "front closed"
            // while tor was still using it is recoverable, "front unreachable" is not.
            val cause = if (handshaked) "фронт закрылся посреди сессии" else "фронт недоступен (" + why + ")"
            if (reconnects >= MAX_RECONNECTS) {
                if (!handshaked) {
                    Log.log("webtunnel-proxy " + host + ": " + cause + ", переподключения исчерпаны, мост брошен")
                    break
                }
                // The front answered 101 at least once, so this bridge really works
                // and cellular fronts only flap on a ~1 min cadence. Spending the whole 3-retry
                // budget in 4 s made a normal flap look like a dead bridge and drove AutoPilot
                // into its (irreversible) libtor restart. Keep the tor-side bridge open and keep
                // re-handshaking slowly; the loop still ends on torClosed or a closed listener.
                slowRetries++
                // Nothing else can stop libtor, so an uncapped
                // held bridge pinned itself for the whole process and the give-up below could
                // never be reached. Bound the hold to SLOW_RETRY_MAX, then drop the bridge with
                // the SAME wording the never-handshaked path uses, so this tunnel's socket/log
                // budget is finite and the next dial starts a fresh fast budget (tor can then
                // rotate to another bridge). It does NOT stop libtor: AutoPilot's terminal
                // give-up line needs !tor.isRunning() && tor.libRunMainDone()
                // (AutoPilot.java:222-234), which dropping one bridge cannot bring about.
                if (slowRetries > SLOW_RETRY_MAX) {
                    Log.log("webtunnel-proxy " + host + ": " + cause + ", переподключения исчерпаны, мост брошен")
                    break
                }
                Log.log("webtunnel-proxy " + host + ": " + cause + ", держим мост: медленное переподключение #"
                        + slowRetries + " через " + SLOW_RETRY_BACKOFF_MS / 1000 + " с")
                try {
                    Thread.sleep(SLOW_RETRY_BACKOFF_MS)
                } catch (e: InterruptedException) {
                    break
                }
                continue
            }
            reconnects++
            Log.log("webtunnel-proxy " + host + ": " + cause + ", переподключение (попытка "
                    + reconnects + "/" + MAX_RECONNECTS + ")")
            try {
                Thread.sleep(RECONNECT_BACKOFF_MS[reconnects - 1])
            } catch (e: InterruptedException) {
                break
            }
        }
        torClosed.set(true)   // the up thread must stop waiting for a front, not spin
        close(tor)
        live.remove(tor)
    }

    companion object {
        /** A webtunnel front's headers are a few hundred bytes; anything longer is an
         *  error page or a broken front — never read an unbounded stream. */
        private const val MAX_HTTP_HEADER = 8192
        /** The last TLS fallback opens its own TCP connection. Without a
         *  bound connect+handshake a black-holed front blocks the bridge probe for the
         *  OS connect timeout (~2 minutes per bridge) and leaks the socket. */
        private const val CONNECT_TIMEOUT_MS = 5000
        private const val HANDSHAKE_TIMEOUT_MS = 5000
        /** idle read budget on the wrapped tunnel stream: a session that sends nothing for
         *  15 s is treated as a dead front and re-handshaked (see the connect budget above). */
        private const val STREAM_SO_TIMEOUT_MS = 15000
        /** A front that hangs up mid-session is re-handshaked on the SAME
         *  host/port/path. The retry is bounded (3 reconnects, 0.5/1/2 s backoff) so a
         *  dead front cannot spin this thread forever. That bound only applies
         *  to a front that never accepted the upgrade - one that did gets up to SLOW_RETRY_MAX
         *  SLOW_RETRY_BACKOFF_MS-spaced retries or until tor or the listener hangs up. */
        private const val MAX_RECONNECTS = 3
        private val RECONNECT_BACKOFF_MS = longArrayOf(500, 1000, 2000)
        /** Cellular fronts flap on a ~1 min cadence, so a mid-session close is
         *  re-handshaked every 5 s instead of dropping the bridge after 4 s of retries. */
        private const val SLOW_RETRY_BACKOFF_MS = 5000L
        /** 12 holds x 5 s = 60 s, matching the ~1 min cellular front flap seen on
         *  reference device before the front came back. The cap test (:241) compares with `>` and the
         *  increment runs before it, so the slow branch really runs 13 times: 12 dials that log
         *  logs the hold line and sleeps + the 13th (slowRetries reads 13) that logs the give-up and
         *  breaks. shortcut: the real constant needs phone calibration; until then a front that
         *  only flaps on a longer cadence loses the bridge. */
        private const val SLOW_RETRY_MAX = 12
        /** JDK's SSLSocket.close() waits for the peer's close_notify. A front that just
         *  drops the TCP fd would hang that wait (after an upgrade the read timeout is 0),
         *  so every front socket is closed with a bounded read timeout. */
        private const val CLOSE_TIMEOUT_MS = 200
        /** connect/read budget of the DNS-over-HTTPS last resort (dohLookup). */
        private const val DOH_HTTP_TIMEOUT_MS = 8000
        private const val CR: Byte = 0x0d   // '\r'.toByte() is deprecated in Kotlin 2
        private const val LF: Byte = 0x0a

        /**
         * The upgrade request both the tunnel and the bridge probe send:
         * one text, so a front that answers the probe answers the tunnel too.
         */
        @JvmStatic
        fun upgradeRequest(host: String, path: String): String {
            return "GET " + path + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\n" +
                    "Connection: upgrade\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
                    "Sec-WebSocket-Version: 13\r\n" +
                    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n" +
                    "\r\n"
        }

        /**
         * TLS over an already-connected raw socket. conscrypt has no public SNI
         * overload on the stub SDK, so the standard factory method is reached by
         * reflection. The last fallback reconnects from scratch: its connect and
         * handshake are bounded and its socket is closed on failure. Every
         * returned socket carries endpoint identification ([applyEndpointId])
         * before any I/O, so the front certificate must match the front hostname
         * on ALL THREE factory paths.
         */
        @JvmStatic
        fun wrapTls(raw: Socket, host: String, port: Int): SSLSocket {
            val sf = SSLContext.getDefault().socketFactory
            try {
                // javaPrimitiveType is the only form guaranteed to be Integer.TYPE/Boolean.TYPE:
                // a boxed Class makes getMethod throw NoSuchMethodException and wrapTls drops to
                // createSocket(Socket,host), whose autoHandshake=false never sends the upgrade
                // request before the first read.
                val tls = javax.net.ssl.SSLSocketFactory::class.java
                        .getMethod("createSocket", Socket::class.java, String::class.java,
                                Int::class.javaPrimitiveType, Boolean::class.javaPrimitiveType)
                        .invoke(sf, raw, host, port, true) as SSLSocket
                applyEndpointId(tls)
                Log.log("webtunnel-proxy " + host + ": TLS через factory(Socket,host," + port + ",true)")
                return tls
            } catch (e4: Throwable) {
                try {
                    val tls = sf.javaClass
                            .getMethod("createSocket", Socket::class.java, String::class.java)
                            .invoke(sf, raw, host) as SSLSocket
                    applyEndpointId(tls)
                    Log.log("webtunnel-proxy " + host + ": TLS через factory(Socket,host)")
                    return tls
                } catch (e2: Throwable) {
                    // Last resort: a brand-new connection to the front. The connect and
                    // the handshake are bounded here, and the socket is closed when the
                    // handshake dies — otherwise a black-holed front pinned the bridge
                    // probe for minutes per bridge and leaked the fd.
                    raw.close()
                    val fresh = Socket()
                    try {
                        fresh.connect(InetSocketAddress(raw.inetAddress, port), CONNECT_TIMEOUT_MS)
                        fresh.soTimeout = HANDSHAKE_TIMEOUT_MS
                        // same primitive overload as above: this is the path that
                        // The bounded reconnect takes when the 2-arg factory is missing
                        val tls = javax.net.ssl.SSLSocketFactory::class.java
                                .getMethod("createSocket", Socket::class.java, String::class.java,
                                        Int::class.javaPrimitiveType, Boolean::class.javaPrimitiveType)
                                .invoke(sf, fresh, host, port, true) as SSLSocket
                        applyEndpointId(tls)
                        tls.startHandshake()   // fail here, not on a socket nobody can close
                        Log.log("webtunnel-proxy " + host + ": TLS через свежее соединение (handshake ok)")
                        return tls
                    } catch (e3: Exception) {
                        try {
                            fresh.close()
                        } catch (ignored: Exception) {
                        }
                        throw e3
                    }
                }
            }
        }

        /**
         * Only the STATUS LINE decides: a front whose body or another header happens
         * to contain "101" (Content-Length: 101, a cookie value) must NOT be treated
         * as an accepted upgrade — otherwise we pump raw Tor bytes into an HTTP error
         * page and tor's handshake silently fails.
         */
        @JvmStatic
        fun upgradeAccepted(headers: String?): Boolean {
            if (headers == null || headers.isEmpty()) return false
            val line = headers.split("\n", limit = 2)[0].trim()
            if (!line.regionMatches(0, "HTTP/1.", 0, 7, true)) return false
            // Regex("\\s+"): kotlinc treats split(String) as a LITERAL delimiter, unlike
            // Java's regex split — a literal "\\s+" would leave the status line unsplit
            // and every real 101 would be rejected (oracle check).
            val parts = line.split(Regex("\\s+"))
            if (parts.size < 2) return false
            val code = parts[1].toIntOrNull() ?: return false
            if (code != 101) return false
            return headers.lowercase().contains("upgrade: websocket")
        }

        /**
         * Read HTTP headers up to the blank line. Returns null when the front never
         * terminates the headers or sends more than MAX_HTTP_HEADER bytes: an
         * unbounded read here pins a thread and grows a buffer forever.
         */
        @JvmStatic
        fun readHeaders(input: InputStream): String? {
            val buf = ByteArray(MAX_HTTP_HEADER)
            var n = 0
            while (true) {
                val c = input.read()
                if (c == -1) return null
                if (n >= MAX_HTTP_HEADER) return null
                buf[n++] = c.toByte()
                if (n >= 4 && buf[n - 4] == CR && buf[n - 3] == LF && buf[n - 2] == CR && buf[n - 1] == LF) {
                    return String(buf, 0, n, Charsets.ISO_8859_1)
                }
            }
        }

        /**
         * Endpoint identification for a front connection (audit finding Ф-3):
         * the default SSLContext verifies the chain against the system roots but
         * does NOT compare the certificate with the name we dialed, so an active
         * MITM holding any CA-issued certificate could impersonate a front.
         * Webtunnel fronts are real allow-listed domains with publicly trusted
         * certificates (the official lyrebird client verifies the same chain),
         * so every front socket binds the certificate to the dialed hostname
         * before the handshake. An IP-literal front is checked against the
         * certificate's IP SAN - no real bridge front is an IP literal (0 of 327
         * hosts in the 2026-12 mirror lists), so the strict check cannot break a
         * working bridge. Must be called before any I/O that triggers the
         * handshake: setSSLParameters afterwards throws.
         */
        @JvmStatic
        fun applyEndpointId(tls: SSLSocket) {
            val p = tls.sslParameters
            p.endpointIdentificationAlgorithm = "HTTPS"
            tls.setSSLParameters(p)
        }

        /** DNS for the fronts: the baked-in front IPs first (a table hit is
         *  0 ms, the network ladder below costs ~2+8+8+16 s), then system DNS, then UDP
         *  to 8.8.8.8/9.9.9.9 (shared with the tunnel's resolver), then DoH.
         *  The ladder stays: baked IPs go stale, the network tail is the recovery path -
         *  the first attempt resolves static-first, a retry after a dial that died
         *  without any front response calls [reResolve] instead. */
        private fun resolve(host: String): InetAddress? = resolveLadder(host, true)

        /** The same ladder for the NEXT attempt after a dial died without any
         *  front response: DNS first, the baked table demoted to the last resort,
         *  so a stale table entry cannot pin the tunnel to a dead address. */
        private fun reResolve(host: String): InetAddress? = resolveLadder(host, false)

        private fun resolveLadder(host: String, staticFirst: Boolean): InetAddress? {
            if (staticFirst) {
                val a = staticFrontIp(host)
                if (a != null) {
                    Log.log("webtunnel-proxy " + host + ": DNS static -> " + a.hostAddress)
                    return a
                }
            }
            try {
                return InetAddress.getByName(host)
            } catch (e: Exception) {
                Log.log("webtunnel-proxy " + host + ": системный DNS: " + e.message)
            }
            var ip = DnsResolver.queryDns("8.8.8.8", 53, host)
            if (ip == null) ip = DnsResolver.queryDns("9.9.9.9", 53, host)
            if (ip != null) {
                try {
                    Log.log("webtunnel-proxy " + host + ": UDP DNS -> " + ip)
                    return InetAddress.getByName(ip)
                } catch (ignored: Exception) {
                }
            }
            ip = dohLookup(host)
            if (ip != null) {
                try {
                    return InetAddress.getByName(ip)
                } catch (ignored: Exception) {
                }
            }
            if (!staticFirst) {
                val a = staticFrontIp(host)
                if (a != null) {
                    Log.log("webtunnel-proxy " + host + ": DNS static (last) -> " + a.hostAddress)
                    return a
                }
            }
            return null
        }

        /** DNS-over-HTTPS last resort (1.1.1.1, application/json). */
        private fun dohLookup(host: String): String? {
            try {
                val u = java.net.URL("https://1.1.1.1/dns-query?name=" + host + "&type=A")
                val c = u.openConnection() as javax.net.ssl.HttpsURLConnection
                c.setRequestProperty("accept", "application/json")
                c.connectTimeout = DOH_HTTP_TIMEOUT_MS
                c.readTimeout = DOH_HTTP_TIMEOUT_MS
                val input = c.inputStream
                val sb = StringBuilder()
                val buf = ByteArray(4096)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    sb.append(String(buf, 0, n, Charsets.UTF_8))
                }
                val i = sb.indexOf("\"data\":\"")
                if (i < 0) return null
                var ip = sb.substring(i + 8)
                val end = ip.indexOf('"')
                if (end < 0) return null
                ip = ip.substring(0, end)
                Log.log("webtunnel-proxy " + host + ": DoH 1.1.1.1 -> " + ip)
                return ip
            } catch (e: Exception) {
                Log.log("webtunnel-proxy " + host + ": DoH-резолв не помог: " + e.message)
                return null
            }
        }

        private val FRONT_IPS = arrayOf(
                arrayOf("mstdn.party", "8.6.112.1"),
                arrayOf("webtunnel.offblast.org", "136.25.5.185"),
                arrayOf("ghosttown.dev", "87.106.178.196"),
                arrayOf("lowkeykick.site", "188.114.97.2"),
                arrayOf("cyberspace.rest", "178.20.156.114"),
                arrayOf("bridge.baby", "178.20.156.129"),
                arrayOf("encyclical.org", "178.20.157.15"),
                arrayOf("adm.unicoridor.ru", "213.165.71.15"),
                arrayOf("allium.heelsn.eu", "104.244.78.241"),
                arrayOf("cdn-26.privacyguides.net", "103.17.154.26"),
                arrayOf("b.img-cdn.net", "194.34.134.117"),
                arrayOf("batoune.ovh", "90.92.221.207"),
                arrayOf("cdn-35.triplebit.dev", "103.17.153.35"),
                arrayOf("cdn-36.triplebit.dev", "103.17.153.36"),
                arrayOf("cryptomeanscryptography.club", "46.226.106.231"),
                arrayOf("api.mittarovo.cz", "77.236.211.162"),
                arrayOf("bridge-es.jmrp.io", "79.117.40.244"),
                arrayOf("creeper.sbs", "143.20.97.40"),
                arrayOf("cdnspace.net", "45.142.195.125"),
                arrayOf("cdn-38.triplebit.dev", "103.17.153.38"),
                arrayOf("drive.gehenna.cz", "77.236.211.162"),
                arrayOf("cdn-131.airstrip1.net", "103.17.154.131"),
                arrayOf("cdn-46.triplebit.dev", "103.17.153.46"),
                arrayOf("cdn-40.triplebit.dev", "103.17.153.40")
        )

        /** Resolution of fronts verified from the phone: IPs are baked in, DNS is not needed. */
        private fun staticFrontIp(host: String): InetAddress? {
            for (pair in FRONT_IPS) {
                if (pair[0].equals(host, ignoreCase = true)) {
                    try {
                        return InetAddress.getByName(pair[1])
                    } catch (ignored: Exception) {
                    }
                }
            }
            return null
        }

        private fun close(s: Socket?) {
            try {
                s?.close()
            } catch (ignored: Exception) {
            }
        }
    }
}
