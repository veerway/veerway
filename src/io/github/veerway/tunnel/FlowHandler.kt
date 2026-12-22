package io.github.veerway.tunnel

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Ip
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.transport.SniParser
import io.github.veerway.transport.Socks5
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.LinkedHashMap
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Arrays
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import java.util.function.BooleanSupplier
import java.util.function.Consumer

/**
 * "Veerway": VpnService tunnel, but routing by SNI, like the SNI relay
 * (tor-relay.py / tpws-relay.py) on the server:
 *   DIRECT      -> connect(real IP)
 *   TOR         -> SOCKS5 Tor 9050 (forward-socks5t)
 *   TPWS        -> SOCKS5 tpws 9889 (zapret desync against TSPU)
 *   RELAY_TOR   -> TCP on the SNI relay (cfg.relayTorPort / relayHttpTorPort)
 *   RELAY_TPWS  -> TCP on the tpws relay (cfg.relayTpwsPort / relayHttpTpwsPort)
 *
 * Rules earned through debugging (do not simplify):
 *  - the route is chosen AFTER data accumulates: SNI is often in the second segment;
 *  - a pure ACK goes out immediately for every client data packet, duplicates are dropped;
 *  - connect/SOCKS/DNS only in pools, never in the tun read thread;
 *  - RST and FIN are translated in both directions, the socket and the map entry are closed atomically;
 *  - all writes to tun are under synchronized(out): Writer is not thread-safe.
 */
class FlowHandler(private val rules: Rules, private val dns: DnsResolver?, private val cfg: Config) {

    interface Writer {
        fun write(packet: ByteArray)
    }

    /** VpnService.protect() hook: without it, sockets to the relay/DIRECT fall back into tun. */
    interface Protect {
        fun protect(s: Socket)
        fun protect(s: DatagramSocket)
    }

    companion object {

        /** @JvmField + @Volatile: TunnelService.kt assigns and reads this field from the
         *  service lifecycle, and the tunnel threads must see it immediately. */
        @Volatile
        @JvmField
        var socketProtector: Protect? = null

        /** Provider DNS (from LinkProperties): fallback upstream when tor DNSPort is silent. */
        @Volatile
        @JvmField
        var fallbackDns: Array<String>? = null

        /** MSS/chunk: tun MTU 1400 minus 20 IP and 20 TCP. A packet larger than MTU the kernel
         *  silently drops - large transfers used to stick dead because of this. */
        const val MSS = 1360
        private const val CHUNK = MSS
        private const val PRE_MAX = 8192           // buffer before the route is chosen
        private const val PRE_OPEN_TRIGGER = 2048  // enough for any ClientHello
        private const val PRE_WAIT_MS = 250L
        private const val CONNECT_TIMEOUT_MS = 8000L
        private const val IDLE_MS = 120000L

        /** SOCKS carries one tunnel per TCP connection (no multiplexing), so front
         *  sockets are never pooled — this caps how many may be live at once. The front's listen
         *  backlog is 10, so 8 keeps an accepted-then-queued SYN from piling up behind tpws' own
         *  handshake; overflow flows go to Tor immediately instead of queueing. */
        const val TPWS_MAX_FRONT_SOCKETS = 8

        /** After a real tpws front failure the front is marked down for 30 s — one
         *  8 s tax per outage, not one per flow. Recovery is by time (tpws restarts routinely);
         *  a successful tpws open clears it at once. */
        const val TPWS_COOLDOWN_MS = 30000L

        // --- qva-thr6 шаг 1: бюджеты установок и живых соединений (fail fast).
        // Ревизия С-6: неограниченный cachedThreadPool + Conn на каждый SYN - SYN-шторм
        // разрастал число потоков без bound. Штатный туннель держит десятки одновременных
        // соединений (даже активная сессия браузера - ~100-150 пик на все вкладки);
        // "сотни" с девайс-прогонов - не норма, а аномалия. 256 - запас >1.5x над
        // пиковой штатной нагрузкой и жёсткая крыша до шага 2 (один планировщик вместо
        // потока на соединение): 256 Conn * ~3 потока/Conn ~ 800 потоков worst case
        // вместо неограниченности. Пул установок: 64 потока (каждый блокируется в
        // Socket.connect до CONNECT_TIMEOUT_MS=8 s, CPU не жгут) + 128 очередей;
        // сверх - отказ (RST), а не бесконечная очередь.
        const val MAX_TOTAL_CONNS = 256
        const val MAX_CONNECT_THREADS = 64
        const val CONNECT_QUEUE_MAX = 128

        // Budgets of the two diagnostic/fallback paths below; values identical to the
        // old inline literals.

        /** read budget of oracle probe's first pipe bytes */
        private const val PROBE_READ_TIMEOUT_MS = 5000

        /** per-attempt socket timeout of the plain-DNS fallback upstream (askPlainDns) */
        private const val PLAIN_DNS_TIMEOUT_MS = 1500

        /** wall-clock budget for one askPlainDns round (retries until the deadline) */
        private const val PLAIN_DNS_DEADLINE_MS = 2000L

        /**
         * On the tun fd (FileInputStream, blocking read, O_NONBLOCK
         * never set anywhere) read() == 0 means "no data right now" - a quiet but ALIVE
         * tunnel (real target Android device, build 93). fd death = EOF (-1) or a thrown
         * IOException; DEAD_EMPTY_READS such consecutive reads = fd is dead, the loop exits and
         * TunnelService stops the tunnel. Any packet resets the counter.
         * shortcut: tunnel recovery after fd death is the next startVpn(),
         * an automatic reconnect is not implementable here.
         */
        private const val DEAD_EMPTY_READS = 100   // ~2 s with a 20 ms pause

        /**
         * @JvmStatic: TunnelService.kt calls this as `FlowHandler.tunReadLoop(...)`.
         */
        @JvmStatic
        fun tunReadLoop(input: InputStream, onPacket: Consumer<ByteArray>,
                        keepAlive: BooleanSupplier): Boolean {
            val buf = ByteArray(16384)
            var seen = 0
            var idle = 0
            var dead = 0
            var pktFails = 0
            while (keepAlive.asBoolean) {
                val n: Int = try {
                    input.read(buf)
                } catch (re: Exception) {
                    if (dead == 0) Log.log("tunnel read: " + re.message)
                    -1   // a thrown read() is EOF, i.e. the fd death signal
                }
                if (n == 0) {
                    // just empty: a live quiet tun is not counted as dead and does not increase dead
                    // shortcut: idle read sleeps 20 ms, so 5000 reads ≈ 100 s — one line at start,
                    // then ~once per 100 s, so the 300-line Log ring is not filled with idle noise.
                    idle++
                    if (idle == 1 || idle % 5000 == 0) Log.log("tunnel read вернул 0 (пусто $idle)")
                    try {
                        Thread.sleep(20)
                    } catch (ignored: Exception) {
                    }
                    continue
                }
                if (n < 0) {
                    dead++
                    if (dead >= DEAD_EMPTY_READS) {
                        Log.log("tunnel fd мёртв: $dead пустых read подряд без пакетов — loop остановлен")
                        return true
                    }
                    try {
                        Thread.sleep(20)
                    } catch (ignored: Exception) {
                    }
                    continue
                }
                idle = 0
                dead = 0
                if (seen++ == 0) Log.log("tunnel: первый пакет $n Б")
                val packet = ByteArray(n)
                System.arraycopy(buf, 0, packet, 0, n)
                try {
                    onPacket.accept(packet)
                } catch (pe: Exception) {
                    // One bad packet must NOT kill the whole tunnel:
                    // earlier any exception left the while and traffic went into a black hole.
                    if (pktFails++ < 5) Log.log("tunnel пакет пропущен: $pe")
                }
            }
            return false
        }

        private fun connect(host: String, port: Int): Socket {
            val s = Socket()
            val pr = socketProtector                 // protect() must be BEFORE connect
            if (pr != null) try {
                pr.protect(s)
            } catch (ignored: Exception) {
            }
            try {
                s.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS.toInt())
                s.tcpNoDelay = true
            } catch (e: Exception) {
                // a socket we opened but could not connect to must not stay open
                try {
                    s.close()
                } catch (ignored: Exception) {
                }
                throw e
            }
            return s
        }

        /** Host name: SNI from ClientHello, Host from HTTP (case-insensitive), else null. */
        private fun guessHost(data: ByteArray, dport: Int): String? {
            if (data.isEmpty()) return null
            if (dport == 443 || data[0] == 0x16.toByte()) {      // 0x16 - TLS handshake on any port
                val sni = SniParser.parse(data)
                if (sni != null) return sni
            }
            if (dport == 80 || dport == 8080) {
                val s = String(data, 0, minOf(data.size, 4096), Charsets.ISO_8859_1)
                val i = indexOfIgnoreCase(s, "\nhost:")
                if (i >= 0) {
                    val start = i + 6
                    var e = s.indexOf('\n', start)
                    if (e < 0) e = s.length
                    var h = s.substring(start, e).trim()
                    val slash = h.indexOf('/')
                    if (slash >= 0) h = h.substring(0, slash)
                    // "example.com:8080" does not match rules by the bare domain -
                    // we cut the numeric port (we do not touch IPv6 literals in Host).
                    val colon = h.lastIndexOf(':')
                    if (colon > 0 && h.indexOf(':') == colon && isDigits(h.substring(colon + 1))) {
                        h = h.substring(0, colon)
                    }
                    h = h.trim()
                    if (h.isNotEmpty()) return h
                }
                if (s.startsWith("host:", ignoreCase = true)) {          // Host at the very beginning
                    val e = s.indexOf('\n')
                    if (e > 5) return s.substring(5, e).trim()
                }
            }
            return null
        }

        private fun indexOfIgnoreCase(s: String, needle: String): Int {
            val n = needle.length
            var i = 0
            while (i + n <= s.length) {
                // same per-char case-insensitive scan java.lang.String.regionMatches(true, ...) does
                if (s.substring(i, i + n).equals(needle, ignoreCase = true)) return i
                i++
            }
            return -1
        }

        private fun isDigits(s: String): Boolean {
            if (s.isEmpty()) return false
            for (ch in s) {
                if (ch < '0' || ch > '9') return false
            }
            return true
        }

        private fun u32(p: ByteArray, off: Int): Long {
            return ((p[off].toLong() and 0xff) shl 24) or ((p[off + 1].toLong() and 0xff) shl 16) or
                    ((p[off + 2].toLong() and 0xff) shl 8) or (p[off + 3].toLong() and 0xff)
        }
    }

    class Conn(val key: String, val src: Int, val dst: Int, val sport: Int, val dport: Int,
               val clientIsn: Long) {

        @Volatile
        var socket: Socket? = null

        @Volatile
        var opened = false
        @Volatile
        var closed = false
        @Volatile
        var connecting = false

        @Volatile
        var openAttempts = 0   // DIRECT->TOR fallback is allowed exactly once

        @Volatile
        var sSeq = 0L                   // next server seq for outgoing segments

        /** Seq of the FIRST SYN-ACK. A retransmitted client SYN must be answered with
         *  the same server ISN: the client pins it from the first answer and drops a
         *  SYN-ACK carrying ISN+1 (sSeq has already advanced past it). */
        @Volatile
        var synSeq = 0L

        @Volatile
        var rcvNext = -1L

        @Volatile
        var host: String? = null

        @Volatile
        var route: Rules.Route = Rules.Route.DIRECT   // what the rule ASKED for

        /** The front the socket really came from, "<kind>@<host>:<port>" — written
         *  only by open(), so the route token and the front in the FLOW log cannot drift. */
        @Volatile
        var front: String? = null

        /** This Conn owns one of the live tpws front sockets (cap accounting). */
        @Volatile
        var holdsTpwsFront = false

        @Volatile
        var lastAct = System.currentTimeMillis()

        val c2s = AtomicLong()
        val s2c = AtomicLong()
        val dups = AtomicLong()
        val createdAt = System.currentTimeMillis()
        val pre = ByteArrayOutputStream()

        // --- queue for socket writes: the tun thread no longer blocks on the network.
        // ReentrantLock+Condition replace the Java Object monitor wait/notify pair: Kotlin's
        // Any does not expose wait/notifyAll, the semantics (mutual exclusion + await-with-timeout
        // + wake-all) are the same.
        val outLock = ReentrantLock()
        val outCond = outLock.newCondition()
        val outq = java.util.ArrayDeque<ByteArray>()
        var outqBytes = 0

        companion object {
            const val OUTQ_MAX = 256 * 1024
        }

        // --- sending to the client: accounting of unacked segments and the client window
        val sLock = ReentrantLock()
        val sCond = sLock.newCondition()
        val unacked = java.util.TreeMap<Long, ByteArray>()

        @Volatile
        var sUna = -1L              // oldest unacked seq

        @Volatile
        var peerWnd = 64240

        @Volatile
        var rto = 400L

        @Volatile
        var lastAckAt = System.currentTimeMillis()

        @Volatile
        var finSent = false
        @Volatile
        var clientFin = false
        @Volatile
        var eofServer = false
        @Volatile
        var synSent = false

        init {
            sSeq = 1000L + (clientIsn and 0x7fff)
            sUna = sSeq
            synSeq = sSeq
        }

        fun queued(): Int {
            outLock.lock()
            try {
                return outqBytes
            } finally {
                outLock.unlock()
            }
        }

        /** How many bytes we can accept from the client right now (advertised window). */
        fun rcvWnd(): Int {
            val free = 64240 - queued()
            return if (free < 0) 0 else free
        }
    }

    private val conns = ConcurrentHashMap<String, Conn>()
    private val udpFlows = ConcurrentHashMap<String, UdpFlow>()

    private val torSocks: Socks5
    private val tpwsSocks: Socks5

    private val tcpCount = AtomicInteger()
    private val udpCount = AtomicInteger()
    private val synCount = AtomicInteger()
    private val flowLogs = AtomicInteger()
    private val dnsLogs = AtomicInteger()
    private val v6Blocked = AtomicInteger()
    private val dnsOk = AtomicInteger()
    private val udpBlocked = AtomicInteger()

    /** IP -> route learned from our DNS answers: needed so UDP does not go
     *  direct for hosts that are supposed to go through Tor/relay. */
    private val ipRoute = ConcurrentHashMap<String, Rules.Route>()

    /** IP -> name from our DNS answers: if SNI never arrived (SSH/SMTP/FCM/Telegram by IP),
     *  the route can still be chosen by name. */
    private val ipHost = ConcurrentHashMap<String, String>()

    /** UDP destination addresses we already named in the log: one line per
     *  address, not per packet - otherwise a QUIC client floods the ring log. */
    private val udpLogged = ConcurrentHashMap<String, Boolean>()

    /** "tpws front is down" - marked by time, not by a probe (HealthCheck is
     *  a button, not the background), so the tpws restart clears it itself; plus how many front
     *  tunnels are alive right now (cap from TPWS_MAX_FRONT_SOCKETS). */
    @Volatile
    private var tpwsDownUntil = 0L
    private val tpwsFrontSockets = AtomicInteger()

    /** Fake-IP for hosts that need SOCKS by name anyway: 198.18.0.0/15.
     *  The client gets the address instantly, Tor DNS (seconds) is not needed at all. */
    private val fakeByName = ConcurrentHashMap<String, Int>()
    private val fakeByIp = ConcurrentHashMap<Int, String>()
    private val fakeSeq = AtomicInteger(1)

    @Volatile
    private var lastTick = 0L

    /** Oracle seam (reflection, like udpBlocked): the window-stall deadline sendData honors
     *  before parking consumed bytes in unacked - 15 s in production, shortened by the oracle
     *  so the stall path is testable without a 15 s wait. */
    @Volatile
    private var sendWndDeadlineMs = 15000L

    /** qva-thr6 oracle seam (reflection, как sendWndDeadlineMs): бюджет живых
     *  соединений. В проде всегда дефолт MAX_TOTAL_CONNS; oracle урезает его,
     *  чтобы детерминированно прогнать fail-fast путь. */
    @Volatile
    private var maxTotalConns = MAX_TOTAL_CONNS

    /** Счётчик отказов по бюджету живых соединений: лог отказов rate-limited,
     *  потому что SYN-rate - вход под контролем атакующего. */
    private val connsOver = AtomicInteger()

    /** qva-thr6 шаг 1: ОГРАНИЧЕННЫЙ пул установок вместо неограниченного
     *  cachedThreadPool - каждая задача блокируется в Socket.connect (до
     *  CONNECT_TIMEOUT_MS), и SYN-всплеск раньше плодил потоки без bound.
     *  Переполнение fail-fast: RejectedExecutionException ловится в maybeOpen
     *  (RST клиенту вместо бесконечной очереди). Простой core-поток уходит через 60 s. */
    private val tcpPool: ThreadPoolExecutor = ThreadPoolExecutor(
        MAX_CONNECT_THREADS, MAX_CONNECT_THREADS, 60L, TimeUnit.SECONDS,
        LinkedBlockingQueue(CONNECT_QUEUE_MAX)
    ) { r ->
        Thread(r, "veerway-tcp").apply { isDaemon = true }
    }.apply {
        allowCoreThreadTimeOut(true)
    }

    /** DNS in its own pool: earlier 4 shared UDP threads stalled on tor DNSPort,
     *  and QUIC for DIRECT hosts stalled along with them. */
    private val dnsPool: ExecutorService = Executors.newFixedThreadPool(8) { r ->
        Thread(r, "veerway-dns").apply { isDaemon = true }
    }

    /** Timer for "open the connection even if SNI never arrives". */
    private val timer: ScheduledExecutorService = Executors.newScheduledThreadPool(2) { r ->
        Thread(r, "veerway-timer").apply { isDaemon = true }
    }

    private val udpPool: ExecutorService = Executors.newFixedThreadPool(4) { r ->
        Thread(r, "veerway-udp").apply { isDaemon = true }
    }

    /** DNS cache: payload + TTL. TXID is substituted on delivery. */
    private class DnsEntry(val payload: ByteArray, ttlMs: Long) {
        val expire: Long = System.currentTimeMillis() + ttlMs
    }

    private val dnsCache: MutableMap<String, DnsEntry> =
        Collections.synchronizedMap(object : LinkedHashMap<String, DnsEntry>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DnsEntry>): Boolean {
                return size > 400
            }
        })

    private class UdpFlow(
        val sock: DatagramSocket,
        val src: Int, val dst: Int, val sport: Int, val dport: Int,
        val out: Writer
    ) {
        @Volatile
        var last = System.currentTimeMillis()
    }

    @Volatile
    private var stopped = false

    init {
        Socks5.protectHook = Consumer { sock ->
            val pr = socketProtector
            if (pr != null) try {
                pr.protect(sock)
            } catch (ignored: Exception) {
            }
        }
        // torUser/torPass go to the TOR front only. The tpws front keeps the
        // webtunnel-cookie auth path (relayAuth), a different mechanism - do not merge them.
        torSocks = Socks5(cfg.torHost, cfg.torPort, cfg.torUser, cfg.torPass)
        tpwsSocks = Socks5(cfg.relayHost, cfg.tpwsPort)
        val reaper = Thread(::reap, "veerway-reaper")
        reaper.isDaemon = true
        reaper.start()
    }

    // ---------------------------------------------------------------- dispatch

    fun handle(packet: ByteArray, out: Writer) {
        val ver = if (packet.isNotEmpty()) packet[0].toInt() shr 4 else 0
        if (ver == 6) {
            // We block IPv6 honestly: otherwise it goes around the VPN (real IP leak).
            // We answer ICMPv6 unreachable so the app does not wait for a timeout.
            if (packet.size >= 40) {
                val srcAddr = ByteArray(16)
                val dstAddr = ByteArray(16)
                System.arraycopy(packet, 8, srcAddr, 0, 16)
                System.arraycopy(packet, 24, dstAddr, 0, 16)
                write(out, Ip.icmpv6Unreachable(dstAddr, srcAddr, packet))
                v6Blocked.incrementAndGet()
            }
            return
        }
        if (packet.size < 20 || ver != 4) return

        val ihl = Ip.ipHeaderLen(packet)
        if (ihl < 20 || ihl > packet.size) return

        // We do not reassemble fragments: MF or non-zero offset - otherwise the packet tail
        // is parsed as a transport header and spawns junk conns.
        if ((((packet[6].toInt() and 0x1f) shl 8) or (packet[7].toInt() and 0xff)) != 0 ||
            (packet[6].toInt() and 0x20) != 0
        ) return

        val src = Ip.ip(packet, 12)
        val dst = Ip.ip(packet, 16)

        if ((packet[9].toInt() and 0xff) == 1) {            // ICMP: echo reply, otherwise the kernel does not see PMTU/ping
            handleIcmp(packet, ihl, src, dst, out)
            return
        }
        // Ports are read here, so the guard on the full header length
        // of the transport is needed BEFORE the accesses - short UDP/TCP packets caused AIOOBE.
        if (Ip.isUdp(packet)) {
            if (ihl + 8 > packet.size) return
            val sport = Ip.srcPort(packet)
            val dport = Ip.dstPort(packet)
            udpCount.incrementAndGet()
            tick()
            handleUdp(packet, src, dst, sport, dport, out)
            return
        }
        if (!Ip.isTcp(packet)) return                                 // we do not emulate ICMP
        if (ihl + 20 > packet.size) return
        val sport = Ip.srcPort(packet)
        val dport = Ip.dstPort(packet)
        tcpCount.incrementAndGet()
        tick()
        handleTcp(packet, src, dst, sport, dport, out)
    }

    private fun tick() {
        val now = System.currentTimeMillis()
        if (now - lastTick > 10000) {
            lastTick = now
            Log.log("tun: tcp=" + tcpCount.get() + " udp=" + udpCount.get() +
                    " conns=" + conns.size + " syn=" + synCount.get() +
                    " udpBlocked=" + udpBlocked.get() + " v6Blocked=" + v6Blocked.get())
        }
    }

    /** ICMP echo request -> echo reply. Without it ping inside the tunnel is silent,
     *  and PMTU black holes are impossible to even notice. */
    private fun handleIcmp(p: ByteArray, ihl: Int, src: Int, dst: Int, out: Writer) {
        if (ihl + 8 > p.size) return
        val type = p[ihl].toInt() and 0xff
        if (type != 8) return                    // echo request only
        val icmpLen = p.size - ihl
        val r = ByteArray(20 + icmpLen)
        r[0] = 0x45
        val tot = 20 + icmpLen
        r[2] = (tot shr 8).toByte()
        r[3] = tot.toByte()
        r[8] = 64
        r[9] = 1
        r[12] = (dst shr 24).toByte()
        r[13] = (dst shr 16).toByte()
        r[14] = (dst shr 8).toByte()
        r[15] = dst.toByte()
        r[16] = (src shr 24).toByte()
        r[17] = (src shr 16).toByte()
        r[18] = (src shr 8).toByte()
        r[19] = src.toByte()
        System.arraycopy(p, ihl, r, 20, icmpLen)
        r[20] = 0                                 // echo reply
        r[22] = 0
        r[23] = 0
        val ck = Ip.checksum(r, 20, icmpLen)
        r[22] = (ck shr 8).toByte()
        r[23] = ck.toByte()
        val ipCk = Ip.checksum(r, 0, 20)
        r[10] = (ipCk shr 8).toByte()
        r[11] = ipCk.toByte()
        write(out, r)
    }

    // ---------------------------------------------------------------- TCP

    private fun handleTcp(p: ByteArray, src: Int, dst: Int, sport: Int, dport: Int, out: Writer) {
        val ihl = Ip.ipHeaderLen(p)
        if (ihl + 20 > p.size) return                        // truncated / not the first fragment
        val toff = ((p[ihl + 12].toInt() and 0xff) shr 4) * 4
        if (toff < 20 || ihl + toff > p.size) return

        val flags = p[ihl + 13].toInt() and 0xff
        var seq = u32(p, ihl + 4)
        val ackNo = u32(p, ihl + 8)
        val peerWin = ((p[ihl + 14].toInt() and 0xff) shl 8) or (p[ihl + 15].toInt() and 0xff)
        var payOff = ihl + toff
        var payLen = p.size - payOff

        val k = src.toString() + ":" + sport + ">" + dst + ":" + dport
        var c = conns[k]

        if (flags and 0x04 != 0) {                              // RST from the client
            closeConn(k, c, false, out)
            return
        }

        val syn = flags and 0x02 != 0
        val ack = flags and 0x10 != 0

        if (syn && !ack) {                                      // pure SYN
            if (c != null && !c.closed) {
                sendSynAck(c, out)
                return
            }   // retransmit: the same SYN-ACK
            // qva-thr6 шаг 1: бюджет живых соединений - fail fast. Каждый Conn
            // тянет writer/retransmit/pump потоки (шаг 2 заменит их одним
            // планировщиком), поэтому SYN-шторм не должен плодить Conn без bound.
            // Клиент получает немедленный RST (connection refused); лог
            // rate-limited, т.к. SYN-rate контролирует атакующий.
            if (conns.size >= maxTotalConns) {
                val over = connsOver.incrementAndGet()
                if (over <= 40 || over % 256 == 0) {
                    Log.log("FLOW лимит соединений (" + maxTotalConns +
                            ") достигнут — отклоняю " + Ip.ipStr(src) + ":" + sport)
                }
                sendRstRaw(src, dst, sport, dport, seq + 1 + payLen, out)
                return
            }
            c = Conn(k, src, dst, sport, dport, seq)
            conns[k] = c
            val sn = synCount.incrementAndGet()
            if (sn <= 60) Log.log("SYN " + Ip.ipStr(src) + ":" + sport + " -> " + Ip.ipStr(dst) + ":" + dport)
            if (payLen > 0 && payLen <= PRE_MAX) {  // TCP Fast Open: data in SYN (pre is empty)
                c.rcvNext = seq + 1 + payLen       // SYN itself consumes one number
                c.pre.write(p, payOff, payLen)
            }
            sendSynAck(c, out)
            // If the client waits for a server response (SSH/SMTP/FCM/Telegram by IP), SNI will never come
            // - we open on the timer, otherwise the connection hung until the reaper (30 s).
            val synConn = c
            timer.schedule(Runnable {
                try {
                    maybeOpen(synConn, out)
                } catch (ignored: Exception) {
                }
            }, PRE_WAIT_MS + 50, TimeUnit.MILLISECONDS)
            return
        }

        if (c == null || c.closed) {
            if (payLen > 0) sendRstRaw(src, dst, sport, dport, seq + payLen, out)   // junk without a connection
            return
        }
        val cn = c

        cn.lastAct = System.currentTimeMillis()
        if (ack) {
            cn.peerWnd = maxOf(peerWin, 1)
            onClientAck(cn, ackNo)
        }

        if (payLen > 0) {
            if (cn.rcvNext < 0) cn.rcvNext = seq
            // Comparison modulo 2^32: seq in the packet is u32, and if the client ISN is close
            // to 2^32, plain long comparison counted new data as "old".
            val diff = (seq - cn.rcvNext).toInt()

            if (diff < 0) {                             // old data / retransmit
                val overlap = -diff
                if (overlap >= payLen) {
                    cn.dups.incrementAndGet()
                    sendAck(cn, out)
                    maybeOpen(cn, out)
                    return
                }
                payOff += overlap
                payLen -= overlap
                seq = cn.rcvNext   // we cut the overlap
            } else if (diff > 0) {                      // hole: do not move rcvNext
                cn.dups.incrementAndGet()
                sendAck(cn, out)
                maybeOpen(cn, out)
                return
            }
            if (!cn.opened && cn.pre.size() + payLen > PRE_MAX) {
                // Pre-open buffer full: RST like enqueueToServer on OUTQ_MAX overflow, never
                // ACK bytes that were not stored - the client could not retransmit them.
                Log.log("FLOW PRE переполнен " + cn.host + " — закрываю")
                closeConn(k, cn, false, out)
                return
            }
            cn.rcvNext = seq + payLen

            if (!cn.opened) {
                cn.pre.write(p, payOff, payLen)
                maybeOpen(cn, out)
            } else {
                enqueueToServer(cn, p, payOff, payLen, out)
            }
            sendAck(cn, out)                            // ACK after the bytes are accepted into the buffer
        }
        // We do not answer a pure client ACK: that is +50% packets and false dup-ACKs.

        if (flags and 0x01 != 0) {                      // FIN: half-close, not close
            // A retransmitted FIN (its ACK was lost) carries the same seq: only the
            // first FIN consumes a number, otherwise rcvNext drifts to seq+2, seq+3..
            if (!cn.clientFin) {
                cn.rcvNext = maxOf(cn.rcvNext, seq + payLen) + 1
                cn.clientFin = true
            }
            sendAck(cn, out)
            shutdownOutput(cn)
            if (cn.eofServer) closeConn(k, cn, true, out)
        }
    }

    /** Client acknowledgment: remove segments from the queue and open the window. */
    private fun onClientAck(c: Conn, ackNo: Long) {
        c.sLock.lock()
        try {
            c.lastAckAt = System.currentTimeMillis()
            if (c.sUna >= 0 && ackNo > c.sUna) {
                c.unacked.headMap(ackNo).clear()
                c.sUna = ackNo
                c.rto = 400
            }
            c.sCond.signalAll()
        } finally {
            c.sLock.unlock()
        }
    }

    private fun sendSynAck(c: Conn, out: Writer) {
        val opts = byteArrayOf(2, 4, (MSS shr 8).toByte(), MSS.toByte(), 1, 1, 1, 1)
        val ackNo = if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1
        // synSeq, not sSeq: on a retransmitted SYN, sSeq already advanced past the
        // SYN-ACK seq the client pinned on the first answer.
        write(out, Ip.tcpPacketOpt(c.dst, c.src, c.dport, c.sport, ByteArray(0),
            0x12, c.synSeq, ackNo, opts))
        if (!c.synSent) {
            // SYN itself takes one number: data must start at ISN+1.
            // Without it the first segment went out with seq=ISN, the client kernel counted
            // it as old/out-of-window and dropped it - exactly the TLS handshakes broke.
            c.synSent = true
            c.sLock.lock()
            try {
                c.sSeq++
                c.sUna = c.sSeq
            } finally {
                c.sLock.unlock()
            }
        }
    }

    private fun sendAck(c: Conn, out: Writer) {
        val ackNo = if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1
        write(out, Ip.tcpPacketWin(c.dst, c.src, c.dport, c.sport, ByteArray(0), 0x10,
            c.sSeq, ackNo, c.rcvWnd()))
    }

    private fun sendFin(c: Conn, out: Writer) {
        // One FIN per conn: the pump EOF and the client-FIN close can both reach
        // sendFin, a second FIN would duplicate the close on the wire.
        if (c.finSent) return
        val ackNo = if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1
        c.finSent = true
        write(out, Ip.tcpPacketWin(c.dst, c.src, c.dport, c.sport, ByteArray(0), 0x11,
            c.sSeq, ackNo, c.rcvWnd()))
    }

    /**
     * Connection RST: RST|ACK with SEQ = our sSeq (the number the client expects
     * next) and ACK = our rcvNext (what the client must send next).
     * Earlier the RST went out with ACK=0 and SEQ=0: SEQ=0 lies below the client rcvNext, its
     * kernel marks it as an unacceptable TCP reset and silently drops it, while the app
     * hangs until its own timeout instead of an instant "connection reset".
     */
    private fun sendRst(c: Conn, out: Writer) {
        val ackNo = if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1
        write(out, Ip.tcpPacket(c.dst, c.src, c.dport, c.sport, ByteArray(0), 0x14, c.sSeq, ackNo))
    }

    /** RST without Conn (junk on a free port): ACK = seq + len of the received segment. */
    private fun sendRstRaw(src: Int, dst: Int, sport: Int, dport: Int, ackNo: Long, out: Writer) {
        write(out, Ip.tcpPacket(dst, src, dport, sport, ByteArray(0), 0x14, 0, ackNo))
    }

    private fun write(out: Writer, pkt: ByteArray) {
        synchronized(out) {
            out.write(pkt)
        }
    }

    /** The FLOW line is the only route evidence the app produces. Both the real
     *  flow path and the oracle probe build it here, so the front a flow used can never
     *  drift from the one the log claims. */
    private fun flowLine(c: Conn): String {
        return "FLOW " + c.host + ":" + c.dport + " -> " + c.route +
                " dst=" + Ip.ipStr(c.dst) + " front=" + c.front
    }

    /** Waiting for SNI: data accumulates, but no longer than PRE_WAIT_MS and no more than PRE_MAX. */
    private fun maybeOpen(c: Conn, out: Writer) {
        // Check-and-claim under the Conn monitor (the lock closeConn already uses): the SYN
        // timer and the tun thread can both reach here for one Conn, and an unlocked
        // check-then-set lets both pass - two sockets, two writers, openAttempts doubled.
        // The loser of the race simply returns.
        synchronized(c) {
            if (c.opened || c.connecting || c.closed) return
            val buf = c.pre.toByteArray()
            var host = guessHost(buf, c.dport)
            if (host == null) host = ipHost[Ip.ipStr(c.dst)]   // we know the name from our DNS
            val giveUp = System.currentTimeMillis() - c.createdAt > PRE_WAIT_MS
            if (host == null && !giveUp && buf.size < PRE_OPEN_TRIGGER) return
            val h = host ?: Ip.ipStr(c.dst)
            c.host = h
            c.route = rules.routeFor(h)
            c.connecting = true
        }
        // qva-thr6 шаг 1: try/catch вокруг execute - bound-пул бросает
        // RejectedExecutionException, когда 64 потока заняты и очередь на 128 полна
        // (или пул уже остановлен closeAll()): fail-fast с RST, а не неограниченная очередь.
        try {
        tcpPool.execute {
            try {
                val s = openWithFallback(c)
                // shutdownNow() cannot interrupt a connect already in flight (Socket.connect
                // ignores the interrupt), so closeAll() may have run by the time the socket
                // arrives. Claiming it under the Conn monitor - the one closeConn uses - makes
                // both orders safe: either we see the handler stopped / the conn closed and
                // drop the socket here, or closeConn runs after us and closes what we
                // published. Without the claim the fd leaks and writer/retransmit/pump start
                // on a handler that is never torn down again.
                val alive = synchronized(c) {
                    if (stopped || c.closed) {
                        false
                    } else {
                        c.socket = s
                        true
                    }
                }
                if (!alive) {
                    try {
                        s.close()
                    } catch (ignored: Exception) {
                    }
                } else {
                    // pre must reach outq BEFORE opened flips and before the writer starts:
                    // a segment arriving in between would take the enqueueToServer branch and
                    // overtake the older pre bytes, and a client FIN landing in the window
                    // would half-close the socket with pre still unflushed.
                    val pre = c.pre.toByteArray()
                    if (pre.isNotEmpty()) enqueueToServer(c, pre, 0, pre.size, out)
                    c.opened = true
                    if (flowLogs.incrementAndGet() <= 400) {
                        Log.log(flowLine(c))
                    }
                    startWriter(c, out)
                    startRetransmit(c, out)
                    startPump(c, out)
                }
            } catch (e: Exception) {
                Log.log("FLOW FAIL " + c.host + ":" + c.dport + " via " + c.route + " :: " + e +
                        " front=" + c.front)   // Which front we actually tried
                closeConn(c.key, c, false, out)          // closeConn itself sends a proper RST
            } finally {
                c.connecting = false
            }
        }
        } catch (e: RejectedExecutionException) {
            c.connecting = false
            if (!stopped) {
                Log.log("FLOW пул установок переполнен (" + MAX_CONNECT_THREADS + "+" +
                        CONNECT_QUEUE_MAX + ") — закрываю " + c.host + ":" + c.dport)
                closeConn(c.key, c, false, out)
            }
        }
    }

    /** Put data into the connection queue: the tun read never waits for the network. */
    private fun enqueueToServer(c: Conn, data: ByteArray, off: Int, len: Int, out: Writer) {
        c.outLock.lock()
        try {
            if (c.outqBytes + len > Conn.OUTQ_MAX) {
                Log.log("FLOW OUTQ переполнен " + c.host + " — закрываю")
            } else {
                val copy = ByteArray(len)
                System.arraycopy(data, off, copy, 0, len)
                c.outq.add(copy)
                c.outqBytes += len
                c.outCond.signalAll()
                return
            }
        } finally {
            c.outLock.unlock()
        }
        closeConn(c.key, c, false, out)
    }

    /** A separate thread writes to the socket: otherwise slow Tor blocked the whole tunnel. */
    private fun startWriter(c: Conn, out: Writer) {
        val t = Thread(Runnable {
            try {
                val os = c.socket!!.getOutputStream()
                while (!c.closed) {
                    var chunk: ByteArray? = null
                    c.outLock.lock()
                    try {
                        while (c.outq.isEmpty() && !c.closed && !c.clientFin) {
                            c.outCond.await(500, TimeUnit.MILLISECONDS)
                        }
                        chunk = c.outq.poll()
                        if (chunk != null) c.outqBytes -= chunk.size
                    } finally {
                        c.outLock.unlock()
                    }
                    if (c.closed) break
                    val ch = chunk
                    if (ch == null) {
                        if (c.clientFin && c.outqBytes == 0) {
                            try {
                                c.socket!!.shutdownOutput()
                            } catch (ignored: Exception) {
                            }
                            break
                        }
                        continue
                    }
                    os.write(ch)
                    os.flush()
                    c.c2s.addAndGet(ch.size.toLong())
                }
            } catch (e: Exception) {
                if (!c.closed) Log.log("FLOW WRITE FAIL " + c.host + " :: " + e.message)
                closeConn(c.key, c, false, out)
            }
        }, "veerway-writer")
        t.isDaemon = true
        t.start()
    }

    private fun shutdownOutput(c: Conn) {
        c.outLock.lock()
        try {
            c.outCond.signalAll()
        } finally {
            c.outLock.unlock()
        }
    }

    /** Sending to the client honoring its window and keeping segments for retransmit. */
    private fun sendData(c: Conn, data: ByteArray, out: Writer) {
        var overflow = false
        c.sLock.lock()
        try {
            val deadline = System.currentTimeMillis() + sendWndDeadlineMs
            var windowOpen = false
            while (!c.closed) {
                val inFlight = c.sSeq - c.sUna
                if (inFlight <= maxOf(c.peerWnd - 2048, 2048)) {
                    windowOpen = true
                    break
                }
                if (System.currentTimeMillis() > deadline) break   // the client is not responding
                try {
                    c.sCond.await(200, TimeUnit.MILLISECONDS)
                } catch (e: InterruptedException) {
                    return
                }
            }
            if (c.closed) return
            val seq = c.sSeq
            if (windowOpen) {
                write(out, Ip.tcpPacketWin(c.dst, c.src, c.dport, c.sport, data, 0x18,
                    seq, if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1, c.rcvWnd()))
                c.unacked.put(seq, data)
                c.sSeq += data.size
                c.s2c.addAndGet(data.size.toLong())
            } else if ((seq - c.sUna) + data.size > Conn.OUTQ_MAX) {
                // parked bytes past the house queue cap: the conn dies like an OUTQ
                // overflow instead of unacked growing without bound
                overflow = true
            } else {
                // The deadline passed with the window still closed. The pump already
                // consumed these bytes from the server socket, so returning would lose
                // them forever: they park in unacked WITH their seq range (sSeq moves
                // with them, so the next write cannot reuse the numbers) and the
                // retransmit thread pushes them until the client ACKs.
                c.unacked.put(seq, data)
                c.sSeq += data.size
            }
        } finally {
            c.sLock.unlock()
        }
        if (overflow) {
            Log.log("FLOW UNACKED переполнен " + c.host + " — закрываю")
            closeConn(c.key, c, false, out)
        }
    }

    /** Retransmission of unacked segments (without it TLS/large transfers break). */
    private fun startRetransmit(c: Conn, out: Writer) {
        val t = Thread(Runnable {
            while (!c.closed) {
                try {
                    Thread.sleep(200)
                } catch (e: InterruptedException) {
                    return@Runnable
                }
                if (c.closed) return@Runnable
                var resend: List<Map.Entry<Long, ByteArray>>? = null
                c.sLock.lock()
                try {
                    if (c.unacked.isNotEmpty() && System.currentTimeMillis() - c.lastAckAt > c.rto) {
                        resend = java.util.ArrayList(
                            c.unacked.headMap(c.unacked.firstKey() + MSS * 8L).entries)
                        c.rto = minOf(c.rto * 2, 4000)
                        c.lastAckAt = System.currentTimeMillis()
                    }
                } finally {
                    c.sLock.unlock()
                }
                val rs = resend ?: continue
                for (e in rs) {
                    if (c.closed) return@Runnable
                    write(out, Ip.tcpPacketWin(c.dst, c.src, c.dport, c.sport, e.value, 0x18,
                        e.key, if (c.rcvNext >= 0) c.rcvNext else c.clientIsn + 1, c.rcvWnd()))
                }
            }
        }, "veerway-rtx")
        t.isDaemon = true
        t.start()
    }

    private fun startPump(c: Conn, out: Writer) {
        val t = Thread(Runnable {
            val buf = ByteArray(CHUNK)      // more than MTU will not fit in tun
            try {
                val input = c.socket!!.getInputStream()
                while (!c.closed) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    c.lastAct = System.currentTimeMillis()
                    sendData(c, Arrays.copyOf(buf, n), out)
                }
                c.eofServer = true
                if (!c.closed) {
                    if (c.clientFin) {
                        // The owed FIN is the last packet: a RST behind it would tear
                        // down the clean close and stacks may discard the client's
                        // unread tail. sendFin honours finSent, so a FIN already sent
                        // (by the client-FIN close path) is not stacked twice.
                        closeConn(c.key, c, true, out)
                        return@Runnable
                    }
                    sendFin(c, out)
                    Thread.sleep(1500)                 // give the client time to send FIN/ACK
                    closeConn(c.key, c, false, out)
                }
            } catch (ignored: Exception) {
                closeConn(c.key, c, false, out)
            }
        }, "veerway-pump")
        t.isDaemon = true
        t.start()
    }

    private fun closeConn(key: String, c: Conn?, sendFinToClient: Boolean, out: Writer?) {
        if (c == null) return
        // specifically remove(key, c): the old thread must not kill the new connection
        // on the same 4-tuple, created after reopening
        conns.remove(key, c)
        synchronized(c) {
            if (c.closed) return
            c.closed = true
            if (flowLogs.get() <= 300 || c.s2c.get() > 0) {
                Log.log("conn закрыт " + c.host + " c2s=" + c.c2s + " s2c=" + c.s2c +
                        " dup=" + c.dups)
            }
            if (out != null) {
                try {
                    if (sendFinToClient) sendFin(c, out)
                    else sendRst(c, out)
                } catch (ignored: Exception) {
                }
            }
            val s = c.socket
            c.socket = null
            if (s != null) try {
                s.close()
            } catch (ignored: Exception) {
            }
            releaseTpwsFront(c)   // The front socket is gone -> free the cap slot
        }
    }

    /** Free the front slot a Conn took. Idempotent (the flag is cleared here), so the
     *  failed attempt, closeConn and the probe seam cannot double-decrement the cap. */
    private fun releaseTpwsFront(c: Conn) {
        if (c.holdsTpwsFront) {
            c.holdsTpwsFront = false
            tpwsFrontSockets.decrementAndGet()
        }
    }

    /**
     * The oracle seam: exercise the DIRECT->TOR retry without a TUN fd.
     * Returns "attempts=<n> route=<r> front=<f> pipe=<first bytes>" or "attempts=<n> failed:<err>".
     * Explicit overloads: the 3-arg call sites (Test.java) must resolve without a route.
     */
    fun probeFallback(host: String, port: Int, dstIp: Int): String {
        return probeFallback(host, port, dstIp, Rules.Route.DIRECT)
    }

    /** The same seam for a route the rule chose (TPWS/RELAY_* included). The probe
     *  owns its Conn and never goes through closeConn, so it releases its front slot itself. */
    fun probeFallback(host: String, port: Int, dstIp: Int, startRoute: Rules.Route): String {
        val c = Conn("probe", 0, dstIp, 0, port, 1000)
        c.host = host
        c.route = startRoute
        try {
            return openWithFallback(c).use { s ->
                s.soTimeout = PROBE_READ_TIMEOUT_MS
                val b = ByteArray(6)
                val n = s.getInputStream().read(b)
                Log.log(flowLine(c))   // the same FLOW evidence the tunnel logs for a real flow
                "attempts=" + c.openAttempts + " route=" + c.route + " front=" + c.front +
                        " pipe=" + (if (n > 0) String(b, 0, n, Charsets.ISO_8859_1) else "read=" + n)
            }
        } catch (e: Exception) {
            return "attempts=" + c.openAttempts + " failed:" + e
        } finally {
            releaseTpwsFront(c)
        }
    }

    /**
     * One DIRECT failure is retried ONCE through the Tor SOCKS path — the
     * TSPU/DPI resets and timeouts that kill plain HTTPS (ad.adriver.ru, rutarget).
     * A TPWS flow tries the tpws front FIRST and gets Tor only after that attempt
     * failed (or was skipped: cooldown/cap), one tpws attempt and one fallback attempt; the
     * give-up bound is Socks5.HANDSHAKE_TIMEOUT_MS, never a second literal timeout.
     * shortcut: no tpws liveness probe — the attempt's own failure is the signal, the 30 s
     * cooldown is what stops a dead front from charging 8 s per flow.
     */
    private fun openWithFallback(c: Conn): Socket {
        val tpwsCooldown = System.currentTimeMillis() < tpwsDownUntil
        if (c.route == Rules.Route.TPWS && tpwsCooldown) {
            // decision 2: front down -> Tor carries it, no tpws attempt and no 8 s tax.
            // Rewriting the route here keeps the attempt/fallback bookkeeping below
            // identical to a real tpws->tor fallback (the FLOW line then says TOR front=tor@).
            Log.log("FLOW tpws-skip cooldown " + c.host + ":" + c.dport)
            c.route = Rules.Route.TOR
        } else if (c.route == Rules.Route.TPWS) {
            // Reserve the front slot atomically: increment first, roll back and skip to
            // Tor if the cap is full. A get()-then-increment check would let concurrent
            // flows all pass before any increment lands. Counted before the connect: a
            // socket in hand is still holding the front while the SOCKS runs.
            if (tpwsFrontSockets.incrementAndGet() > TPWS_MAX_FRONT_SOCKETS) {
                tpwsFrontSockets.decrementAndGet()
                Log.log("FLOW tpws-skip cap " + c.host + ":" + c.dport)
                c.route = Rules.Route.TOR
            } else {
                c.holdsTpwsFront = true
            }
        }
        c.openAttempts++
        try {
            val s = open(c)
            if (c.holdsTpwsFront) tpwsDownUntil = 0   // decision 2: a live front clears the flag
            return s
        } catch (first: Exception) {
            releaseTpwsFront(c)   // Socks5 already closed the socket it opened
            if ((c.route != Rules.Route.DIRECT && c.route != Rules.Route.TPWS) ||
                c.openAttempts > 1
            ) throw first   // RELAY_* still gets no fallback
            if (c.route == Rules.Route.TPWS) {
                Log.log("FLOW TPWS FAIL " + c.host + ":" + c.dport + " :: " + first)
                tpwsDownUntil = System.currentTimeMillis() + TPWS_COOLDOWN_MS   // decision 2
            } else {
                Log.log("FLOW DIRECT FAIL " + c.host + ":" + c.dport + " :: " + first)
            }
            c.route = Rules.Route.TOR      // so the FLOW/close logs show the real path
            c.openAttempts++
            try {
                val s = open(c)
                Log.log("FLOW fallback TOR " + c.host + ":" + c.dport)
                return s
            } catch (second: Exception) {
                throw second   // the caller logs "FLOW FAIL ... via TOR" and RSTs
            }
        }
    }

    /** The only writer of Conn.front — stamps "<kind>@<host>:<port>" BEFORE the
     *  connect (so even a failed flow's log names the front it tried) and returns the socket
     *  for the Conn's route. Route and front are set together, so they cannot drift. */
    private fun open(c: Conn): Socket {
        val host = c.host
        val port = c.dport
        return when (c.route) {
            Rules.Route.TOR -> {
                c.front = "tor@" + cfg.torHost + ":" + cfg.torPort
                torSocks.connect(host!!, port)
            }
            Rules.Route.TPWS -> {
                c.front = "tpws@" + cfg.relayHost + ":" + cfg.tpwsPort
                tpwsSocks.connect(host!!, port)
            }
            Rules.Route.RELAY_TOR -> {
                val rport = cfg.relayPortFor(port, false)
                c.front = "relay-tor@" + cfg.relayHost + ":" + rport
                connect(cfg.relayHost, rport)
            }
            Rules.Route.RELAY_TPWS -> {
                val rport = cfg.relayPortFor(port, true)
                // deliberate: "relay-tpws" does NOT claim tpws traversal — the host relay
                // (tpws-relay.py) sends a small ClientHello straight to the target.
                c.front = "relay-tpws@" + cfg.relayHost + ":" + rport
                connect(cfg.relayHost, rport)
            }
            else -> {
                // DIRECT: we go to the very IP the client wanted - without a repeated
                // resolve (it also failed with UnknownHostException while the client DNS was alive)
                c.front = "direct@" + Ip.ipStr(c.dst) + ":" + port
                connect(Ip.ipStr(c.dst), port)
            }
        }
    }

    // ---------------------------------------------------------------- UDP

    private fun handleUdp(packet: ByteArray, src: Int, dst: Int, sport: Int, dport: Int, out: Writer) {
        val off = Ip.payloadOffset(packet)
        if (off < 0 || packet.size <= off) return
        val data = ByteArray(packet.size - off)
        System.arraycopy(packet, off, data, 0, data.size)

        val dstIp = Ip.ipStr(dst)
        // Raw IP clients (QUIC on hardcoded DCs, NTP by IP) never
        // saw our DNS answers, so ipRoute is empty - the rules table decides
        // (Telegram CIDR rules match by IP exactly the same as on TCP).
        // shortcut: one line per destination IP, never per packet; a per-packet line
        // would flood Log's 300-line ring on a busy tunnel.
        val r = ipRoute[dstIp] ?: rules.routeFor(dstIp).also {
            if (udpLogged.put(dstIp, true) == null) {
                Log.log("UDP " + dstIp + ":" + dport + " -> " + Rules.routeName(it) +
                        " по таблице правил")
            }
        }
        if (r != Rules.Route.DIRECT) {
            // Tor/TPWS/relay work over TCP only; sending UDP to direct would
            // mean bypassing the policy. We honestly report "unavailable", the app
            // falls back to TCP (browsers do exactly that when QUIC fails).
            udpBlocked.incrementAndGet()
            write(out, Ip.icmpUnreachable(dst, src, packet))
            return
        }

        if (dport == 53) {
            dnsPool.execute {
                try {
                    handleDns(data, src, dst, sport, out)
                } catch (e: Exception) {
                    Log.log("DNS FAIL :: " + e)
                }
            }
            return
        }
        udpPool.execute { relayUdp(data, src, dst, sport, dport, out) }
    }

    private fun handleDns(data: ByteArray, src: Int, dst: Int, sport: Int, out: Writer) {
        val qtype = DnsResolver.queryType(data)
        val nm = DnsResolver.queryName(data)
        if (dnsLogs.incrementAndGet() <= 3) Log.log("DNS q " + nm + " t=" + qtype + " от " + Ip.ipStr(src) + ":" + sport)

        // Could not parse (EDNS/non-standard client) - we pass the query to tor as is.
        // Earlier such a packet got an empty NOERROR, and the client instantly got
        // "unknown host" instead of the real answer (caught on ping/getaddrinfo).
        if (nm == null || qtype <= 0) {
            var raw: ByteArray? = null
            try {
                raw = askTorDns(data)
            } catch (ignored: Exception) {
            }
            sendDns(out, dst, src, sport, raw ?: DnsResolver.servFail(data))
            return
        }
        // AAAA(28) and other non-A: the tunnel is IPv4-only, an empty NOERROR - the client goes
        // straight to A. HTTPS/SVCB(65)/MX/TXT are also answered empty, but we do NOT rewrite to A.
        if (qtype != 1) {
            sendDns(out, dst, src, sport, DnsResolver.emptyReply(data))
            return
        }
        val stubIp = dns?.stubFor(nm)
        if (stubIp != null) {
            val rq = DnsResolver.buildReply(data, stubIp)
            sendDns(out, dst, src, sport, withId(rq, data))
            noteRoute(nm, stubIp)
            return
        }

        val r0 = rules.routeFor(nm)
        // the `dns != null` guard is load-bearing (check 16b): without a stub resolver a
        // non-DIRECT name must fall through to the askTorDns path, not get a fake IP.
        if (r0 != Rules.Route.DIRECT && dns != null) {
            val fake = fakeIpFor(nm)
            val rq = DnsResolver.buildReply(data, Ip.ipStr(fake))
            sendDns(out, dst, src, sport, withId(rq, data))
            ipRoute[Ip.ipStr(fake)] = r0
            ipHost[Ip.ipStr(fake)] = nm
            if (dnsOk.incrementAndGet() <= 40) Log.log("DNS fake " + nm + " -> " + Ip.ipStr(fake) + " route=" + r0)
            return
        }

        val ck = nm + "/" + qtype
        val cached = dnsCache[ck]
        if (cached != null && cached.expire > System.currentTimeMillis()) {
            sendDns(out, dst, src, sport, withId(cached.payload, data))
            return
        }

        try {
            val t0 = System.currentTimeMillis()
            val id = ((data[0].toInt() and 0xff) shl 8) or (data[1].toInt() and 0xff)
            val q = DnsResolver.buildQuery(nm, qtype, id)
            if (q == null) {   // name/label over the RFC 1035 wire limit: nothing valid to relay
                sendDns(out, dst, src, sport, DnsResolver.servFail(data))
                return
            }
            val route = rules.routeFor(nm)
            var reply: ByteArray?
            if (route == Rules.Route.DIRECT) {
                // A DIRECT host does not need the Tor exit node: provider DNS is faster and gives
                // the nearest CDN node. Through Tor - only if the provider did not answer.
                reply = askPlainAll(q)
                if (reply == null) reply = askTorDns(q, 2000, 1)
            } else {
                // TOR/TPWS/RELAY: the name must resolve on the exit node, otherwise the provider
                // will substitute the address with a TSPU stub.
                // Miss cheaper than the provider (was 2×3 s). The attempt
                // count goes back to 2 — with provider :53 blocked Tor DNS is the ONLY resolver
                // for these names, and one lost UDP datagram on cellular was a definitive
                // SERVFAIL. ~2 s per try, ~4 s typical / 4.5 s worst: still under the old ~7 s.
                reply = askTorDns(q, 2000, 2)
                if (reply == null) reply = askPlainAll(q)
            }
            val rp = reply
            if (rp == null) {
                if (dnsOk.incrementAndGet() <= 40) Log.log("DNS timeout " + nm)
                sendDns(out, dst, src, sport, DnsResolver.servFail(data))
                return
            }
            if (dnsOk.incrementAndGet() <= 40) Log.log("DNS ok " + nm + " " + rp.size + " Б " +
                    (System.currentTimeMillis() - t0) + " мс route=" + route)
            val rcode = rp[3].toInt() and 0x0f
            val ancount = ((rp[6].toInt() and 0xff) shl 8) or (rp[7].toInt() and 0xff)
            if (rcode == 0 && ancount > 0) {
                dnsCache[ck] = DnsEntry(rp, ttlMs(rp))
            }
            sendDns(out, dst, src, sport, withId(rp, data))
            noteRoute(nm, rp)
        } catch (e: Exception) {
            Log.log("DNS relay :: " + e)
            sendDns(out, dst, src, sport, DnsResolver.servFail(data))
        }
    }

    /** Stable fake-IP for a name: 198.18.0.0/15, linear scan on collision. */
    private fun fakeIpFor(host: String): Int {
        val h = host.lowercase()
        var have = fakeByName[h]
        if (have != null) return have
        synchronized(fakeByName) {
            have = fakeByName[h]
            if (have != null) return have
            val base = 0xc6120000.toInt()                // 198.18.0.0, /15 range = 131072 addresses
            val n = (h.hashCode() and 0x7fffffff) % 131071 + 1
            for (i in 0 until 131071) {
                val ip = base + ((n + i) % 131071)    // strictly inside 198.18.0.0/15
                val prev = fakeByIp.putIfAbsent(ip, h)
                if (prev == null || prev == h) {
                    fakeByName[h] = ip
                    return ip
                }
            }
            return base + 1
        }
    }

    /** Remember which route a host with this address will take (for the UDP policy).
     *  (The Java original also null-checked `ip`; here the type is non-null, so only name can be.) */
    private fun noteRoute(name: String?, ip: String) {
        if (name == null) return
        ipRoute[ip] = rules.routeFor(name)
        ipHost[ip] = name
    }

    private fun noteRoute(name: String?, reply: ByteArray?) {
        if (name == null || reply == null) return
        try {
            val ip = DnsResolver.parseARecord(reply, reply.size)
            if (ip != null) noteRoute(name, ip)
        } catch (ignored: Exception) {
        }
    }

    private fun sendDns(out: Writer, dst: Int, src: Int, sport: Int, payload: ByteArray) {
        write(out, Ip.udpPacket(dst, src, 53, sport, payload))
    }

    /** The request TXID into the cached answer - otherwise the client silently drops it. */
    private fun withId(reply: ByteArray, query: ByteArray): ByteArray {
        val r = reply.clone()
        r[0] = query[0]
        r[1] = query[1]
        return r
    }

    /** tor DNSPort: the socket is created per request (answer matching by TXID),
     *  a shared socket was the source of foreign answers after a retransmit. */
    private fun askTorDns(query: ByteArray): ByteArray? {
        return askTorDns(query, 2500, 2)
    }

    private fun askTorDns(query: ByteArray, timeoutMs: Int, attempts: Int): ByteArray? {
        for (i in 0 until maxOf(1, attempts)) {
            var ds: DatagramSocket? = null
            try {
                val sock = DatagramSocket()
                ds = sock
                val pr = socketProtector
                if (pr != null) try {
                    pr.protect(sock)
                } catch (ignored: Exception) {
                }
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(cfg.torHost)
                sock.send(DatagramPacket(query, query.size, addr, cfg.torDnsPort))
                val rb = ByteArray(4096)
                val deadline = System.currentTimeMillis() + timeoutMs + 500
                while (System.currentTimeMillis() < deadline) {
                    val rp = DatagramPacket(rb, rb.size)
                    sock.receive(rp)
                    val r = Arrays.copyOf(rp.data, rp.length)
                    // Earlier the socket was shared and the answer was not checked: after a retransmit a
                    // foreign answer stayed in the buffer, and the client got another domain's IP.
                    if (dnsMatches(query, r)) return r
                }
            } catch (ignored: Exception) {
            } finally {
                ds?.let { try { it.close() } catch (ignored: Exception) {} }
            }
        }
        return null
    }

    /** Provider system DNS: the first server that answered. */
    private fun askPlainAll(query: ByteArray): ByteArray? {
        val fb = fallbackDns
        if (fb == null) return null
        for (srv in fb) {
            val r = askPlainDns(query, srv)
            if (r != null) return r
        }
        return null
    }

    /** The answer belongs exactly to our query (TXID + question). */
    private fun dnsMatches(q: ByteArray, r: ByteArray?): Boolean {
        if (r == null || r.size < 12 || q.size < 12) return false
        if (r[0] != q[0] || r[1] != q[1]) return false
        val qn = DnsResolver.queryName(q)
        val rn = DnsResolver.queryName(r)
        return qn != null && rn != null && qn.equals(rn, ignoreCase = true)
    }

    /** TTL from the first answer (min 30 s, max an hour) - instead of a fixed 120 s. */
    private fun ttlMs(reply: ByteArray): Long {
        try {
            val an = ((reply[6].toInt() and 0xff) shl 8) or (reply[7].toInt() and 0xff)
            if (an <= 0) return 30000
            var p = 12
            while (p < reply.size && reply[p] != 0.toByte()) p += (reply[p].toInt() and 0xff) + 1
            p += 5                                     // end of QNAME + QTYPE(2)+QCLASS(2)
            if ((reply[p].toInt() and 0xc0) == 0xc0) p += 2
            else {
                while (p < reply.size && reply[p] != 0.toByte()) p += (reply[p].toInt() and 0xff) + 1
                p += 1
            }
            p += 4                                     // TYPE(2)+CLASS(2) - TTL(4) is read at p next
            val ttl = ((reply[p].toLong() and 0xff) shl 24) or ((reply[p + 1].toLong() and 0xff) shl 16) or
                    ((reply[p + 2].toLong() and 0xff) shl 8) or (reply[p + 3].toLong() and 0xff)
            if (ttl <= 0) return 30000
            return maxOf(30000L, minOf(ttl * 1000L, 3600000L))
        } catch (e: Exception) {
            return 30000
        }
    }

    /** Fallback upstream: provider system DNS directly (socket protected,
     *  past tun). Needed when tor DNSPort does not keep up - otherwise the Android resolver
     *  hits its own timeout and the app gets "unknown host". */
    private fun askPlainDns(query: ByteArray, server: String): ByteArray? {
        var ds: DatagramSocket? = null
        try {
            val sock = DatagramSocket()
            ds = sock
            val pr = socketProtector
            if (pr != null) try {
                pr.protect(sock)
            } catch (ignored: Exception) {
            }
            sock.soTimeout = PLAIN_DNS_TIMEOUT_MS
            val a = InetAddress.getByName(server)
            sock.send(DatagramPacket(query, query.size, a, 53))
            val rb = ByteArray(4096)
            val deadline = System.currentTimeMillis() + PLAIN_DNS_DEADLINE_MS
            while (System.currentTimeMillis() < deadline) {
                val rp = DatagramPacket(rb, rb.size)
                sock.receive(rp)
                val r = Arrays.copyOf(rp.data, rp.length)
                if (dnsMatches(query, r)) return r
            }
            return null
        } catch (e: Exception) {
            return null
        } finally {
            ds?.let { try { it.close() } catch (ignored: Exception) {} }
        }
    }

    /** UDP NAT relay: own socket per thread + reader thread (QUIC/DTLS require responses). */
    private fun relayUdp(data: ByteArray, src: Int, dst: Int, sport: Int, dport: Int, out: Writer) {
        val k = src.toString() + ":" + sport + ">" + dst + ":" + dport
        val f = run {
            val existing = udpFlows[k]
            if (existing != null && !existing.sock.isClosed) {
                existing
            } else {
                try {
                    val ds = DatagramSocket()
                    val pr = socketProtector
                    if (pr != null) try {
                        pr.protect(ds)
                    } catch (ignored: Exception) {
                    }
                    val nf = UdpFlow(ds, src, dst, sport, dport, out)
                    udpFlows[k] = nf
                    val t = Thread(Runnable { pumpUdp(k, nf) }, "veerway-udpflow")
                    t.isDaemon = true
                    t.start()
                    nf
                } catch (e: Exception) {
                    Log.log("UDP open FAIL " + Ip.ipStr(dst) + ":" + dport + " :: " + e)
                    return
                }
            }
        }
        f.last = System.currentTimeMillis()
        try {
            f.sock.send(DatagramPacket(data, data.size,
                InetAddress.getByName(Ip.ipStr(dst)), dport))
        } catch (e: Exception) {
            Log.log("UDP send FAIL " + Ip.ipStr(dst) + ":" + dport + " :: " + e)
        }
    }

    private fun pumpUdp(key: String, f: UdpFlow) {
        val buf = ByteArray(4096)
        try {
            while (!f.sock.isClosed) {
                val rp = DatagramPacket(buf, buf.size)
                f.sock.receive(rp)
                f.last = System.currentTimeMillis()
                val payload = Arrays.copyOf(rp.data, rp.length)
                write(f.out, Ip.udpPacket(f.dst, f.src, f.dport, f.sport, payload))
            }
        } catch (ignored: Exception) {
        } finally {
            udpFlows.remove(key)
            try {
                f.sock.close()
            } catch (ignored: Exception) {
            }
        }
    }

    // ---------------------------------------------------------------- reaper

    private fun reap() {
        while (!stopped) {
            try {
                Thread.sleep(30000)
            } catch (ignored: Exception) {
            }
            val now = System.currentTimeMillis()
            for ((k, c) in conns) {
                val stale = now - c.lastAct > IDLE_MS
                val deadBeforeOpen = !c.opened && now - c.createdAt > 30000
                if (stale || deadBeforeOpen) closeConn(k, c, false, null)
            }
            for ((k, f) in udpFlows) {
                if (now - f.last > 60000) {
                    udpFlows.remove(k)
                    try {
                        f.sock.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
            synchronized(dnsCache) {
                val t = System.currentTimeMillis()
                dnsCache.entries.removeIf { it.value.expire < t }
            }
        }
    }

    fun closeAll() {
        stopped = true                     // stop the reaper thread
        // First we shut down the pools: otherwise their threads keep opening sockets and
        // writing into the already closed tun, and FlowHandler is recreated on restart.
        udpPool.shutdownNow()
        tcpPool.shutdownNow()
        timer.shutdownNow()
        dnsPool.shutdownNow()
        for ((k, c) in conns) {
            closeConn(k, c, false, null)
        }
        conns.clear()
        for (f in udpFlows.values) {
            try {
                f.sock.close()
            } catch (ignored: Exception) {
            }
        }
        udpFlows.clear()
    }
}