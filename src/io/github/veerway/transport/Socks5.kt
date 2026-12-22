package io.github.veerway.transport

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.function.Consumer

/**
 * Minimal SOCKS5, TCP CONNECT only — the same protocol used by forward-socks5t in
 * Privoxy and by Tor (9050) / tpws (9889). No authentication by default, plus the
 * RFC1929 username/password sub-negotiation when torUser/torPass are set.
 * Every failure path closes the socket it opened.
 */
class Socks5 @JvmOverloads constructor(private val host: String, private val port: Int,
                                       private val user: String = "", private val pass: String = "") {

    companion object {
        /** The shipped SOCKS handshake budget (TCP connect to
         *  the front, then the greeting/CONNECT reply read). Named once so the two
         *  sites cannot drift and the diagnostics bound in HealthCheck.kt is comparable to it.
         *  Not private - the tpws front in FlowHandler gives up on exactly this bound,
         *  so the tunnel and the oracle name the same number instead of a second literal.
         *  Deliberately not derived from Config. */
        const val HANDSHAKE_TIMEOUT_MS = 8000

        // shortcut: @Volatile keeps the Java `static volatile` semantics; Kotlin
        // has no volatile keyword, and without it the hook written by VpnService
        // could be invisible to the tunnel threads.
        @Volatile
        @JvmField
        var protectHook: Consumer<Socket>? = null

        // internal: HealthCheck's raw-forwarder probe branch reuses it - both branches
        // must protect the socket before connect (precedent: SniParser.serverNameExt).
        internal fun openTcp(host: String, port: Int): Socket {
            val s = Socket()
            val hook = protectHook
            if (hook != null) try {
                hook.accept(s)
            } catch (ignored: Exception) {
            }
            try {
                s.connect(InetSocketAddress(host, port), HANDSHAKE_TIMEOUT_MS)
            } catch (e: Exception) {
                try {
                    s.close()
                } catch (ignored: Exception) {
                }
                throw e
            }
            return s
        }

        /** The one message a human must see when EVERY tor flow dies at the same byte.
         *  Grep-stable on purpose: '_sock_ auth required_' is the old generic error and
         *  says nothing about what to fix; this one names the two settings fields. */
        private fun authError(detail: String): Exception =
            Exception("нужны логин/пароль SOCKS (torUser/torPass в настройках): $detail")

        /** Full SOCKS5 reply read: VER, RESULT, RESV, ATYP, address, port. `peer` is only the
         *  "host:port" label that the auth message names (it must say which front refused). */
        private fun readReply(stream: InputStream, peer: String): ByteArray {
            val h = readN(stream, 4)
            // Socks5-auth-relay.py's deny() answers the GREETING with a CONNECT-shaped
            // reply (05 01 00 00 00 00 00 00): the two greeting bytes read as "method 0x01 = no
            // auth" and these four are that reply's VER/RESULT — VER 0, never 5. A peer that never
            // read our CONNECT wants credentials, not a broken proxy. VER is checked BEFORE the
            // result byte, otherwise ATYP 0 of that reply reads as an unknown ATYP.
            if (h[0].toInt() != 5) throw authError("$peer отклонил CONNECT без аутентификации (VER " + h[0] + ")")
            // A refused CONNECT has no address behind the result byte — report the
            // failure in connect() instead of parsing a nonexistent ATYP.
            if (h[1].toInt() != 0) return h
            val atyp = h[3].toInt() and 0xff
            when (atyp) {
                1 -> readN(stream, 6)          // IPv4 (4) + port (2)
                3 -> {                        // domain
                    val len = readN(stream, 1)[0].toInt() and 0xff
                    readN(stream, len + 2)
                }
                4 -> readN(stream, 18)        // IPv6 + port
                // An ATYP we cannot parse must not fall through and look connected.
                else -> throw Exception("socks: unknown ATYP $atyp in reply")
            }
            return h
        }

        private fun readN(stream: InputStream, n: Int): ByteArray {
            val b = ByteArray(n)
            var got = 0
            while (got < n) {
                val r = stream.read(b, got, n - got)
                if (r < 0) throw Exception("socks: EOF while reading header")
                got += r
            }
            return b
        }
    }

    /** protect() must be called before connect(), otherwise the socket loops back into the tun. */
    fun connect(targetHost: String, targetPort: Int): Socket {
        val s = openTcp(host, port)
        try {
            // shortcut: the greeting/CONNECT read keeps the same bound as the TCP connect
            // (openTcp above); they are one constant on purpose.
            s.soTimeout = HANDSHAKE_TIMEOUT_MS
            val out = s.outputStream
            val stream = s.inputStream

            // RFC1929 spells "no authentication" 0x01, while tor/privoxy/tpws (measured:
            // tpws 9889 answers 05 FF to a 0x01-only offer) only accept 0x00 for it, so both
            // spellings are offered and both are accepted back. 0x02 (username/password) is
            // offered only when credentials exist — an empty pair would be rejected by an
            // allowlisting relay anyway.
            val methods = if (user.isNotEmpty() || pass.isNotEmpty())
                byteArrayOf(0x00, 0x01, 0x02) else byteArrayOf(0x00, 0x01)
            out.write(byteArrayOf(0x05, methods.size.toByte()) + methods)
            out.flush()
            val h = readN(stream, 2)
            if (h[0].toInt() != 5) throw Exception("bad socks greeting: " + h[0])
            val chosen = h[1].toInt() and 0xff
            if (chosen != 0x00 && chosen != 0x01) {
                if (chosen != 0x02) throw Exception("socks auth required: " + h[1])
                // RFC1929: VER=1, ULEN, USER, PLEN, PASS. An empty pair is sent too: a relay
                // that picked 0x02 answers status 1 and the user reads authError() below
                // instead of dozens of silent per-flow failures.
                val u = user.toByteArray(StandardCharsets.UTF_8)
                val p = pass.toByteArray(StandardCharsets.UTF_8)
                if (u.size > 255 || p.size > 255) throw Exception("socks auth: логин/пароль длиннее 255 Б")
                out.write(byteArrayOf(0x01, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p)
                out.flush()
                // bounded by s.soTimeout above (HANDSHAKE_TIMEOUT_MS) — no second timeout here
                val auth = readN(stream, 2)
                if (auth[0].toInt() != 1 || auth[1].toInt() != 0)
                    throw authError("$host:$port потребовал логин/пароль (0x02) и отклонил их, статус RFC1929 " +
                            (auth[1].toInt() and 0xff))
            }

            // VER, CMD, RESV, ATYP=domain, namelen, name, port
            val name = targetHost.lowercase().toByteArray(StandardCharsets.US_ASCII)
            // RFC1928: namelen is ONE byte and the port TWO - toByte() would silently
            // truncate a longer name or an out-of-range port and corrupt the stream (the
            // RFC1929 auth-length guard above is the same shape).
            if (name.isEmpty() || name.size > 255)
                throw Exception("socks CONNECT: имя хоста пустое или длиннее 255 Б")
            if (targetPort < 0 || targetPort > 65535)
                throw Exception("socks CONNECT: порт $targetPort вне 0..65535")
            val b = ByteArray(5 + name.size + 2)
            b[0] = 5; b[1] = 1; b[2] = 0; b[3] = 3
            b[4] = name.size.toByte()
            System.arraycopy(name, 0, b, 5, name.size)
            b[5 + name.size] = (targetPort shr 8).toByte()
            b[6 + name.size] = targetPort.toByte()
            out.write(b)
            out.flush()

            val resp = readReply(stream, "$host:$port")
            if (resp[1].toInt() != 0) throw Exception("socks connect failed: " + resp[1])
            // Remove the timeout: otherwise a plain idle session (websocket heartbeat
            // 41 s, messenger long-poll) dies with SocketTimeoutException and an RST.
            // This is the tunnel path. A diagnostics probe sets its own
            // bounded soTimeout after connect() (HealthCheck.kt).
            s.soTimeout = 0
            return s
        } catch (e: Exception) {
            try {
                s.close()
            } catch (ignored: Exception) {
            }
            throw e
        }
    }
}
