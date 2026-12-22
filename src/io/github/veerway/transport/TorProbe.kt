package io.github.veerway.transport

import io.github.veerway.core.Config
import java.net.InetSocketAddress
import java.net.Socket
import java.util.function.BooleanSupplier

/**
 * Shared "is tor up?" probes. Previously TorProcess had socksReady
 * and TorLibProcess had its own portFree/socksLooksLikeTor/socksReady — three
 * copies of the same 10 lines.
 */
object TorProbe {

    /** connect timeout of the portState probe: on loopback a refusal is instant, a timeout
     *  means a wedged-but-present listener ('u'), never counted as free. */
    private const val PORT_STATE_TIMEOUT_MS = 1500
    /** connect/read budget of the SOCKS-identity and reachability probes (3 s - the
     *  waitReady budget arithmetic relies on it). */
    private const val SOCKS_PROBE_TIMEOUT_MS = 3000
    /** pause between two waitReady attempts. */
    private const val WAIT_READY_INTERVAL_MS = 1000L

    /**
     * "The connect failed" is not one thing. 'r' = refused, nobody is listening;
     * 'b' = a connection was accepted, somebody is listening; 'u' = the connect TIMED OUT, which
     * on loopback means a wedged-but-present listener (tor's SIGTERM wait leaves the socket
     * open). The old portFree() counted every exception as "free", so a stop that never let go
     * of its SOCKS front could be logged as "released" - the exact thing the post-stop line was
     * added to prove. shortcut: 'u' IS producible on loopback without a blackholed route - a
     * backlog-1 listener whose accept queue is full makes Linux drop the next SYN (pinned live by
     * 38j) - so 38g/38h prove 'b' and 'r' live, 38j proves 'u' live and 38h still pins the catch
     * order as text.
     */
    @JvmStatic
    fun portState(port: Int): Char {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(Config.LOOPBACK_HOST, port), PORT_STATE_TIMEOUT_MS)
                'b'
            }
        } catch (e: java.net.SocketTimeoutException) {
            'u'
        } catch (e: Exception) {
            'r'
        }
    }

    /** true if nothing is listening on 127.0.0.1:port; an unknown (timed-out) probe is
     *  NOT free - callers that pick a port for libtor must not hand it a port a wedged listener
     *  still occupies just because the SYN went unanswered. */
    @JvmStatic
    fun portFree(port: Int): Boolean {
        return portState(port) == 'r'
    }

    /** true if a SOCKS server answers on 127.0.0.1:port (i.e. it really is tor). The probe
     *  speaks real SOCKS5 (qva-xfvc): the well-formed greeting 05 01 00 (version 5, one
     *  method, NO AUTHENTICATION) and expects exactly the 2-byte reply 05 00 - version 5,
     *  chosen method "no auth". The old probe sent a truncated SOCKS4 header and read a
     *  single read() looking for 0x05, so any listener emitting one 0x05 byte passed and a
     *  reply split across two writes could fail; the 2 bytes are now read in a loop. */
    @JvmStatic
    fun socksLooksLikeTor(port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(Config.LOOPBACK_HOST, port), SOCKS_PROBE_TIMEOUT_MS)
                s.soTimeout = SOCKS_PROBE_TIMEOUT_MS
                s.outputStream.write(byteArrayOf(0x05, 0x01, 0x00))
                s.outputStream.flush()
                val b = ByteArray(2)
                var n = 0
                while (n < 2) {
                    val r = s.inputStream.read(b, n, 2 - n)
                    if (r < 0) break
                    n += r
                }
                n == 2 && b[0].toInt() == 0x05 && b[1].toInt() == 0x00
            }
        } catch (e: Exception) {
            false
        }
    }

    /** true if the SOCKS port is reachable at all */
    @JvmStatic
    fun socksReachable(port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(Config.LOOPBACK_HOST, port), SOCKS_PROBE_TIMEOUT_MS)
                true
            }
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Poll until the SOCKS port answers with a real SOCKS5 greeting (qva-xfvc: a plain TCP
     * accept is NOT readiness - anything else listening on the port must not count). The
     * attempt count and the pause are the waitReady budget arithmetic relies on - unchanged.
     * `stillRunning` lets the caller report "tor exited" instead of waiting the whole timeout.
     */
    @JvmStatic
    fun waitReady(port: Int, attempts: Int, stillRunning: BooleanSupplier): Boolean {
        for (i in 0 until attempts) {
            if (socksLooksLikeTor(port)) return true
            if (!stillRunning.asBoolean) return false
            try {
                Thread.sleep(WAIT_READY_INTERVAL_MS)
            } catch (ignored: Exception) {
            }
        }
        return false
    }
}
