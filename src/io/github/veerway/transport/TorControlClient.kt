package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.Log

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Tor ControlPort (9051) - the Tor text protocol:
 *   AUTHENTICATE <credential> -> GETINFO version/circuits, NEWNYM, SIGNAL.
 * Needed to rebuild the circuit with a button (NEWNYM) and see the status,
 * like the watchdog on the server does.
 *
 * Credential, in order (audit F-2):
 *  1. an explicit cookie entered in the UI (remote server tor);
 *  2. the hex digest of the CookieAuthFile (cookieFile): the local libtor runs
 *     with CookieAuthentication 1 and writes <DataDirectory>/
 *     control_auth_cookie - only a process that can read that file can drive
 *     tor, a foreign app sharing the Android loopback cannot;
 *  3. the empty AUTHENTICATE "" - legacy no-auth ControlPort.
 */
class TorControlClient(private val host: String, private val port: Int, cookie: String?,
                       private val cookieFile: String? = null) {

    private val cookie: String = (cookie ?: "").trim()

    fun info(key: String): String {
        return try {
            command("GETINFO " + key)
        } catch (e: Exception) {
            "ERROR ${e.message}"
        }
    }

    fun newnym(): Boolean {
        return try {
            command("NEWNYM").startsWith("250")
        } catch (e: Exception) {
            Log.log("NEWNYM не прошёл: " + e.message)
            false
        }
    }

    fun signal(name: String): String {
        return try {
            command("SIGNAL " + name)
        } catch (e: Exception) {
            "ERROR ${e.message}"
        }
    }

    /** Status without any credential: whether SOCKS is alive;
     *  with a cookie (or a cookie file) - version and circuits. */
    fun status(cfg: Config): String {
        if (cookie.isNotEmpty() || cookieFile != null) {
            return info("version") + "\n" + info("circuits")
        }
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, cfg.torPort), STATUS_CONNECT_TIMEOUT_MS)
                "Tor SOCKS $host:${cfg.torPort} открыт (ControlPort требует cookie)"
            }
        } catch (e: Exception) {
            "Tor SOCKS $host:${cfg.torPort} недоступен: ${e.message}"
        }
    }

    private fun command(cmd: String): String {
        return Socket().use { s ->
                s.connect(InetSocketAddress(host, port), COMMAND_CONNECT_TIMEOUT_MS)
                s.soTimeout = COMMAND_READ_TIMEOUT_MS
                val stream = BufferedReader(InputStreamReader(s.inputStream, "US-ASCII"))
                val out = s.outputStream
                // The Tor control protocol does NOT send a greeting on connection open
                // (control-spec: the client sends the first command). Earlier readBlock() waited
                // until AUTHENTICATE for 10 s to SO_TIMEOUT - every ControlPort request
                // returned "ERROR Read timed out", bootstrap percent was unavailable.
                // Tor always requires an AUTHENTICATE first: without it 514. With
                // CookieAuthentication 1 the credential is the cookie-file hex digest.
                val cred = authCookie()
                val authLine = if (cred.isEmpty()) "AUTHENTICATE \"\"\r\n" else "AUTHENTICATE $cred\r\n"
                out.write(authLine.toByteArray(Charsets.US_ASCII))
                out.flush()
                // The AUTHENTICATE block must start with 250 BEFORE the command is
                // written: discarding it let tor answer the next command normally and
                // masked the 515/513 auth failure (ticket qva-wxvv). Surface it instead.
                val authReply = readBlock(stream)
                if (!authReply.startsWith("250")) {
                    throw IllegalStateException("AUTHENTICATE отклонён: $authReply")
                }
                out.write((cmd + "\r\n").toByteArray(Charsets.US_ASCII))
                out.flush()
                readBlock(stream)
            }
    }

    /** The credential sent in AUTHENTICATE: the explicit cookie, else the hex
     *  digest of the CookieAuthFile (bounded wait - tor writes it while it
     *  boots), else "" for a no-auth ControlPort. */
    private fun authCookie(): String {
        if (cookie.isNotEmpty()) return cookie
        val file = cookieFile ?: return ""
        var bytes: ByteArray? = null
        var attempt = 0
        while (bytes == null && attempt < COOKIE_FILE_ATTEMPTS) {
            try {
                val f = File(file)
                // Accept ONLY the expected 32-byte CookieAuthFile (ticket qva-wxvv):
                // a partially written cookie hex-encoded is a wrong credential and the
                // masked 515 is harder to read than to keep waiting inside the budget.
                val read = if (f.canRead()) f.readBytes() else null
                if (read != null && read.size == COOKIE_FILE_BYTES) bytes = read
            } catch (ignored: Exception) {
            }
            if (bytes == null) {
                try {
                    Thread.sleep(COOKIE_FILE_INTERVAL_MS)
                } catch (ignored: Exception) {
                }
            }
            attempt++
        }
        return bytes?.joinToString("") { "%02x".format(it) } ?: ""
    }

    companion object {
        // Socket budgets of the control protocol; values identical to the old literals.
        /** connect budget of the cookie-less SOCKS-alive status check */
        private const val STATUS_CONNECT_TIMEOUT_MS = 4000
        /** connect budget of a control-port command */
        private const val COMMAND_CONNECT_TIMEOUT_MS = 8000
        /** read budget of a control-port answer (AUTHENTICATE/GETINFO replies) */
        private const val COMMAND_READ_TIMEOUT_MS = 10000
        /** attempts to wait for the CookieAuthFile to appear (~10 x 300 ms = 3 s total) */
        private const val COOKIE_FILE_ATTEMPTS = 10
        /** pause between CookieAuthFile waits */
        private const val COOKIE_FILE_INTERVAL_MS = 300L
        /** the CookieAuthFile length tor writes atomically - a partial file is not a credential */
        private const val COOKIE_FILE_BYTES = 32

        /** A Tor answer block ends with a line like "250 ..." (code + space). */
        private fun readBlock(stream: BufferedReader): String {
            val sb = StringBuilder()
            var line = stream.readLine()
            while (line != null) {
                sb.append(line).append('\n')
                if (line.length >= 4 && line[3] == ' ') break
                line = stream.readLine()
            }
            return sb.toString().trim()
        }
    }
}
