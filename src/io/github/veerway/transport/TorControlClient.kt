package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.Log

import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Tor ControlPort (9051) - the Tor text protocol:
 *   AUTHENTICATE "<cookie>" -> GETINFO version/circuits, NEWNYM, SIGNAL.
 * Needed to rebuild the circuit with a button (NEWNYM) and see the status,
 * like the watchdog on the server does. CookieAuthentication=true: the cookie
 * is entered in the UI, it is not baked into the APK.
 */
class TorControlClient(private val host: String, private val port: Int, cookie: String?) {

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

    /** Status without cookie: whether SOCKS is alive; with cookie - version and circuits. */
    fun status(cfg: Config): String {
        if (cookie.isNotEmpty()) {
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
                // The local libtor is started with CookieAuthentication 0,
                // and Tor still requires AUTHENTICATE "" - without it 514
                out.write(("AUTHENTICATE \"$cookie\"\r\n").toByteArray(Charsets.US_ASCII))
                out.flush()
                readBlock(stream)
                out.write((cmd + "\r\n").toByteArray(Charsets.US_ASCII))
                out.flush()
                readBlock(stream)
            }
    }

    companion object {
        // qva-dzi8: socket budgets of the control protocol; values identical to the old literals.
        /** connect budget of the cookie-less SOCKS-alive status check */
        private const val STATUS_CONNECT_TIMEOUT_MS = 4000
        /** connect budget of a control-port command */
        private const val COMMAND_CONNECT_TIMEOUT_MS = 8000
        /** read budget of a control-port answer (AUTHENTICATE/GETINFO replies) */
        private const val COMMAND_READ_TIMEOUT_MS = 10000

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
