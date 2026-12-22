package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.Log

import android.content.Context
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.Socket
import java.util.regex.Pattern

/**
 * Tor inside the app: libtor.so (JNI) - tor lives inside the app process,
 * exec not needed (SELinux forbids exec of files from app_data_file).
 * (The Termux/external-binary and Orbot fallbacks are gone - libtor
 *  is the only path; Config.torBinary stays for copy-completeness only.)
 *
 * The "tor not only started but also connects" item: connectivityReport()
 * queries ControlPort status/bootstrap-phase and makes a real
 * HTTP request through SOCKS5 to check.torproject.org/api/ip.
 */
class TorManager {

    /** One libtor per process: the Activity is recreated (rotation, return from background),
     *  but tor lives in the process - the new TorManager must see the same instance,
     *  otherwise the UI says "tor not started" while tor is running. */
    private val lib: TorLibProcess

    constructor(ctx: Context) {
        synchronized(TorManager::class.java) {
            if (sharedLib == null) sharedLib = TorLibProcess(ctx.applicationContext)
            lib = sharedLib!!
        }
    }

    fun start(cfg: Config, bridges: List<String>): Boolean {
        if (isRunning()) return true

        if (lib.libraryAvailable()) {
            if (lib.start(cfg, bridges)) return true
            Log.log("libtor не запустился: " + lib.lastError())
        }

        return false
    }

    fun stop(cfg: Config) {
        if (lib.isRunning()) lib.stop(cfg)
    }

    fun isRunning(): Boolean = lib.isRunning()

    fun bootstrapPercent(cfg: Config): Int = if (lib.isRunning()) lib.bootstrapPercent(cfg) else -1

    fun bootstrapText(cfg: Config): String = if (lib.isRunning()) lib.bootstrapText(cfg) else "libtor не запущен"

    /** The shipped SOCKS port is only a guess when libtor is down: a live libtor knows the
     *  port it really bound (it may be rebound off a taken 9050). */
    fun localSocksPort(): Int = if (lib.isRunning()) lib.localSocksPort() else Config.DEFAULT_TOR_PORT

    fun lastError(): String = lib.lastError()

    /** Libtor does exactly ONE runMain() per process; after it returns
     *  repeat start() calls are forbidden until a full app restart. */
    fun libRunMainDone(): Boolean = lib.runMainDone()

    /** Whether Tor is alive and builds circuits - exactly what we were asked to verify. */
    fun connectivityReport(cfg: Config): String {
        if (!isRunning()) return "tor не запущен"

        // Local libtor: authenticate with its CookieAuthFile (audit F-2). Remote
        // server tor: the cookie typed in the UI (cfg.torCookie), as before.
        val local = isRunning() && lib.isRunning()
        val tc = TorControlClient(
                if (local) Config.LOOPBACK_HOST else cfg.torHost, cfg.controlPort, cfg.torCookie,
                if (local) lib.controlCookieFile() else null)
        val phase = tc.info("status/bootstrap-phase")
        val circ = tc.info("status/circuit-established")
        // the ControlPort answer is multiline and ends with "250 OK", so endsWith("1")
        // did not work: we search for the value itself (info() never returns null).
        val established = circ.contains("circuit-established=1")

        val sb = StringBuilder()
        sb.append("bootstrap: ").append(phase.replace("\n", " "))
        sb.append("\ncircuit: ").append(if (established) "OK" else "нет")
        // Cheap check instead of an HTTP request every 20 s: exit-IP is refreshed no more often
        // than once per 2 minutes, otherwise we hang on ipify and get in Tor's way.
        // The cache is keyed on the front, so a cached OK about 127.0.0.1:9050 with
        // the old creds cannot be printed for the front this report is about.
        if (established) sb.append("\nexit-IP: ").append(exitIpCached(cfg))
        return sb.toString()
    }

    companion object {
        /** soTimeout for the exit-IP HTTP request through SOCKS5 (exitIp): a full round trip
         *  through Tor can be slow, so the budget is generous on purpose. */
        private const val EXIT_IP_READ_TIMEOUT_MS = 25_000

        private var sharedLib: TorLibProcess? = null
        /** The cached exit-IP belongs to exactly ONE front. The key is the whole
         *  question - (torHost, torPort, torUser, torPass) - so a wrong-but-Saved pair or a
         *  libtor rebind 9050->9150 can no longer be answered by the old front's OK.
         *  Key/value/timestamp ride in one record so the panel thread and
         *  AutoPilot's 20 s tick cannot read front A's key with front B's IP. */
        @Volatile private var exitIpRec: ExitIpRecord? = null

        /** val fields = immutable: storing it is a single atomic reference assignment, which
         *  three separate plain vars written one after another were not. */
        private data class ExitIpRecord(val key: String, val value: String, val at: Long)

        /** The status panel's exit-IP: still at most one probe per 120 s for an identical
         *  front (that is the point of the cache - a slow relay must not be hammered every
         *  20 s tick), and never an answer about a front the caller did not ask about. */
        @JvmStatic
        fun exitIpCached(cfg: Config): String {
            // shortcut: '|' cannot appear in a torHost; a password that itself contains '|'
            // could alias two fronts — upgrade to a NUL-joined key if creds ever get binary.
            val key = cfg.torHost + "|" + cfg.torPort + "|" + cfg.torUser + "|" + cfg.torPass
            val now = System.currentTimeMillis()
            val rec = exitIpRec
            if (rec != null && key == rec.key && now - rec.at <= 120000) return rec.value
            val live = exitIp(cfg)
            exitIpRec = ExitIpRecord(key, live, now)
            return live
        }

        /** A rebuilt tunnel has NEW circuits, so the exit-IP probed through
         *  the old one is no longer an answer about this tunnel - drop it, the panel re-probes. */
        @JvmStatic
        fun clearExitIpCache() {
            exitIpRec = null
        }

        /** Real request through SOCKS5: if Tor works, we will see the exit address. */
        @JvmStatic
        fun exitIp(cfg: Config): String {
            try {
                Socks5(cfg.torHost, cfg.torPort, cfg.torUser, cfg.torPass).connect("api.ipify.org", 80).use { s ->
                    s.soTimeout = EXIT_IP_READ_TIMEOUT_MS
                    val req = "GET / HTTP/1.1\r\nHost: api.ipify.org\r\n" +
                            "User-Agent: veerway/2.5\r\nConnection: close\r\n\r\n"
                    s.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                    s.outputStream.flush()
                    val r = BufferedReader(InputStreamReader(s.inputStream, "UTF-8"))
                    val body = StringBuilder()
                    while (true) {
                        val line = r.readLine() ?: break
                        body.append(line)
                    }
                    val m = Pattern.compile("\\d+\\.\\d+\\.\\d+\\.\\d+").matcher(body)
                    if (m.find()) return "OK: " + m.group()
                    return "FAIL: нет ответа (" + body.length + " Б)"
                }
            } catch (e: Exception) {
                return "FAIL: " + e.message
            }
        }
    }
}
