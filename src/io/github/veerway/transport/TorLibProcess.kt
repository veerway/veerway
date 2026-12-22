package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.Log

import android.content.Context
import org.torproject.jni.TorService

import java.io.File
import java.util.ArrayList
import java.util.function.BooleanSupplier
import java.nio.charset.StandardCharsets
import java.util.regex.Pattern

/**
 * Tor as a library (lib/arm64-v8a/libtor.so) - the same mechanism as Orbot
 * (guardianproject/orbot-android + tor-android-binary): tor runs inside
 * the app process, JNI calls createTorConfiguration ->
 * mainConfigurationSetCommandLine -> mainConfigurationSetupControlSocket ->
 * runMain.
 *
 * Why not exec: Android SELinux forbids untrusted_app from executing files from
 * its own data directory (app_data_file), so "tor -f torrc" from
 * cacheDir gives error=13 Permission denied. The library from the APK lib/ is
 * loaded by the system itself - this is the only reliable way to run Tor inside an app.
 */
class TorLibProcess(private val ctx: Context?) {

    private var service: TorService? = null
    private var thread: Thread? = null
    @Volatile private var torRunning = false
    @Volatile private var lastError = ""
    /** Libtor lives in the app process and corrupts its global
     *  mutex/cond when runMain() returns; a restart in the same process
     *  hits SIGABRT already at STOP time (reference device: tor_cond_wait+224). The flag is set in
     *  the finally of the tor thread, start() never enters runMain() again. */
    @Volatile private var runMainDone = false
    /** runMainDone alone cannot tell "runMain() returned" from "a JNI call before
     *  runMain() was rejected" (the finally fires for both). This flag is set on the tor
     *  thread right before runMain() and is read ONLY to pick the guard wording. */
    @Volatile private var runMainStarted = false
    private var socksPort = 0
    /** DataDirectory of the running tor - the CookieAuthFile lives inside it */
    @Volatile private var torDataDir: File? = null

    companion object {
        // Named timing/port budgets of this class; values identical to the old inline literals.
        /** waitReady ATTEMPT count while libtor bootstraps (not a wall clock: one attempt is
         *  ~1 s while the port is refused, up to ~4 s when the SYN goes unanswered). */
        private const val LIBTOR_READY_ATTEMPTS = 60
        /** local ports for the wrapped webtunnel bridges start here and go up (9201, 9202, ...) */
        private const val WT_PROXY_PORT_BASE = 9201
        /** soft stop: max polls for the tor thread to exit after SIGNAL TERM ... */
        private const val STOP_JOIN_ATTEMPTS = 20
        /** ... with this pause between polls (~10 s total wait). */
        private const val STOP_JOIN_INTERVAL_MS = 500L
    }

    /** whether libtor.so is in the APK and can be loaded */
    fun libraryAvailable(): Boolean {
        return try {
            System.loadLibrary("tor")
            true
        } catch (t: Throwable) {
            lastError = "libtor.so не загружается: " + t.message
            false
        }
    }

    fun lastError(): String = lastError

    fun localSocksPort(): Int = socksPort

    /** whether the process has a chance to raise libtor again (false = only an app restart) */
    fun runMainDone(): Boolean = runMainDone

    fun start(cfg: Config, bridges: List<String>?): Boolean {
        // Guard read + claim live in ONE critical section - the same lock as
        // usableBridges()/stopProxies(). The read used to sit above the body and the
        // write only in the tor thread finally: between `torRunning = false` and that
        // store a TOR tap or an AutoPilot tick (or two start() calls at once) still
        // passed the guard and spawned a SECOND runMain() -> a destroyed-mutex SIGABRT.
        synchronized(this) {
            if (isRunning()) return true
            var rewait = false
            var libThread: Thread? = null   // assigned by the spawn body; the claim below reads it
            // Guard FIRST — even a null-Context caller must see the real reason
            // instead of a retry that would re-enter runMain() on a tor with dead globals.
            if (runMainDone) {
                if (thread?.isAlive != true) {
                    // The claim/finally cover pre-runMain JNI rejects too, so only
                    // runMainStarted entitles us to say runMain() finished; otherwise it was
                    // attempted in this process and is still impossible to re-run.
                    lastError = (if (runMainStarted)
                            "libtor уже завершила runMain() в этом процессе"
                            else "libtor уже запускала runMain() в этом процессе") +
                            " — второй запуск tor внутри приложения небезопасен: " +
                            "перезапустите приложение (полностью закройте Veerway и откройте заново)"
                    Log.log(lastError)
                    return false
                }
                // Claim + LIVE tor thread: the first start()'s waitReady timed out while
                // the thread was still bootstrapping (JNI setup, a slow SOCKS bind).
                // runMain() is one-shot per process, the wait is not: skip the spawn body
                // and re-enter the wait below - never a second runMain().
                rewait = true
            } else {
                if (ctx == null) {           // without Context there is nowhere to put tor-data; ctx!! would give an NPE
                    lastError = "нет Context — libtor не может создать каталог tor-data"
                    Log.log(lastError)
                    return false
                }
                // Race: a dying tor thread still holds 9201.. while isRunning() is already false
                stopProxies()
                if (!libraryAvailable()) return false

                val data = File(ctx.filesDir, "tor-data")
                val cache = File(ctx.cacheDir, "tor-cache")
                data.mkdirs()
                cache.mkdirs()
                torDataDir = data   // start() holds the lock; readers (stop/bootstrap) only run while tor runs

                socksPort = pickSocksPort(cfg)
                if (socksPort == 0) {
                    // Review P2: pickSocksPort only gives up after cfg.torPort failed the
                    // free check, and "the port is busy with someone else's Tor" is true for just one
                    // of the two ways it can fail. 'b' = the connect was ACCEPTED, so somebody really
                    // holds it (Orbot/other tor/foreign app); 'u' = the connect TIMED OUT, i.e. the SYN
                    // went unanswered (a wedged listener that never closed, or a blackholed route) -
                    // telling the user to switch Orbot off there sends them after the wrong process.
                    // One extra bounded probe (portState is a 1500 ms connect); this return still sits
                    // above the runMainDone claim, so the whole start stays retryable.
                    val pcState = TorProbe.portState(cfg.torPort)
                    lastError = when (pcState) {
                        'b' -> "порт " + cfg.torPort + " отвечал ('b', connect прошёл): его держит другой Tor (Orbot?) или чужое приложение — используй его или выключи"
                        'u' -> "проба к " + cfg.torPort + " ушла в таймаут ('u', SYN без ответа): слушатель висит неосвобождённым или route blackholed — подождай и повтори запуск"
                        else -> "порт " + cfg.torPort + " был свободен ('r', refused) при выборе, но перестал быть свободен до старта — состояние поменялось в гонке, или все запасные 9050/9150/9151 заняты — повтори запуск"
                    }
                    Log.log(lastError)
                    return false
                }

                val rc = writeTorrc(cfg, bridges, data)
                if (rc == null) {          // usableBridges already bound the local ports
                    stopProxies()
                    return false
                }

                val base = ArrayList<String>()
                base.add("tor")
                base.add("-f")
                base.add(rc)
                base.add("--RunAsDaemon")
                base.add("0")
                base.add("--CacheDirectory")
                base.add(cache.absolutePath)
                base.add("--DataDirectory")
                base.add(data.absolutePath)
                base.add("--ControlSocket")
                base.add(File(data, "ControlSocket").absolutePath)
                // Audit F-2: cookie auth on the TCP ControlPort. libtor is the same tor and
                // writes <DataDirectory>/control_auth_cookie like any build; a foreign app
                // sharing the Android loopback cannot read it and cannot drive tor.
                base.add("--CookieAuthentication")
                base.add("1")
                base.add("--ignore-missing-torrc")
                // The Android build of libtor has no LogFile/LogLevel: the log goes straight to logcat
                // (tag "Tor-api"), file logging is cut out there.

                service = TorService()

                libThread = object : Thread("tor-lib") {
                    override fun run() {
                        try {
                            // Orbot first runs --verify-config in a separate runMain(),
                            // but libtor does exactly ONE runMain() per process,
                            // so we do not run verify - straight to the real tor.
                            if (!service!!.createTorConfiguration()) {
                                lastError = "createTorConfiguration() не создал конфигурацию"
                                return
                            }
                            if (!service!!.mainConfigurationSetCommandLine(base.toTypedArray())) {
                                lastError = "mainConfigurationSetCommandLine отказала"
                                return
                            }
                            if (!service!!.mainConfigurationSetupControlSocket()) {
                                lastError = "mainConfigurationSetupControlSocket отказала"
                                return
                            }
                            Log.log("libtor: tor запускается (SOCKS 127.0.0.1:" + socksPort + ")")
                            torRunning = true
                            runMainStarted = true             // Distinguishes a JNI reject from a real runMain
                            val code = service!!.runMain()   // blocks the thread until tor ends
                            torRunning = false
                            lastError = "libtor: tor завершился, код " + code + " (детали в logcat, tag Tor-api)"
                            Log.log(lastError)
                        } catch (t: Throwable) {
                            lastError = "libtor упала: " + t.message
                            Log.log(lastError)
                        } finally {
                            // start() already took the claim before thread.start(); this store
                            // is redundant but harmless - a belt for paths that never reached
                            // thread.start(), and insurance in case the tor thread ever
                            // starts without a claim. The flag is set FIRST, before the release of 9201..
                            //, so the proxy cleanup goes second.
                            runMainDone = true
                            // When runMain() returns on its own (tor exit / SIGABRT) stop()
                            // is never called, so the proxies keep owning 127.0.0.1:9201.. and the
                            // next tor start silently drops every webtunnel bridge.
                            stopProxies()
                            try {
                                service?.mainConfigurationFree()
                            } catch (ignored: Throwable) {
                            }
                        }
                    }
                }
            }
            // The claim is taken here, AFTER every early return and directly
            // before the thread starts: runMain() is only possible on this path, so a
            // failure before it (no Context, no libtor, busy port, torrc) cannot burn
            // the one-shot claim. The re-wait retry (claim + live thread) skips it;
            // the braceless guard keeps the claim at the guard read's own brace level
            // (pinned by TestAutoPilot 28f).
            if (!rewait) runMainDone = true
            // !rewait implies the body assigned libThread; the null test only
            // satisfies the smart cast.
            if (!rewait && libThread != null) {
                thread = libThread
                libThread.start()
            }
        }
        // waitReady stays OUTSIDE the lock: the tor thread must be able to reach
        // stopProxies() in its own finally while we wait for the SOCKS port. LIBTOR_READY_ATTEMPTS
        // is waitReady's ATTEMPT count (TorProbe.kt:83-93), not a wall clock: an attempt is ~1 s while
        // the port is refused, but up to ~4 s when the SYN goes unanswered (socksReachable's 3 s
        // connect timeout + the 1 s sleep), so a wedged listener can stretch this past 60 s.

        if (TorProbe.waitReady(socksPort, LIBTOR_READY_ATTEMPTS,
                BooleanSupplier { thread?.isAlive == true })) {
            Log.log("Tor (libtor) поднят: SOCKS 127.0.0.1:" + socksPort +
                    ", ControlPort 127.0.0.1:" + cfg.controlPort + " (cookie auth)")
            return true
        }
        lastError = "Tor (libtor) не поднялся за 60 с"
        Log.log(lastError)
        return false
    }

    /** The configured port (Config.torPort) free? if another Tor is there we do not disturb it,
     *  otherwise pick a spare from Config.LIBTOR_FALLBACK_SOCKS_PORTS. */
    private fun pickSocksPort(cfg: Config): Int {
        if (TorProbe.portFree(cfg.torPort)) return cfg.torPort
        if (TorProbe.socksLooksLikeTor(cfg.torPort)) return 0 // Orbot/other tor already there
        for (p in Config.LIBTOR_FALLBACK_SOCKS_PORTS) {
            if (TorProbe.portFree(p)) return p
        }
        return 0
    }

    /**
     * The tor-android build (0.4.9.17) does NOT contain obfs4/webtunnel: they can be
     * connected only via "ClientTransportPlugin ... exec ...", and Android
     * forbids exec of files from the app directory (SELinux app_data_file).
     * So webtunnel bridges are wrapped by our pure-Java proxy (WebtunnelProxy):
     * tor sees them as PLAIN bridges 127.0.0.1:<port>, and the proxy transparently
     * wraps the stream into TLS+HTTP POST (Sec-Tor2-Webtunnel) towards the front.
     * obfs4 lines are honestly skipped - they work only through the server tor.
     */
    private val wtProxies = ArrayList<WebtunnelProxy>()

    /** public: usableBridges has a side effect (it binds 127.0.0.1:9201..) and the
     *  oracle exercises it without JNI/libtor to prove a tor restart can bind again. */
    fun usableBridges(bridges: List<String>?): List<String> {
        val out = ArrayList<String>()
        var skipped = 0
        var port = WT_PROXY_PORT_BASE
        // synchronized(this) - the same lock as stopProxies():
        // wtProxies must not change while another thread (the tor thread in finally) clears it.
        synchronized(this) {
            if (bridges != null) {
                for (b in bridges) {
                    val t = b.trim()
                    if (t.isEmpty() || t.startsWith("#")) continue
                    // The webtunnel path (a secret) IS CASE-SENSITIVE: nginx fronts answer 404
                    // on a lowercase path. Lowercase is only for keywords.
                    val lc = t.lowercase()
                    val first = lc.split(" ")[0]
                    if (first == "webtunnel" || first == "[webtunnel]") {
                        val fp = BridgeStore.fingerprint(t)
                        val front = BridgeStore.frontHost(t)
                        val path = BridgeStore.frontPath(t)
                        if (front != null && fp != null) {
                            val p = WebtunnelProxy(front, path, port, BridgeStore.frontPort(t))
                            if (p.start()) {
                                wtProxies.add(p)
                                out.add(Config.LOOPBACK_HOST + ":" + port + " " + fp)
                            }
                            // port++ on EVERY attempt: a failed bind must not leave the
                            // next bridge retrying the same occupied port.
                            port++
                        } else {
                            Log.log("libtor: не распарсен webtunnel-мост: " + t)
                        }
                    } else if (first == "obfs4" || first == "meek"
                            || first == "flashproxy" || first == "snowflake") {
                        skipped++
                    } else {
                        // plain bridges go as is: cert=/fingerprint arguments
                        // are base64url case-sensitive, lowercase corrupted them
                        out.add(t)
                    }
                }
            }
        }
        if (skipped > 0) {
            Log.log("libtor: пропущено " + skipped + " мостов obfs4/meek "
                    + "(нет транспортов в сборке — obfs4 работает только через серверный tor)")
        }
        return out
    }

    private fun writeTorrc(cfg: Config, bridges: List<String>?, data: File): String? {
        val usable = usableBridges(bridges)
        val text = Torrc.build(cfg, usable, socksPort, data.absolutePath, null)
        val rc = File(ctx!!.cacheDir, "torrc-lib")
        try {
            // java.nio.file.Files is only available from API 26, minSdk is 24
            java.io.FileOutputStream(rc).use { fo ->
                fo.write(text.toByteArray(StandardCharsets.UTF_8))
            }
            Log.log("torrc: " + text.replace("\n", " | ").trim())
        } catch (e: Exception) {
            lastError = "не удалось записать torrc: " + e.message
            return null
        }
        return rc.absolutePath
    }

    /** Release every local webtunnel port. Shared by stop() and the tor thread's finally
     *  if the proxies outlive the tor thread, usableBridges can no longer bind
     *  9201..9204 and tor starts with zero bridges. */
    fun stopProxies() {
        synchronized(this) {
            for (p in wtProxies) p.stop()
            wtProxies.clear()
        }
    }

    /** Path of tor's CookieAuthFile for the current DataDirectory (null before start). */
    fun controlCookieFile(): String? =
        torDataDir?.let { File(it, "control_auth_cookie").absolutePath }

    /** soft stop via ControlPort (tor >= 0.4.7 supports SIGNAL) */
    fun stop(cfg: Config): Boolean {
        if (!isRunning()) return false
        val r = TorControlClient(Config.LOOPBACK_HOST, cfg.controlPort, "", controlCookieFile()).signal("TERM")
        Log.log("остановка libtor: " + r)
        // Only a 250 ACK means the TERM reached tor: a rejected or failed signal leaves
        // it running, so report failure and leave its bridge proxies alive - killing
        // them under a tor that never got the term breaks its webtunnel bridges silently.
        if (!r.startsWith("250")) return false
        for (i in 0 until STOP_JOIN_ATTEMPTS) {
            if (thread?.isAlive != true) break
            try {
                Thread.sleep(STOP_JOIN_INTERVAL_MS)
            } catch (ignored: Exception) {
            }
        }
        // The proxies go only after the join window: tor may still be exiting inside it.
        stopProxies()
        return thread?.isAlive != true
    }

    fun isRunning(): Boolean = torRunning && thread?.isAlive == true

    /** Bootstrap phase via ControlPort: 0..100, or -1 if there is no data. */
    fun bootstrapPercent(cfg: Config): Int {
        if (!isRunning()) return -1
        try {
            val r = TorControlClient(Config.LOOPBACK_HOST, cfg.controlPort, "", controlCookieFile())
                    .info("status/bootstrap-phase")
            val m = Pattern.compile("PROGRESS=(\\d+)|percent=(\\d+)").matcher(r)
            if (m.find()) {
                val g = if (m.group(1) != null) m.group(1) else m.group(2)
                return g!!.toInt()
            }
        } catch (ignored: Exception) {
        }
        return -1
    }

    /** the full bootstrap-phase line for the UI diagnostics */
    fun bootstrapText(cfg: Config): String {
        if (!isRunning()) return "libtor не запущен"
        try {
            return TorControlClient(Config.LOOPBACK_HOST, cfg.controlPort, "", controlCookieFile())
                    .info("status/bootstrap-phase")
        } catch (e: Exception) {
            return "ControlPort: " + e.message
        }
    }
}
