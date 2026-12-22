package io.github.veerway.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import io.github.veerway.R
import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.transport.TorManager
import io.github.veerway.tunnel.FlowHandler
import io.github.veerway.ui.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket

/**
 * Veerway: VpnService tunnel with routing by SNI/domain (like the SNI relay
 * tor-relay.py / tpws-relay.py + switchy.action on the server):
 *   DIRECT      -> direct connect
 *   TOR         -> SOCKS5 Tor (torHost:9050)
 *   TPWS        -> SOCKS5 tpws (relayHost:9889) - zapret desync against TSPU
 *   RELAY_TOR   -> TCP to the SNI relay (relayHost:8443)
 *   RELAY_TPWS  -> TCP to the tpws relay (relayHost:8445)
 *
 * DNS is served locally: ports 53/udp are intercepted and answered via
 * Tor DNSPort 5353 or DoH - the analogue of forward-socks5t + server=127.0.0.1#5353
 * in dnsmasq, i.e. provider DNS poisoning does not work.
 *
 * IMPORTANT: Android allows establish() only for a class declared in the manifest
 * as <service android:permission="BIND_VPN_SERVICE">. That is why the tunnel is raised
 * by a really running service, not a plain TunnelService() in the Activity.
 */
class TunnelService : VpnService() {

    companion object {

        /** Notification channel id (renamed together with the app). */
        private const val CHANNEL_ID = "veerway"

        /** Bounded join window for the TUN thread in stopVpn(): after tun?.close()
         *  wakes the blocked read, tunReadLoop re-checks `running` within one 20 ms
         *  sleep cycle, so this is only a cap - not the expected wait. */
        private const val TUN_JOIN_MS = 1000L

        /** the single live instance - AutoPilot and the UI see it */
        @JvmField
        var instance: TunnelService? = null

        @JvmField
        var pendingRules: Rules? = null

        @JvmField
        var pendingConfig: Config? = null

        /** The configuration the current tunnel is REALLY raised with (for comparison in AutoPilot) */
        @Volatile
        @JvmField
        var runningConfig: Config? = null

        /** The background transition notifier ("Transitions" channel,
         *  IMPORTANCE_DEFAULT). Created with the foreground start; AutoPilot reads it
         *  through TunnelService to post home/relay and Tor milestones from its threads. */
        @Volatile
        internal var notifier: TransitionNotifier? = null

        /** Rebuild pause counter. AutoPilot.startTunnel() may stop and re-raise the
         *  tunnel inside ONE logical operation; while paused the VPN up/down posts are held
         *  back and the caller posts the net change once - a rebuild never reads as a spam
         *  VPN-off + VPN-on pair. */
        @Volatile
        private var notifPause = 0

        internal fun pauseNotifs() {
            notifPause++
        }

        internal fun resumeNotifs() {
            if (notifPause > 0) notifPause--
        }

        private fun notifPaused(): Boolean = notifPause > 0

        /** Pushes AutoPilot's state text into the ongoing FGS notification from
         *  the pilot threads (setState). Silent while the service is not foreground. */
        internal fun pushStatus(status: String) {
            instance?.updateForeground(status)
        }

        private fun readAll(input: InputStream): String {
            val bo = java.io.ByteArrayOutputStream()
            val b = ByteArray(8192)
            try {
                var r = input.read(b)
                while (r > 0) {
                    bo.write(b, 0, r)
                    r = input.read(b)
                }
            } catch (ignored: Exception) {
            }
            return String(bo.toByteArray(), Charsets.UTF_8)
        }
    }

    // Review P2: stopVpn() has concurrent callers now - MainActivity's stop worker,
    // AutoPilot (startTunnel, stopAll), this service's own TUN loop and onDestroy()/onRevoke().
    // handler/loopThread/tun are deliberately NOT volatile: the volatile `running` below is read
    // first and gates the teardown, and the swallowed duplicate tun.close() makes a racing
    // second call harmless.
    private var handler: FlowHandler? = null
    private var loopThread: Thread? = null
    private var tun: ParcelFileDescriptor? = null

    /** Mutual exclusion for startVpn()/stopVpn(): a stop that lands between establish()
     *  and the running flag being set used to hit the !running early return in stopVpn()
     *  and be dropped, leaving the tunnel up after an explicit stop. Holding this lock for
     *  the whole start makes a concurrent stop wait, then tear the finished tunnel down. */
    private val startStopLock = Any()

    @Volatile
    private var running = false

    /** True while the ongoing FGS notification exists (goForeground() raised
     *  it, stopVpn() removed it) - updateForeground() must not re-raise a dead front. */
    @Volatile
    private var foregrounded = false

    private val dnsHandler = Handler(Looper.getMainLooper())

    private val dnsRefresh = object : Runnable {
        override fun run() {
            if (!isRunning()) return
            installFallbackDns()
            dnsHandler.postDelayed(this, 30000)
        }
    }

    /** Foreground notification: without it the system calmly kills the service,
     *  and the tunnel turns into a black hole (packets go nowhere).
     *  Returns true only if the service really became foreground. */
    @Suppress("DEPRECATION")   // Notification.Builder(Context): channels need API 26, minSdk is 24
    private fun goForeground(): Boolean {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                    nm.createNotificationChannel(NotificationChannel(
                        CHANNEL_ID, getString(R.string.notif_channel_name),
                        NotificationManager.IMPORTANCE_LOW))
                }
            }
            // The transition poster rides with the foreground start.
            if (notifier == null) notifier = TransitionNotifier(this)
            startForeground(1, buildForeground(getString(R.string.notif_tunnel_active)))
            foregrounded = true
            return true
        } catch (e: Throwable) {          // NoSuchMethodError / ForegroundServiceTypeNotAllowed
            Log.log(getString(R.string.ts_fg_failed, e))
            return false
        }
    }

    /** The ongoing FGS notification body - title + the current state text,
     *  tap opens the app. Extracted from goForeground() so updateForeground() can
     *  re-raise the SAME front with fresh text. */
    @Suppress("DEPRECATION")   // Notification.Builder(Context): channels need API 26, minSdk is 24
    private fun buildForeground(text: String): Notification {
        val b = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        return b
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(appOpenIntent())
            .setOngoing(true)
            .build()
    }

    /** Tap on the ongoing notification opens the application. */
    private fun appOpenIntent(): PendingIntent {
        val i = Intent(this, MainActivity::class.java)
        i.setAction(Intent.ACTION_MAIN)
        i.addCategory(Intent.CATEGORY_LAUNCHER)
        i.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(this, 0, i,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    /** Refreshes the ongoing FGS text (live state). Called from the pilot
     *  threads via pushStatus(); a silent no-op while the front does not exist. */
    @Suppress("DEPRECATION")   // startForeground(int, Notification) from a background thread
    private fun updateForeground(status: String) {
        if (!foregrounded || status.isEmpty()) return
        try {
            startForeground(1, buildForeground(status))
        } catch (e: Throwable) {
            Log.log(getString(R.string.ts_fg_failed, e))
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, sequence: Int): Int {
        goForeground()
        instance = this
        if (!running) {
            // A start BY THE SYSTEM (boot, restart after kill, AutoPilot rebuild) has no
            // Activity to push pendingRules/pendingConfig yet, so the service reads what was saved.
            // Before this it ran the whole window on the shipped builtin 23 rules and a Config with
            // no SOCKS creds - Telegram CIDRs and the saved login were silently inert.
            val sp = Rules.prefs(this)
            var r = pendingRules ?: Rules.loadSaved(sp)
            if (r == null) r = Rules.builtin()            // nothing was ever saved on this install
            // The service-initiated start must honor the saved home-network/LAN
            // settings too, not only the SOCKS creds - otherwise a boot/restart rebuilds the
            // tunnel on the shipped 192.0.2.161 even after the user moved the proxies.
            val c = pendingConfig ?: Config.withSavedNet(Config.withSavedCreds(Config.defaults(), sp), sp)
            startVpn(r, c)
        }
        return START_STICKY
    }

    /** Swipe from recents: the default Service.onTaskRemoved() stops the service, which
     *  would kill a live tunnel the user never asked to stop. Deliberate decision: the
     *  tunnel is process-owned - the FGS notification stays visible, the tunnel stays up,
     *  and relaunching the app reconnects the panel (START_STICKY + the process-scoped
     *  AutoPilot keep it healthy). Only an explicit disconnect (or process death) tears
     *  the tunnel down. Must NOT call super (that is the stopSelf() being vetoed). */
    override fun onTaskRemoved(rootIntent: Intent?) {
        // no-op on purpose - see the comment above
    }

    override fun onDestroy() {
        // The service is going away for good, so the front it was pushed with must go
        // with it. A START_STICKY recreate inside the SAME process keeps these statics alive, and
        // onStartCommand()'s pending* branch would then run a table nobody owns any more -
        // MainActivity's switchy import reassigns the rules table and saves it while the pushed
        // front still points at the pre-import object.
        // Deliberately NOT in stopVpn: AutoPilot.startTunnel() stops and immediately re-pushes
        // the pushed front (startTunnel re-pushes both statics).
        pendingRules = null
        pendingConfig = null
        stopVpn()
        if (instance === this) instance = null
    }

    /** Provider DNS from the active network: fallback upstream for FlowHandler. */
    private fun installFallbackDns() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager?
            val n = cm?.activeNetwork
            val lp = if (n != null) cm.getLinkProperties(n) else null
            val ds = lp?.dnsServers
            if (ds == null) return
            val v4 = ArrayList<String>()
            for (a in ds) {
                val h = a.hostAddress
                if (h != null && h.indexOf(':') < 0 && !v4.contains(h)) v4.add(h)
            }
            if (v4.isNotEmpty()) {
                val next = v4.toTypedArray()
                val cur = FlowHandler.fallbackDns
                if (cur == null || !cur.contentEquals(next)) {
                    FlowHandler.fallbackDns = next
                    Log.log("DNS fallback: $v4")
                }
            }
        } catch (e: Exception) {
            Log.log("DNS fallback: $e")
        }
    }

    private fun installProtector() {
        FlowHandler.socketProtector = object : FlowHandler.Protect {
            override fun protect(s: Socket) {
                try {
                    this@TunnelService.protect(s)
                } catch (ignored: Exception) {
                }
            }

            override fun protect(s: DatagramSocket) {
                try {
                    this@TunnelService.protect(s)
                } catch (ignored: Exception) {
                }
            }
        }
    }

    fun startVpn(rules: Rules, cfg: Config): Boolean {
        synchronized(startStopLock) {
        goForeground()          // BEFORE the early exit: otherwise the service stays ordinary and gets killed
        installProtector()
        if (running) return true
        // Provider DNS changes when switching Wi-Fi <-> LTE: refresh periodically,
        // otherwise after a network switch the fallback points at a dead server.
        // BELOW the guard on purpose: a re-entrant start while the tunnel is up must not
        // post a SECOND self-reposting dnsRefresh chain (one chain per established tunnel).
        dnsHandler.post(dnsRefresh)
        // Rules/creds are baked into the tunnel right here - log rules=N + socksAuth so a
        // service-initiated start on the builtin 23 or a creds-less Config is visible in the log.
        Log.log(getString(R.string.ts_build, rules.size(), if (cfg.torUser.isEmpty()) "off" else "on"))
        Log.log("tunnel cfg: $cfg")

        val b = Builder()
        try {
            // the phone address inside the "tunnel" - without it Android does not raise TUN
            b.addAddress("198.51.100.5", 24)
            b.addRoute("0.0.0.0", 0)
            // we pull IPv6 into tun and answer ICMPv6 unreachable: without it
            // IPv6 traffic went around the VPN (real address leak).
            try {
                b.addAddress("fd00::1", 64)
                b.addRoute("::", 0)
            } catch (ignored: Exception) {
            }
        } catch (e: Exception) {
            Log.log("tunnel cfg addAddress/addRoute: " + e.message)
            return false
        }
        try {
            // the relay server is outside the tunnel: traffic to Tor/tpws/relay must not
            // return into the tunnel (the analogue of forward-override in Privoxy)
            // excludeRoute(IpPrefix) appeared in API 33; on 24..32 we silently skip
            // (NoSuchMethodError is not caught by catch(Exception))
            if (Build.VERSION.SDK_INT >= 33) {
                b.excludeRoute(IpPrefix(InetAddress.getByName(cfg.relayHost), 32))
            }
        } catch (e: Exception) {
            Log.log("tunnel cfg exclude relay " + cfg.relayHost + ": " + e.message)
        }
        try {
            // IMPORTANT: the app's own traffic must NOT enter the tunnel,
            // otherwise SOCKS/ControlPort/webtunnel proxies loop onto themselves
            // (symptom: Read timed out in the logs with tor alive).
            b.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.log("tunnel cfg disallow self: " + e.message)
        }
        try {
            // DNS queries are intercepted by the handler, the real server does not matter
            b.addDnsServer(cfg.dnsServers[0])
            b.setMtu(1400)
            b.setSession("Veerway")
            // setMetered appeared in API 29; on 24..28 we silently skip
            // (NoSuchMethodError is not caught by catch(Exception)). The false
            // keeps Chrome/YouTube from throttling preload on 29+ devices
            if (Build.VERSION.SDK_INT >= 29) {
                b.setMetered(false)
            }
        } catch (e: Exception) {
            Log.log("tunnel cfg dns/mtu/session: " + e.message)
            return false
        }

        try {
            tun = b.establish()
        } catch (e: Exception) {
            Log.log(getString(R.string.ts_establish_failed, e.message))
            return false
        }
        if (tun == null) {
            Log.log(getString(R.string.ts_establish_null))
            return false
        }

        val dns = DnsResolver()
        try {
            val st = openAsset("stubs.json")
            if (st != null) dns.loadStubs(readAll(st))
        } catch (ignored: Exception) {
        }

        handler = FlowHandler(rules, dns, cfg)

        // The identity must be published BEFORE the tunnel is declared running -
        // AutoPilot.sameTunnel() compares against runningConfig, and a tick that sees
        // isRunning()==true with a null/stale runningConfig stops the tunnel it just built.
        runningConfig = cfg
        // A rebuilt tunnel gets NEW circuits, so the exit-IP
        // cached for the previous tunnel is not an answer about this one - drop it before the
        // tunnel is declared running, so the panel/autopilot re-probe instead of printing the
        // old exit-IP for up to 120 s.
        TorManager.clearExitIpCache()
        running = true
        val lt = Thread({
            val writeFails = intArrayOf(0)
            try {
                FileInputStream(tun!!.fileDescriptor).use { input ->
                    FileOutputStream(tun!!.fileDescriptor).use { output ->
                        Log.log(getString(R.string.ts_loop_started))
                        val writer = object : FlowHandler.Writer {
                            override fun write(packet: ByteArray) {
                                try {
                                    output.write(packet)
                                    output.flush()
                                } catch (we: Exception) {
                                    if (writeFails[0]++ < 3) Log.log("tunnel write FAIL: $we")
                                }
                            }
                        }
                        if (FlowHandler.tunReadLoop(input,
                                // stopVpn() nulls handler while this thread can still be
                                // delivering a packet: drop it, do not NPE into the
                                // per-packet skip log.
                                { packet -> handler?.handle(packet, writer) },
                                { running })
                        ) {
                            // A dead fd is not "just stop": without teardown
                            // handler and tun stay open, and AutoPilot raises a second
                            // tunnel on top of the unclosed interface. stopVpn() closes everything.
                            stopVpn()
                        }
                    }
                }
            } catch (e: Exception) {
                Log.log("tunnel closed: " + e.message)
            }
        }, "veerway-tun")
        loopThread = lt
        lt.start()
        Log.log(getString(R.string.ts_up, rules.size(), dns.stubCount(),
            cfg.relayHost, cfg.torHost, cfg.torPort))
        // The tunnel really came up (the `if (running) return true` above already
        // swallowed the no-op re-calls) - tell the user, unless an AutoPilot rebuild paused
        // the posts; the rebuild caller posts the net change itself.
        if (!notifPaused()) {
            notifier?.postVpn(true)
        }
        return true
        }
    }

    private fun openAsset(name: String): InputStream? {
        return try {
            assets.open(name)
        } catch (e: Exception) {
            null
        }
    }

    /** The system/user revoked VPN consent - close everything and exit. */
    override fun onRevoke() {
        Log.log(getString(R.string.ts_revoked))
        pendingRules = null               // Same reason as onDestroy()
        pendingConfig = null
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    @Suppress("DEPRECATION")   // stopForeground(boolean) deprecated in API 27
    fun stopVpn() {
        synchronized(startStopLock) {
        if (!running && tun == null) return
        val wasUp = running   // The VPN-down post fires only on a real transition
        running = false
        val h = handler
        handler = null
        h?.closeAll()
        try {
            tun?.close()
        } catch (ignored: Exception) {
        }
        tun = null
        // The TUN thread is non-daemon and can sit blocked in read() on the tun fd -
        // running=false alone never wakes it, and a following startVpn() would overwrite
        // loopThread with the old thread still alive. The close() above wakes the blocked
        // read (tunReadLoop re-checks `running` at the top of its next iteration),
        // interrupt() covers anything parked, and the bounded join keeps stop/start
        // cycles from stacking threads. The loop's dead-fd path calls stopVpn() FROM
        // the loop thread itself, so never join self.
        val lt = loopThread
        loopThread = null
        if (lt != null && lt !== Thread.currentThread()) {
            lt.interrupt()
            try {
                lt.join(TUN_JOIN_MS)
            } catch (ie: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        runningConfig = null
        try {
            stopForeground(true)
        } catch (ignored: Exception) {
        }   // remove the notification
        foregrounded = false
        // The tunnel really went down (not a paused rebuild) - tell the user.
        if (wasUp && !notifPaused()) {
            notifier?.postVpn(false)
        }
        Log.log(getString(R.string.ts_stopped))
        }
    }

    fun isRunning(): Boolean = running
}