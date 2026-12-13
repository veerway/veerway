package io.github.veerway.ui

import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.net.VpnService
import androidx.activity.ComponentActivity
import io.github.veerway.R
import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.domain.decision.NotificationDecisions
import io.github.veerway.presentation.MainViewModel
import io.github.veerway.service.AutoPilot
import io.github.veerway.service.TunnelService
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.TorManager
import io.github.veerway.transport.TorProbe

/**
 * qva-vrcp: the Activity's non-View orchestration, extracted from MainActivity so the
 * Activity is left with View + ViewModel observation only. Everything that used to run
 * inside the Activity lives here behind the same semantics:
 *
 * - the onCreate init (prefs, base config, rules from assets/prefs, the tor manager and
 *   the autopilot) is [bootstrap]/[buildPilot];
 * - the plain IO (rules load, SOCKS creds load/save, net settings load/save) is the
 *   load/save pair below - the same calls into core/Config and core/Rules the oracle pins;
 * - the heavy actions keep the runHeavy worker dispatch and the connect/stop generation
 *   gates (qva-pctp) byte-for-byte; the tab click handlers delegate here and the ViewModel
 *   keeps owning the panel state.
 *
 * The controller is owned by the Activity (created in onCreate, torn down with it) and
 * reaches the ViewModel through the provider lambda, so no VM is constructed before the
 * Activity's bootstrap has run - the old construction order is preserved.
 */
class MainController(
    private val activity: ComponentActivity,
    private val vmProvider: () -> MainViewModel,
) {

    // qva-wkf1: SOCKS5 RFC1929 login/password for the TOR front. The keys are the strings
    // the user's backup/restore sees, so they must not drift from the names in the UI.
    private val PREF_TOR_USER = Config.PREF_TOR_USER
    private val PREF_TOR_PASS = Config.PREF_TOR_PASS

    // qva-anrm: one-shot flag for the POST_NOTIFICATIONS prompt; the prompt itself lives in
    // the Activity and is asked from the App() effect, never from onCreate.
    private val PREF_NOTIF_ASKED = "notif_prompted"

    companion object {
        // qva-dzi8: the post-stop port-watch loop budget (disconnectVpn). `ATTEMPTS` bounds the
        // retries (pinned by 38f) and `DEADLINE_MS` bounds the wall clock; the loop exits the
        // moment everything watched is released. Values identical to the old inline literals.
        /** max re-probes of the SOCKS/Control ports after a stop */
        private const val POST_STOP_PROBE_ATTEMPTS = 15
        /** wall-clock budget for the whole post-stop probe loop */
        private const val POST_STOP_PROBE_DEADLINE_MS = 15_000
        /** pause between two post-stop probe rounds */
        private const val POST_STOP_PROBE_INTERVAL_MS = 1_000L
        /** qva-rg7v: the persisted LAN settings-file URL (Network-tab field) */
        private const val PREF_SETTINGS_URL = "settings_url"
    }

    // qva-9207: the base config, the rules table read once per bootstrap and SHARED between
    // the VM's RulesUseCase and AutoPilot (AutoPilot mutates and publishes the same instance -
    // the old manual wiring passed one object to both; the factory must not re-read prefs).
    lateinit var cfg: Config
        private set
    lateinit var tor: TorManager
        private set
    lateinit var pilot: AutoPilot
        private set
    lateinit var prefs: SharedPreferences
        private set
    lateinit var initialRules: Rules
        private set

    /** qva-vrcp: guard mirrors of the old `::pilot.isInitialized` / `::tor.isInitialized`
     *  reads, for the Activity's ViewModel factory - the VM never sees the Activity itself. */
    val pilotOrNull: AutoPilot? get() = if (::pilot.isInitialized) pilot else null
    val torOrNull: TorManager? get() = if (::tor.isInitialized) tor else null

    // qva-pctp: the manual stop's teardown runs ~10 s AFTER the tap (it sits on runHeavy's worker,
    // inside libtor's SIGTERM wait), so it has to know whether a Connect happened in that
    // window: connectGen is bumped by every connect and the stop only tears down while its own
    // generation is still current. stopInFlight dedups repeated Disconnect taps - without it N taps
    // meant N parallel teardowns and N post-stop lines.
    @Volatile private var connectGen = 0L
    @Volatile private var stopInFlight = false

    private val vm: MainViewModel get() = vmProvider()

    /** qva-mv4r: the rule table lives in the ViewModel now (a switchy import replaces it);
     *  the pinned `TunnelService.pendingRules = rules` spelling reads the live table. */
    private val rules: Rules get() = vm.rules

    /** qva-mv4r: the SOCKS field state lives in the ViewModel's UiState; these bridges keep
     *  the pinned `socksUserText.value` / `socksPassText.value` spellings in the save handler. */
    private val socksUserText get() = vm.socksUserField
    private val socksPassText get() = vm.socksPassField

    // ---------- bootstrap (the old onCreate init, moved out of the Activity) ----------

    fun bootstrap() {
        prefs = Rules.prefs(activity)        // qva-fpib: TunnelService opens the same store by the same call
        setBaseConfig(Config.defaults())
        initialRules = loadRules()
        tor = TorManager(activity)
        loadSocksCreds()                 // qva-wkf1: creds must be in cfg before the first flow
        loadNetSettings()                // qva-w4rt: saved net_*/home_name/lan_mode over the defaults
        // qva-rg7v: the Network-tab URL field starts from the persisted pref
        vm.setSettingsUrl(prefs.getString(PREF_SETTINGS_URL, "") ?: "")
        // qva-c9l9: the transition-notification toggle starts from the persisted pref
        // (default on); the poster itself lives in TunnelService/AutoPilot, never here.
        vm.setTransitionNotifsEnabled(
            prefs.getBoolean(NotificationDecisions.PREF_TRANSITION_NOTIFS, true))
    }

    /** The autopilot starts only with an already-granted VPN permission: otherwise it
     *  manages to raise Tor and call TunnelService before the user consents. */
    fun buildPilot() {
        pilot = AutoPilot(activity, cfg, tor, initialRules, "bridges.txt")
        maybeStartPilot()
    }

    @Suppress("DEPRECATION")   // PackageInfo.versionCode/versionName: deprecated in API 28, minSdk is 24
    fun readVersionInfo(): Pair<String, Int> {
        var verName = "?"
        var verCode = 0
        try {
            val pm = activity.packageManager
            val pi = pm.getPackageInfo(activity.packageName, 0)
            verName = pi.versionName ?: "?"
            verCode = pi.versionCode
        } catch (ignored: Exception) {
        }
        return verName to verCode
    }

    /** qva-anrm: POST_NOTIFICATIONS is a runtime permission from API 33 on; without it the
     *  tunnel's foreground notification is invisible (the service itself keeps running).
     *  True ONCE per install, only when the permission is not granted yet; the prompt itself
     *  is the Activity's (a system dialog must not be raised from this layer). */
    fun shouldAskNotificationPrompt(): Boolean {
        if (android.os.Build.VERSION.SDK_INT < 33) return false
        if (prefs.getBoolean(PREF_NOTIF_ASKED, false)) return false
        prefs.edit().putBoolean(PREF_NOTIF_ASKED, true).apply()
        return true
    }

    /** without this the old autopilot kept living with a reference to the Activity
     *  and competed with the new one over starting/stopping the tunnel */
    fun stopPilot() {
        if (::pilot.isInitialized) pilot.stop()
    }

    // ---------- heavy actions and the update tick (like in the Java original) ----------

    /** Heavy (sockets, tor) actions run on a separate thread so the UI does not freeze */
    private fun runHeavy(label: String, r: Runnable) {
        val t = Thread({
            try {
                r.run()
            } catch (e: Exception) {
                Log.log("$label: ${e.message}")
            }
            activity.runOnUiThread { refresh() }
        }, "veerway-$label")
        t.isDaemon = true
        t.start()
    }

    private fun refresh() {
        vm.refresh()
    }

    // ---------- rules table ----------

    private fun loadRules(): Rules {
        val saved = Rules.loadSaved(prefs)         // qva-fpib: the same reader TunnelService uses
        if (saved != null) return saved
        val asset = readAsset("rules.json")
        if (asset != null) {
            val r = Rules.parseJson(asset)
            if (r.size() > 0) return r
        }
        return Rules.builtin()
    }

    private fun readAsset(name: String): String? {
        try {
            val r = java.io.BufferedReader(
                java.io.InputStreamReader(activity.assets.open(name), "UTF-8"))
            val sb = StringBuilder()
            var line: String?
            while (r.readLine().also { line = it } != null) sb.append(line).append('\n')
            return sb.toString()
        } catch (e: Exception) {
            return null
        }
    }

    /** qva-p1wc: the ONLY place that rebinds cfg. AutoPilot keeps its own copy of this Config
     *  (AutoPilot.base) and dials the one it was handed in onCreate, so a UI change to
     *  torHost/torBinary/creds/ports that stops at `cfg = ...` is invisible to the next 20 s
     *  tick until the whole process restarts. */
    private fun setBaseConfig(c: Config?) {
        // qva-ell9: AutoPilot.setBase(null) is IGNORED (AutoPilot.kt), so without this guard
        // cfg would go null while base kept the old Config - the inverted qva-8dtf guard.
        if (c == null) return
        cfg = c
        if (::pilot.isInitialized) pilot.setBase(c)
    }

    /** qva-wkf1: the SOCKS5 login/password live only in these prefs and in cfg; prefs are read
     *  once in bootstrap, before any Config reaches AutoPilot/TunnelService. */
    private fun loadSocksCreds() {
        val c = Config.withSavedCreds(cfg, prefs)
        setBaseConfig(c)
        vm.setSocksFields(c.torUser, c.torPass)
    }

    /** qva-8dtf: apply(), not commit() - an inline fsync here used to delay the AutoPilot rebind. */
    private fun saveSocksCreds() {
        prefs.edit().putString(PREF_TOR_USER, cfg.torUser).putString(PREF_TOR_PASS, cfg.torPass).apply()
    }

    /** qva-w4rt: the home-network/LAN settings live in the same store; TunnelService's
     *  service-initiated start reads them back via Config.withSavedNet(). */
    private fun saveNetSettings() {
        prefs.edit()
            .putString(Config.PREF_NET_RELAY_HOST, cfg.relayHost)
            .putString(Config.PREF_NET_PUBLIC_HOST, cfg.publicHost)
            .putInt(Config.PREF_NET_TOR_PORT, cfg.torPort)
            .putInt(Config.PREF_NET_TPWS_PORT, cfg.tpwsPort)
            .putInt(Config.PREF_NET_RELAY_TOR_PORT, cfg.relayTorPort)
            .putInt(Config.PREF_NET_RELAY_TPWS_PORT, cfg.relayTpwsPort)
            .putString(Config.PREF_HOME_NAME, cfg.homeName)
            .putString(Config.PREF_PRIVATE_DOMAIN, cfg.privateDomain)
            .putString(Config.PREF_LAN_MODE,
                if (cfg.lanMode == Config.LanMode.REDIRECT) Config.LAN_MODE_REDIRECT else Config.LAN_MODE_STOP)
            .apply()
    }

    /** qva-w4rt: one read of the saved net settings into cfg (and AutoPilot's base via
     *  setBaseConfig) plus the Network-tab fields; runs in bootstrap before the first tick. */
    private fun loadNetSettings() {
        val c = Config.withSavedNet(cfg, prefs)
        setBaseConfig(c)
        vm.setNetFields(c)
    }

    // ---------- tab click handlers (the old inline lambdas of the composables) ----------

    /** qva-w4rt save button (NetTab): validate hosts+ports, rebind cfg AND AutoPilot's base
     *  through the helper (qva-p1wc shape), then persist the just-rebound cfg. */
    fun saveNetFromFields() {
        val ui = vm.ui.value
        val rh = ui.relayHost.trim()
        val ph = ui.publicHost.trim()
        val tp = ui.torPort.trim().toIntOrNull()
        val pp = ui.tpwsPort.trim().toIntOrNull()
        val rtp = ui.relayTorPort.trim().toIntOrNull()
        val rpp = ui.relayTpwsPort.trim().toIntOrNull()
        fun okPort(v: Int?) = v != null && v in 1..65535
        if (rh.isEmpty() || ph.isEmpty() || !okPort(tp) || !okPort(pp) || !okPort(rtp) || !okPort(rpp)) {
            Log.log(activity.getString(R.string.log_net_invalid))
            return
        }
        val mode = if (ui.lanRedirectOn) Config.LanMode.REDIRECT else Config.LanMode.STOP
        // qva-p1wc shape: rebind cfg AND AutoPilot's base, then persist the just-rebound cfg
        setBaseConfig(cfg.withNetwork(rh, ph, tp!!, pp!!, rtp!!, rpp!!,
            ui.homeName.trim(), mode))
        saveNetSettings()
        Log.log(activity.getString(R.string.log_net_saved, cfg.toString()))
        refresh()
    }

    /** qva-wkf1 save button (TorTab): rebind the creds, persist them, log what happened -
     *  the password is never written to the log. */
    fun saveSocksFromFields() {
        val u = socksUserText.value.trim()
        val p = socksPassText.value
        setBaseConfig(cfg.withTorCreds(u, p))   // qva-1bd1/p1wc: rebinds cfg and AutoPilot's base
        saveSocksCreds()                        // writes the just-rebound cfg.torUser/torPass
        Log.log(if (u.isEmpty() && p.isEmpty())
            activity.getString(R.string.log_socks_reset) else activity.getString(R.string.log_socks_saved, p.length))
        refresh()
    }

    /** qva-rg7v: the Network-tab "Fetch" click - persists the URL and dispatches; the socket
     *  lives on runHeavy's worker (project rule: never in click handlers). */
    fun fetchSettingsFromUrlField() {
        val url = vm.ui.value.settingsUrl.trim()
        prefs.edit().putString(PREF_SETTINGS_URL, url).apply()
        runHeavy("settings-fetch") { vm.fetchRemoteSettings(url) }
    }

    /** qva-c9l9: the toggle only flips a pref the background notifiers read on every post
     *  (NotificationDecisions.PREF_TRANSITION_NOTIFS); apply() is async (qva-fpib discipline)
     *  and no notification is ever posted from the UI thread. */
    fun onTransitionNotifsChanged(on: Boolean) {
        vm.setTransitionNotifsEnabled(on)
        prefs.edit().putBoolean(NotificationDecisions.PREF_TRANSITION_NOTIFS, on).apply()
    }

    /** Status-tab auto-mode button: off runs on the worker (the ~10 s teardown), on is
     *  cheap; the flag is read back right after dispatching either way. */
    fun onAutoToggle() {
        if (vm.ui.value.autoEnabled) {
            runHeavy("auto-off") { vm.setAutoMode(false) }
        } else {
            vm.setAutoMode(true)
        }
        vm.syncAutoFlag()
    }

    /** qva-rulesux: SAF picker result - the file read runs on runHeavy's worker (a file read
     *  must not block the UI thread) and refresh() follows on the main thread. */
    fun importRulesFile(uri: Uri) {
        runHeavy("rules-import") {
            val text = activity.contentResolver.openInputStream(uri)
                ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            if (text != null) vm.importSwitchy(text)
        }
    }

    /** qva-9207: the netApplier seam of the factory - rebinds cfg, persists and mirrors the
     *  merged net fields into the VM snapshot; runs on the settings-fetch worker. */
    fun applyFetchedNet(c: Config) {
        setBaseConfig(c)
        saveNetSettings()
        vm.setNetFields(c)
    }

    // ---------- VPN consent flow ----------

    fun connectVpn(onConsentRequired: (Intent) -> Unit) {
        val consent = VpnService.prepare(activity)
        if (consent != null) {
            Log.log(activity.getString(R.string.log_vpn_consent))
            onConsentRequired(consent)
            return
        }
        doConnectVpn()
    }

    fun onVpnConsentGranted() {
        Log.log(activity.getString(R.string.log_vpn_granted))
        doConnectVpn()
    }

    /** qva-av3n: the consent dialog is opened BEFORE doConnectVpn() pushes anything, but an
     *  earlier push (a previous connect, an AutoPilot tick) can still be sitting in these
     *  statics. Cancelling the dialog leaves no tunnel and must not leave that front behind. */
    fun onVpnConsentDenied() {
        TunnelService.pendingRules = null
        TunnelService.pendingConfig = null
        Log.log(activity.getString(R.string.log_vpn_denied))
        refresh()
    }

    // ---------- VPN ----------

    private fun maybeStartPilot() {
        if (VpnService.prepare(activity) != null) {
            Log.log(activity.getString(R.string.log_vpn_waiting))
            return
        }
        pilot.start()
    }

    fun doConnectVpn() {
        // qva-pctp: stamp this connect and let a stop worker in flight know it is obsolete; the
        // flag is cleared here (not only when the worker finishes) so a Disconnect tapped right
        // after this Connect is honoured instead of swallowed by the worker still probing.
        connectGen++
        stopInFlight = false
        TunnelService.pendingRules = rules
        // Outside the LAN the active configuration points at the local tor (127.0.0.1),
        // and the base cfg at the LAN address 192.0.2.161, which is unreachable from outside.
        var front = if (::pilot.isInitialized) pilot.activeConfig() else cfg
        // qva-gsdj: after a manual stop the pilot has no transport and activeConfig() is the LAN
        // base again. A front that is not up must never be published, so ask the pilot for the
        // loopback/public-relay front instead. Scoped to transport==NONE only: with any transport
        // up, or with pilot==null (manual connect), exactly the config the user edited/last saved
        // still goes out. The TCP probe inside holdoverFront() runs on the UI thread, bounded by
        // AutoPilot.PROBE_TIMEOUT_MS (3 s), exactly like the Java original (check 34j pins it).
        if (::pilot.isInitialized && pilot.transport() == AutoPilot.Transport.NONE) {
            front = pilot.holdoverFront()
            Log.log(if (Config.LOOPBACK_HOST == front.torHost)
                activity.getString(R.string.log_front_local, front.torHost, front.torPort)
            else
                activity.getString(R.string.log_front_public, front.torHost, front.torPort))
        }
        TunnelService.pendingConfig = front
        val i = Intent(activity, TunnelService::class.java)
        i.action = "android.net.VpnService"
        // API 26+: startForegroundService only, the service calls startForeground() itself
        if (android.os.Build.VERSION.SDK_INT >= 26) activity.startForegroundService(i) else activity.startService(i)
        // specifically setEnabled(true): after a manual "Disconnect" the autopilot is off,
        // and a plain start() would leave it in the "stop everything" state
        if (::pilot.isInitialized) pilot.setEnabled(true)
        Log.log(activity.getString(R.string.log_vpn_started))
        refresh()
    }

    /** qva-pctp: words for TorProbe.portState() so the post-stop line cannot call a wedged
     *  (timed-out) front "released" - the lie the old portFree()-based line told. */
    private fun pcStateWord(s: Char): String {
        return if (s == 'r') activity.getString(R.string.pc_released)
        else if (s == 'b') activity.getString(R.string.pc_bound) else activity.getString(R.string.pc_unknown)
    }

    fun disconnectVpn() {
        // qva-pctp: the whole stop belongs on runHeavy's worker thread (libtor's SIGTERM wait is
        // ~10 s); the click just hands over the command and refresh() runs when the worker ends.
        if (stopInFlight) {
            Log.log(activity.getString(R.string.log_stop_inflight))
            return
        }
        // qva-pctp: stamp the tap with the connect generation it belongs to.
        val g = connectGen
        stopInFlight = true
        Log.log(activity.getString(R.string.log_stopping))   // the ~10 s wait lives on the worker; without this the panel just looks frozen
        runHeavy("vpn-stop") {
            // qva-pctp (review P1): runHeavy swallows every exception, so clearing stopInFlight
            // has to live in a finally.
            try {
                // Which SOCKS port libtor actually bound is readable only while it is still up,
                // and a qva-8dtf rebind off a taken 9050 moves it elsewhere, so read it before
                // anything below tears the front down.
                val pcSkt = if (::tor.isInitialized) tor.localSocksPort() else Config.DEFAULT_TOR_PORT
                // qva-pctp (review P1): the generation gate must cover pilot.setEnabled(false) too.
                if (connectGen == g) {
                    // First we switch off the automation: otherwise its next tick() after 20 s
                    // would raise the tunnel again against the user command.
                    // qva-evph (variant A): the cancel-check lambda re-evaluates the generation
                    // live inside AutoPilot.stopAll() right before the SIGTERM.
                    if (::pilot.isInitialized) pilot.setEnabled(false) { connectGen != g }
                    // setEnabled(false) is the ~10 s wait a Connect can land inside, so the
                    // teardown keeps its own generation gate (the qva-pctp one).
                    if (connectGen == g) {
                        TunnelService.instance?.stopVpn()
                        activity.stopService(Intent(activity, TunnelService::class.java))
                        // qva-pctp: whether libtor really let go of its loopback listeners cannot
                        // be read rootless, so the app reports it. 'r' released, 'b' still bound,
                        // 'u' the probe itself timed out - never written as "released".
                        val pcT0 = System.currentTimeMillis()
                        var pcSocks = TorProbe.portState(pcSkt)
                        var pcCtrl = TorProbe.portState(Config.DEFAULT_CONTROL_PORT)
                        var i = 0
                        while (i < POST_STOP_PROBE_ATTEMPTS && (pcSocks != 'r' || pcCtrl != 'r')
                            && System.currentTimeMillis() - pcT0 < POST_STOP_PROBE_DEADLINE_MS) {
                            try {
                                Thread.sleep(POST_STOP_PROBE_INTERVAL_MS)
                            } catch (e: InterruptedException) {
                                break
                            }
                            pcSocks = TorProbe.portState(pcSkt)
                            pcCtrl = TorProbe.portState(Config.DEFAULT_CONTROL_PORT)
                            i++
                        }
                        Log.log(activity.getString(R.string.log_post_stop, pcSkt, pcStateWord(pcSocks),
                            pcStateWord(pcCtrl), (System.currentTimeMillis() - pcT0) / 1000))
                    } else {
                        // the connect that cancelled this stop already turned auto-mode back on in
                        // doConnectVpn(); this worker switched it off first, so put it back.
                        if (::pilot.isInitialized) pilot.setEnabled(true)
                        Log.log(activity.getString(R.string.log_stop_cancelled_restore))
                    }
                } else {
                    Log.log(activity.getString(R.string.log_stop_cancelled_nothing))
                }
            } finally {
                stopInFlight = false
            }
        }
    }

    // ---------- local tor ----------

    fun startLocalTor() {
        runHeavy("tor-start") {
            // qva-0374: local tor is the bundled libtor only - the external-binary (Termux)
            // path field is gone; rebind cfg through setBaseConfig so AutoPilot.base sees it.
            val c = cfg
            setBaseConfig(c)
            val bridges = BridgeStore.loadBridges(activity, "bridges.txt")
            Log.log(Bridges.summary(bridges))
            if (tor.start(c, bridges)) {
                Log.log(activity.getString(R.string.log_tor_up, tor.localSocksPort()))
                checkTorConnection()
            } else {
                Log.log(activity.getString(R.string.log_tor_failed, tor.lastError()))
            }
            refresh()
        }
    }

    fun stopLocalTor() {
        runHeavy("tor-stop") { if (::tor.isInitialized) tor.stop(cfg) }
    }

    /** TorTab bridge buttons: the probe dials every line and the fetch downloads over HTTPS,
     *  so both keep the worker dispatch (qva-vrcp moved it off the composables, labels and
     *  semantics unchanged). */
    fun probeBridges() {
        runHeavy("bridges-probe") { vm.probeBridges() }
    }

    fun fetchBridges() {
        runHeavy("bridges-fetch") { vm.fetchBridges() }
    }

    /** TorTab button: the connectivity check dials sockets, so it runs on a worker. */
    fun startTorCheck() {
        runHeavy("tor-check") { checkTorConnection() }
    }

    /** Item 3: tor is not just up, it really builds circuits */
    private fun checkTorConnection() {
        val base = panelConfig()
        // qva-f3ec item 1: only the HOST is pinned to loopback; the PORT is the one libtor really
        // bound (AutoPilot builds the tunnel with withTorPort(tor.localSocksPort()), same source).
        val c = if (tor.isRunning()) base.withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort()) else base
        val report = tor.connectivityReport(c)
        activity.runOnUiThread { vm.setTorReport(report) }
        Log.log(activity.getString(R.string.log_tor_check, report))
        refresh()
    }

    // ---------- status / diagnostics ----------

    /** qva-3tab: the front the panel must describe. A live tunnel publishes the exact Config it
     *  dials (TunnelService.runningConfig); the controller's own cfg can still be the pre-Save one. */
    private fun panelConfig(): Config {
        val live = TunnelService.runningConfig
        val ts = TunnelService.instance
        return if (ts != null && ts.isRunning() && live != null) live else cfg
    }

    fun diagnose() {
        runHeavy("diag") {
            // qva-f3ec reviewer P1: same shape as checkTorConnection() - with libtor up and no tunnel
            // panelConfig() falls back to cfg, whose torPort is the shipped 9050 while libtor may have
            // rebound; the host stays loopback, the PORT comes from libtor.
            val front = if (tor.isRunning()) panelConfig().withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort()) else panelConfig()
            val out = StringBuilder()
            out.append("config: ").append(cfg).append('\n')
            out.append("LAN relay  ").append(cfg.relayHost).append(':').append(cfg.torPort)
                .append(" -> ").append(open(cfg.relayHost, cfg.torPort)).append('\n')
            out.append("LAN tpws   ").append(cfg.relayHost).append(':').append(cfg.tpwsPort)
                .append(" -> ").append(open(cfg.relayHost, cfg.tpwsPort)).append('\n')
            out.append("public     ").append(cfg.publicHost).append(':').append(cfg.relayTorPort)
                .append(" -> ").append(open(cfg.publicHost, cfg.relayTorPort)).append('\n')
            out.append("public     ").append(cfg.publicHost).append(':').append(cfg.relayTpwsPort)
                .append(" -> ").append(open(cfg.publicHost, cfg.relayTpwsPort)).append('\n')
            out.append("front tor  ").append(front.torHost).append(':').append(front.torPort)
                .append(" -> ").append(open(front.torHost, front.torPort)).append('\n')
            out.append("Tor exit-IP: ").append(TorManager.exitIp(front)).append('\n')
            out.append(activity.getString(R.string.diag_direct_exit)).append(directCheck()).append('\n')
            out.append("DNS stubs: ").append(DnsResolver().stubCount()).append('\n')
            activity.runOnUiThread { vm.setLogText(out.toString()) }
            Log.log(out.toString())
        }
    }

    /** qva-mv4r: the probes themselves moved to data/NetworkDiagnosticsImpl; the ViewModel
     *  turns their outcome into the localized word. */
    private fun open(host: String, port: Int): String = vm.openWord(host, port)

    private fun directCheck(): String = vm.directCheckWord()
}