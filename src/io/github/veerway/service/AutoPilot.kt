package io.github.veerway.service

import android.content.Context
import android.content.Intent
import android.os.Build
import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.domain.decision.AutopilotDecisions
import io.github.veerway.domain.decision.NotificationDecisions
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.TorManager
import java.net.InetSocketAddress
import java.net.Socket
import java.util.function.BooleanSupplier

/**
 * AutoPilot: "LAN detection" + transport selection.
 * At home (home network): Tor is unreachable - the server itself does the job,
 * the app is disabled (state "Tor in LAN..."). Away from home: local Tor
 * inside the app, and if it does not come up - the server's public relay as
 * the transport. If neither works - no tunnel (traffic goes around, but
 * the user is notified instead of a dead VPN).
 */
class AutoPilot(
    private val ctx: Context?,
    base: Config,
    private val tor: TorManager?,
    rules: Rules,
    private val bridgesAsset: String,
) {

    enum class Transport { LAN_RELAY, LOCAL_TOR, PUBLIC_RELAY, NONE }

    @Volatile
    private var lastBootstrapPct = -1

    @Volatile
    private var lastBootstrapAt = 0L

    /** When pct == -1 (ControlPort yields no parseable phase) was first seen; 0 = not
     *  observing. The unknown-percent fallback budget counts from here, NOT from
     *  lastBootstrapAt: that one starts at 0, so a first-tick -1 would fall back
     *  immediately, before bootstrap had any chance. */
    @Volatile
    private var unknownPctSince = 0L

    // Replaced by setBase() when the UI saves creds
    @Volatile
    private var base: Config = base

    // Replaced by setRules() when a switchy import adopts a new table
    @Volatile
    private var rules: Rules = rules

    // The memory of the last transport that worked (SharedPreferences store
    // under Rules.PREF_STORE). Read once per start() by the fast path in tick().
    // A null ctx only happens for the oracle's null-ctx pilot - then there is no
    // store and no memory; the fast path is skipped and rememberGood() is a no-op.
    private val lastGood: LastGoodTransport? = ctx?.let { LastGoodTransport(Rules.prefs(it)) }

    // Background transition notifications (Tor milestones, home/relay mode).
    // Null only for the oracle's null-ctx pilot - then every notify call is a no-op.
    private val notifs: TransitionNotifier? = ctx?.let { TransitionNotifier(it) }

    @Volatile
    private var loop: Thread? = null

    @Volatile
    private var pctLoop: Thread? = null

    @Volatile
    private var enabled = true

    @Volatile
    private var stopped = false

    /** The runMain-once reason is logged ONCE, not every 20 s tick (the same tick
     *  later overwrites `state` with the relay line, so a per-tick write alternates in the UI). */
    @Volatile
    private var gaveUpLogged = false

    /** The fast path is consulted on the FIRST tick after start() only - a
     *  later tick belongs to the full search, whose result already supersedes the memory. */
    @Volatile
    private var lastGoodTried = false

    @Volatile
    private var state = "не запущен"

    @Volatile
    private var transport = Transport.NONE

    @Volatile
    private var active: Config? = null

    companion object {

        private const val CHECK_INTERVAL_MS = 20_000
        private const val STALL_MS = 120_000
        private const val PROBE_TIMEOUT_MS = 3000

        /** The predicate body lives in domain/decision/AutopilotDecisions (pure,
         *  unit-testable); these statics stay as the oracle-pinned seam and delegate 1:1. */
        @JvmStatic
        fun sameTunnel(wanted: Config?, running: Config?): Boolean =
            AutopilotDecisions.sameTunnel(wanted, running)

        @JvmStatic
        fun cancelledByNewerConnect(cancelCheck: BooleanSupplier?): Boolean =
            AutopilotDecisions.cancelledByNewerConnect(cancelCheck)

        @JvmStatic
        fun lanRedirect(cfg: Config?): Boolean = AutopilotDecisions.lanRedirect(cfg)

        private fun tcpOpen(host: String, port: Int, timeoutMs: Int): Boolean {
            return try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), timeoutMs)
                    true
                }
            } catch (e: Exception) {
                false
            }
        }
    }

    /** Save in the UI must hand AutoPilot the refreshed Config. Without this the
     *  tunnel kept the pair captured in MainActivity.onCreate and SOCKS creds were inert until
     *  the whole process restarted. A null argument is IGNORED - a null base would
     *  NPE on every 20 s tick (run()'s catch only logs it) and stop the pilot for good. */
    fun setBase(cfg: Config?) {
        if (cfg == null) return
        base = cfg
    }

    /** A switchy import replaces the rules table (RulesUseCase.adopt): the pilot must
     *  route, learn and publish the imported table instead of the instance captured at
     *  construction. Mirrors setBase() - a null argument is IGNORED. */
    fun setRules(rules: Rules?) {
        if (rules == null) return
        this.rules = rules
    }

    fun start() {
        if (loop != null || stopped) return
        // Every start()/reconnect (doConnectVpn -> setEnabled(true)) gets one
        // fast-path attempt: the remembered transport is tried FIRST on the first tick.
        lastGoodTried = false
        val l = Thread({ run() }, "veerway-autopilot")
        l.isDaemon = true
        loop = l
        l.start()
        // The bootstrap percent is updated more often than the full check cycle (20 s),
        // otherwise the UI shows a stale number.
        val pc = Thread({
            val local = base.withTorHost(Config.LOOPBACK_HOST)
            while (!stopped && !Thread.currentThread().isInterrupted) {
                try {
                    if (tor != null && tor.isRunning()) {
                        val p = tor.bootstrapPercent(local)
                        if (p > lastBootstrapPct) {
                            lastBootstrapPct = p
                            lastBootstrapAt = System.currentTimeMillis()
                            noteBootstrapPct(p)   // Milestone dedup + post
                        }
                    }
                } catch (ignored: Throwable) {
                }
                // The sleep sits OUTSIDE the work try: a caught Throwable must still
                // back off, or a persistent throw (the null-tor seam's NPE) spins
                // this thread at 100% CPU instead of polling every 10 s.
                try {
                    Thread.sleep(10000)
                } catch (e: InterruptedException) {
                    return@Thread
                }
            }
        }, "veerway-bootstrap-pct")
        pc.isDaemon = true
        pctLoop = pc
        pc.start()
    }

    fun setEnabled(v: Boolean) {
        setEnabled(v, null)
    }

    /**
     * cancelCheck is re-evaluated inside stopAll() RIGHT BEFORE the
     * SIGTERM (TorLibProcess.stop), not only at the caller's generation gate. The old race:
     * doConnectVpn() passed the check, then stopAll() ran its LAN/Tor probes (up to ~9 s of
     * blocking I/O) before touching libtor, so a newer connect landing in that window could
     * still lose the tor it had just raised. cancelCheck is null for every legacy caller.
     */
    fun setEnabled(v: Boolean, cancelCheck: BooleanSupplier?) {
        enabled = v
        if (!v) {
            stopAll("Авто-режим выключен вручную", cancelCheck)
            val l = loop
            loop = null
            l?.interrupt()           // we really stop the loop
            val pc = pctLoop
            pctLoop = null
            pc?.interrupt()
        } else {
            stopped = false
            start()
        }
    }

    /** Full autopilot stop: loop, percent thread, transport and tunnel - the explicit
     *  teardown primitive. It is NOT an Activity-lifecycle hook: the pilot is a
     *  process-scoped singleton (MainController.buildPilot), so an Activity teardown no
     *  longer calls this - stopVpn/halt-libtor run only on the user's explicit disconnect
     *  (via setEnabled(false)/stopAll) or when the process itself dies. With the singleton,
     *  "no old pilot outliving recreation" holds by construction: there is never a second
     *  instance to compete with the new one. */
    fun stop() {
        stopped = true
        enabled = false
        val l = loop
        loop = null
        l?.interrupt()
        val pc = pctLoop
        pctLoop = null
        pc?.interrupt()
        stopAll("Автопилот остановлен")
    }

    fun isEnabled(): Boolean = enabled

    /** Tor bring-up percent (0..100), -1 if Tor is not running */
    fun bootstrapPercent(): Int = if (tor != null && tor.isRunning()) lastBootstrapPct else -1

    fun transport(): Transport = transport

    fun activeConfig(): Config = active ?: base

    fun state(): String = state

    /** The front to publish when the pilot has NO transport up (active == null,
     *  transport == NONE). MainActivity must keep showing something: the last working front
     *  (holdover), not a default that has never been proven reachable.
     *  The remembered transport is consulted FIRST (tick() fast path); the
     *  holdover chain below stays as the fallback for a cold memory / a miss.
     *  The connect press dispatches this on the runHeavy worker (MainController
     *  doConnectVpn), never on the UI thread: the loopbackUsable overload below may
     *  block on a TCP probe, so the no-arg form must not be called from a click handler. */
    fun holdoverFront(): Config {
        // tor.isRunning() only means libtor's thread is alive (TorManager.kt:80).
        // A 0% tor that has never finished bootstrap is not a usable front, yet the old
        // `tor.isRunning()` check let the UI publish a loopback:9050 front that cannot carry a
        // single packet - and the branch at :255-257 re-stamps lastBootstrapPct/lastBootstrapAt
        // with 100 there, so even the STALL_MS freshness guard read "fresh". The fast-path
        // memory (rememberGood) is only written on a confirmed circuit, so require the same
        // confirmation here before trusting the loopback front.
        val loopbackUsable = tor != null && tor.isRunning()
                && lastBootstrapPct == 100 && System.currentTimeMillis() - lastBootstrapAt < STALL_MS
        if (tor != null && tor.isRunning() && !loopbackUsable) {
            Log.log("autopilot: libtor слушает 127.0.0.1, но circuit: OK не подтверждён — "
                    + "loopback-фронт не публикуем, пробуем публичный релей")
        }
        return holdoverFront(loopbackUsable)
    }

    /** `loopbackUsable` is a parameter (and this the public form) because the oracle
     *  cannot construct a TorManager (its constructor is private) nor fake tor.isRunning() -
     *  it can only exercise the pure logic under an explicit verdict.
     *  This method runs on the connect's runHeavy worker, NOT the UI thread (check 34j
     *  pins that split), so the probe may keep the existing budgets: PROBE_TIMEOUT_MS
     *  (3 s, like the tick probes) and relayTorPort (the port tick step 3 / tryPublicRelay()
     *  (:314) deliberately keeps 6000 for). */
    fun holdoverFront(loopbackUsable: Boolean): Config {
        val relay = base.withRelayHost(base.publicHost)
        if (!loopbackUsable) {
            // Without libtor the honest default is the PUBLIC relay - but that
            // verdict is only sound if the relay is actually reachable: tick step 3 only ever
            // probes relayTorPort (8443), so a 0% tor used to publish the loopback:9050 front
            // even when torHost:9050 (the SOCKS proxy) was the only thing up. Probe it first;
            // on a miss keep the previous front instead of publishing an unconfirmed one.
            if (!tcpOpen(base.publicHost, base.torPort, PROBE_TIMEOUT_MS)) {
                Log.log("autopilot: публичный релей " + base.publicHost + ":" + base.torPort
                        + " не отвечает на TCP-пробу (" + PROBE_TIMEOUT_MS / 1000
                        + " с) — loopback-фронта нет, публикуем прежний "
                        + base.torHost + ":" + base.torPort + ", исправится на следующем тике")
                return base
            }
            return relay
        }
        // Libtor may have rebound off a taken 9050; the front must carry its real port.
        val socks = if (tor != null) tor.localSocksPort() else base.torPort
        return relay.withTorHost(Config.LOOPBACK_HOST).withTorPort(socks)
    }

    private fun run() {
        while (!stopped && !Thread.currentThread().isInterrupted) {
            try {
                if (!enabled) stopAll("Авто-режим выключен")
                else tick()
            } catch (e: Exception) {
                state = "ошибка: " + e.message
                Log.log("autopilot: " + e.message)
            }
            try {
                Thread.sleep(CHECK_INTERVAL_MS.toLong())
            } catch (e: InterruptedException) {
                return
            }
        }
    }

    /** A disable/stop (setEnabled(false), stop()) or a raw interrupt landing while
     *  tick() sits inside a blocking probe: those only interrupt the sleep BETWEEN
     *  ticks, so every probe outcome re-checks before it raises anything - otherwise
     *  a mid-tick disable finishes the tick and raises the tunnel after stopAll()
     *  already returned. */
    private fun disableLanded(): Boolean =
        !enabled || stopped || Thread.currentThread().isInterrupted

    private fun tick() {
        // Fast path - the FIRST tick after start() tries the remembered
        // transport first (short probe inside the existing budgets); a miss falls through
        // to the full search below, whose success overwrites the memory.
        if (!lastGoodTried) {
            lastGoodTried = true
            if (tryLastGood()) return
        }
        // 1. at home - configurable behavior: STOP shuts the app down (historic
        //    behavior), REDIRECT keeps the tunnel and redirects traffic to the LAN proxy.
        val lanUp = tcpOpen(base.relayHost, base.torPort, PROBE_TIMEOUT_MS)
        if (disableLanded()) return
        if (lanUp) {
            lanRelayUp()
            return
        }

        // 2. outside the LAN: local tor inside the app - a null-tor pilot (the
        // oracle seam) has no libtor to raise or probe and falls to the relay
        val local = base.withRelayHost(base.publicHost).withTorHost(Config.LOOPBACK_HOST)
        if (tor != null && !tor.isRunning()) {
            // Gate: libtor does exactly ONE runMain() per process. The second
            // start() only re-binds SOCKS (or not), but runMain() never comes back -
            // bootstrap stays at 0% forever and the pilot keeps "raising" a dead tor.
            // Then the relay must not be probed repeatedly either: the reason
            // is logged once and the transport falls through to PUBLIC_RELAY.
            if (tor.libRunMainDone()) {
                // Sticky reason - setState/Log happen on the first tick only; the
                // transport still falls through to PUBLIC_RELAY on this same tick (step 3).
                if (!gaveUpLogged) {
                    gaveUpLogged = true
                    setState("вне LAN: libtor уже завершила runMain() в этом процессе — "
                            + "Tor нельзя запустить второй раз, нужен полный перезапуск "
                            + "приложения (Veerway); публичный релей работает как прежде")
                }
            } else {
                lastBootstrapPct = -1
                unknownPctSince = 0L   // A fresh bootstrap cycle: the unknown budget restarts with it
                noteBootstrapPct(-1)   // A fresh bootstrap cycle may announce again
                // null-ctx seam: no Context to read the asset seed through - the
                // pilot starts libtor bridge-less
                val bridges = ctx?.let { BridgeStore.loadBridges(it, bridgesAsset) } ?: emptyList()
                Log.log(Bridges.summary(bridges)
                        + " (libtor 0.4.9.17 не понимает obfs4/webtunnel — их фильтрует TorLibProcess)")
                if (disableLanded()) return
                if (!tor.start(local, bridges)) {
                    setState("вне LAN: локальный Tor не поднялся — " + tor.lastError())
                }
            }
        }
        if (disableLanded()) return

        if (tor != null && tor.isRunning()) {
            // libtor may have yielded the busy 9050 and taken 9150/9151 - the tunnel and
            // connectivity check must go to the actual SOCKS port.
            val localSocks = local.withTorPort(tor.localSocksPort())
            val report = tor.connectivityReport(localSocks)
            if (disableLanded()) return
            // The readiness sign is an established circuit via ControlPort, not an HTTP probe
            // via ipify: it failed with Tor alive and triggered a false restart.
            val connected = report.contains("circuit: OK")
            if (connected) {
                localTorUp(localSocks, report)
                return
            }
            // bootstrap phase: while tor is gaining percent - we do not kill and do not switch
            val pct = tor.bootstrapPercent(local)
            val now = System.currentTimeMillis()
            if (pct >= 0) unknownPctSince = 0L   // A readable percent restarts the unknown budget below
            if (pct > lastBootstrapPct) {
                lastBootstrapPct = pct
                lastBootstrapAt = now
                noteBootstrapPct(pct)   // Milestone dedup + post
                setState("локальный Tor поднимается: bootstrap $pct% — ждем цепи")
                return
            }
            if (pct >= 0 && pct < 100 && now - lastBootstrapAt > STALL_MS) {
                // Bootstrap STALLED below 100% for STALL_MS. Stopping libtor here
                // is a trap: runMain() is once per process, so ONE stall made Tor
                // unreachable for the rest of the process. Do NOT stop - fall back to the
                // public relay; the next tick keeps watching the same libtor.
                setState("bootstrap завис на $pct% — держим libtor (runMain один на "
                        + "процесс), пробуем публичный релей")
                lastBootstrapPct = -1
                noteBootstrapPct(-1)   // The stalled cycle ends - re-arm the milestones
                tryPublicRelay()
                return
            }
            if (pct < 0) {
                // -1: ControlPort yields no parseable phase. Neither branch above fires for
                // it, so the pilot would report "bootstrap ?" and return every tick - the
                // public-relay fallback the STALL_MS policy exists for would never be
                // reached. Same budget and same fallback as the <100 stall branch (libtor
                // stays up - runMain() is once per process), but the clock counts from the
                // FIRST unknown tick: reusing lastBootstrapAt (starts at 0) would fall
                // back on the very first tick, before bootstrap had any chance.
                if (unknownPctSince == 0L) unknownPctSince = now
                if (now - unknownPctSince > STALL_MS) {
                    setState("bootstrap-фаза не читается — держим libtor (runMain один на "
                            + "процесс), пробуем публичный релей")
                    lastBootstrapPct = -1
                    noteBootstrapPct(-1)   // The unknown cycle ends - re-arm like the stall branch
                    unknownPctSince = 0L   // The next -1 tick starts a fresh budget
                    tryPublicRelay()
                    return
                }
            }
            setState("локальный Tor поднят, bootstrap " + (if (pct < 0) "?" else "$pct%") + ": "
                    + report.replace("\n", " | "))
            return
        }

        // 3. server public relay as the transport
        if (tryPublicRelay()) return
        if (disableLanded()) return

        transport = Transport.NONE
        active = null
        stopAll("вне LAN: ни локальный Tor, ни публичный релей не соединяются — транспорт не выбран")
    }

    /** The LAN-success handling of tick step 1, extracted verbatim so the
     *  fast path (tryLastGood) can reuse it after its own short LAN probe. */
    private fun lanRelayUp() {
        transport = Transport.LAN_RELAY
        noteTransport(Transport.LAN_RELAY)   // Home-mode transition event
        rememberGood(Transport.LAN_RELAY)
        if (lanRedirect(base)) {
            active = base
            applyPrivateDomainRule(true)
            val where = if (base.homeName.isEmpty()) "" else "«" + base.homeName + "»"
            if (startTunnel(base)) {
                setState("дома$where: трафик переадресован на LAN-прокси "
                        + base.relayHost + ":" + base.torPort + " — VPN не выключаем")
            } else {
                setState("дома$where: LAN-прокси доступен, но туннель не поднялся "
                        + "(нужно согласие Android на VPN)")
            }
            return
        }
        stopAll("Tor в LAN доступен (" + base.relayHost + ":" + base.torPort
                + ") — сервер всё делает сам, приложение выключено")
        // after stopAll: it resets transport to NONE - we return LAN_RELAY
        transport = Transport.LAN_RELAY
        noteTransport(Transport.LAN_RELAY)   // Home-mode transition event
        applyPrivateDomainRule(true)
    }

    /** The LOCAL_TOR success handling of tick step 2 (circuit confirmed),
     *  extracted verbatim so the fast path (tryLastGood) can reuse it. */
    private fun localTorUp(localSocks: Config, report: String) {
        lastBootstrapPct = 100
        lastBootstrapAt = System.currentTimeMillis()   // otherwise stall fired at 100%
        noteBootstrapPct(100)   // Circuit OK is the honest "Tor ready" - dedup keeps it once
        transport = Transport.LOCAL_TOR
        noteTransport(Transport.LOCAL_TOR)   // Remote-mode transition event
        rememberGood(Transport.LOCAL_TOR)
        active = localSocks
        applyPrivateDomainRule(false)
        if (startTunnel(localSocks)) {
            setState("вне LAN: локальный Tor соединяется — " + report.replace("\n", " | "))
            return
        }
        setState("Tor соединяется, но туннель не поднялся (нужно согласие Android на VPN)")
    }

    /** Fast path - try ONLY the remembered transport, once per start().
     *  Every branch validates before use (the memory can be stale: the remembered LAN
     *  proxy may be down, the remembered public relay may be blocked), so a miss falls
     *  through to the full search in tick() instead of raising a dead tunnel.
     *  Returns true when a transport is up; false -> run the full search. */
    private fun tryLastGood(): Boolean {
        if (lastGood == null) return false   // null-ctx pilot (oracle seam): no memory to try
        val last = lastGood.load()
        if (last == null || last.isEmpty()) return false
        var ok: Boolean
        if (Transport.LAN_RELAY.name == last) {
            // LAN_RELAY is only valid at home - validate-before-use by probe is the whole
            // context handling (ticket item 4): outside home this probe just fails in 3 s.
            ok = tcpOpen(base.relayHost, base.torPort, PROBE_TIMEOUT_MS)
            if (disableLanded()) return false
            if (ok) lanRelayUp()
        } else if (Transport.PUBLIC_RELAY.name == last) {
            ok = tcpOpen(base.publicHost, base.relayTorPort, PROBE_TIMEOUT_MS)
            if (disableLanded()) return false
            // the probe only proves the port answers - the helper can still refuse
            // (its own probe, the tunnel raise), so its verdict is the branch's verdict
            ok = if (ok) tryPublicRelay() else false
        } else if (Transport.LOCAL_TOR.name == last) {
            // libtor cannot be TCP-probed while it is down and a cold bring-up IS the full
            // search: the memory only short-circuits an already-running libtor with a circuit.
            val localSocks = if (tor != null && tor.isRunning())
                base.withRelayHost(base.publicHost).withTorHost(Config.LOOPBACK_HOST)
                    .withTorPort(tor.localSocksPort())
            else null
            if (localSocks != null && tor != null) {
                val report = tor.connectivityReport(localSocks)
                if (disableLanded()) return false
                ok = report.contains("circuit: OK")
                if (ok) localTorUp(localSocks, report)
            } else {
                ok = false
            }
        } else {
            ok = false   // unknown/corrupt name: treat the memory as absent
        }
        if (ok) {
            Log.log("autopilot: использую сохранённый транспорт $last"
                    + " (быстрый путь)")
            return true
        }
        Log.log("autopilot: сохранённый транспорт $last не подтвердился пробой "
                + "(записан " + (if (lastGood.savedAt() > 0) lastGood.savedAt() else "?")
                + ") — полный поиск")
        return false
    }

    /** Record a working transport for the next connect's fast path. Only
     *  written when the memory actually changes: tick() re-confirms a working transport
     *  every 20 s, and an unconditional write would hit the disk on every tick. */
    private fun rememberGood(t: Transport) {
        if (lastGood == null) return   // null-ctx pilot (oracle seam): nothing to remember
        if (t.name != lastGood.load()) lastGood.save(t.name)
    }

    /** The public-relay probe of tick step 3, shared with the bootstrap-stall
     *  branch. Returns true only when the tunnel is up on the relay. */
    private fun tryPublicRelay(): Boolean {
        if (!tcpOpen(base.publicHost, base.relayTorPort, 6000)) {
            if (disableLanded()) return false
            setState("вне LAN: публичный релей " + base.publicHost + ":" + base.relayTorPort
                    + " не отвечает — транспорт не выбран")
            return false
        }
        if (disableLanded()) return false
        val relay = base.withRelayHost(base.publicHost)
        active = relay
        transport = Transport.PUBLIC_RELAY
        noteTransport(Transport.PUBLIC_RELAY)   // Remote-mode transition event
        rememberGood(Transport.PUBLIC_RELAY)
        applyPrivateDomainRule(false)
        if (startTunnel(relay)) {
            setState("вне LAN: транспорт — публичный SNI-релей " + base.publicHost + ":" + base.relayTorPort)
            return true
        }
        setState("релей снаружи доступен, но туннель не поднялся (нужно согласие на VPN)")
        return false
    }

    /** The private domain (cfg.privateDomain, default .example.com placeholder): in the LAN -
     *  direct access, outside the LAN - via Tor/relay. The rule is looked up in the merged
     *  table and its route is switched in place; if there is no rule - it is added. */
    private fun applyPrivateDomainRule(inLan: Boolean) {
        val domain = base.privateDomain
        val r = rules.find(domain)
        if (r == null) {
            rules.add(if (inLan) Rules.Route.DIRECT else Rules.Route.RELAY_TOR, domain,
                if (inLan) "локальные сервисы (LAN)" else "вне LAN — через Tor")
            return
        }
        r.route = if (inLan) Rules.Route.DIRECT else Rules.Route.RELAY_TOR
        Log.log("правило $domain -> " + Rules.routeName(r.route) + (if (inLan) " (LAN)" else " (вне LAN)"))
    }

    private fun startTunnel(activeCfg: Config): Boolean {
        var t = TunnelService.instance
        if (t == null) {
            // The service may not have started yet (e.g. right after app launch):
            // we start it ourselves, otherwise autopilot will never enable the tunnel.
            try {
                val i = Intent(ctx, TunnelService::class.java)
                i.setAction("android.net.VpnService")
                // TunnelService calls startForeground() in onStartCommand, so
                // on API 26+ it must be startForegroundService - otherwise a background
                // start may be forbidden (IllegalStateException / process kill).
                if (Build.VERSION.SDK_INT >= 26) {
                    ctx!!.startForegroundService(i)
                } else {
                    ctx!!.startService(i)
                }
                var k = 0
                while (k < 25 && TunnelService.instance == null) {
                    Thread.sleep(200)
                    k++
                }
            } catch (e: Exception) {
                Log.log("autopilot: TunnelService не стартовал — $e")
            }
            t = TunnelService.instance
        }
        if (t == null) return false          // without Android consent the service is not running
        // One startTunnel() is ONE logical tunnel operation - the system may see a
        // stopVpn()+startVpn() pair inside it (a rebuild under a new front). The VPN posts
        // are paused for the duration and the NET change is posted once afterwards, so a
        // rebuild never reads as a VPN-off + VPN-on spam pair. Semantics unchanged: the
        // same sameTunnel()/stopVpn()/startVpn() sequence still runs.
        val wasUp = t.isRunning()
        TunnelService.pauseNotifs()
        val result: Boolean
        try {
            if (t.isRunning()) {
                if (sameTunnel(activeCfg, TunnelService.runningConfig)) return true
                // the tunnel is up with the old configuration (e.g. the LAN tor address):
                // without recreation traffic would go to the dead 192.0.2.161:9050
                Log.log("autopilot: пересоздаю туннель под " + activeCfg.torHost + ":" + activeCfg.torPort)
                t.stopVpn()
            }
            TunnelService.pendingRules = rules
            TunnelService.pendingConfig = activeCfg
            result = t.startVpn(rules, activeCfg)
            if (!result) Log.log("autopilot: startVpn не удался (нет согласия Android на VPN?)")
        } finally {
            TunnelService.resumeNotifs()
        }
        if (notifs != null && t.isRunning() != wasUp) notifs.postVpn(t.isRunning())
        return result
    }

    private fun setState(s: String) {
        if (s != state) {
            state = s
            Log.log("autopilot: $s")
            // The ongoing FGS notification carries the live state text; the push
            // runs on the pilot thread (never the UI thread) and is a no-op without a service.
            TunnelService.pushStatus(s)
        }
    }

    /** Feeds the bootstrap percent into the notification dedup tracker and
     *  posts the crossed milestone (25/50/75/100). Runs on the pilot/pct threads only. */
    private fun noteBootstrapPct(pct: Int) {
        if (notifs == null) return
        val m = notifs.torMilestone(pct)
        if (m >= 0) notifs.postTorMilestone(m)
    }

    /** Feeds a transport change into the home/remote dedup tracker; a flip
     *  (LAN_RELAY <-> LOCAL_TOR/PUBLIC_RELAY) posts the mode notification. NONE carries
     *  no information and never fires. */
    private fun noteTransport(t: Transport) {
        if (notifs == null) return
        val home = NotificationDecisions.homeOf(t.name)
        if (home != null && notifs.noteHome(home)) notifs.postMode(home, t)
    }

    private fun stopAll(why: String) {
        stopAll(why, null)
    }

    private fun stopAll(why: String, cancelCheck: BooleanSupplier?) {
        val t = TunnelService.instance
        val was = (t != null && t.isRunning()) || tor?.isRunning() == true
        if (t != null && t.isRunning()) t.stopVpn()
        if (tor != null && tor.isRunning()) {
            // The generation re-check sits HERE, between the caller's gate and the
            // SIGTERM - the only window where a newer connect can land and still lose libtor.
            if (cancelledByNewerConnect(cancelCheck)) {
                Log.log("autopilot: SIGTERM пропущен — пока шёл stopAll(), пришёл более свежий connect; туннель принадлежит ему")
            } else {
                tor.stop(base)
            }
        }
        transport = Transport.NONE
        active = null
        state = why
        if (was) Log.log("autopilot: $why")
    }
}