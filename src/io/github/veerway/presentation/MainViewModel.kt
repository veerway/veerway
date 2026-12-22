package io.github.veerway.presentation

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.veerway.R
import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.core.RemoteSettings
import io.github.veerway.core.Rules
import io.github.veerway.domain.model.Transport
import io.github.veerway.domain.repository.AutopilotGateway
import io.github.veerway.domain.repository.BridgeRepository
import io.github.veerway.domain.repository.LocalTorGateway
import io.github.veerway.domain.repository.NetworkDiagnostics
import io.github.veerway.domain.repository.SettingsFetcher
import io.github.veerway.domain.repository.TunnelGateway
import io.github.veerway.domain.usecase.RulesUseCase
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * The panel's ViewModel - every piece of state the old MainActivity owned as
 * 20+ `mutableStateOf` fields lives here in one [UiState] snapshot, and every handler the
 * tabs used to inline (rules table, bridges, auto-mode flag, the 3 s tick, refresh()) is
 * a method here. The Activity keeps only the oracle-pinned orchestration (connect/disconnect
 * generations, consent flow, runHeavy workers) and observes [ui].
 *
 * Threading matches the original exactly: [startTick]/[refresh] run on the main dispatcher
 * (the old Handler postDelayed loop), while the runHeavy workers call the bridge handlers
 * directly - the old code already wrote mutableStateOf from those worker threads.
 *
 * The hand-rolled plumbing is gone - this is now a vendored androidx.lifecycle.
 * ViewModel: the tick loop runs on the vendor viewModelScope (same Main dispatcher as the
 * old manual SupervisorJob scope), and teardown moved from the Activity's manual destroy()
 * call to onCleared(), which the ViewModelStore owner invokes on destroy.
 */
// @JvmOverloads keeps the historic 8-arg Java construction (UiTest) compiling;
// the trailing params are the seams the Activity injects (LAN settings file, import rebind).
class MainViewModel @JvmOverloads constructor(
    private val strings: StringProvider,
    private val config: () -> Config,
    private val autopilot: AutopilotGateway,
    private val tunnel: TunnelGateway,
    private val localTor: LocalTorGateway,
    private val bridges: BridgeRepository,
    private val rulesUseCase: RulesUseCase,
    private val net: NetworkDiagnostics,
    private val settingsFetcher: SettingsFetcher? = null,
    /** Rebinds cfg + persists + mirrors the merged net fields - set by the
     *  Activity (setBaseConfig/saveNetSettings/setNetFields); called from the fetch worker. */
    private val netApplier: ((Config) -> Unit)? = null,
    /** Rebinds the process-scoped rules copies (MainController.rebindRules) - set by the
     *  Activity; called from importSwitchy after the use case adopted a new table. */
    private val rulesAdopted: ((Rules) -> Unit)? = null,
) : ViewModel() {

    private var tickJob: Job? = null

    private val _ui = MutableStateFlow(UiState())
    val ui: StateFlow<UiState> = _ui

    /** Bridges for the oracle-pinned `socksUserText.value` spelling in the Tor tab. */
    val socksUserField = StringField({ ui.value.socksUser }, { v -> _ui.update { it.copy(socksUser = v) } })
    val socksPassField = StringField({ ui.value.socksPass }, { v -> _ui.update { it.copy(socksPass = v) } })

    /** The live rule table (a switchy import replaces it); the Activity's pinned
     *  `TunnelService.pendingRules = rules` reads through this. */
    val rules: Rules get() = rulesUseCase.current

    // ---------- lifecycle ----------

    /** Live update of the bootstrap percent: like in the Java original - first tick after 1 s,
     *  then every 3 s; onPause cancels, onResume restarts. */
    fun startTick() {
        if (tickJob != null) return
        tickJob = viewModelScope.launch {
            delay(1000)
            while (isActive) {
                refresh()
                delay(3000)
            }
        }
    }

    fun stopTick() {
        tickJob?.cancel()
        tickJob = null
    }

    /** The ViewModelStore owner (the Activity) calls this on destroy; the vendor
     *  viewModelScope is cancelled right after, so only the tick bookkeeping is left here. */
    override fun onCleared() {
        stopTick()
    }

    // ---------- init from the Activity (onCreate) ----------

    fun setVersionInfo(name: String, code: Int) {
        _ui.update { it.copy(versionName = name, versionCode = code) }
    }

    /** Placeholder hints are localized; the Activity fills them once its context
     *  is attached, before the first recomposition frame. */
    fun setFieldHints(addDomainHint: String, switchyHint: String) {
        _ui.update { it.copy(addDomain = addDomainHint, switchy = switchyHint) }
    }

    fun setSocksFields(user: String, pass: String) {
        _ui.update { it.copy(socksUser = user, socksPass = pass) }
    }

    fun setNetFields(c: Config) {
        _ui.update { it.copy(
            homeName = c.homeName,
            relayHost = c.relayHost,
            publicHost = c.publicHost,
            torPort = c.torPort.toString(),
            tpwsPort = c.tpwsPort.toString(),
            relayTorPort = c.relayTorPort.toString(),
            relayTpwsPort = c.relayTpwsPort.toString(),
            lanRedirectOn = c.lanMode == Config.LanMode.REDIRECT) }
    }

    fun initBridges() {
        _ui.update { it.copy(bridgesText = bridges.loadRaw()) }
    }

    // ---------- field edits ----------

    fun onBridgesChanged(s: String) { _ui.update { it.copy(bridgesText = s) } }
    fun onAddDomainChanged(s: String) { _ui.update { it.copy(addDomain = s) } }
    fun onAddRouteChanged(i: Int) { _ui.update { it.copy(addRouteIdx = i) } }
    fun onSwitchyChanged(s: String) { _ui.update { it.copy(switchy = s) } }
    fun onHomeNameChanged(s: String) { _ui.update { it.copy(homeName = s) } }
    fun onRelayHostChanged(s: String) { _ui.update { it.copy(relayHost = s) } }
    fun onPublicHostChanged(s: String) { _ui.update { it.copy(publicHost = s) } }
    fun onTorPortChanged(s: String) { _ui.update { it.copy(torPort = s) } }
    fun onTpwsPortChanged(s: String) { _ui.update { it.copy(tpwsPort = s) } }
    fun onRelayTorPortChanged(s: String) { _ui.update { it.copy(relayTorPort = s) } }
    fun onRelayTpwsPortChanged(s: String) { _ui.update { it.copy(relayTpwsPort = s) } }
    fun onLanRedirectChanged(on: Boolean) { _ui.update { it.copy(lanRedirectOn = on) } }

    // ---------- LAN settings-file pull (Network tab) ----------

    fun onSettingsUrlChanged(s: String) { _ui.update { it.copy(settingsUrl = s) } }

    /** the Activity fills the field from the persisted pref in onCreate */
    fun setSettingsUrl(url: String) { _ui.update { it.copy(settingsUrl = url, settingsStatus = "") } }

    /** The Network-tab "Fetch" handler - runs on a runHeavy worker (the network
     *  I/O must never touch the UI thread; the click handler only dispatches). Every
     *  failure mode logs a localized line into settingsStatus and leaves the table and
     *  the net settings untouched (fallback = what is already in effect, no crash).
     *  Success: remote rules merge in place/append (RulesUseCase.mergeRemote), net keys
     *  override per-key through [netApplier], both land in one status line; the "bridges"
     *  key is merged append-only into the saved bridge text and reports its
     *  count in a separate log line. */
    fun fetchRemoteSettings(url: String) {
        fun fail(resId: Int, detail: String) {
            val msg = if (detail.isEmpty()) strings.get(resId) else strings.format(resId, detail)
            _ui.update { it.copy(settingsStatus = msg) }
            Log.log(msg)
        }
        if (url.isEmpty()) { fail(R.string.log_settings_empty_url, ""); return }
        // the LAN guard runs BEFORE any socket: http is only ever allowed inwards
        if (!RemoteSettings.isPrivateHttpUrl(url)) { fail(R.string.log_settings_not_lan, ""); return }
        val fetcher = settingsFetcher
        if (fetcher == null) { fail(R.string.log_settings_fetch_failed, "fetcher unavailable"); return }
        val text = try {
            fetcher.fetch(url)
        } catch (e: Exception) {
            fail(R.string.log_settings_fetch_failed, e.message ?: e.javaClass.simpleName)
            return
        }
        val parsed = try {
            RemoteSettings.parse(text)
        } catch (e: IllegalArgumentException) {
            fail(R.string.log_settings_invalid, e.message ?: "")
            return
        }
        var rulesChanged = 0
        val remoteRules = parsed.rules
        if (remoteRules != null) {
            rulesChanged = rulesUseCase.mergeRemote(remoteRules)
            lastRemoved = null   // A remote merge invalidates a stale undo slot
            rulesEpoch++
            bumpRules()
        }
        var netApplied = false
        val applier = netApplier
        if (parsed.net != null && applier != null) {
            applier.invoke(parsed.applyNet(config()))
            netApplied = true
        }
        // The settings file may also carry the owner's bridge lines (the
        // "bridges" key); they are merged append-only into the saved bridge text by
        // fingerprint - user edits are never replaced. The count gets its own log
        // line (the status_settings_ok format is pinned in UiTest, so it stays 2-arg).
        val remoteBridges = parsed.bridges
        if (remoteBridges != null && remoteBridges.isNotEmpty()) {
            val bridgesAdded = bridges.mergeLines(remoteBridges)
            if (bridgesAdded > 0) {
                Log.log(strings.format(R.string.log_bridges_merged, bridgesAdded))
            }
        }
        val status = strings.format(R.string.status_settings_ok, rulesChanged,
            if (netApplied) strings.get(R.string.settings_net_yes) else strings.get(R.string.settings_net_no))
        _ui.update { it.copy(settingsStatus = status) }
        Log.log(status)
    }

    fun onTabSelected(i: Int) {
        _ui.update { it.copy(tab = i) }
        refresh()
    }

    // ---------- rules table (Rules tab; the Activity's old inline handlers) ----------

    fun rulesList(): List<Rules.Rule> = rulesUseCase.all()

    /** User vs builtin classification for the Rules-tab sections. Provenance first:
     *  Rules.parseSwitchyAction stamps every imported rule with the note below and the
     *  JSON round-trip keeps it, so an imported row is user content even when its pattern
     *  also exists in the shipped table. The pattern heuristic is the fallback for tables
     *  no import produced: the shipped table is fixed, so a pattern that is not in
     *  Rules.builtin() was added manually. */
    private val builtinPatterns: Set<String> by lazy {
        Rules.builtin().all().map { it.pattern }.toSet()
    }

    fun isUserRule(rule: Rules.Rule): Boolean =
        rule.note == "switchy.action" || !builtinPatterns.contains(rule.pattern)

    /** Undo slot for the delete snackbar - the removed rule and its table
     *  position; a later mutation drops the slot so undo can never resurrect a stale row.
     *  [rulesEpoch] counts the table's structural mutations (add/remove/replace/import);
     *  the slot remembers the epoch it was filled at and [undoRemove] only restores while
     *  it still matches - the structural net behind the explicit clears. An in-place
     *  route edit ([setRuleRoute]) moves no row and bumps nothing. */
    private var lastRemoved: Pair<Int, Rules.Rule>? = null
    private var lastRemovedEpoch = -1
    private var rulesEpoch = 0

    fun onRulesQueryChanged(s: String) { _ui.update { it.copy(rulesQuery = s) } }
    fun onRouteFilterChanged(i: Int) { _ui.update { it.copy(routeFilter = i) } }

    fun bumpRules() {
        _ui.update { it.copy(rulesVersion = it.rulesVersion + 1) }
        Log.log(strings.format(R.string.log_rules_table, rulesUseCase.size()))
    }

    /** The domain normalization (`.` prefix, CIDR untouched) stays in the UI layer - the
     *  oracle pins that line there; this adds, persists (inside the use case) and bumps.
     *  Returns false when an equal pattern already exists (duplicate guard) -
     *  the table is not touched and the input is kept so the user can fix it. */
    fun addDomainRule(domain: String, routeIdx: Int): Boolean {
        if (rulesUseCase.find(domain) != null) {
            Log.log(strings.format(R.string.log_rule_duplicate, domain))
            _ui.update { it.copy(addDomain = domain) }   // keep the rejected input for editing
            return false
        }
        rulesUseCase.add(Rules.ALL_ROUTES[routeIdx], domain, strings.get(R.string.rule_note_manual))
        lastRemoved = null
        rulesEpoch++
        bumpRules()
        _ui.update { it.copy(addDomain = "") }
        return true
    }

    fun removeRule(rule: Rules.Rule) {
        val idx = rulesUseCase.all().indexOf(rule)
        rulesUseCase.remove(rule)
        rulesEpoch++
        if (idx >= 0) {
            lastRemoved = idx to rule
            lastRemovedEpoch = rulesEpoch
        }
        bumpRules()
        Log.log(strings.format(R.string.log_rule_removed, rule.pattern))
    }

    /** The undo-snackbar action - puts the last removed rule back at its
     *  original position (order is routing priority); one persist, one bump.
     *  The epoch check is the backstop: if the table was reshaped since the
     *  delete without the slot being cleared, the position is stale - drop it. */
    fun undoRemove() {
        val (idx, rule) = lastRemoved ?: return
        lastRemoved = null
        if (lastRemovedEpoch != rulesEpoch) return
        rulesUseCase.insert(idx, rule)
        rulesEpoch++
        bumpRules()
        Log.log(strings.format(R.string.log_rule_restored, rule.pattern))
    }

    /** : "reset only my rules" - drops every non-builtin pattern; a no-op
     *  (no persist, no bump, no log) when the table holds nothing but builtins. */
    fun resetUserRules() {
        val removed = rulesUseCase.removeUserRules { isUserRule(it) }
        if (removed > 0) {
            lastRemoved = null
            rulesEpoch++
            bumpRules()
            Log.log(strings.format(R.string.log_rules_user_removed, removed))
        }
    }

    fun setRuleRoute(rule: Rules.Rule, routeIdx: Int) {
        rulesUseCase.setRoute(rule, Rules.ALL_ROUTES[routeIdx])
        Log.log(rule.pattern + " -> " + Rules.routeName(rule.route))
    }

    fun resetRules() {
        rulesUseCase.resetToBuiltin()
        lastRemoved = null   // the builtin table replaces every row the slot could restore
        rulesEpoch++
        bumpRules()
    }

    fun importSwitchy(text: String) {
        val r = rulesUseCase.parseSwitchy(text)
        if (r == null) {
            Log.log(strings.get(R.string.log_switchy_empty))
            return
        }
        rulesUseCase.adopt(r)
        lastRemoved = null   // the imported table replaces every row the slot could restore
        rulesEpoch++
        // adopt REPLACED the table the pilot and the process-shared cache captured -
        // hand the imported one to the Activity's rebind seam before the UI bump.
        rulesAdopted?.invoke(r)
        bumpRules()
    }

    // ---------- bridges (Tor tab; runHeavy workers call these directly) ----------

    fun saveBridges() {
        bridges.saveRaw(ui.value.bridgesText)
        Log.log(strings.get(R.string.log_bridges_saved))
        refresh()
    }

    fun probeBridges() {
        val r = bridges.probe(ui.value.bridgesText)
        _ui.update { it.copy(bridgeStatus = r) }
        Log.log(strings.format(R.string.log_bridges_check, r.replace("\n", "; ")))
    }

    fun fetchBridges() {
        var tmp = bridges.fetchFresh(true)
        if (tmp.isEmpty()) tmp = bridges.fetchFresh(false)
        if (tmp.isEmpty()) {
            Log.log(strings.get(R.string.log_bridges_fetch_dead))
        } else {
            val fresh = tmp
            _ui.update { it.copy(bridgesText = fresh) }
            bridges.saveRaw(fresh)
            Log.log(strings.format(R.string.log_bridges_fetched, fresh.split("\n").size))
        }
    }

    // ---------- auto-mode flag (Status tab) ----------

    fun setAutoMode(on: Boolean) {
        autopilot.setEnabled(on)
    }

    /** The button reads the flag back right after dispatching (the ~10 s worker may still
     *  be running - the 3 s tick converges it, exactly like the Java original). */
    fun syncAutoFlag() {
        val on = autopilot.isEnabled() ?: false
        _ui.update { it.copy(autoEnabled = on) }
        refresh()
    }

    /** The transition-notification toggle for the Status-tab Switch; the
     *  Activity persists it to the same prefs the background posters read. The posting
     *  itself never happens here (TunnelService/AutoPilot own it). */
    fun setTransitionNotifsEnabled(on: Boolean) {
        _ui.update { it.copy(transitionNotifs = on) }
    }

    // ---------- diagnostics words (Diag. tab; the Activity's open()/directCheck()) ----------

    fun openWord(host: String, port: Int): String {
        val r = net.probe(host, port)
        return if (r.ok) strings.get(R.string.diag_open)
        else strings.format(R.string.diag_unavailable, r.detail)
    }

    fun directCheckWord(): String {
        val r = net.directCheck()
        return if (r.ok) r.detail.orEmpty()
        else strings.format(R.string.diag_unavailable, r.detail)
    }

    fun setTorReport(report: String) {
        _ui.update { it.copy(torReport = report) }
    }

    fun setLogText(text: String) {
        _ui.update { it.copy(logText = text) }
    }

    // ---------- the 3 s refresh ----------

    /** Every label goes through the active locale; structure/line order unchanged
     *  from the Activity's old refresh(). */
    fun refresh() {
        val tunnelUp = tunnel.isTunnelUp()
        val pct = autopilot.bootstrapPercent() ?: -1
        val c = config()
        val enabledNow = autopilot.isEnabled()
        val sb = StringBuilder()
        // The version line is gone from statusText - the header above the tabs
        // (header_version) already shows it; the status tab no longer repeats it.
        sb.append(if (pct < 0) strings.get(R.string.status_bootstrap_none)
            else strings.format(R.string.status_bootstrap_pct, pct)).append('\n')
        sb.append(strings.format(R.string.status_transport,
            autopilot.transport()?.let { transportName(it) }
                ?: strings.get(R.string.transport_not_selected_label))).append('\n')
        sb.append(strings.format(R.string.status_state,
            autopilot.state() ?: strings.get(R.string.state_start))).append('\n')
        sb.append("VPN: ").append(if (tunnelUp) strings.get(R.string.vpn_up) else strings.get(R.string.vpn_down)).append('\n')
        val socks = localTor.socksPortIfRunning()
        sb.append(if (socks != null) strings.format(R.string.status_tor_local, socks)
            else strings.format(R.string.status_tor_off, c.torHost)).append('\n')
        sb.append(strings.format(R.string.status_rules_count, rulesUseCase.size())).append('\n')
        // What "at home" means right now - the label and the chosen mode
        sb.append(strings.format(R.string.status_home,
            if (c.homeName.isEmpty()) "—" else c.homeName,
            if (c.lanMode == Config.LanMode.REDIRECT)
                strings.get(R.string.home_mode_redirect) else strings.get(R.string.home_mode_stop)))
            .append('\n')
        val status = sb.toString()
        val boot = if (pct < 0) strings.get(R.string.bootstrap_not_started)
            else strings.format(R.string.status_bootstrap_pct, pct)
        // Review P2: the manual disable runs on a worker, so the state read here can go
        // stale until the worker ends - the 3 s tick converges it, exactly like the Java original.
        val dump = Log.dump()
        _ui.update { it.copy(
            statusText = status,
            bootstrapText = boot,
            autoEnabled = enabledNow ?: it.autoEnabled,
            logText = if (dump.length > 4000) dump.substring(dump.length - 4000) else dump) }
    }

    private fun transportName(t: Transport): String {
        val c = config()
        return when (t) {
            Transport.LAN_RELAY -> strings.format(R.string.transport_lan, c.relayHost)
            Transport.LOCAL_TOR -> strings.get(R.string.transport_local)
            Transport.PUBLIC_RELAY -> strings.format(R.string.transport_public, c.publicHost, c.relayTorPort)
            else -> strings.get(R.string.transport_not_selected)
        }
    }
}