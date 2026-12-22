package io.github.veerway

// UI-layer tests, JVM-side. Feasibility:
// an instrumented Compose UI test APK (compose-ui-test-junit4 + androidx.test runner)
// needs Gradle-grade tooling AND the reference device, which is only sometimes attached;
// Robolectric/Paparazzi are equally Gradle-bound. So the runnable layer here is the
// The presentation seam: MainViewModel + UiState, driven through the
// pure domain gateways with fakes. The Compose Activity itself stays pinned by source
// pins below (it observes vm.ui with collectAsStateWithLifecycle(), starts/stops the
// tick in onResume/onPause and is torn down through its ViewModelStore, plus
// the oracle's behavioural coverage.
//
// The one JVM obstacle: MainViewModel's vendor viewModelScope rides
// Dispatchers.Main.immediate, and on a plain JVM
// coroutines looks up kotlinx.coroutines.internal.MainDispatcherFactory via ServiceLoader.
// [MainDispatcherFactoryStub] (registered in test/resources/META-INF/services/) answers
// with Dispatchers.Unconfined, so every launch() body runs inline until its first
// suspension and the state assertions below stay deterministic. delay()-based tick code
// is smoke-tested only (startTick/stopTick/ViewModelStore clear must not throw).
// The teardown exercises the vendor path - ViewModelStore.clear() runs
// onCleared() and cancels the viewModelScope (lifecycle-viewmodel-android.jar is on the
// test compile/runtime cp for exactly this).
//
// Migrated from Java to Kotlin; the copy-pasted check()/fails now live in
// the shared TCheck object. Still zero-dependency: no JUnit, no Gradle, no network.
// StringProvider is faked with "#<id>(<arg>)..." spellings, so the assertions are
// locale-independent and never parse res/values*/strings.xml.

import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.domain.model.Transport
import io.github.veerway.domain.repository.AutopilotGateway
import io.github.veerway.domain.repository.BridgeRepository
import io.github.veerway.domain.repository.LocalTorGateway
import io.github.veerway.domain.repository.NetworkDiagnostics
import io.github.veerway.domain.repository.ProbeOutcome
import io.github.veerway.domain.repository.RulesSaver
import io.github.veerway.domain.repository.SettingsFetcher
import io.github.veerway.domain.repository.TunnelGateway
import io.github.veerway.domain.usecase.RulesUseCase
import io.github.veerway.presentation.MainViewModel
import io.github.veerway.presentation.StringProvider
import io.github.veerway.presentation.UiState
import io.github.veerway.ui.MainController
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Paths

object UiTest {

    /** "#<id>" for get(), "#<id>(<arg>)(<arg>)..." for format() - deterministic, locale-free. */
    fun s(id: Int): String = "#" + id

    class FakeStrings : StringProvider {
        override fun get(id: Int): String = s(id)
        override fun format(id: Int, vararg args: Any?): String {
            val sb = StringBuilder(s(id))
            for (a in args) sb.append('(').append(a).append(')')
            return sb.toString()
        }
    }

    class ConfigSource : () -> Config {
        var cfg: Config = Config.defaults()
        override fun invoke(): Config = cfg
    }

    class FakeAutopilot : AutopilotGateway {
        var enabled: Boolean? = null
        var state: String? = null
        var pct: Int? = null
        var transport: Transport? = null
        val setCalls = mutableListOf<Boolean>()
        override fun setEnabled(on: Boolean) { setCalls.add(on) }
        override fun isEnabled(): Boolean? = enabled
        override fun state(): String? = state
        override fun bootstrapPercent(): Int? = pct
        override fun transport(): Transport? = transport
    }

    class FakeTunnel : TunnelGateway {
        var up = false
        override fun isTunnelUp(): Boolean = up
    }

    class FakeLocalTor : LocalTorGateway {
        var port: Int? = null
        override fun socksPortIfRunning(): Int? = port
    }

    class FakeBridges : BridgeRepository {
        var raw = ""
        var savedRaw: String? = null
        var probeReport = "probe-report"
        var probeSeen: String? = null
        var fetchWebtunnel = ""
        var fetchPlain = ""
        val fetchCalls = mutableListOf<Boolean>()
        // The settings.json "bridges" merge - recorded batches, "added" = all lines
        val mergedBatches = mutableListOf<List<String>>()
        override fun loadRaw(): String = raw
        override fun saveRaw(text: String) { savedRaw = text }
        override fun probe(bridgesText: String): String { probeSeen = bridgesText; return probeReport }
        override fun fetchFresh(webtunnel: Boolean): String {
            fetchCalls.add(webtunnel)
            return if (webtunnel) fetchWebtunnel else fetchPlain
        }
        override fun mergeLines(lines: List<String>): Int { mergedBatches.add(lines); return lines.size }
    }

    class FakeNet : NetworkDiagnostics {
        var probeResult: ProbeOutcome = ProbeOutcome(true, null)
        var direct: ProbeOutcome = ProbeOutcome(true, null)
        var probeSeenHost: String? = null
        var probeSeenPort = -1
        override fun probe(host: String, port: Int): ProbeOutcome {
            probeSeenHost = host; probeSeenPort = port
            return probeResult
        }
        override fun directCheck(): ProbeOutcome = direct
    }

    class RecordingSaver : RulesSaver {
        val saved = mutableListOf<String>()
        override fun save(json: String) { saved.add(json) }
    }

    /** Scripted SettingsFetcher - serves [text], records the URL, can fail. */
    class FakeFetcher : SettingsFetcher {
        var text = ""
        var seenUrl: String? = null
        var boom = false
        override fun fetch(url: String): String {
            seenUrl = url
            if (boom) throw RuntimeException("conn refused")
            return text
        }
    }

    /** Unconfined-equivalent Main dispatcher: bodies run inline until the first suspension.
     *  Subclassing MainCoroutineDispatcher is legal at bytecode level here (the library is
     *  pre-sealed-flag; kotlinx.coroutines.internal.MissingMainCoroutineDispatcher does the
     *  same). delay() inside a launch falls back to coroutines' daemon DefaultExecutor, so
     *  the tick loop can never race the assertions. */
    class UnconfinedMainDispatcher : kotlinx.coroutines.MainCoroutineDispatcher() {
        override val immediate: kotlinx.coroutines.MainCoroutineDispatcher get() = this
        override fun isDispatchNeeded(context: kotlin.coroutines.CoroutineContext): Boolean = false
        override fun dispatch(context: kotlin.coroutines.CoroutineContext, block: Runnable) { block.run() }
    }

    /** ServiceLoader answer for Dispatchers.Main on a plain JVM (see the header). */
    @OptIn(kotlinx.coroutines.InternalCoroutinesApi::class)
    class MainDispatcherFactoryStub : kotlinx.coroutines.internal.MainDispatcherFactory {
        override val loadPriority: Int get() = Int.MAX_VALUE
        override fun createDispatcher(
            allFactories: List<kotlinx.coroutines.internal.MainDispatcherFactory>
        ): kotlinx.coroutines.MainCoroutineDispatcher = UnconfinedMainDispatcher()
    }

    fun findByPattern(rules: Rules, pattern: String): Rules.Rule? {
        for (r in rules.all()) {
            if (r.pattern == pattern) return r
        }
        return null
    }

    /** Teardown the way the framework does it - the owner's ViewModelStore
     *  clears the VM (onCleared + vendor scope cancel) on destroy; the same path on a
     *  plain JVM replaces the old hand-rolled vm.destroy() call. */
    fun clearViewModel(vm: MainViewModel) {
        val store = androidx.lifecycle.ViewModelStore()
        store.put("test", vm)
        store.clear()
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val strings = FakeStrings()
        val cfgSrc = ConfigSource()
        val auto = FakeAutopilot()
        val tunnel = FakeTunnel()
        val localTor = FakeLocalTor()
        val bridges = FakeBridges()
        val net = FakeNet()
        val saver = RecordingSaver()
        val uc = RulesUseCase(Rules(), saver)
        // The import rebind seam (the Activity wires MainController.rebindRules): the
        // tables it receives are the process-scoped copies a relaunch reads back.
        val adoptedTables = mutableListOf<Rules>()
        val vm = MainViewModel(strings, cfgSrc, auto, tunnel, localTor, bridges, uc, net,
            rulesAdopted = { adoptedTables.add(it) })

        // ---- 1. initial snapshot + Activity init calls (onCreate fills version/hints)
        var u = vm.ui.value
        TCheck.check("UiState starts at the shipped defaults (empty texts, tab 0, no rules, auto off)",
            u.statusText.isEmpty() && u.logText.isEmpty()
                && u.tab == 0 && u.rulesVersion == 0 && !u.autoEnabled
                && u.relayHost == "192.0.2.161"
                && u.torPort == "9050" && !u.lanRedirectOn,
            "relayHost=" + u.relayHost)
        vm.setVersionInfo("3.73", 98)
        vm.setFieldHints("hint-domain", "hint-switchy")
        u = vm.ui.value
        TCheck.check("setVersionInfo/setFieldHints land in the snapshot",
            u.versionName == "3.73" && u.versionCode == 98
                && u.addDomain == "hint-domain"
                && u.switchy == "hint-switchy",
            "v=" + u.versionName + "/" + u.versionCode)

        // ---- 2. socks fields: StringField seam reads/writes through UiState
        vm.socksUserField.value = "user1"
        vm.socksPassField.value = "pass1"
        u = vm.ui.value
        TCheck.check("socksUserField/socksPassField write through to UiState and read back",
            u.socksUser == "user1" && u.socksPass == "pass1"
                && vm.socksUserField.value == "user1",
            "user=" + u.socksUser)
        vm.setSocksFields("u2", "p2")
        u = vm.ui.value
        TCheck.check("setSocksFields overwrites both socks fields",
            u.socksUser == "u2" && u.socksPass == "p2", "")

        // ---- 3. settings from prefs: setNetFields mirrors a Config (REDIRECT arm)
        val redirect = Config.defaults().withNetwork("198.51.100.7", "203.0.113.9",
            19050, 19889, 18443, 18445, "home", Config.LanMode.REDIRECT)
        cfgSrc.cfg = redirect
        vm.setNetFields(redirect)
        u = vm.ui.value
        TCheck.check("setNetFields mirrors every Сеть field incl. lanRedirectOn(REDIRECT)",
            u.homeName == "home" && u.relayHost == "198.51.100.7"
                && u.publicHost == "203.0.113.9"
                && u.torPort == "19050" && u.tpwsPort == "19889"
                && u.relayTorPort == "18443" && u.relayTpwsPort == "18445"
                && u.lanRedirectOn,
            "ports=" + u.torPort + "/" + u.tpwsPort)
        vm.onHomeNameChanged("home2")
        vm.onRelayHostChanged("198.51.100.8")
        vm.onTorPortChanged("19051")
        vm.onLanRedirectChanged(false)
        u = vm.ui.value
        TCheck.check("Field-edit handlers update the snapshot (home/relay/tor port/lan off)",
            u.homeName == "home2" && u.relayHost == "198.51.100.8"
                && u.torPort == "19051" && !u.lanRedirectOn, "")

        // ---- 4. route switching (Rules tab happy path): add -> re-route -> remove -> reset
        vm.onAddRouteChanged(1)   // TOR
        TCheck.check("onAddRouteChanged records the chosen route index",
            vm.ui.value.addRouteIdx == 1, "")
        vm.addDomainRule("discord.com", 1)
        val discord = findByPattern(vm.rules, "discord.com")
        u = vm.ui.value
        TCheck.check("addDomainRule adds on the chosen route, persists once, clears the input, bumps the table",
            discord != null && discord.route == Rules.Route.TOR
                && saver.saved.size == 1 && saver.saved[0].contains("discord.com")
                && u.addDomain.isEmpty() && u.rulesVersion == 1,
            "route=" + (discord?.route) + " saves=" + saver.saved.size)
        vm.setRuleRoute(discord!!, 2)   // TPWS
        TCheck.check("setRuleRoute re-routes in place and persists",
            discord.route == Rules.Route.TPWS
                && saver.saved.size == 2 && saver.saved[1].contains("tpws"),
            "route=" + discord.route)
        vm.removeRule(discord)
        u = vm.ui.value
        TCheck.check("removeRule drops the rule, persists the smaller table, bumps again",
            findByPattern(vm.rules, "discord.com") == null
                && u.rulesVersion == 2
                && !saver.saved[2].contains("discord.com"),
            "version=" + u.rulesVersion)
        vm.resetRules()
        u = vm.ui.value
        TCheck.check("resetRules restores the builtin table and persists it",
            vm.rules.size() == Rules.builtin().size()
                && u.rulesVersion == 3
                && saver.saved.size == 4,
            "size=" + vm.rules.size())
        val savesNow = saver.saved.size
        vm.importSwitchy("# only a comment\n\n")
        TCheck.check("importSwitchy on an empty parse keeps the table and logs instead of adopting",
            saver.saved.size == savesNow
                && vm.ui.value.rulesVersion == 3,
            "saves=" + saver.saved.size)
        vm.importSwitchy("{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nfoo.bar\nbaz.qux")
        u = vm.ui.value
        TCheck.check("importSwitchy adopts the parsed table, persists and bumps",
            vm.rules.size() == 2 && u.rulesVersion == 4
                && findByPattern(vm.rules, "foo.bar") != null
                && findByPattern(vm.rules, "foo.bar")!!.route == Rules.Route.TOR,
            "size=" + vm.rules.size())
        val adoptedLive = adoptedTables.firstOrNull()
        TCheck.check("importSwitchy hands the adopted table to the rebind seam (an empty parse never reaches it), so the imported table is what stays live - and a relaunch, whose factory builds RulesUseCase over the rebound table, starts from it instead of the pre-import one",
            adoptedLive != null && adoptedLive === vm.rules
                && findByPattern(adoptedLive, "baz.qux") != null
                && RulesUseCase(adoptedLive, RecordingSaver()).let { relaunched ->
                    relaunched.size() == 2 && findByPattern(relaunched.current, "foo.bar") != null
                },
            "adopted=" + adoptedTables.size)

        // ---- 4b. The SAF file import (MainController.importRulesDocument - the bounded
        //      read importRulesFile runs on its worker): a null stream and an oversized
        //      document both log a failure line and leave the table untouched.
        val sizeBefore = vm.rules.size()
        val importVersionBefore = vm.ui.value.rulesVersion
        val importSavesBefore = saver.saved.size
        val logBefore = Log.dump()
        MainController.importRulesDocument(null, "#unreadable-rules-file") { vm.importSwitchy(it) }
        TCheck.check("SAF import on a null stream logs the failure line and leaves the table untouched",
            Log.dump().contains("#unreadable-rules-file") && !logBefore.contains("#unreadable-rules-file")
                && vm.rules.size() == sizeBefore && vm.ui.value.rulesVersion == importVersionBefore
                && saver.saved.size == importSavesBefore,
            "size=" + vm.rules.size() + " version=" + vm.ui.value.rulesVersion)
        val logBeforeBig = Log.dump()
        MainController.importRulesDocument(ByteArrayInputStream(ByteArray(1_048_577)),
            "#unreadable-rules-file") { vm.importSwitchy(it) }
        TCheck.check("SAF import of an over-1-MiB document is rejected with a log line and leaves the table untouched",
            Log.dump().contains("document too large") && !logBeforeBig.contains("document too large")
                && vm.rules.size() == sizeBefore && vm.ui.value.rulesVersion == importVersionBefore
                && saver.saved.size == importSavesBefore,
            "size=" + vm.rules.size())
        var adoptedText = ""
        MainController.importRulesDocument(
            ByteArrayInputStream("{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nfile-import.example\n".toByteArray()),
            "#unreadable-rules-file") { adoptedText = it }
        TCheck.check("the same bounded read hands an in-cap document to adopt (the cap is not a blanket reject)",
            adoptedText.contains("file-import.example") && vm.ui.value.rulesVersion == importVersionBefore,
            "adoptedLines=" + adoptedText.lines().size)

        // ---- 5. bridges (Tor tab): load -> edit -> save -> probe -> fetch
        bridges.raw = "seed-bridge"
        vm.initBridges()
        TCheck.check("initBridges loads the raw list into the snapshot",
            vm.ui.value.bridgesText == "seed-bridge", "")
        vm.onBridgesChanged("edited-bridge")
        vm.saveBridges()
        TCheck.check("saveBridges persists the edited text",
            bridges.savedRaw == "edited-bridge", "saved=" + bridges.savedRaw)
        vm.probeBridges()
        u = vm.ui.value
        TCheck.check("probeBridges hands the edited text to the repo and stores the report",
            bridges.probeSeen == "edited-bridge"
                && u.bridgeStatus == "probe-report",
            "status=" + u.bridgeStatus)
        vm.fetchBridges()   // both sources empty -> dead log, snapshot untouched
        TCheck.check("fetchBridges with dead sources keeps the list and tries webtunnel first",
            vm.ui.value.bridgesText == "edited-bridge"
                && bridges.fetchCalls.size == 2
                && bridges.fetchCalls[0] && !bridges.fetchCalls[1]
                && bridges.savedRaw == "edited-bridge",
            "calls=" + bridges.fetchCalls)
        bridges.fetchWebtunnel = "wt-1\nwt-2"
        vm.fetchBridges()
        u = vm.ui.value
        TCheck.check("fetchBridges with a live webtunnel source replaces and persists the list",
            u.bridgesText == "wt-1\nwt-2" && bridges.savedRaw == "wt-1\nwt-2",
            "text=" + u.bridgesText)

        // ---- 6. autopilot toggle (Status tab happy path)
        vm.setAutoMode(true)
        TCheck.check("setAutoMode dispatches the flag to the autopilot gateway",
            auto.setCalls.size == 1 && auto.setCalls[0], "")
        auto.enabled = null      // pilot not built yet
        vm.syncAutoFlag()
        TCheck.check("syncAutoFlag with no pilot yet reads as disabled (the old ::pilot guard)",
            !vm.ui.value.autoEnabled, "")
        auto.enabled = true
        vm.syncAutoFlag()
        TCheck.check("syncAutoFlag picks the pilot flag back up",
            vm.ui.value.autoEnabled, "")

        // ---- 7. connect/disconnect visibility: the 3 s refresh() renders the whole status block
        cfgSrc.cfg = Config.defaults()   // default network: homeName empty, LAN STOP
        auto.enabled = false
        auto.pct = null
        auto.state = null
        auto.transport = null
        tunnel.up = false
        localTor.port = null
        vm.refresh()
        u = vm.ui.value
        var st = u.statusText
        // The version line left statusText (the header owns it) - the pin now requires
        // the bootstrap line FIRST, so a returning version line breaks the order.
        TCheck.check("refresh() disconnected snapshot - no version line, bootstrap first, no transport, state start, VPN down, tor off, rules, home STOP",
            st.startsWith(s(R.string.status_bootstrap_none))
                && st.contains(s(R.string.status_transport) + "(" + s(R.string.transport_not_selected_label) + ")")
                && st.contains(s(R.string.status_state) + "(" + s(R.string.state_start) + ")")
                && st.contains("VPN: " + s(R.string.vpn_down))
                && st.contains(s(R.string.status_tor_off) + "(" + cfgSrc.cfg.torHost + ")")
                && st.contains(s(R.string.status_rules_count) + "(2)")
                && st.contains(s(R.string.status_home) + "(\u2014)(" + s(R.string.home_mode_stop) + ")"),
            st.replace('\n', '|'))
        TCheck.check("refresh() bootstrap-not-started line + auto flag synced from the pilot",
            u.bootstrapText == s(R.string.bootstrap_not_started) && !u.autoEnabled,
            "boot=" + u.bootstrapText)
        TCheck.check("refresh() logText carries the last Log lines (rules table bump logged)",
            u.logText.contains(s(R.string.log_rules_table)), "")
        // connected: tunnel up, bootstrapped 100%, local tor bound
        tunnel.up = true
        auto.pct = 100
        auto.state = "работает"
        auto.transport = Transport.LOCAL_TOR
        localTor.port = 9051
        vm.refresh()
        u = vm.ui.value
        st = u.statusText
        TCheck.check("refresh() connected snapshot - bootstrap 100%, libtor transport, state, VPN up, socks port",
            st.contains(s(R.string.status_bootstrap_pct) + "(100)")
                && st.contains(s(R.string.transport_local))
                && st.contains(s(R.string.status_state) + "(работает)")
                && st.contains("VPN: " + s(R.string.vpn_up))
                && st.contains(s(R.string.status_tor_local) + "(9051)"),
            st.replace('\n', '|'))
        TCheck.check("refresh() bootstrap label is the pct line once bootstrapping",
            u.bootstrapText == (s(R.string.status_bootstrap_pct) + "(100)"), "")
        // relay transports name the configured endpoints
        auto.transport = Transport.LAN_RELAY
        cfgSrc.cfg = Config.defaults().withNetwork("198.51.100.7", "203.0.113.9",
            9050, 9889, 8443, 8445, "home", Config.LanMode.REDIRECT)
        vm.refresh()
        TCheck.check("LAN_RELAY transport names the relay host, home line flips to REDIRECT",
            vm.ui.value.statusText.contains(s(R.string.transport_lan) + "(198.51.100.7)")
                && vm.ui.value.statusText.contains(s(R.string.home_mode_redirect)), "")
        auto.transport = Transport.PUBLIC_RELAY
        vm.refresh()
        TCheck.check("PUBLIC_RELAY transport names the public host + relay tor port",
            vm.ui.value.statusText.contains(s(R.string.transport_public) + "(203.0.113.9)(8443)"), "")
        // stale pilot read must NOT clobber a converged auto flag mid-refresh
        auto.enabled = null
        val before = vm.ui.value.autoEnabled
        vm.refresh()
        TCheck.check("refresh() with a null pilot read keeps the last known auto flag",
            vm.ui.value.autoEnabled == before, "")

        // ---- 8. diagnostics words (Diag. tab): the repo reports facts, the VM localizes
        net.probeResult = ProbeOutcome(true, null)
        TCheck.check("openWord on an open port is the 'open' word and passes host/port through",
            vm.openWord("1.2.3.4", 443) == s(R.string.diag_open)
                && net.probeSeenHost == "1.2.3.4" && net.probeSeenPort == 443, "")
        net.probeResult = ProbeOutcome(false, "connect refused")
        TCheck.check("openWord on a refused port is 'unavailable' with the cause",
            vm.openWord("1.2.3.4", 443) == (s(R.string.diag_unavailable) + "(connect refused)"), "")
        net.direct = ProbeOutcome(true, "HTTP 200")
        TCheck.check("directCheckWord ok passes the detail through",
            vm.directCheckWord() == "HTTP 200", "")
        net.direct = ProbeOutcome(true, null)
        TCheck.check("directCheckWord ok with a null detail reads as the empty string",
            vm.directCheckWord().isEmpty(), "")
        net.direct = ProbeOutcome(false, "timeout")
        TCheck.check("directCheckWord failed is 'unavailable' with the cause",
            vm.directCheckWord() == (s(R.string.diag_unavailable) + "(timeout)"), "")

        // ---- 9. refresh() logText: capped at the last 4000 chars of the log dump
        for (i in 0 until 250) {
            val line = StringBuilder("tick-line-$i")
            while (line.length < 20) line.append('x')
            Log.log(line.toString())
        }
        val dump = Log.dump()
        vm.refresh()
        val logText = vm.ui.value.logText
        TCheck.check("refresh() truncates logText to the last 4000 chars of the dump",
            dump.length > 4000 && logText.length == 4000
                && logText == dump.substring(dump.length - 4000),
            "dump=" + dump.length + " logText=" + logText.length)

        // ---- 10. tab switching + lifecycle smoke (Unconfined Main: bodies run inline)
        vm.onTabSelected(2)
        TCheck.check("onTabSelected switches the tab and refreshes",
            vm.ui.value.tab == 2
                && vm.ui.value.statusText.isNotEmpty(), "")
        try {
            vm.startTick()
            vm.startTick()   // guarded: a second start must not stack a second loop
            vm.stopTick()
            clearViewModel(vm)   // Store-clear == the old destroy() teardown
            TCheck.check("startTick/stopTick/ViewModelStore-clear lifecycle is safe under the JVM main stub", true, "")
        } catch (t: Throwable) {
            TCheck.check("startTick/stopTick/ViewModelStore-clear lifecycle is safe under the JVM main stub", false,
                t.toString())
        }

        // ---- 11. The redesigned Rules-tab seam on a fresh VM (duplicate guard,
        //      search/filter state, undo, user-only reset, builtin classification).
        val saver2 = RecordingSaver()
        val uc2 = RulesUseCase(Rules(), saver2)
        val vm2 = MainViewModel(strings, cfgSrc, auto, tunnel, localTor, bridges, uc2, net)
        vm2.addDomainRule("discord.com", 1)   // TOR
        val dupAccepted = vm2.addDomainRule("discord.com", 1)
        var u2 = vm2.ui.value
        TCheck.check("Duplicate add is rejected - no second row, no bump, input kept",
            !dupAccepted && vm2.rules.size() == 1 && u2.rulesVersion == 1
                && u2.addDomain == "discord.com",
            "size=" + vm2.rules.size() + " v=" + u2.rulesVersion)
        vm2.onRulesQueryChanged("disc")
        vm2.onRouteFilterChanged(2)
        u2 = vm2.ui.value
        TCheck.check("Search text and route filter land in the snapshot",
            u2.rulesQuery == "disc" && u2.routeFilter == 2, "")
        val d2 = findByPattern(vm2.rules, "discord.com")
        val idxBefore = vm2.rules.all().indexOf(d2)
        vm2.removeRule(d2!!)
        vm2.undoRemove()
        TCheck.check("undoRemove re-inserts the rule at its original position, persists and bumps",
            findByPattern(vm2.rules, "discord.com") === d2
                && vm2.rules.all().indexOf(d2) == idxBefore
                && vm2.ui.value.rulesVersion == 3
                && saver2.saved.size == 3,
            "v=" + vm2.ui.value.rulesVersion + " saves=" + saver2.saved.size)
        vm2.resetRules()
        vm2.addDomainRule("my.rule", 0)
        TCheck.check("isUserRule separates manual rules from the builtin ones",
            vm2.isUserRule(findByPattern(vm2.rules, "my.rule")!!)
                && !vm2.isUserRule(findByPattern(vm2.rules, ".claude.ai")!!), "")
        val sizeWithUser = vm2.rules.size()
        vm2.resetUserRules()
        TCheck.check("resetUserRules drops only the non-builtin rules",
            vm2.rules.size() == sizeWithUser - 1
                && findByPattern(vm2.rules, "my.rule") == null
                && findByPattern(vm2.rules, ".claude.ai") != null, "")
        val savesBefore = saver2.saved.size
        val versionBefore = vm2.ui.value.rulesVersion
        vm2.resetUserRules()   // nothing user left -> no-op: no persist, no bump
        TCheck.check("resetUserRules on a builtin-only table is a no-op (no persist, no bump)",
            saver2.saved.size == savesBefore
                && vm2.ui.value.rulesVersion == versionBefore, "")
        // Provenance regression: a switchy import stamps every row with its note, so a rule
        // reusing a builtin pattern (.claude.ai) is user content - it must be grouped under
        // "My rules" (isUserRule) and removed by resetUserRules(), not kept as builtin.
        vm2.importSwitchy("{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\n.claude.ai\nfree.example")
        val importedClaude = findByPattern(vm2.rules, ".claude.ai")
        TCheck.check("an imported rule reusing a builtin pattern is classified user - the import note beats the pattern heuristic",
            importedClaude != null && importedClaude.note == "switchy.action"
                && vm2.isUserRule(importedClaude)
                && vm2.isUserRule(findByPattern(vm2.rules, "free.example")!!),
            "note=" + importedClaude?.note)
        vm2.resetUserRules()
        TCheck.check("resetUserRules removes the imported builtin-pattern rule - an imported table is all user content",
            vm2.rules.size() == 0 && findByPattern(vm2.rules, ".claude.ai") == null,
            "size=" + vm2.rules.size())
        clearViewModel(vm2)   // Vendor teardown path

        // ---- 11b. Undo-slot regressions on a fresh VM: the slot is single, so the
        //      second delete takes it over, and a table replacement (reset/import)
        //      must drop it - undo may never re-insert a deleted row into the fresh
        //      table.
        val saverU = RecordingSaver()
        val ucU = RulesUseCase(Rules(), saverU)
        val vmU = MainViewModel(strings, cfgSrc, auto, tunnel, localTor, bridges, ucU, net)
        vmU.addDomainRule("first.rule", 0)
        vmU.addDomainRule("second.rule", 0)
        val firstU = findByPattern(vmU.rules, "first.rule")!!
        val secondU = findByPattern(vmU.rules, "second.rule")!!
        vmU.removeRule(firstU)
        val secondIdx = vmU.rules.all().indexOf(secondU)   // position after the first delete
        vmU.removeRule(secondU)
        vmU.undoRemove()
        TCheck.check("Two deletes then undo: the most recent delete owns the slot - undo restores it at its recorded position, the first stays removed",
            findByPattern(vmU.rules, "second.rule") === secondU
                && vmU.rules.all().indexOf(secondU) == secondIdx
                && findByPattern(vmU.rules, "first.rule") == null,
            "idx=" + vmU.rules.all().indexOf(secondU))
        vmU.removeRule(secondU)
        vmU.resetRules()
        val versionAfterReset = vmU.ui.value.rulesVersion
        val savesAfterReset = saverU.saved.size
        vmU.undoRemove()
        TCheck.check("Delete then resetRules then undo: undo is a no-op - no resurrection into the builtin table, no persist, no bump",
            vmU.rules.size() == Rules.builtin().size()
                && findByPattern(vmU.rules, "second.rule") == null
                && saverU.saved.size == savesAfterReset
                && vmU.ui.value.rulesVersion == versionAfterReset,
            "size=" + vmU.rules.size())
        vmU.addDomainRule("third.rule", 0)
        vmU.removeRule(findByPattern(vmU.rules, "third.rule")!!)
        vmU.importSwitchy("{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nimported.rule")
        val versionAfterImport = vmU.ui.value.rulesVersion
        vmU.undoRemove()
        TCheck.check("Delete then importSwitchy then undo: undo is a no-op - the deleted rule is not re-inserted into the imported table, no persist, no bump",
            vmU.rules.size() == 1
                && findByPattern(vmU.rules, "imported.rule") != null
                && findByPattern(vmU.rules, "third.rule") == null
                && saverU.saved.size == savesAfterReset + 3   // add + remove + import
                && vmU.ui.value.rulesVersion == versionAfterImport,
            "size=" + vmU.rules.size() + " saves=" + saverU.saved.size)
        clearViewModel(vmU)

        // ---- 12. Compose Activity wiring pins (the UI itself cannot run headless here):
        //      the Activity must observe vm.ui, build the vm through ViewModelProvider +
        //      Factory and manage the tick; teardown rides the ViewModelStore.
        val activity = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/ui/MainActivity.kt")), Charsets.UTF_8)
        // The Activity's non-View wiring (prefs IO, runHeavy dispatch, bootstrap seeds)
        // moved to ui/MainController.kt - the source pins below scan both files.
        val controller = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/ui/MainController.kt")), Charsets.UTF_8)
        TCheck.check("MainActivity source pin - observes vm.ui with collectAsStateWithLifecycle, wires the vm through ViewModelProvider + Factory, drives the tick in onResume/onPause, no manual construction/destroy left",
            activity.contains("vm.ui.collectAsStateWithLifecycle()")
                && activity.contains("vm.startTick()")
                && activity.contains("vm.stopTick()")
                && activity.contains("ViewModelProvider(this, MainViewModelFactory())")
                && !activity.contains("vm.destroy()")
                && !activity.contains("lateinit var vm")
                && activity.contains("vm.onTabSelected(i)"),
            "")

        // ---- 13. The extracted Rules tab pins (source-level; the composable
        //      itself cannot run headless here).
        val rulesScreen = String(Files.readAllBytes(Paths.get(
            "src/io/github/veerway/ui/RulesScreen.kt")), Charsets.UTF_8)
        TCheck.check("RulesScreen.kt is the extracted tab - keyed lazy list, FAB add, undo snackbar, dialogs",
            rulesScreen.contains("items(rows, key = { item ->")
                && rulesScreen.contains("FloatingActionButton")
                && rulesScreen.contains("SnackbarHost")
                && rulesScreen.contains("vm.undoRemove()")
                && rulesScreen.contains("AlertDialog"),
            "")
        // The collapse defect: 'collapsed' moved only the arrow glyph, the rows list was
        // built unconditionally. The guard lines below are the fix pinned - each section
        // adds its header, then skips its rows while the section id is in collapsed.value.
        TCheck.check("A collapsed section keeps its header but hides its rows - the row build is guarded by the collapsed set, not only the arrow glyph",
            rulesScreen.contains("if (\"user\" !in collapsed.value) users.forEach { rows.add(RulesItem.Row(it, all.indexOf(it))) }")
                && rulesScreen.contains("if (\"builtin\" !in collapsed.value) builtins.forEach { rows.add(RulesItem.Row(it, all.indexOf(it))) }")
                && rulesScreen.contains("collapsed.value = if (isCollapsed)"),
            "")
        TCheck.check("The route lookup is indexOf, not a hand-rolled loop",
            rulesScreen.contains("Rules.ALL_ROUTES.indexOf(r).coerceAtLeast(0)")
                && !rulesScreen.contains("for (i in Rules.ALL_ROUTES.indices)"),
            "")
        TCheck.check("MainActivity delegates the tab and no longer owns the rules widgets",
            activity.contains("RulesScreen(vm, ui")
                && !activity.contains("RouteDropdown")
                && !activity.contains("routeIndex")
                && !activity.contains("RulesTab"),
            "")

        // ---- 14. The transition-notification toggle (UiState/VM seam + the
        //      Activity wiring; the posters themselves live in the service layer and are
        //      pinned in UnitTest).
        TCheck.check("UiState ships the toggle enabled by default (the ticket default)",
            UiState().transitionNotifs, "")
        vm2.setTransitionNotifsEnabled(false)
        val offLands = !vm2.ui.value.transitionNotifs
        vm2.setTransitionNotifsEnabled(true)
        TCheck.check("setTransitionNotifsEnabled flips the snapshot both ways",
            offLands && vm2.ui.value.transitionNotifs, "")
        TCheck.check("The Status-tab Switch drives vm.setTransitionNotifsEnabled and persists the pref with apply() (no commit), and bootstrap seeds the snapshot from the same key (the handler moved to MainController)",
            activity.contains("onTransitionNotifsChanged(it)")
                && controller.contains("vm.setTransitionNotifsEnabled(on)")
                && controller.contains("NotificationDecisions.PREF_TRANSITION_NOTIFS, on).apply()")
                && !activity.contains(".commit()") && !controller.contains(".commit()")
                && controller.contains("prefs.getBoolean(NotificationDecisions.PREF_TRANSITION_NOTIFS, true)"),
            "")

        // ---- 15. The Network-tab LAN settings fetch - the ViewModel seam on a
        //      fake fetcher: LAN guard, failure fallbacks (status only, table untouched),
        //      rule merge, per-key net application through the injected applier.
        val cfgSrc3 = ConfigSource()
        val saver3 = RecordingSaver()
        val uc3 = RulesUseCase(Rules(), saver3)
        val fetcher = FakeFetcher()
        val applied = mutableListOf<Config>()
        val vm3 = MainViewModel(strings, cfgSrc3, auto, tunnel, localTor,
            bridges, uc3, net, fetcher, netApplier = { c -> applied.add(c) })

        vm3.fetchRemoteSettings("")
        TCheck.check("An empty URL is refused before any fetch",
            ("#" + R.string.log_settings_empty_url) == vm3.ui.value.settingsStatus
                && fetcher.seenUrl == null, "")

        vm3.fetchRemoteSettings("http://8.8.8.8/settings.json")
        TCheck.check("A public http:// URL is refused by the LAN guard (no socket opened)",
            ("#" + R.string.log_settings_not_lan) == vm3.ui.value.settingsStatus
                && fetcher.seenUrl == null, "")

        fetcher.text = "[{\"route\":\"tpws\",\"domain\":\"example.org\"}]"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        val expectOk = "#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_no + ")"
        var u3 = vm3.ui.value
        TCheck.check("A rules-array fetch merges the rules and reports one changed row",
            fetcher.seenUrl == "http://127.0.0.5:8095/settings.json"
                && uc3.size() == 1 && saver3.saved.size == 1
                && uc3.current.routeFor("cdn.example.org") == Rules.Route.TPWS
                && expectOk == u3.settingsStatus
                && applied.isEmpty(),
            "status=" + u3.settingsStatus)

        fetcher.boom = true
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("A fetch failure is a status line only - table and net settings untouched",
            ("#" + R.string.log_settings_fetch_failed + "(conn refused)") == u3.settingsStatus
                && uc3.size() == 1 && saver3.saved.size == 1, "")

        fetcher.boom = false
        fetcher.text = "not a document"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("An unparseable document reports the parser message and changes nothing",
            u3.settingsStatus.startsWith("#" + R.string.log_settings_invalid)
                && uc3.size() == 1 && saver3.saved.size == 1, "")

        fetcher.text = "{\"rules\":[{\"route\":\"tor\",\"domain\":\".claude.ai\"}]," +
            "\"net\":{\"relayHost\":\"192.0.2.50\",\"lanMode\":\"redirect\"}}"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("The wrapper form merges rules AND applies the present net keys per-key",
            applied.size == 1
                && applied[0].relayHost == "192.0.2.50"
                && applied[0].lanMode == Config.LanMode.REDIRECT
                && applied[0].torPort == Config.DEFAULT_TOR_PORT
                && uc3.size() == 2
                && uc3.current.routeFor("api.claude.ai") == Rules.Route.TOR
                && ("#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_yes + ")")
                    == u3.settingsStatus,
            "status=" + u3.settingsStatus + " applied=" + applied.size)

        vm3.onSettingsUrlChanged("http://127.0.0.5:9/settings.json")
        vm3.setSettingsUrl("http://198.51.100.1/f.json")
        TCheck.check("The URL field edits land in the snapshot and setSettingsUrl resets the status",
            vm3.ui.value.settingsUrl == "http://198.51.100.1/f.json"
                && vm3.ui.value.settingsStatus.isEmpty(), "")

        // ---- 15b. The settings file may carry the "bridges" key - the lines
        //      are handed to the bridge repository for an append-only merge; the pinned
        //      status format stays untouched, a bridges-only document is valid and a
        //      non-string array degrades to "no bridges" without touching the store.
        TCheck.check("No fetch so far ever touched the bridge store",
            bridges.mergedBatches.isEmpty(), "")

        val wtLine = ("webtunnel [2001:db8::1]:443 "
            + "0123456789abcdef0123456789abcdef01234567 url=https://example.org/t ver=0.0.4")
        fetcher.text = ("{\"rules\":[{\"route\":\"tor\",\"domain\":\".qvb7x2.org\"}],"
            + "\"bridges\":[\"$wtLine\"]}")
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("A wrapper with rules + bridges merges the rules and hands the bridge lines to the repository",
            bridges.mergedBatches.size == 1
                && bridges.mergedBatches[0] == listOf(wtLine)
                && uc3.size() == 3
                && uc3.current.routeFor("app.qvb7x2.org") == Rules.Route.TOR
                && ("#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_no + ")") == u3.settingsStatus,
            "status=" + u3.settingsStatus + " batches=" + bridges.mergedBatches.size)

        fetcher.text = "{\"bridges\":[\"$wtLine\"]}"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("A bridges-only document is valid - rules/net stay untouched",
            bridges.mergedBatches.size == 2
                && uc3.size() == 3
                && ("#" + R.string.status_settings_ok + "(0)(#" + R.string.settings_net_no + ")") == u3.settingsStatus,
            "status=" + u3.settingsStatus)

        fetcher.text = "{\"rules\":[{\"route\":\"tpws\",\"domain\":\".odd7x2.org\"}],\"bridges\":[1,2]}"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("A non-string bridges array degrades to no bridges - the store is untouched, the rules still merge",
            bridges.mergedBatches.size == 2
                && uc3.size() == 4
                && ("#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_no + ")") == u3.settingsStatus,
            "status=" + u3.settingsStatus)

        fetcher.text = "{\"rules\":[{\"route\":\"tpws\",\"domain\":\".another.org\"}]}"
        vm3.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        TCheck.check("A document without the bridges key never touches the store",
            bridges.mergedBatches.size == 2, "")

        // The asset case of the same guarantee: no seed asset ships anymore, so a
        // fresh clone starts with an empty bridge store (loadRaw degrades to "") -
        // a keyless settings document must still leave that store empty and unwritten.
        val bridgesFresh = FakeBridges()          // raw = "": no saved text, no seed asset
        val ucFresh = RulesUseCase(Rules(), RecordingSaver())
        val fetcherFresh = FakeFetcher()
        val vmFresh = MainViewModel(strings, ConfigSource(), auto, tunnel, localTor,
            bridgesFresh, ucFresh, net, fetcherFresh)
        fetcherFresh.text = "{\"rules\":[{\"route\":\"tor\",\"domain\":\".freshclone.org\"}]}"
        vmFresh.fetchRemoteSettings("http://127.0.0.5:8095/settings.json")
        TCheck.check("The asset case: on a seedless fresh clone a keyless document merges the rule but leaves the bridge store empty and unwritten",
            bridgesFresh.mergedBatches.isEmpty()
                && bridgesFresh.savedRaw == null
                && bridgesFresh.loadRaw() == ""
                && ("#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_no + ")")
                    == vmFresh.ui.value.settingsStatus,
            "status=" + vmFresh.ui.value.settingsStatus)
        clearViewModel(vmFresh)

        TCheck.check("The click dispatches to runHeavy (never a socket on the UI thread) and persists the URL pref with apply() - the dispatch lives in MainController now",
            controller.contains("runHeavy(\"settings-fetch\") { vm.fetchRemoteSettings(url) }")
                && controller.contains("PREF_SETTINGS_URL, url).apply()"),
            "")

        // ---- 16. Recreation: the retained ViewModel must not keep the first
        //      Activity/controller. The factory binds config/autopilot/localTor/
        //      netApplier through MainController.current (republished first in every
        //      bootstrap, so a recreated Activity rebinds the retained VM to its fresh
        //      cfg) and the bridge repo/strings through the applicationContext; no
        //      factory lambda captures the creating Activity's controller any more.
        val bootstrapAt = controller.indexOf("fun bootstrap() {")
        val bootstrapBody = if (bootstrapAt < 0) "" else controller.substring(bootstrapAt)
        TCheck.check("Recreation rebinds the retained VM: bootstrap publishes current = this before any vm access, the factory reads cfg/pilot/tor/net-apply only through MainController.current, and the bridge repo gets the applicationContext, never the Activity",
            bootstrapBody.startsWith("fun bootstrap() {\n        current = this")
                && controller.contains("@Volatile var current: MainController? = null")
                && controller.contains("val cfgOrNull: Config? get() = if (::cfg.isInitialized) cfg else null")
                && activity.contains("config = { MainController.current?.cfgOrNull ?: Config.defaults() }")
                && activity.contains("AutoPilotGatewayImpl { MainController.current?.pilotOrNull }")
                && activity.contains("LocalTorGatewayImpl { MainController.current?.torOrNull }")
                && activity.contains("netApplier = { c -> MainController.current?.applyFetchedNet(c) }")
                && activity.contains("BridgeRepositoryImpl(applicationContext)")
                && activity.contains("applicationContext.getString(id)")
                && !activity.contains("BridgeRepositoryImpl(this@MainActivity)")
                && !activity.contains("config = { controller.cfg }")
                && !activity.contains("{ controller.pilotOrNull }")
                && !activity.contains("{ controller.torOrNull }")
                && !activity.contains("controller.applyFetchedNet(c)"),
            "bootstrapAt=" + bootstrapAt)

        val vmSrc = String(Files.readAllBytes(Paths.get(
            "src/io/github/veerway/presentation/MainViewModel.kt")), Charsets.UTF_8)
        TCheck.check("The import rebind is wired end to end: importSwitchy invokes the injected seam, the factory passes MainController.rebindRules, and the rebind moves BOTH process-scoped copies (the shared table a recreation reads + the pilot the tunnel is built from)",
            vmSrc.contains("rulesAdopted?.invoke(r)")
                && activity.contains("rulesAdopted = { r -> MainController.rebindRules(r) }")
                && controller.contains("fun rebindRules(r: Rules) {")
                && controller.contains("sharedRules = r")
                && controller.contains("sharedPilot?.setRules(r)"),
            "vm=" + vmSrc.contains("rulesAdopted") + " act=" + activity.contains("rebindRules")
                + " mc=" + controller.contains("rebindRules"))

        TCheck.check("The SAF import is wired through the bounded read: the worker opens the stream, the failure line rides a string resource, and the uncapped readText() is gone",
            controller.contains("importRulesDocument(activity.contentResolver.openInputStream(uri),")
                && controller.contains("activity.getString(R.string.log_rules_file_unreadable)")
                && controller.contains("vm.importSwitchy(text)")
                && !controller.contains("readText()"),
            "")

        println(if (TCheck.fails == 0) "UI ALL PASS" else "UI FAILS=" + TCheck.fails)
        System.exit(if (TCheck.fails == 0) 0 else 1)
    }
}