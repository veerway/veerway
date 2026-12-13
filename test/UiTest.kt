package io.github.veerway

// qva-u9it: UI-layer tests, JVM-side. Feasibility (recorded in .tickets/qva-u9it.md):
// an instrumented Compose UI test APK (compose-ui-test-junit4 + androidx.test runner)
// needs Gradle-grade tooling AND the reference device, which is only sometimes attached;
// Robolectric/Paparazzi are equally Gradle-bound. So the runnable layer here is the
// presentation seam qva-mv4r introduced: MainViewModel + UiState, driven through the
// pure domain gateways with fakes. The Compose Activity itself stays pinned by source
// pins below (it observes vm.ui with collectAsStateWithLifecycle(), starts/stops the
// tick in onResume/onPause and is torn down through its ViewModelStore - qva-9207) plus
// the oracle's behavioural coverage.
//
// The one JVM obstacle: MainViewModel's vendor viewModelScope rides
// Dispatchers.Main.immediate, and on a plain JVM
// coroutines looks up kotlinx.coroutines.internal.MainDispatcherFactory via ServiceLoader.
// [MainDispatcherFactoryStub] (registered in test/resources/META-INF/services/) answers
// with Dispatchers.Unconfined, so every launch() body runs inline until its first
// suspension and the state assertions below stay deterministic. delay()-based tick code
// is smoke-tested only (startTick/stopTick/ViewModelStore clear must not throw).
// qva-9207: the teardown exercises the vendor path - ViewModelStore.clear() runs
// onCleared() and cancels the viewModelScope (lifecycle-viewmodel-android.jar is on the
// test compile/runtime cp for exactly this).
//
// qva-7ndu: migrated from Java to Kotlin; the copy-pasted check()/fails now live in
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
        override fun loadRaw(): String = raw
        override fun saveRaw(text: String) { savedRaw = text }
        override fun probe(bridgesText: String): String { probeSeen = bridgesText; return probeReport }
        override fun fetchFresh(webtunnel: Boolean): String {
            fetchCalls.add(webtunnel)
            return if (webtunnel) fetchWebtunnel else fetchPlain
        }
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

    /** qva-rg7v: scripted SettingsFetcher - serves [text], records the URL, can fail. */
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

    /** qva-9207: teardown the way the framework does it - the owner's ViewModelStore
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
        val vm = MainViewModel(strings, cfgSrc, auto, tunnel, localTor, bridges, uc, net)

        // ---- 1. initial snapshot + Activity init calls (onCreate fills version/hints)
        var u = vm.ui.value
        TCheck.check("qva-u9it: UiState starts at the shipped defaults (empty texts, tab 0, no rules, auto off)",
            u.statusText.isEmpty() && u.logText.isEmpty()
                && u.tab == 0 && u.rulesVersion == 0 && !u.autoEnabled
                && u.relayHost == "192.0.2.161"
                && u.torPort == "9050" && !u.lanRedirectOn,
            "relayHost=" + u.relayHost)
        vm.setVersionInfo("3.73", 98)
        vm.setFieldHints("hint-domain", "hint-switchy")
        u = vm.ui.value
        TCheck.check("qva-u9it: setVersionInfo/setFieldHints land in the snapshot",
            u.versionName == "3.73" && u.versionCode == 98
                && u.addDomain == "hint-domain"
                && u.switchy == "hint-switchy",
            "v=" + u.versionName + "/" + u.versionCode)

        // ---- 2. socks fields: the qva-mv4r StringField seam reads/writes through UiState
        vm.socksUserField.value = "user1"
        vm.socksPassField.value = "pass1"
        u = vm.ui.value
        TCheck.check("qva-u9it: socksUserField/socksPassField write through to UiState and read back",
            u.socksUser == "user1" && u.socksPass == "pass1"
                && vm.socksUserField.value == "user1",
            "user=" + u.socksUser)
        vm.setSocksFields("u2", "p2")
        u = vm.ui.value
        TCheck.check("qva-u9it: setSocksFields overwrites both socks fields",
            u.socksUser == "u2" && u.socksPass == "p2", "")

        // ---- 3. settings from prefs: setNetFields mirrors a Config (qva-w4rt REDIRECT arm)
        val redirect = Config.defaults().withNetwork("10.0.0.7", "203.0.113.9",
            19050, 19889, 18443, 18445, "home", Config.LanMode.REDIRECT)
        cfgSrc.cfg = redirect
        vm.setNetFields(redirect)
        u = vm.ui.value
        TCheck.check("qva-u9it: setNetFields mirrors every Сеть field incl. lanRedirectOn(REDIRECT)",
            u.homeName == "home" && u.relayHost == "10.0.0.7"
                && u.publicHost == "203.0.113.9"
                && u.torPort == "19050" && u.tpwsPort == "19889"
                && u.relayTorPort == "18443" && u.relayTpwsPort == "18445"
                && u.lanRedirectOn,
            "ports=" + u.torPort + "/" + u.tpwsPort)
        vm.onHomeNameChanged("home2")
        vm.onRelayHostChanged("10.0.0.8")
        vm.onTorPortChanged("19051")
        vm.onLanRedirectChanged(false)
        u = vm.ui.value
        TCheck.check("qva-u9it: field-edit handlers update the snapshot (home/relay/tor port/lan off)",
            u.homeName == "home2" && u.relayHost == "10.0.0.8"
                && u.torPort == "19051" && !u.lanRedirectOn, "")

        // ---- 4. route switching (Rules tab happy path): add -> re-route -> remove -> reset
        vm.onAddRouteChanged(1)   // TOR
        TCheck.check("qva-u9it: onAddRouteChanged records the chosen route index",
            vm.ui.value.addRouteIdx == 1, "")
        vm.addDomainRule("discord.com", 1)
        val discord = findByPattern(vm.rules, "discord.com")
        u = vm.ui.value
        TCheck.check("qva-u9it: addDomainRule adds on the chosen route, persists once, clears the input, bumps the table",
            discord != null && discord.route == Rules.Route.TOR
                && saver.saved.size == 1 && saver.saved[0].contains("discord.com")
                && u.addDomain.isEmpty() && u.rulesVersion == 1,
            "route=" + (discord?.route) + " saves=" + saver.saved.size)
        vm.setRuleRoute(discord!!, 2)   // TPWS
        TCheck.check("qva-u9it: setRuleRoute re-routes in place and persists",
            discord.route == Rules.Route.TPWS
                && saver.saved.size == 2 && saver.saved[1].contains("tpws"),
            "route=" + discord.route)
        vm.removeRule(discord)
        u = vm.ui.value
        TCheck.check("qva-u9it: removeRule drops the rule, persists the smaller table, bumps again",
            findByPattern(vm.rules, "discord.com") == null
                && u.rulesVersion == 2
                && !saver.saved[2].contains("discord.com"),
            "version=" + u.rulesVersion)
        vm.resetRules()
        u = vm.ui.value
        TCheck.check("qva-u9it: resetRules restores the builtin table and persists it",
            vm.rules.size() == Rules.builtin().size()
                && u.rulesVersion == 3
                && saver.saved.size == 4,
            "size=" + vm.rules.size())
        val savesNow = saver.saved.size
        vm.importSwitchy("# only a comment\n\n")
        TCheck.check("qva-u9it: importSwitchy on an empty parse keeps the table and logs instead of adopting",
            saver.saved.size == savesNow
                && vm.ui.value.rulesVersion == 3,
            "saves=" + saver.saved.size)
        vm.importSwitchy("{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nfoo.bar\nbaz.qux")
        u = vm.ui.value
        TCheck.check("qva-u9it: importSwitchy adopts the parsed table, persists and bumps",
            vm.rules.size() == 2 && u.rulesVersion == 4
                && findByPattern(vm.rules, "foo.bar") != null
                && findByPattern(vm.rules, "foo.bar")!!.route == Rules.Route.TOR,
            "size=" + vm.rules.size())

        // ---- 5. bridges (Tor tab): load -> edit -> save -> probe -> fetch
        bridges.raw = "seed-bridge"
        vm.initBridges()
        TCheck.check("qva-u9it: initBridges loads the raw list into the snapshot",
            vm.ui.value.bridgesText == "seed-bridge", "")
        vm.onBridgesChanged("edited-bridge")
        vm.saveBridges()
        TCheck.check("qva-u9it: saveBridges persists the edited text",
            bridges.savedRaw == "edited-bridge", "saved=" + bridges.savedRaw)
        vm.probeBridges()
        u = vm.ui.value
        TCheck.check("qva-u9it: probeBridges hands the edited text to the repo and stores the report",
            bridges.probeSeen == "edited-bridge"
                && u.bridgeStatus == "probe-report",
            "status=" + u.bridgeStatus)
        vm.fetchBridges()   // both sources empty -> dead log, snapshot untouched
        TCheck.check("qva-u9it: fetchBridges with dead sources keeps the list and tries webtunnel first",
            vm.ui.value.bridgesText == "edited-bridge"
                && bridges.fetchCalls.size == 2
                && bridges.fetchCalls[0] && !bridges.fetchCalls[1]
                && bridges.savedRaw == "edited-bridge",
            "calls=" + bridges.fetchCalls)
        bridges.fetchWebtunnel = "wt-1\nwt-2"
        vm.fetchBridges()
        u = vm.ui.value
        TCheck.check("qva-u9it: fetchBridges with a live webtunnel source replaces and persists the list",
            u.bridgesText == "wt-1\nwt-2" && bridges.savedRaw == "wt-1\nwt-2",
            "text=" + u.bridgesText)

        // ---- 6. autopilot toggle (Status tab happy path)
        vm.setAutoMode(true)
        TCheck.check("qva-u9it: setAutoMode dispatches the flag to the autopilot gateway",
            auto.setCalls.size == 1 && auto.setCalls[0], "")
        auto.enabled = null      // pilot not built yet
        vm.syncAutoFlag()
        TCheck.check("qva-u9it: syncAutoFlag with no pilot yet reads as disabled (the old ::pilot guard)",
            !vm.ui.value.autoEnabled, "")
        auto.enabled = true
        vm.syncAutoFlag()
        TCheck.check("qva-u9it: syncAutoFlag picks the pilot flag back up",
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
        // qva-jqxb: the version line left statusText (the header owns it) - the pin now requires
        // the bootstrap line FIRST, so a returning version line breaks the order.
        TCheck.check("qva-u9it: refresh() disconnected snapshot - no version line (qva-jqxb), bootstrap first, no transport, state start, VPN down, tor off, rules, home STOP",
            st.startsWith(s(R.string.status_bootstrap_none))
                && st.contains(s(R.string.status_transport) + "(" + s(R.string.transport_not_selected_label) + ")")
                && st.contains(s(R.string.status_state) + "(" + s(R.string.state_start) + ")")
                && st.contains("VPN: " + s(R.string.vpn_down))
                && st.contains(s(R.string.status_tor_off) + "(" + cfgSrc.cfg.torHost + ")")
                && st.contains(s(R.string.status_rules_count) + "(2)")
                && st.contains(s(R.string.status_home) + "(\u2014)(" + s(R.string.home_mode_stop) + ")"),
            st.replace('\n', '|'))
        TCheck.check("qva-u9it: refresh() bootstrap-not-started line + auto flag synced from the pilot",
            u.bootstrapText == s(R.string.bootstrap_not_started) && !u.autoEnabled,
            "boot=" + u.bootstrapText)
        TCheck.check("qva-u9it: refresh() logText carries the last Log lines (rules table bump logged)",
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
        TCheck.check("qva-u9it: refresh() connected snapshot - bootstrap 100%, libtor transport, state, VPN up, socks port",
            st.contains(s(R.string.status_bootstrap_pct) + "(100)")
                && st.contains(s(R.string.transport_local))
                && st.contains(s(R.string.status_state) + "(работает)")
                && st.contains("VPN: " + s(R.string.vpn_up))
                && st.contains(s(R.string.status_tor_local) + "(9051)"),
            st.replace('\n', '|'))
        TCheck.check("qva-u9it: refresh() bootstrap label is the pct line once bootstrapping",
            u.bootstrapText == (s(R.string.status_bootstrap_pct) + "(100)"), "")
        // relay transports name the configured endpoints
        auto.transport = Transport.LAN_RELAY
        cfgSrc.cfg = Config.defaults().withNetwork("10.0.0.7", "203.0.113.9",
            9050, 9889, 8443, 8445, "home", Config.LanMode.REDIRECT)
        vm.refresh()
        TCheck.check("qva-u9it: LAN_RELAY transport names the relay host, home line flips to REDIRECT",
            vm.ui.value.statusText.contains(s(R.string.transport_lan) + "(10.0.0.7)")
                && vm.ui.value.statusText.contains(s(R.string.home_mode_redirect)), "")
        auto.transport = Transport.PUBLIC_RELAY
        vm.refresh()
        TCheck.check("qva-u9it: PUBLIC_RELAY transport names the public host + relay tor port",
            vm.ui.value.statusText.contains(s(R.string.transport_public) + "(203.0.113.9)(8443)"), "")
        // stale pilot read must NOT clobber a converged auto flag mid-refresh
        auto.enabled = null
        val before = vm.ui.value.autoEnabled
        vm.refresh()
        TCheck.check("qva-u9it: refresh() with a null pilot read keeps the last known auto flag",
            vm.ui.value.autoEnabled == before, "")

        // ---- 8. diagnostics words (Diag. tab): the repo reports facts, the VM localizes
        net.probeResult = ProbeOutcome(true, null)
        TCheck.check("qva-u9it: openWord on an open port is the 'open' word and passes host/port through",
            vm.openWord("1.2.3.4", 443) == s(R.string.diag_open)
                && net.probeSeenHost == "1.2.3.4" && net.probeSeenPort == 443, "")
        net.probeResult = ProbeOutcome(false, "connect refused")
        TCheck.check("qva-u9it: openWord on a refused port is 'unavailable' with the cause",
            vm.openWord("1.2.3.4", 443) == (s(R.string.diag_unavailable) + "(connect refused)"), "")
        net.direct = ProbeOutcome(true, "HTTP 200")
        TCheck.check("qva-u9it: directCheckWord ok passes the detail through",
            vm.directCheckWord() == "HTTP 200", "")
        net.direct = ProbeOutcome(true, null)
        TCheck.check("qva-u9it: directCheckWord ok with a null detail reads as the empty string",
            vm.directCheckWord().isEmpty(), "")
        net.direct = ProbeOutcome(false, "timeout")
        TCheck.check("qva-u9it: directCheckWord failed is 'unavailable' with the cause",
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
        TCheck.check("qva-u9it: refresh() truncates logText to the last 4000 chars of the dump",
            dump.length > 4000 && logText.length == 4000
                && logText == dump.substring(dump.length - 4000),
            "dump=" + dump.length + " logText=" + logText.length)

        // ---- 10. tab switching + lifecycle smoke (Unconfined Main: bodies run inline)
        vm.onTabSelected(2)
        TCheck.check("qva-u9it: onTabSelected switches the tab and refreshes",
            vm.ui.value.tab == 2
                && vm.ui.value.statusText.isNotEmpty(), "")
        try {
            vm.startTick()
            vm.startTick()   // guarded: a second start must not stack a second loop
            vm.stopTick()
            clearViewModel(vm)   // qva-9207: store-clear == the old destroy() teardown
            TCheck.check("qva-u9it: startTick/stopTick/ViewModelStore-clear lifecycle is safe under the JVM main stub", true, "")
        } catch (t: Throwable) {
            TCheck.check("qva-u9it: startTick/stopTick/ViewModelStore-clear lifecycle is safe under the JVM main stub", false,
                t.toString())
        }

        // ---- 11. qva-rulesux: the redesigned Rules-tab seam on a fresh VM (duplicate guard,
        //      search/filter state, undo, user-only reset, builtin classification).
        val saver2 = RecordingSaver()
        val uc2 = RulesUseCase(Rules(), saver2)
        val vm2 = MainViewModel(strings, cfgSrc, auto, tunnel, localTor, bridges, uc2, net)
        vm2.addDomainRule("discord.com", 1)   // TOR
        val dupAccepted = vm2.addDomainRule("discord.com", 1)
        var u2 = vm2.ui.value
        TCheck.check("qva-rulesux: duplicate add is rejected - no second row, no bump, input kept",
            !dupAccepted && vm2.rules.size() == 1 && u2.rulesVersion == 1
                && u2.addDomain == "discord.com",
            "size=" + vm2.rules.size() + " v=" + u2.rulesVersion)
        vm2.onRulesQueryChanged("disc")
        vm2.onRouteFilterChanged(2)
        u2 = vm2.ui.value
        TCheck.check("qva-rulesux: search text and route filter land in the snapshot",
            u2.rulesQuery == "disc" && u2.routeFilter == 2, "")
        val d2 = findByPattern(vm2.rules, "discord.com")
        val idxBefore = vm2.rules.all().indexOf(d2)
        vm2.removeRule(d2!!)
        vm2.undoRemove()
        TCheck.check("qva-rulesux: undoRemove re-inserts the rule at its original position, persists and bumps",
            findByPattern(vm2.rules, "discord.com") === d2
                && vm2.rules.all().indexOf(d2) == idxBefore
                && vm2.ui.value.rulesVersion == 3
                && saver2.saved.size == 3,
            "v=" + vm2.ui.value.rulesVersion + " saves=" + saver2.saved.size)
        vm2.resetRules()
        vm2.addDomainRule("my.rule", 0)
        TCheck.check("qva-rulesux: isUserRule separates manual rules from the builtin ones",
            vm2.isUserRule(findByPattern(vm2.rules, "my.rule")!!)
                && !vm2.isUserRule(findByPattern(vm2.rules, ".claude.ai")!!), "")
        val sizeWithUser = vm2.rules.size()
        vm2.resetUserRules()
        TCheck.check("qva-rulesux: resetUserRules drops only the non-builtin rules",
            vm2.rules.size() == sizeWithUser - 1
                && findByPattern(vm2.rules, "my.rule") == null
                && findByPattern(vm2.rules, ".claude.ai") != null, "")
        val savesBefore = saver2.saved.size
        val versionBefore = vm2.ui.value.rulesVersion
        vm2.resetUserRules()   // nothing user left -> no-op: no persist, no bump
        TCheck.check("qva-rulesux: resetUserRules on a builtin-only table is a no-op (no persist, no bump)",
            saver2.saved.size == savesBefore
                && vm2.ui.value.rulesVersion == versionBefore, "")
        clearViewModel(vm2)   // qva-9207: vendor teardown path

        // ---- 12. Compose Activity wiring pins (the UI itself cannot run headless here):
        //      the Activity must observe vm.ui, build the vm through ViewModelProvider +
        //      Factory (qva-9207) and manage the tick; teardown rides the ViewModelStore.
        val activity = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/ui/MainActivity.kt")), Charsets.UTF_8)
        // qva-vrcp: the Activity's non-View wiring (prefs IO, runHeavy dispatch, bootstrap seeds)
        // moved to ui/MainController.kt - the source pins below scan both files.
        val controller = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/ui/MainController.kt")), Charsets.UTF_8)
        TCheck.check("qva-u9it: MainActivity source pin - observes vm.ui with collectAsStateWithLifecycle, wires the vm through ViewModelProvider + Factory, drives the tick in onResume/onPause, no manual construction/destroy left",
            activity.contains("vm.ui.collectAsStateWithLifecycle()")
                && activity.contains("vm.startTick()")
                && activity.contains("vm.stopTick()")
                && activity.contains("ViewModelProvider(this, MainViewModelFactory())")
                && !activity.contains("vm.destroy()")
                && !activity.contains("lateinit var vm")
                && activity.contains("vm.onTabSelected(i)"),
            "")

        // ---- 13. qva-rulesux: the extracted Rules tab pins (source-level; the composable
        //      itself cannot run headless here).
        val rulesScreen = String(Files.readAllBytes(Paths.get(
            "src/io/github/veerway/ui/RulesScreen.kt")), Charsets.UTF_8)
        TCheck.check("qva-rulesux: RulesScreen.kt is the extracted tab - keyed lazy list, FAB add, undo snackbar, dialogs",
            rulesScreen.contains("items(rows, key = { item ->")
                && rulesScreen.contains("FloatingActionButton")
                && rulesScreen.contains("SnackbarHost")
                && rulesScreen.contains("vm.undoRemove()")
                && rulesScreen.contains("AlertDialog"),
            "")
        TCheck.check("qva-rulesux: qva-9207 #9 - the route lookup is indexOf, not a hand-rolled loop",
            rulesScreen.contains("Rules.ALL_ROUTES.indexOf(r).coerceAtLeast(0)")
                && !rulesScreen.contains("for (i in Rules.ALL_ROUTES.indices)"),
            "")
        TCheck.check("qva-rulesux: MainActivity delegates the tab and no longer owns the rules widgets",
            activity.contains("RulesScreen(vm, ui")
                && !activity.contains("RouteDropdown")
                && !activity.contains("routeIndex")
                && !activity.contains("RulesTab"),
            "")

        // ---- 14. qva-c9l9: the transition-notification toggle (UiState/VM seam + the
        //      Activity wiring; the posters themselves live in the service layer and are
        //      pinned in UnitTest).
        TCheck.check("qva-c9l9: UiState ships the toggle enabled by default (the ticket default)",
            UiState().transitionNotifs, "")
        vm2.setTransitionNotifsEnabled(false)
        val offLands = !vm2.ui.value.transitionNotifs
        vm2.setTransitionNotifsEnabled(true)
        TCheck.check("qva-c9l9: setTransitionNotifsEnabled flips the snapshot both ways",
            offLands && vm2.ui.value.transitionNotifs, "")
        TCheck.check("qva-c9l9: the Status-tab Switch drives vm.setTransitionNotifsEnabled and persists the pref with apply() (no commit, qva-fpib), and bootstrap seeds the snapshot from the same key (the handler moved to MainController, qva-vrcp)",
            activity.contains("onTransitionNotifsChanged(it)")
                && controller.contains("vm.setTransitionNotifsEnabled(on)")
                && controller.contains("NotificationDecisions.PREF_TRANSITION_NOTIFS, on).apply()")
                && !activity.contains(".commit()") && !controller.contains(".commit()")
                && controller.contains("prefs.getBoolean(NotificationDecisions.PREF_TRANSITION_NOTIFS, true)"),
            "")

        // ---- 15. qva-rg7v: the Network-tab LAN settings fetch - the ViewModel seam on a
        //      fake fetcher: LAN guard, failure fallbacks (status only, table untouched),
        //      rule merge, per-key net application through the injected applier.
        val cfgSrc3 = ConfigSource()
        val saver3 = RecordingSaver()
        val uc3 = RulesUseCase(Rules(), saver3)
        val fetcher = FakeFetcher()
        val applied = mutableListOf<Config>()
        val vm3 = MainViewModel(strings, cfgSrc3, auto, tunnel, localTor,
            bridges, uc3, net, fetcher) { c -> applied.add(c); Unit }

        vm3.fetchRemoteSettings("")
        TCheck.check("qva-rg7v: an empty URL is refused before any fetch",
            ("#" + R.string.log_settings_empty_url) == vm3.ui.value.settingsStatus
                && fetcher.seenUrl == null, "")

        vm3.fetchRemoteSettings("http://8.8.8.8/settings.json")
        TCheck.check("qva-rg7v: a public http:// URL is refused by the LAN guard (no socket opened)",
            ("#" + R.string.log_settings_not_lan) == vm3.ui.value.settingsStatus
                && fetcher.seenUrl == null, "")

        fetcher.text = "[{\"route\":\"tpws\",\"domain\":\"example.org\"}]"
        vm3.fetchRemoteSettings("http://192.168.1.5:8095/settings.json")
        val expectOk = "#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_no + ")"
        var u3 = vm3.ui.value
        TCheck.check("qva-rg7v: a rules-array fetch merges the rules and reports one changed row",
            fetcher.seenUrl == "http://192.168.1.5:8095/settings.json"
                && uc3.size() == 1 && saver3.saved.size == 1
                && uc3.current.routeFor("cdn.example.org") == Rules.Route.TPWS
                && expectOk == u3.settingsStatus
                && applied.isEmpty(),
            "status=" + u3.settingsStatus)

        fetcher.boom = true
        vm3.fetchRemoteSettings("http://192.168.1.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("qva-rg7v: a fetch failure is a status line only - table and net settings untouched",
            ("#" + R.string.log_settings_fetch_failed + "(conn refused)") == u3.settingsStatus
                && uc3.size() == 1 && saver3.saved.size == 1, "")

        fetcher.boom = false
        fetcher.text = "not a document"
        vm3.fetchRemoteSettings("http://192.168.1.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("qva-rg7v: an unparseable document reports the parser message and changes nothing",
            u3.settingsStatus.startsWith("#" + R.string.log_settings_invalid)
                && uc3.size() == 1 && saver3.saved.size == 1, "")

        fetcher.text = "{\"rules\":[{\"route\":\"tor\",\"domain\":\".claude.ai\"}]," +
            "\"net\":{\"relayHost\":\"192.0.2.50\",\"lanMode\":\"redirect\"}}"
        vm3.fetchRemoteSettings("http://192.168.1.5:8095/settings.json")
        u3 = vm3.ui.value
        TCheck.check("qva-rg7v: the wrapper form merges rules AND applies the present net keys per-key",
            applied.size == 1
                && applied[0].relayHost == "192.0.2.50"
                && applied[0].lanMode == Config.LanMode.REDIRECT
                && applied[0].torPort == Config.DEFAULT_TOR_PORT
                && uc3.size() == 2
                && uc3.current.routeFor("api.claude.ai") == Rules.Route.TOR
                && ("#" + R.string.status_settings_ok + "(1)(#" + R.string.settings_net_yes + ")")
                    == u3.settingsStatus,
            "status=" + u3.settingsStatus + " applied=" + applied.size)

        vm3.onSettingsUrlChanged("http://192.168.1.5:9/settings.json")
        vm3.setSettingsUrl("http://10.0.0.1/f.json")
        TCheck.check("qva-rg7v: the URL field edits land in the snapshot and setSettingsUrl resets the status",
            vm3.ui.value.settingsUrl == "http://10.0.0.1/f.json"
                && vm3.ui.value.settingsStatus.isEmpty(), "")

        TCheck.check("qva-rg7v: the click dispatches to runHeavy (never a socket on the UI thread) and persists the URL pref with apply() - the dispatch lives in MainController now (qva-vrcp)",
            controller.contains("runHeavy(\"settings-fetch\") { vm.fetchRemoteSettings(url) }")
                && controller.contains("PREF_SETTINGS_URL, url).apply()"),
            "")

        println(if (TCheck.fails == 0) "UI ALL PASS" else "UI FAILS=" + TCheck.fails)
        System.exit(if (TCheck.fails == 0) 0 else 1)
    }
}