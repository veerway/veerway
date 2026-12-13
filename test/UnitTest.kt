package io.github.veerway

// qva-ut6c: unit coverage of the qva-mv4r seams that Test.java (the oracle) does not own.
// Test.java already pins the service/tunnel/core/transport layers (Config round trips, Rules
// matching, FlowHandler framing on loopback stubs, AutoPilot decisions + holdoverFront probe,
// WebtunnelProxy/TorControlClient/HealthCheck/BridgeStore/Socks5/SniParser). This file adds
// the domain + data seams the MVVM refactor introduced:
//   - domain/decision/AutopilotDecisions   (direct, pure)
//   - domain/usecase/RulesUseCase          (fake RulesSaver, no prefs/android)
//   - data/AutoPilotGatewayImpl            (null pilot + enum mapping)
//   - data/InfraGateways: PrefsRulesSaver  (recording SharedPreferences fake),
//                         NetworkDiagnosticsImpl.probe (loopback open/refused ports)
//   - data/ServiceGateways: ServiceTunnelGateway, LocalTorGatewayImpl (null branches +
//     source pins for the branches an android-stub JVM cannot construct)
// Same zero-dependency harness as the rest of the suite - qva-7ndu: the copy-pasted
// check()/fails moved into the shared TCheck object; still no JUnit, no Gradle,
// deterministic, no real network beyond loopback and one closed-port ECONNREFUSED.

import io.github.veerway.core.Config
import io.github.veerway.core.RemoteSettings
import io.github.veerway.core.Rules
import io.github.veerway.data.AutoPilotGatewayImpl
import io.github.veerway.data.LocalTorGatewayImpl
import io.github.veerway.data.NetworkDiagnosticsImpl
import io.github.veerway.data.PrefsRulesSaver
import io.github.veerway.data.ServiceTunnelGateway
import io.github.veerway.domain.decision.AutopilotDecisions
import io.github.veerway.domain.decision.NotificationDecisions
import io.github.veerway.domain.decision.TransitionTracker
import io.github.veerway.domain.model.Transport
import io.github.veerway.domain.repository.ProbeOutcome
import io.github.veerway.domain.repository.RulesSaver
import io.github.veerway.domain.usecase.RulesUseCase
import io.github.veerway.service.AutoPilot
import io.github.veerway.service.LastGoodTransport
import io.github.veerway.service.TunnelService
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.SniParser
import java.nio.file.Files
import java.nio.file.Paths

object UnitTest {

    /** RulesSaver that records every persisted json - the seam RulesUseCase must hit once
     *  per mutation (the old inline saveRules() right after each table change). */
    class RecordingSaver : RulesSaver {
        val saved = mutableListOf<String>()
        override fun save(json: String) {
            saved.add(json)
        }
    }

    /** SharedPreferences fake that records which Editor terminal call the writer used:
     *  PrefsRulesSaver must apply() (async), never commit() (qva-fpib: an inline fsync
     *  used to delay the AutoPilot rebind). */
    class RecordingPrefs : android.content.SharedPreferences {
        var lastKey: String? = null
        var lastValue: String? = null
        var applys = 0
        var commits = 0

        override fun edit(): android.content.SharedPreferences.Editor = Editor()
        override fun contains(key: String): Boolean = lastKey != null && lastKey == key
        override fun getAll(): MutableMap<String, *> = HashMap<String, Any>()
        override fun getString(key: String, def: String?): String? =
            if (lastKey != null && lastKey == key && lastValue != null) lastValue else def
        override fun getStringSet(key: String, def: MutableSet<String>?): MutableSet<String>? = def
        override fun getInt(key: String, def: Int): Int = def
        override fun getLong(key: String, def: Long): Long = def
        override fun getFloat(key: String, def: Float): Float = def
        override fun getBoolean(key: String, def: Boolean): Boolean = def
        override fun registerOnSharedPreferenceChangeListener(l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class Editor : android.content.SharedPreferences.Editor {
            override fun putString(k: String, v: String?): android.content.SharedPreferences.Editor {
                lastKey = k; lastValue = v; return this
            }
            override fun putStringSet(k: String, v: MutableSet<String>?): android.content.SharedPreferences.Editor = this
            override fun putInt(k: String, v: Int): android.content.SharedPreferences.Editor = this
            override fun putLong(k: String, v: Long): android.content.SharedPreferences.Editor = this
            override fun putFloat(k: String, v: Float): android.content.SharedPreferences.Editor = this
            override fun putBoolean(k: String, v: Boolean): android.content.SharedPreferences.Editor = this
            override fun remove(k: String): android.content.SharedPreferences.Editor = this
            override fun clear(): android.content.SharedPreferences.Editor = this
            override fun apply() { applys++ }
            override fun commit(): Boolean { commits++; return true }
        }
    }

    /** qva-lastgood: a tiny in-memory SharedPreferences fake for the LastGoodTransport
     *  tests: a real map so save()/load() round-trip, plus apply/commit counters (the writer
     *  must apply(), never commit() - same discipline as PrefsRulesSaver/qva-fpib). */
    class MapPrefs : android.content.SharedPreferences {
        val map = HashMap<String, Any?>()
        var applys = 0
        var commits = 0

        override fun edit(): android.content.SharedPreferences.Editor = Editor()
        override fun contains(key: String): Boolean = map.containsKey(key)
        override fun getAll(): MutableMap<String, *> = HashMap(map)
        override fun getString(key: String, def: String?): String? {
            val v = map[key]; return if (v is String) v else def
        }
        override fun getStringSet(key: String, def: MutableSet<String>?): MutableSet<String>? = def
        override fun getInt(key: String, def: Int): Int = def
        override fun getLong(key: String, def: Long): Long {
            val v = map[key]; return if (v is Long) v else def
        }
        override fun getFloat(key: String, def: Float): Float = def
        override fun getBoolean(key: String, def: Boolean): Boolean = def
        override fun registerOnSharedPreferenceChangeListener(l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(l: android.content.SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class Editor : android.content.SharedPreferences.Editor {
            override fun putString(k: String, v: String?): android.content.SharedPreferences.Editor {
                map[k] = v; return this
            }
            override fun putStringSet(k: String, v: MutableSet<String>?): android.content.SharedPreferences.Editor {
                map[k] = v!!; return this
            }
            override fun putInt(k: String, v: Int): android.content.SharedPreferences.Editor {
                map[k] = v; return this
            }
            override fun putLong(k: String, v: Long): android.content.SharedPreferences.Editor {
                map[k] = v; return this
            }
            override fun putFloat(k: String, v: Float): android.content.SharedPreferences.Editor {
                map[k] = v; return this
            }
            override fun putBoolean(k: String, v: Boolean): android.content.SharedPreferences.Editor {
                map[k] = v; return this
            }
            override fun remove(k: String): android.content.SharedPreferences.Editor {
                map.remove(k); return this
            }
            override fun clear(): android.content.SharedPreferences.Editor { map.clear(); return this }
            override fun apply() { applys++ }
            override fun commit(): Boolean { commits++; return true }
        }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        // ---- 1. AutopilotDecisions.sameTunnel: pure predicate, direct (Test.java pins the
        //      same table through the AutoPilot static delegation; this pins the domain body).
        val base = Config.defaults()
        val same = Config.defaults()
        TCheck.check("qva-ut6c: sameTunnel - two equal Configs read as the same tunnel",
            AutopilotDecisions.sameTunnel(base, same), "")
        TCheck.check("qva-ut6c: sameTunnel - a null on either side is never 'same' (a rebuild decision needs two identities)",
            !AutopilotDecisions.sameTunnel(null, null)
                && !AutopilotDecisions.sameTunnel(base, null)
                && !AutopilotDecisions.sameTunnel(null, base),
            "")
        TCheck.check("qva-ut6c: sameTunnel - creds-only Save reads as different, unchanged creds read as same (qva-1bd1)",
            !AutopilotDecisions.sameTunnel(base.withTorCreds("u", "p"), base)
                && !AutopilotDecisions.sameTunnel(base, base.withTorCreds("u", ""))
                && AutopilotDecisions.sameTunnel(base.withTorCreds("u", "p"),
                    base.withTorCreds("u", "p")),
            "")
        TCheck.check("qva-ut6c: sameTunnel - every identity field flips the decision: torHost, relayHost, torPort, relayTorPort, relayTpwsPort (qva-8dtf)",
            !AutopilotDecisions.sameTunnel(base.withTorHost("10.9.8.7"), base)
                && !AutopilotDecisions.sameTunnel(base.withRelayHost("10.9.8.7"), base)
                && !AutopilotDecisions.sameTunnel(base.withTorPort(9150), base)
                && !AutopilotDecisions.sameTunnel(withNetwork(base, 8444, base.relayTpwsPort), base)
                && !AutopilotDecisions.sameTunnel(withNetwork(base, base.relayTorPort, 8446), base)
                && AutopilotDecisions.sameTunnel(withNetwork(base, base.relayTorPort, base.relayTpwsPort), base),
            "")

        // ---- 2. AutopilotDecisions.cancelledByNewerConnect (qva-evph): null never skips
        //      the kill; only an existing check that says "superseded" does.
        TCheck.check("qva-ut6c: cancelledByNewerConnect - null check, false check, true check",
            !AutopilotDecisions.cancelledByNewerConnect(null)
                && !AutopilotDecisions.cancelledByNewerConnect(java.util.function.BooleanSupplier { false })
                && AutopilotDecisions.cancelledByNewerConnect(java.util.function.BooleanSupplier { true }),
            "")

        // ---- 3. AutopilotDecisions.lanRedirect (qva-w4rt): only REDIRECT keeps the tunnel.
        val redirect = base.withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889, 18443, 18445,
            "home", Config.LanMode.REDIRECT)
        TCheck.check("qva-ut6c: lanRedirect - null and the default STOP are false, REDIRECT is true",
            !AutopilotDecisions.lanRedirect(null)
                && !AutopilotDecisions.lanRedirect(Config.defaults())
                && AutopilotDecisions.lanRedirect(redirect),
            "")

        // ---- 4. RulesUseCase: every mutation persists exactly once through the saver,
        //      and the table itself behaves (last-match-wins stays intact through the seam).
        val rec = RecordingSaver()
        val uc = RulesUseCase(Rules(), rec)
        TCheck.check("qva-ut6c: RulesUseCase starts on the rules it was handed and persists nothing yet",
            uc.size() == 0 && rec.saved.isEmpty(), "size=" + uc.size() + " saves=" + rec.saved.size)
        uc.add(Rules.Route.DIRECT, ".example.com", null)
        uc.add(Rules.Route.TOR, ".claude.ai", "test")
        TCheck.check("qva-ut6c: RulesUseCase.add mutates the table and saves after each add",
            uc.size() == 2 && rec.saved.size == 2
                && rec.saved[0].contains(".example.com")
                && rec.saved[1].contains(".claude.ai")
                && uc.current.routeFor("api.claude.ai") == Rules.Route.TOR,
            "saves=" + rec.saved.size)
        val first = uc.all()[0]
        uc.remove(first)
        TCheck.check("qva-ut6c: RulesUseCase.remove drops the rule and persists the smaller table",
            uc.size() == 1 && rec.saved.size == 3 && !rec.saved[2].contains(".example.com"),
            "saves=" + rec.saved.size)
        val kept = uc.all()[0]
        uc.setRoute(kept, Rules.Route.TPWS)
        TCheck.check("qva-ut6c: RulesUseCase.setRoute re-routes in place and persists",
            kept.route == Rules.Route.TPWS && rec.saved.size == 4
                && rec.saved[3].contains("tpws"),
            "route=" + kept.route)
        uc.resetToBuiltin()
        TCheck.check("qva-ut6c: RulesUseCase.resetToBuiltin replaces the table with Rules.builtin() and persists it",
            uc.size() == Rules.builtin().size() && rec.saved.size == 5
                && uc.current.routeFor("cdn.discord.media") == Rules.Route.DIRECT,
            "size=" + uc.size() + " builtin=" + Rules.builtin().size())
        val savesBefore = rec.saved.size
        TCheck.check("qva-ut6c: RulesUseCase.parseSwitchy returns null for an empty result and persists nothing",
            uc.parseSwitchy("# only a comment\n\n") == null && rec.saved.size == savesBefore,
            "saves=" + rec.saved.size)
        val parsed = uc.parseSwitchy(
            "{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nfoo.bar\nbaz.qux")
        TCheck.check("qva-ut6c: RulesUseCase.parseSwitchy keeps a non-empty parse as a standalone Rules",
            parsed != null && parsed.size() == 2
                && parsed.routeFor("foo.bar") == Rules.Route.TOR,
            "parsed=" + (parsed?.size()))
        uc.adopt(parsed!!)
        TCheck.check("qva-ut6c: RulesUseCase.adopt rebinds current to the imported table and persists it",
            uc.current === parsed && uc.size() == 2 && rec.saved.size == savesBefore + 1
                && rec.saved[rec.saved.size - 1].contains("foo.bar"),
            "saves=" + rec.saved.size)

        // ---- 5. AutoPilotGatewayImpl: null pilot reads as "no pilot" everywhere (the old
        //      ::pilot.isInitialized guard), and a real pilot's Transport maps 1:1.
        val noPilot = AutoPilotGatewayImpl { null }
        noPilot.setEnabled(true)   // must not throw on a null pilot
        noPilot.setEnabled(false)
        TCheck.check("qva-ut6c: AutoPilotGatewayImpl - a null pilot reads as null on every property and setEnabled is a no-op",
            noPilot.isEnabled() == null && noPilot.state() == null
                && noPilot.bootstrapPercent() == null && noPilot.transport() == null,
            "")
        // Test.java precedent (qva-1bd1): a null-ctx/null-tor AutoPilot is constructible and
        // safe to READ as long as no loop is started (start()/stopAll() need a real tor).
        val pilot = AutoPilot(null, Config.defaults(), null, Rules(), "bridges.txt")
        val gw = AutoPilotGatewayImpl { pilot }
        TCheck.check("qva-ut6c: AutoPilotGatewayImpl - a fresh pilot reports enabled, its initial state, -1 bootstrap and NONE transport",
            gw.isEnabled() == true && gw.state() == "не запущен"
                && gw.bootstrapPercent() != null && gw.bootstrapPercent() == -1
                && gw.transport() == Transport.NONE,
            "state=" + gw.state())
        // The three non-NONE enum arms of the mapping cannot be reached without a live loop
        // (the transport field is private and only tick() writes it), so the private field is
        // set by reflection and the gateway mapping is proven per value.
        val tf = AutoPilot::class.java.getDeclaredField("transport")
        tf.isAccessible = true
        var mapped = tf.get(pilot) == AutoPilot.Transport.NONE
        for (t in AutoPilot.Transport.values()) {
            tf.set(pilot, t)
            val expect = if (t == AutoPilot.Transport.LAN_RELAY) Transport.LAN_RELAY
            else if (t == AutoPilot.Transport.LOCAL_TOR) Transport.LOCAL_TOR
            else if (t == AutoPilot.Transport.PUBLIC_RELAY) Transport.PUBLIC_RELAY
            else Transport.NONE
            mapped = mapped && gw.transport() == expect
        }
        tf.set(pilot, AutoPilot.Transport.NONE)
        TCheck.check("qva-ut6c: AutoPilotGatewayImpl - the service Transport enum maps 1:1 onto the domain mirror (all four arms)",
            mapped, "")

        // ---- 6. PrefsRulesSaver: writes the json under Rules.PREF_RULES with apply(), not
        //      commit() (qva-fpib).
        val prefs = RecordingPrefs()
        PrefsRulesSaver(prefs).save("[{\"route\":\"tor\"}]")
        TCheck.check("qva-ut6c: PrefsRulesSaver persists under the rules_json key with apply() and never commit()",
            prefs.lastKey == "rules_json" && Rules.PREF_RULES == prefs.lastKey
                && prefs.lastValue == "[{\"route\":\"tor\"}]"
                && prefs.applys == 1 && prefs.commits == 0,
            "key=" + prefs.lastKey + " apply=" + prefs.applys + " commit=" + prefs.commits)

        // ---- 7. NetworkDiagnosticsImpl.probe: facts only - an open loopback port reads ok,
        //      a closed one reads failed with the exception message as detail.
        val diag = NetworkDiagnosticsImpl()
        val open = java.net.ServerSocket(0)
        val openPort = open.localPort
        val okProbe: ProbeOutcome
        try {
            okProbe = diag.probe("127.0.0.1", openPort)
        } finally {
            open.close()
        }
        val closed = java.net.ServerSocket(0)
        val deadPort = closed.localPort
        closed.close()   // nothing listens here: connect() gets ECONNREFUSED at once
        val badProbe = diag.probe("127.0.0.1", deadPort)
        TCheck.check("qva-ut6c: NetworkDiagnosticsImpl.probe - loopback open port is ok with no detail, refused port is failed with the cause message",
            okProbe.ok && okProbe.detail == null
                && !badProbe.ok && badProbe.detail != null,
            "ok=" + okProbe.ok + " bad=" + badProbe.detail)

        // ---- 8. ServiceTunnelGateway / LocalTorGatewayImpl: the null branches are the
        //      documented old guards (::tsvc, ::tor). The non-null branches need a real
        //      TunnelService/TorManager, which the android-stub oracle JVM cannot construct
        //      (Service/VpnService and Context are stubs - Test.java documents the same), so
        //      the source is pinned instead.
        TunnelService.instance = null   // the oracle JVM never runs a service anyway
        TCheck.check("qva-ut6c: ServiceTunnelGateway - a null TunnelService.instance reads as down",
            !ServiceTunnelGateway().isTunnelUp(), "")
        TCheck.check("qva-ut6c: LocalTorGatewayImpl - a null tor provider reads as 'no SOCKS port'",
            LocalTorGatewayImpl { null }.socksPortIfRunning() == null, "")
        val svcGwSrc = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/data/ServiceGateways.kt")),
            Charsets.UTF_8)
        TCheck.check("qva-ut6c: ServiceGateways source pin - the tunnel arm requires instance!=null AND isRunning, the libtor arm returns null for a stopped tor",
            svcGwSrc.contains("t != null && t.isRunning")
                && svcGwSrc.contains("val t = tor() ?: return null")
                && svcGwSrc.contains("if (t.isRunning()) t.localSocksPort() else null"),
            "")

        // ---- 9. qva-lastgood: LastGoodTransport memory - save / restore / overwrite.
        //      The AutoPilot flow itself (fast path in tick(), rememberGood at the success
        //      points) needs a live pilot thread + a real Context, which the android-stub
        //      oracle JVM cannot run; this pins the store the flow is built on.
        val lgp = MapPrefs()
        val mem = LastGoodTransport(lgp)
        val trk = TransitionTracker()
        val trk2 = TransitionTracker()
        val tsSrcC9 = String(Files.readAllBytes(Paths.get(
            "src/io/github/veerway/service/TunnelService.kt")), Charsets.UTF_8)
        val tnSrc = String(Files.readAllBytes(Paths.get(
            "src/io/github/veerway/service/TransitionNotifier.kt")), Charsets.UTF_8)
        TCheck.check("qva-lastgood: an empty memory reads as null (a first launch never fast-paths)",
            mem.load() == null && mem.savedAt() == 0L, "load=" + mem.load())
        mem.save("LAN_RELAY")
        TCheck.check("qva-lastgood: save/load round-trip restores the transport and stamps it",
            mem.load() == "LAN_RELAY" && mem.savedAt() > 0L,
            "load=" + mem.load() + " at=" + mem.savedAt())
        TCheck.check("qva-lastgood: the writer uses apply(), never commit() (no inline fsync on the pilot thread)",
            lgp.applys == 1 && lgp.commits == 0,
            "apply=" + lgp.applys + " commit=" + lgp.commits)
        TCheck.check("qva-lastgood: on-disk key names are pinned (the store backup/restore sees)",
            LastGoodTransport.PREF_LAST_GOOD_TRANSPORT == "last_good_transport"
                && LastGoodTransport.PREF_LAST_GOOD_AT == "last_good_transport_at"
                && lgp.map.containsKey("last_good_transport")
                && lgp.map.containsKey("last_good_transport_at"),
            "map=" + lgp.map.keys)
        // fallback rewrite: the remembered transport died, the full search succeeded on
        // another one - the later save() must overwrite, not append or keep the stale name.
        mem.save("PUBLIC_RELAY")
        TCheck.check("qva-lastgood: a later success overwrites the memory (fallback-path rewrite)",
            mem.load() == "PUBLIC_RELAY", "load=" + mem.load())
        var roundTrip = true
        for (t in AutoPilot.Transport.values()) {
            if (t == AutoPilot.Transport.NONE) continue   // NONE is never a "worked" transport
            mem.save(t.name)
            roundTrip = roundTrip && t.name == mem.load()
        }
        TCheck.check("qva-lastgood: every real Transport name round-trips through the memory",
            roundTrip && mem.load() == "PUBLIC_RELAY", "load=" + mem.load())
        // The tick() wiring itself needs a live pilot thread, so it is source-pinned (the
        // section-8 precedent): the first tick consults the memory before the full search,
        // start() rearms the one-shot flag, and all three success points remember.
        val apSrc = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/service/AutoPilot.kt")),
            Charsets.UTF_8)
        TCheck.check("qva-lastgood: AutoPilot source pin - fast path before the full search, rearm on start(), remember at every success point",
            apSrc.contains("if (tryLastGood()) return")
                && apSrc.contains("lastGoodTried = false")
                && apSrc.contains("rememberGood(Transport.LAN_RELAY)")
                && apSrc.contains("rememberGood(Transport.LOCAL_TOR)")
                && apSrc.contains("rememberGood(Transport.PUBLIC_RELAY)"),
            "")

        // ---- 10. qva-c9l9: transition notifications - the pure anti-spam core (Tor
        //      milestone dedup, home/remote flip dedup) and the wiring source pins. The
        //      posters themselves (service/TransitionNotifier, TunnelService/AutoPilot
        //      call sites) need a real Context/NotificationManager the android-stub JVM
        //      cannot provide, so they are pinned at source level (section-8 precedent).
        TCheck.check("qva-c9l9: torMilestone - a cold bootstrap (<=24%) crosses no milestone",
            trk.torMilestone(-1) == -1 && trk.torMilestone(0) == -1 && trk.torMilestone(24) == -1, "")
        TCheck.check("qva-c9l9: torMilestone - 25/50/75 fire once each in order; repeats and inside-cycle dips stay silent",
            trk.torMilestone(25) == 25 && trk.torMilestone(30) == -1 && trk.torMilestone(49) == -1
                && trk.torMilestone(50) == 50 && trk.torMilestone(75) == 75
                && trk.torMilestone(80) == -1 && trk.torMilestone(99) == -1, "")
        TCheck.check("qva-c9l9: torMilestone - 100 is the ready milestone and dedups; pct <= 0 re-arms a new cycle",
            trk.torMilestone(100) == 100 && trk.torMilestone(100) == -1
                && trk.torMilestone(-1) == -1 && trk.torMilestone(30) == 25, "")
        TCheck.check("qva-c9l9: homeOf - LAN_RELAY is home, LOCAL_TOR/PUBLIC_RELAY are remote, NONE/unknown carry no information",
            NotificationDecisions.homeOf("LAN_RELAY") == true
                && NotificationDecisions.homeOf("LOCAL_TOR") == false
                && NotificationDecisions.homeOf("PUBLIC_RELAY") == false
                && NotificationDecisions.homeOf("NONE") == null
                && NotificationDecisions.homeOf("garbage") == null, "")
        TCheck.check("qva-c9l9: homeFlip - the first known state counts as a flip, a repeat is silent, a real change fires",
            trk2.homeFlip(true) && !trk2.homeFlip(true) && trk2.homeFlip(false)
                && !trk2.homeFlip(false) && trk2.homeFlip(true), "")
        TCheck.check("qva-c9l9: reset() drops the dedup memory - a fresh session may announce again",
            resetFiresAgain(), "")
        TCheck.check("qva-c9l9: the toggle pref key is pinned (MainActivity writes it, the posters read it, default on)",
            NotificationDecisions.PREF_TRANSITION_NOTIFS == "transition_notifs_enabled", "")
        TCheck.check("qva-c9l9: AutoPilot source pin - every non-NONE transport assignment feeds noteTransport, every bootstrap-pct write feeds noteBootstrapPct, setState pushes the FGS status",
            apSrc.contains("noteTransport(Transport.LAN_RELAY)")
                && apSrc.contains("noteTransport(Transport.LOCAL_TOR)")
                && apSrc.contains("noteTransport(Transport.PUBLIC_RELAY)")
                && apSrc.contains("noteBootstrapPct(p)")
                && apSrc.contains("noteBootstrapPct(pct)")
                && apSrc.contains("noteBootstrapPct(100)")
                && apSrc.contains("TunnelService.pushStatus(s)"),
            "")
        TCheck.check("qva-c9l9: qva-lastgood interplay - the fast path reuses lanRelayUp/localTorUp/tryPublicRelay, so its transitions post through the same noteTransport/noteBootstrapPct hooks (no separate wiring)",
            apSrc.contains("if (ok) lanRelayUp()")
                && apSrc.contains("if (ok) localTorUp(localSocks, report)")
                && apSrc.contains("if (ok) tryPublicRelay()"),
            "")
        TCheck.check("qva-c9l9: rebuild anti-spam - AutoPilot.startTunnel pauses the service posts around the stop/start pair and posts the net change once",
            apSrc.contains("TunnelService.pauseNotifs()")
                && apSrc.contains("TunnelService.resumeNotifs()")
                && apSrc.contains("notifs.postVpn(t.isRunning())")
                && tsSrcC9.contains("fun pauseNotifs()")
                && tsSrcC9.contains("fun resumeNotifs()"),
            "")
        TCheck.check("qva-c9l9: TunnelService source pin - startVpn/stopVpn post VPN up/down on real transitions only, pushStatus refreshes the ongoing FGS text",
            tsSrcC9.contains("fun pushStatus(status: String)")
                && tsSrcC9.contains("notifier?.postVpn(true)")
                && tsSrcC9.contains("notifier?.postVpn(false)")
                && tsSrcC9.contains("if (wasUp && !notifPaused())")
                && tsSrcC9.contains("if (!notifPaused())"),
            "")
        TCheck.check("qva-c9l9: TransitionNotifier source pin - the in-app toggle and the POST_NOTIFICATIONS gate guard every post (quiet skip, never a crash)",
            tnSrc.contains("if (!allowed()) return")
                && tnSrc.contains("NotificationDecisions.PREF_TRANSITION_NOTIFS, true")
                && tnSrc.contains("nm.areNotificationsEnabled()")
                && tnSrc.contains("NotificationManager.IMPORTANCE_DEFAULT")
                && tnSrc.contains("PendingIntent.FLAG_IMMUTABLE"),
            "")

        // ---- qva-rg7v: the LAN settings file - RemoteSettings parse/validate (pure core)
        //      + the LAN URL guard + RulesUseCase.mergeRemote merge semantics.
        val arr = RemoteSettings.parse(
            "[{\"route\":\"tpws\",\"domain\":\"example.org\",\"note\":\"desync\"}]")
        val arrRules = arr.rules
        TCheck.check("qva-rg7v: a plain rules array parses to rules only (net stays null)",
            arrRules != null && arrRules.size() == 1
                && arrRules.routeFor("cdn.example.org") == Rules.Route.TPWS
                && arr.net == null, "")

        val wrap = RemoteSettings.parse("{\"rules\":[{\"route\":\"tor\",\"domain\":\".claude.ai\"}],"
            + "\"net\":{\"relayHost\":\"192.0.2.50\",\"torPort\":19050,\"homeName\":\"myhome\","
            + "\"lanMode\":\"redirect\"}}")
        val wrapRules = wrap.rules
        val wrapNet = wrap.net
        TCheck.check("qva-rg7v: the wrapper form carries rules + partial net keys; absent keys stay null",
            wrapRules != null && wrapRules.size() == 1
                && wrapNet != null
                && wrapNet.relayHost == "192.0.2.50"
                && wrapNet.torPort == 19050
                && wrapNet.homeName == "myhome"
                && wrapNet.lanMode == Config.LanMode.REDIRECT
                && wrapNet.publicHost == null
                && wrapNet.tpwsPort == null, "")

        val merged7 = wrap.applyNet(Config.defaults())
        TCheck.check("qva-rg7v: applyNet overrides only the present keys (absent keys keep the base)",
            merged7.relayHost == "192.0.2.50"
                && merged7.torPort == 19050
                && merged7.tpwsPort == Config.DEFAULT_TPWS_PORT
                && merged7.relayTorPort == Config.DEFAULT_RELAY_TOR_PORT
                && Config.LanMode.REDIRECT == merged7.lanMode
                && merged7.homeName == "myhome", "")

        val netOnly = RemoteSettings.parse("{\"net\":{\"homeName\":\"x\"}}")
        TCheck.check("qva-rg7v: a net-only document is valid (rules stay null)",
            netOnly.rules == null && netOnly.net?.homeName == "x", "")

        var emptyBad = false; var textBad = false; var objBad = false
        var portBad = false; var modeBad = false; var numBad = false
        try { RemoteSettings.parse("") } catch (e: IllegalArgumentException) { emptyBad = true }
        try { RemoteSettings.parse("hello") } catch (e: IllegalArgumentException) { textBad = true }
        try { RemoteSettings.parse("{}") } catch (e: IllegalArgumentException) { objBad = true }
        try { RemoteSettings.parse("{\"net\":{\"torPort\":99999}}")
        } catch (e: IllegalArgumentException) { portBad = e.message?.contains("1..65535") == true }
        try { RemoteSettings.parse("{\"net\":{\"lanMode\":\"maybe\"}}")
        } catch (e: IllegalArgumentException) { modeBad = e.message?.contains("lanMode") == true }
        try { RemoteSettings.parse("{\"net\":{\"torPort\":abc}}")
        } catch (e: IllegalArgumentException) { numBad = true }
        TCheck.check("qva-rg7v: malformed documents throw IllegalArgumentException with a specific message",
            emptyBad && textBad && objBad && portBad && modeBad && numBad,
            "empty=" + emptyBad + " text=" + textBad + " obj=" + objBad
                + " port=" + portBad + " mode=" + modeBad + " num=" + numBad)

        TCheck.check("qva-rg7v: isPrivateHttpUrl - http only for LAN shapes, https anywhere, other schemes never",
            RemoteSettings.isPrivateHttpUrl("http://192.168.1.10:8095/settings.json")
                && RemoteSettings.isPrivateHttpUrl("http://10.0.0.4/f")
                && RemoteSettings.isPrivateHttpUrl("http://172.16.0.1/f")
                && RemoteSettings.isPrivateHttpUrl("http://127.0.0.1:8095/f")
                && RemoteSettings.isPrivateHttpUrl("http://localhost:8095/f")
                && RemoteSettings.isPrivateHttpUrl("http://mybox.local/f")
                && RemoteSettings.isPrivateHttpUrl("https://example.com/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://8.8.8.8/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://example.com/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://172.32.0.1/f")
                && !RemoteSettings.isPrivateHttpUrl("ftp://192.168.1.1/f"), "")

        val rec7 = RecordingSaver()
        val base7 = Rules()
        base7.add(Rules.Route.DIRECT, ".example.com", "local")
        base7.add(Rules.Route.TOR, ".claude.ai", "geo")
        val uc7 = RulesUseCase(base7, rec7)
        val claude7 = base7.find(".claude.ai")!!
        val claudeIdx = base7.all().indexOf(claude7)
        val remote7 = Rules.parseJson("[{\"route\":\"tpws\",\"domain\":\".claude.ai\"},"
            + "{\"route\":\"direct\",\"domain\":\".myhome.lan\"},"
            + "{\"route\":\"direct\",\"domain\":\".example.com\"}]")
        val changed7 = uc7.mergeRemote(remote7)
        TCheck.check("qva-rg7v: mergeRemote re-routes an existing pattern in place (order kept), appends new ones, counts untouched as 0",
            changed7 == 2 && uc7.size() == 3
                && base7.routeFor("x.claude.ai") == Rules.Route.TPWS
                && base7.routeFor("app.myhome.lan") == Rules.Route.DIRECT
                && base7.all().indexOf(claude7) == claudeIdx
                && rec7.saved.size == 1,
            "changed=" + changed7 + " size=" + uc7.size() + " saves=" + rec7.saved.size)
        val saves7 = rec7.saved.size
        val remoteSame = Rules.parseJson("[{\"route\":\"tpws\",\"domain\":\".claude.ai\"},"
            + "{\"route\":\"direct\",\"domain\":\".myhome.lan\"},"
            + "{\"route\":\"direct\",\"domain\":\".example.com\"}]")
        TCheck.check("qva-rg7v: mergeRemote of an already-applied file changes nothing and persists nothing",
            uc7.mergeRemote(remoteSame) == 0 && rec7.saved.size == saves7,
            "saves=" + rec7.saved.size)

        // ---- 11. qva-xkld: transport hardening - the report-only findings from the
        //      transport/ migration (qva-a1h5): Bridges.parse obfs4 fingerprint validation,
        //      case-insensitive bridge-type keywords, and the TLS record-end bounds
        //      agreement between the two SniParser helpers.
        val fp40 = "0123456789abcdef0123456789abcdef01234567"
        val goodObfs4 = "obfs4 192.0.2.1:9130 $fp40 cert=abcd ikey=deadbeef"
        val parsedX = Bridges.parse(listOf(
            goodObfs4,                                                        // valid fingerprint: kept
            "obfs4 192.0.2.2:9130 ${fp40.uppercase()}",                       // tor prints upper-case hex: kept
            "OBFS4 192.0.2.3:9130 $fp40",                                     // keyword case: not significant
            "Webtunnel [2001:db8::1]:443 $fp40 url=https://front.example/p",  // keyword case: not significant
            "obfs4 192.0.2.4:9130 not-a-fingerprint-at-all",                  // non-hex fingerprint: dropped
            "obfs4 192.0.2.5:9130 ${fp40.dropLast(1)}",                       // 39 chars: dropped
            "obfs4 192.0.2.6:9130 ${fp40}0",                                  // 41 chars: dropped
            "obfs4 192.0.2.7:9130",                                           // no fingerprint token: dropped
            "webtunnel front.example $fp40 url=https://front.example/p",      // webtunnel: no fingerprint rule
            "snowflake 192.0.2.8:443 whatever",                               // snowflake: no fingerprint rule
        ).joinToString("\n"))
        TCheck.check("qva-xkld: Bridges.parse keeps valid obfs4 fingerprints, drops malformed ones",
            parsedX.contains(goodObfs4)
                && parsedX.contains("obfs4 192.0.2.2:9130 ${fp40.uppercase()}")
                && parsedX.none { it.startsWith("obfs4 192.0.2.4") || it.startsWith("obfs4 192.0.2.5")
                    || it.startsWith("obfs4 192.0.2.6") || it.startsWith("obfs4 192.0.2.7") },
            "parsed=" + parsedX.size)
        TCheck.check("qva-xkld: bridge type keyword is matched case-insensitively, the line is kept verbatim",
            parsedX.contains("OBFS4 192.0.2.3:9130 $fp40")
                && parsedX.contains("Webtunnel [2001:db8::1]:443 $fp40 url=https://front.example/p"),
            "parsed=" + parsedX.size)
        TCheck.check("qva-xkld: webtunnel/snowflake lines are not held to the obfs4 fingerprint rule",
            parsedX.contains("webtunnel front.example $fp40 url=https://front.example/p")
                && parsedX.contains("snowflake 192.0.2.8:443 whatever"),
            "parsed=" + parsedX.size)

        val helloX = BuiltinClientHello.get()
        // serverNameExt/extensionsLengthPos are internal (kotlinc-mangled to ...$main) and
        // UnitTest.kt compiles as a separate module - reach them reflectively so the
        // production visibility does not have to widen for the test.
        val sniCls = Class.forName("io.github.veerway.transport.SniParser")
        fun sniInternal(name: String, data: ByteArray): Int =
            sniCls.declaredMethods.first { it.name.startsWith(name) }.invoke(SniParser, data) as Int
        val recLenX = ((helloX[3].toInt() and 0xff) shl 8) or (helloX[4].toInt() and 0xff)
        val recEndX = minOf(helloX.size, 5 + recLenX)
        val extPosCleanX = sniInternal("extensionsLengthPos", helloX)
        TCheck.check("qva-xkld: on the real hello both helpers stay inside the declared record end",
            extPosCleanX >= 0 && extPosCleanX + 2 <= recEndX
                && sniInternal("serverNameExt", helloX) in 0 until recEndX,
            "extPos=$extPosCleanX recEnd=$recEndX size=${helloX.size}")
        // The record end is the shared bound: shrink recLen so the declared record ends
        // before the extensions area - extensionsLengthPos must NOT walk past it the way
        // it used to (bounds against data.size while serverNameExt bounded at 5+recLen).
        val tamperedX = helloX.copyOf()
        tamperedX[3] = 0
        tamperedX[4] = 64                       // recLen = 64 -> record end = 69
        TCheck.check("qva-xkld: extensionsLengthPos stops at the record end, agreeing with serverNameExt",
            sniInternal("extensionsLengthPos", tamperedX) == -1
                && sniInternal("serverNameExt", tamperedX) == -1
                && SniParser.parse(tamperedX) == null,
            "extPos=${sniInternal("extensionsLengthPos", tamperedX)} recEnd=69 size=${tamperedX.size}")

        println(if (TCheck.fails == 0) "UNIT ALL PASS" else "UNIT FAILS=" + TCheck.fails)
        System.exit(if (TCheck.fails == 0) 0 else 1)
    }

    /** Config identical to `c` except relayTorPort - withNetwork() is the only public rebind
     *  that reaches the relay ports, so all eight arguments ride along unchanged. */
    private fun withNetwork(c: Config, relayTorPort: Int, relayTpwsPort: Int): Config {
        return c.withNetwork(c.relayHost, c.publicHost, c.torPort, c.tpwsPort, relayTorPort,
            relayTpwsPort, c.homeName, c.lanMode)
    }

    /** qva-c9l9: after reset() a milestone that was already announced may fire again
     *  (a full pilot stop/start is a fresh session). */
    private fun resetFiresAgain(): Boolean {
        val t = TransitionTracker()
        val fired = t.torMilestone(50) == 50
        t.reset()
        return fired && t.torMilestone(50) == 50 && t.homeFlip(true) && !t.homeFlip(true)
    }
}