package io.github.veerway

// Unit coverage of seams that Test.java (the oracle) does not own.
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
// Same zero-dependency harness as the rest of the suite - the copy-pasted
// check()/fails moved into the shared TCheck object; still no JUnit, no Gradle,
// deterministic, no real network beyond loopback and one closed-port ECONNREFUSED.

import io.github.veerway.core.Config
import io.github.veerway.core.RemoteSettings
import io.github.veerway.core.Rules
import io.github.veerway.data.AutoPilotGatewayImpl
import io.github.veerway.data.HttpSettingsFetcher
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
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.SniParser
import java.nio.file.Files
import java.nio.file.Paths
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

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
     *  PrefsRulesSaver must apply() (async), never commit() (an inline fsync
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

    /** : a tiny in-memory SharedPreferences fake for the LastGoodTransport
     *  tests: a real map so save()/load() round-trip, plus apply/commit counters (the writer
     *  must apply(), never commit() - same discipline as PrefsRulesSaver). */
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
        TCheck.check("sameTunnel - two equal Configs read as the same tunnel",
            AutopilotDecisions.sameTunnel(base, same), "")
        TCheck.check("sameTunnel - a null on either side is never 'same' (a rebuild decision needs two identities)",
            !AutopilotDecisions.sameTunnel(null, null)
                && !AutopilotDecisions.sameTunnel(base, null)
                && !AutopilotDecisions.sameTunnel(null, base),
            "")
        TCheck.check("sameTunnel - creds-only Save reads as different, unchanged creds read as same",
            !AutopilotDecisions.sameTunnel(base.withTorCreds("u", "p"), base)
                && !AutopilotDecisions.sameTunnel(base, base.withTorCreds("u", ""))
                && AutopilotDecisions.sameTunnel(base.withTorCreds("u", "p"),
                    base.withTorCreds("u", "p")),
            "")
        TCheck.check("sameTunnel - every identity field flips the decision: torHost, relayHost, torPort, tpwsPort, relayTorPort, relayTpwsPort",
            !AutopilotDecisions.sameTunnel(base.withTorHost("203.0.113.108"), base)
                && !AutopilotDecisions.sameTunnel(base.withRelayHost("203.0.113.108"), base)
                && !AutopilotDecisions.sameTunnel(base.withTorPort(9150), base)
                && !AutopilotDecisions.sameTunnel(withTpwsPort(base, 9890), base)
                && !AutopilotDecisions.sameTunnel(base, withTpwsPort(base, 9890))
                && !AutopilotDecisions.sameTunnel(withNetwork(base, 8444, base.relayTpwsPort), base)
                && !AutopilotDecisions.sameTunnel(withNetwork(base, base.relayTorPort, 8446), base)
                && AutopilotDecisions.sameTunnel(withNetwork(base, base.relayTorPort, base.relayTpwsPort), base),
            "")

        // ---- 2. AutopilotDecisions.cancelledByNewerConnect: null never skips
        //      the kill; only an existing check that says "superseded" does.
        TCheck.check("cancelledByNewerConnect - null check, false check, true check",
            !AutopilotDecisions.cancelledByNewerConnect(null)
                && !AutopilotDecisions.cancelledByNewerConnect(java.util.function.BooleanSupplier { false })
                && AutopilotDecisions.cancelledByNewerConnect(java.util.function.BooleanSupplier { true }),
            "")

        // ---- 3. AutopilotDecisions.lanRedirect: only REDIRECT keeps the tunnel.
        val redirect = base.withNetwork("198.51.100.7", "203.0.113.9", 19050, 19889, 18443, 18445,
            "home", Config.LanMode.REDIRECT)
        TCheck.check("lanRedirect - null and the default STOP are false, REDIRECT is true",
            !AutopilotDecisions.lanRedirect(null)
                && !AutopilotDecisions.lanRedirect(Config.defaults())
                && AutopilotDecisions.lanRedirect(redirect),
            "")

        // ---- 4. RulesUseCase: every mutation persists exactly once through the saver,
        //      and the table itself behaves (last-match-wins stays intact through the seam).
        val rec = RecordingSaver()
        val uc = RulesUseCase(Rules(), rec)
        TCheck.check("RulesUseCase starts on the rules it was handed and persists nothing yet",
            uc.size() == 0 && rec.saved.isEmpty(), "size=" + uc.size() + " saves=" + rec.saved.size)
        uc.add(Rules.Route.DIRECT, ".example.com", null)
        uc.add(Rules.Route.TOR, ".claude.ai", "test")
        TCheck.check("RulesUseCase.add mutates the table and saves after each add",
            uc.size() == 2 && rec.saved.size == 2
                && rec.saved[0].contains(".example.com")
                && rec.saved[1].contains(".claude.ai")
                && uc.current.routeFor("api.claude.ai") == Rules.Route.TOR,
            "saves=" + rec.saved.size)
        val first = uc.all()[0]
        uc.remove(first)
        TCheck.check("RulesUseCase.remove drops the rule and persists the smaller table",
            uc.size() == 1 && rec.saved.size == 3 && !rec.saved[2].contains(".example.com"),
            "saves=" + rec.saved.size)
        val kept = uc.all()[0]
        uc.setRoute(kept, Rules.Route.TPWS)
        TCheck.check("RulesUseCase.setRoute re-routes in place and persists",
            kept.route == Rules.Route.TPWS && rec.saved.size == 4
                && rec.saved[3].contains("tpws"),
            "route=" + kept.route)
        uc.resetToBuiltin()
        TCheck.check("RulesUseCase.resetToBuiltin replaces the table with Rules.builtin() and persists it",
            uc.size() == Rules.builtin().size() && rec.saved.size == 5
                && uc.current.routeFor("cdn.discord.media") == Rules.Route.DIRECT,
            "size=" + uc.size() + " builtin=" + Rules.builtin().size())
        val savesBefore = rec.saved.size
        TCheck.check("RulesUseCase.parseSwitchy returns null for an empty result and persists nothing",
            uc.parseSwitchy("# only a comment\n\n") == null && rec.saved.size == savesBefore,
            "saves=" + rec.saved.size)
        val parsed = uc.parseSwitchy(
            "{+forward-override{forward-socks5t 127.0.0.1:9050 .}}\nfoo.bar\nbaz.qux")
        TCheck.check("RulesUseCase.parseSwitchy keeps a non-empty parse as a standalone Rules",
            parsed != null && parsed.size() == 2
                && parsed.routeFor("foo.bar") == Rules.Route.TOR,
            "parsed=" + (parsed?.size()))
        uc.adopt(parsed!!)
        TCheck.check("RulesUseCase.adopt rebinds current to the imported table and persists it",
            uc.current === parsed && uc.size() == 2 && rec.saved.size == savesBefore + 1
                && rec.saved[rec.saved.size - 1].contains("foo.bar"),
            "saves=" + rec.saved.size)

        // ---- 5. AutoPilotGatewayImpl: null pilot reads as "no pilot" everywhere (the old
        //      ::pilot.isInitialized guard), and a real pilot's Transport maps 1:1.
        val noPilot = AutoPilotGatewayImpl { null }
        noPilot.setEnabled(true)   // must not throw on a null pilot
        noPilot.setEnabled(false)
        TCheck.check("AutoPilotGatewayImpl - a null pilot reads as null on every property and setEnabled is a no-op",
            noPilot.isEnabled() == null && noPilot.state() == null
                && noPilot.bootstrapPercent() == null && noPilot.transport() == null,
            "")
        // Test.java precedent: a null-ctx/null-tor AutoPilot is constructible and
        // safe to READ as long as no loop is started (start()/stopAll() need a real tor).
        val pilot = AutoPilot(null, Config.defaults(), null, Rules(), "bridges.txt")
        val gw = AutoPilotGatewayImpl { pilot }
        TCheck.check("AutoPilotGatewayImpl - a fresh pilot reports enabled, its initial state, -1 bootstrap and NONE transport",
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
        TCheck.check("AutoPilotGatewayImpl - the service Transport enum maps 1:1 onto the domain mirror (all four arms)",
            mapped, "")

        // ---- 6. PrefsRulesSaver: writes the json under Rules.PREF_RULES with apply(), not
        //      commit().
        val prefs = RecordingPrefs()
        PrefsRulesSaver(prefs).save("[{\"route\":\"tor\"}]")
        TCheck.check("PrefsRulesSaver persists under the rules_json key with apply() and never commit()",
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
        TCheck.check("NetworkDiagnosticsImpl.probe - loopback open port is ok with no detail, refused port is failed with the cause message",
            okProbe.ok && okProbe.detail == null
                && !badProbe.ok && badProbe.detail != null,
            "ok=" + okProbe.ok + " bad=" + badProbe.detail)

        // ---- 8. ServiceTunnelGateway / LocalTorGatewayImpl: the null branches are the
        //      documented old guards (::tsvc, ::tor). The non-null branches need a real
        //      TunnelService/TorManager, which the android-stub oracle JVM cannot construct
        //      (Service/VpnService and Context are stubs - Test.java documents the same), so
        //      the source is pinned instead.
        TunnelService.instance = null   // the oracle JVM never runs a service anyway
        TCheck.check("ServiceTunnelGateway - a null TunnelService.instance reads as down",
            !ServiceTunnelGateway().isTunnelUp(), "")
        TCheck.check("LocalTorGatewayImpl - a null tor provider reads as 'no SOCKS port'",
            LocalTorGatewayImpl { null }.socksPortIfRunning() == null, "")
        val svcGwSrc = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/data/ServiceGateways.kt")),
            Charsets.UTF_8)
        TCheck.check("ServiceGateways source pin - the tunnel arm requires instance!=null AND isRunning, the libtor arm returns null for a stopped tor",
            svcGwSrc.contains("t != null && t.isRunning")
                && svcGwSrc.contains("val t = tor() ?: return null")
                && svcGwSrc.contains("if (t.isRunning()) t.localSocksPort() else null"),
            "")

        // ---- 9. LastGoodTransport memory - save / restore / overwrite.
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
        TCheck.check("An empty memory reads as null (a first launch never fast-paths)",
            mem.load() == null && mem.savedAt() == 0L, "load=" + mem.load())
        mem.save("LAN_RELAY")
        TCheck.check("Save/load round-trip restores the transport and stamps it",
            mem.load() == "LAN_RELAY" && mem.savedAt() > 0L,
            "load=" + mem.load() + " at=" + mem.savedAt())
        TCheck.check("The writer uses apply(), never commit() (no inline fsync on the pilot thread)",
            lgp.applys == 1 && lgp.commits == 0,
            "apply=" + lgp.applys + " commit=" + lgp.commits)
        TCheck.check("On-disk key names are pinned (the store backup/restore sees)",
            LastGoodTransport.PREF_LAST_GOOD_TRANSPORT == "last_good_transport"
                && LastGoodTransport.PREF_LAST_GOOD_AT == "last_good_transport_at"
                && lgp.map.containsKey("last_good_transport")
                && lgp.map.containsKey("last_good_transport_at"),
            "map=" + lgp.map.keys)
        // fallback rewrite: the remembered transport died, the full search succeeded on
        // another one - the later save() must overwrite, not append or keep the stale name.
        mem.save("PUBLIC_RELAY")
        TCheck.check("A later success overwrites the memory (fallback-path rewrite)",
            mem.load() == "PUBLIC_RELAY", "load=" + mem.load())
        var roundTrip = true
        for (t in AutoPilot.Transport.values()) {
            if (t == AutoPilot.Transport.NONE) continue   // NONE is never a "worked" transport
            mem.save(t.name)
            roundTrip = roundTrip && t.name == mem.load()
        }
        TCheck.check("Every real Transport name round-trips through the memory",
            roundTrip && mem.load() == "PUBLIC_RELAY", "load=" + mem.load())
        // The tick() wiring itself needs a live pilot thread, so it is source-pinned (the
        // section-8 precedent): the first tick consults the memory before the full search,
        // start() rearms the one-shot flag, and all three success points remember.
        val apSrc = String(
            Files.readAllBytes(Paths.get("src/io/github/veerway/service/AutoPilot.kt")),
            Charsets.UTF_8)
        TCheck.check("AutoPilot source pin - fast path before the full search, rearm on start(), remember at every success point",
            apSrc.contains("if (tryLastGood()) return")
                && apSrc.contains("lastGoodTried = false")
                && apSrc.contains("rememberGood(Transport.LAN_RELAY)")
                && apSrc.contains("rememberGood(Transport.LOCAL_TOR)")
                && apSrc.contains("rememberGood(Transport.PUBLIC_RELAY)"),
            "")

        // ---- 10. Transition notifications - the pure anti-spam core (Tor
        //      milestone dedup, home/remote flip dedup) and the wiring source pins. The
        //      posters themselves (service/TransitionNotifier, TunnelService/AutoPilot
        //      call sites) need a real Context/NotificationManager the android-stub JVM
        //      cannot provide, so they are pinned at source level (section-8 precedent).
        TCheck.check("torMilestone - a cold bootstrap (<=24%) crosses no milestone",
            trk.torMilestone(-1) == -1 && trk.torMilestone(0) == -1 && trk.torMilestone(24) == -1, "")
        TCheck.check("torMilestone - 25/50/75 fire once each in order; repeats and inside-cycle dips stay silent",
            trk.torMilestone(25) == 25 && trk.torMilestone(30) == -1 && trk.torMilestone(49) == -1
                && trk.torMilestone(50) == 50 && trk.torMilestone(75) == 75
                && trk.torMilestone(80) == -1 && trk.torMilestone(99) == -1, "")
        TCheck.check("torMilestone - 100 is the ready milestone and dedups; pct <= 0 re-arms a new cycle",
            trk.torMilestone(100) == 100 && trk.torMilestone(100) == -1
                && trk.torMilestone(-1) == -1 && trk.torMilestone(30) == 25, "")
        TCheck.check("homeOf - LAN_RELAY is home, LOCAL_TOR/PUBLIC_RELAY are remote, NONE/unknown carry no information",
            NotificationDecisions.homeOf("LAN_RELAY") == true
                && NotificationDecisions.homeOf("LOCAL_TOR") == false
                && NotificationDecisions.homeOf("PUBLIC_RELAY") == false
                && NotificationDecisions.homeOf("NONE") == null
                && NotificationDecisions.homeOf("garbage") == null, "")
        TCheck.check("homeFlip - the first known state counts as a flip, a repeat is silent, a real change fires",
            trk2.homeFlip(true) && !trk2.homeFlip(true) && trk2.homeFlip(false)
                && !trk2.homeFlip(false) && trk2.homeFlip(true), "")
        TCheck.check("reset() drops the dedup memory - a fresh session may announce again",
            resetFiresAgain(), "")
        TCheck.check("The toggle pref key is pinned (MainActivity writes it, the posters read it, default on)",
            NotificationDecisions.PREF_TRANSITION_NOTIFS == "transition_notifs_enabled", "")
        TCheck.check("AutoPilot source pin - every non-NONE transport assignment feeds noteTransport, every bootstrap-pct write feeds noteBootstrapPct, setState pushes the FGS status",
            apSrc.contains("noteTransport(Transport.LAN_RELAY)")
                && apSrc.contains("noteTransport(Transport.LOCAL_TOR)")
                && apSrc.contains("noteTransport(Transport.PUBLIC_RELAY)")
                && apSrc.contains("noteBootstrapPct(p)")
                && apSrc.contains("noteBootstrapPct(pct)")
                && apSrc.contains("noteBootstrapPct(100)")
                && apSrc.contains("TunnelService.pushStatus(s)"),
            "")
        TCheck.check("Last-good interplay - the fast path reuses lanRelayUp/localTorUp/tryPublicRelay, so its transitions post through the same noteTransport/noteBootstrapPct hooks (no separate wiring)",
            apSrc.contains("if (ok) lanRelayUp()")
                && apSrc.contains("if (ok) localTorUp(localSocks, report)")
                && apSrc.contains("if (ok) tryPublicRelay()"),
            "")
        TCheck.check("Rebuild anti-spam - AutoPilot.startTunnel pauses the service posts around the stop/start pair and posts the net change once",
            apSrc.contains("TunnelService.pauseNotifs()")
                && apSrc.contains("TunnelService.resumeNotifs()")
                && apSrc.contains("notifs.postVpn(t.isRunning())")
                && tsSrcC9.contains("fun pauseNotifs()")
                && tsSrcC9.contains("fun resumeNotifs()"),
            "")
        // Concurrent start/stop: the android-stub JVM cannot run a VpnService, so the
        // mutual-exclusion guarantee is pinned at source level - both methods must hold the
        // same lock for their whole body, so a stop during establish() waits and then tears
        // the finished tunnel down instead of hitting the !running early return.
        val ssStartAt = tsSrcC9.indexOf("fun startVpn(")
        val ssStartOpen = if (ssStartAt < 0) -1 else tsSrcC9.indexOf("{", ssStartAt)
        val ssStartBody = if (ssStartOpen < 0) "" else tsSrcC9.substring(ssStartOpen, TestFixtures.braceClose(tsSrcC9, ssStartOpen))
        val ssStopAt = tsSrcC9.indexOf("fun stopVpn()")
        val ssStopOpen = if (ssStopAt < 0) -1 else tsSrcC9.indexOf("{", ssStopAt)
        val ssStopBody = if (ssStopOpen < 0) "" else tsSrcC9.substring(ssStopOpen, TestFixtures.braceClose(tsSrcC9, ssStopOpen))
        TCheck.check("TunnelService source pin - startVpn()/stopVpn() are mutually exclusive on startStopLock for their whole bodies, so a stop landing in the establish() window waits and tears the finished tunnel down instead of being dropped by the !running early return",
            TestFixtures.countOf(tsSrcC9, "private val startStopLock = Any()") == 1
                && ssStartBody.contains("synchronized(startStopLock)")
                && ssStartBody.indexOf("synchronized(startStopLock)") < ssStartBody.indexOf("tun = b.establish()")
                && ssStartBody.indexOf("synchronized(startStopLock)") < ssStartBody.indexOf("running = true")
                && ssStopBody.contains("synchronized(startStopLock)")
                && ssStopBody.indexOf("synchronized(startStopLock)") < ssStopBody.indexOf("if (!running && tun == null) return")
                && ssStopBody.contains("tun?.close()"),
            "startLock=" + ssStartBody.contains("synchronized(startStopLock)")
                + " stopLock=" + ssStopBody.contains("synchronized(startStopLock)")
                + " guardInside=" + (ssStopBody.indexOf("synchronized(startStopLock)") < ssStopBody.indexOf("if (!running && tun == null) return")))
        // Re-entrant start: the lock above serializes concurrent startVpn() callers, but the
        // side effects that used to sit ABOVE the `if (running) return true` guard ran for
        // EVERY caller - the serialized second start posted a SECOND self-reposting
        // dnsRefresh chain. The guard must precede both the post (one dnsRefresh chain per
        // established tunnel) and establish() (one interface, one handler); the stub JVM
        // cannot observe Handler queues, so this is pinned at source level (same precedent).
        val ssGuardAt = ssStartBody.indexOf("if (running) return true")
        val ssPostAt = ssStartBody.indexOf("dnsHandler.post(dnsRefresh)")
        val ssEstablishAt = ssStartBody.indexOf("tun = b.establish()")
        TCheck.check("TunnelService source pin - startVpn() is re-entrant-safe: the running guard precedes dnsHandler.post(dnsRefresh) AND establish(), and the post has exactly one call site, so two concurrent starts yield one interface, one handler and ONE dnsRefresh chain - the serialized second caller returns at the guard",
            ssGuardAt >= 0
                && ssPostAt > ssGuardAt
                && ssEstablishAt > ssGuardAt
                && TestFixtures.countOf(ssStartBody, "tun = b.establish()") == 1
                && TestFixtures.countOf(ssStartBody, "handler = FlowHandler(") == 1
                && TestFixtures.countOf(tsSrcC9, "dnsHandler.post(dnsRefresh)") == 1,
            "guardAt=" + ssGuardAt + " postAt=" + ssPostAt + " establishAt=" + ssEstablishAt
                + " postSites=" + TestFixtures.countOf(tsSrcC9, "dnsHandler.post(dnsRefresh)"))
        // Stop-path lifecycle: stopVpn() must retire the TUN thread (interrupt + bounded
        // join + clear) so a following startVpn() cannot overwrite a still-alive thread,
        // and the packet callback must survive handler being nulled. The stub JVM cannot
        // run the service (section-8 precedent); the runtime behaviour is mirrored in
        // TestFlow 14c, the production sequence is pinned here.
        TCheck.check("TunnelService source pin - stopVpn() retires the TUN thread: interrupt + bounded join AFTER tun?.close() (the close is what wakes the blocked read), loopThread cleared, never joined from the loop's own dead-fd stop call, and the packet callback null-guards handler",
            ssStopBody.contains("lt.interrupt()")
                && ssStopBody.contains("lt.join(TUN_JOIN_MS)")
                && ssStopBody.contains("loopThread = null")
                && ssStopBody.contains("lt !== Thread.currentThread()")
                && ssStopBody.contains("tun?.close()")
                && ssStopBody.indexOf("tun?.close()") < ssStopBody.indexOf("lt.interrupt()")
                && tsSrcC9.contains("loopThread = lt")
                && tsSrcC9.contains("{ packet -> handler?.handle(packet, writer) }")
                && !tsSrcC9.contains("handler!!"),
            "interrupt=" + ssStopBody.contains("lt.interrupt()")
                + " joinAfterClose=" + (ssStopBody.indexOf("tun?.close()") < ssStopBody.indexOf("lt.interrupt()"))
                + " cleared=" + ssStopBody.contains("loopThread = null")
                + " selfGuard=" + ssStopBody.contains("lt !== Thread.currentThread()")
                + " cb=" + tsSrcC9.contains("{ packet -> handler?.handle(packet, writer) }")
                + " bang=" + tsSrcC9.contains("handler!!"))
        TCheck.check("TunnelService source pin - startVpn/stopVpn post VPN up/down on real transitions only, pushStatus refreshes the ongoing FGS text",
            tsSrcC9.contains("fun pushStatus(status: String)")
                && tsSrcC9.contains("notifier?.postVpn(true)")
                && tsSrcC9.contains("notifier?.postVpn(false)")
                && tsSrcC9.contains("if (wasUp && !notifPaused())")
                && tsSrcC9.contains("if (!notifPaused())"),
            "")
        // setMetered is API 29+: on 24..28 the call itself raises NoSuchMethodError,
        // an Error that catch(Exception) cannot swallow, so startVpn must guard it
        // (the excludeRoute idiom). The stub JVM cannot observe the guard, so it is
        // pinned at source level (section-8 precedent).
        val smGuardAt = tsSrcC9.indexOf("if (Build.VERSION.SDK_INT >= 29) {")
        val smGuardOpen = if (smGuardAt < 0) -1 else tsSrcC9.indexOf("{", smGuardAt)
        val smGuardBody = if (smGuardOpen < 0) ""
            else tsSrcC9.substring(smGuardOpen, TestFixtures.braceClose(tsSrcC9, smGuardOpen))
        TCheck.check("TunnelService source pin - setMetered (API 29+) sits only inside an SDK_INT >= 29 guard: on 24..28 the call raises NoSuchMethodError (an Error) that catch(Exception) cannot swallow, escaping startVpn before establish()",
            TestFixtures.countOf(tsSrcC9, "setMetered(false)") == 1
                && smGuardBody.contains("b.setMetered(false)"),
            "guard=" + (smGuardAt >= 0)
                + " calls=" + TestFixtures.countOf(tsSrcC9, "setMetered(false)"))
        TCheck.check("TransitionNotifier source pin - the in-app toggle and the POST_NOTIFICATIONS gate guard every post (quiet skip, never a crash)",
            tnSrc.contains("if (!allowed()) return")
                && tnSrc.contains("NotificationDecisions.PREF_TRANSITION_NOTIFS, true")
                && tnSrc.contains("nm.areNotificationsEnabled()")
                && tnSrc.contains("NotificationManager.IMPORTANCE_DEFAULT")
                && tnSrc.contains("PendingIntent.FLAG_IMMUTABLE"),
            "")

        // build.sh (the Gradle-less path) must sign through the same VEERWAY_* env
        // interface as build.gradle.kts. The android-stub JVM cannot run
        // docker/apksigner, so the signing contract is pinned at source level:
        // VEERWAY_KEYSTORE switches to the publication keystore with env:-read
        // passwords, and the dev fallback warns loudly instead of silently
        // signing with the well-known dev key.
        val buildSh = String(Files.readAllBytes(Paths.get("build.sh")), Charsets.UTF_8)
        TCheck.check("build.sh source pin - signing honours VEERWAY_KEYSTORE/VEERWAY_STORE_PASSWORD/VEERWAY_KEY_PASSWORD like the Gradle path; the dev fallback warns loudly instead of signing silently with the dev key",
            buildSh.contains("VEERWAY_KEYSTORE:-")
                && buildSh.contains("env:VEERWAY_STORE_PASSWORD")
                && buildSh.contains("env:VEERWAY_KEY_PASSWORD")
                && buildSh.contains("must NOT be published")
                && buildSh.contains("--out dist/veerway.apk"),
            "")

        // The zipalign verification pipelines run inside the container's bash -c,
        // which does not inherit the host script's pipefail: without it the
        // pipeline status is tail's/grep's (always 0 on a failing verification)
        // and a misaligned APK passes steps 7-8. Pin: every zipalign -c line in
        // build.sh must run under set -o pipefail.
        val zipalignLines = buildSh.lines().filter { it.contains("zipalign -c") }
        TCheck.check("build.sh source pin - every zipalign -c verification runs under set -o pipefail, so a misaligned APK fails the build instead of passing on the tail/grep status",
            zipalignLines.size == 2 && zipalignLines.all { it.contains("set -o pipefail") },
            "zipalignLines=" + zipalignLines.size)

        // The Gradle path stages a minimal AGP SDK from the bootstrap outputs. AGP 9
        // resolves compileSdkMinor explicitly (platforms/android-37.2), so gradle.sh must
        // derive the staged dir + source.properties from the minor build.gradle.kts
        // declares - a hardcoded .0 makes a clean machine fail or auto-download. The
        // stub JVM cannot run the Gradle path, so the layout contract is pinned at
        // source level (same pattern as the build.sh pins above).
        val gradleSh = String(Files.readAllBytes(Paths.get("scripts/gradle.sh")), Charsets.UTF_8)
        val gradleKts = String(Files.readAllBytes(Paths.get("build.gradle.kts")), Charsets.UTF_8)
        TCheck.check("gradle.sh source pin - the staged platform dir + source.properties carry build.gradle.kts's compileSdkMinor (android-37.2 derived, never a hardcoded .0)",
            gradleKts.contains("compileSdkMinor = 2")
                && gradleSh.contains("compileSdkMinor = [0-9]*")
                && gradleSh.contains("android-\$SDK_LEVEL.\$SDK_MINOR")
                && gradleSh.contains("Pkg.Revision=\$SDK_MINOR")
                && !gradleSh.contains("android-\$SDK_LEVEL.0"),
            "")

        // The compose-deps resolver stages every res/ entry of an AAR under
        // build-tools/compose/res/<aid>/; a crafted entry ('res/../../x', an
        // absolute path) would escape that directory (zip-slip), so the
        // extraction must reject any entry whose normalized target is not
        // under res_root. The oracle JVM cannot run the Python resolver, so
        // the containment check is pinned at source level (same pattern as
        // the build.sh pins above); the functional malicious-AAR coverage
        // lives in test/test_compose_deps.py.
        val composeDepsPy = String(Files.readAllBytes(Paths.get("scripts/compose_deps.py")), Charsets.UTF_8)
        TCheck.check("compose_deps.py source pin - the AAR res/ extraction rejects any entry whose normalized target escapes res_root (zip-slip), instead of joining the raw entry name into the res dir",
            composeDepsPy.contains("def stage_aar_res(")
                && composeDepsPy.contains("os.path.normpath(os.path.join(res_root")
                && composeDepsPy.contains("target.startswith(res_root + os.sep)"),
            "")

        // ---- The LAN settings file - RemoteSettings parse/validate (pure core)
        //      + the LAN URL guard + RulesUseCase.mergeRemote merge semantics.
        val arr = RemoteSettings.parse(
            "[{\"route\":\"tpws\",\"domain\":\"example.org\",\"note\":\"desync\"}]")
        val arrRules = arr.rules
        TCheck.check("A plain rules array parses to rules only (net stays null)",
            arrRules != null && arrRules.size() == 1
                && arrRules.routeFor("cdn.example.org") == Rules.Route.TPWS
                && arr.net == null, "")

        val wrap = RemoteSettings.parse("{\"rules\":[{\"route\":\"tor\",\"domain\":\".claude.ai\"}],"
            + "\"net\":{\"relayHost\":\"192.0.2.50\",\"torPort\":19050,\"homeName\":\"myhome\","
            + "\"lanMode\":\"redirect\"}}")
        val wrapRules = wrap.rules
        val wrapNet = wrap.net
        TCheck.check("The wrapper form carries rules + partial net keys; absent keys stay null",
            wrapRules != null && wrapRules.size() == 1
                && wrapNet != null
                && wrapNet.relayHost == "192.0.2.50"
                && wrapNet.torPort == 19050
                && wrapNet.homeName == "myhome"
                && wrapNet.lanMode == Config.LanMode.REDIRECT
                && wrapNet.publicHost == null
                && wrapNet.tpwsPort == null, "")

        val merged7 = wrap.applyNet(Config.defaults())
        TCheck.check("applyNet overrides only the present keys (absent keys keep the base)",
            merged7.relayHost == "192.0.2.50"
                && merged7.torPort == 19050
                && merged7.tpwsPort == Config.DEFAULT_TPWS_PORT
                && merged7.relayTorPort == Config.DEFAULT_RELAY_TOR_PORT
                && Config.LanMode.REDIRECT == merged7.lanMode
                && merged7.homeName == "myhome", "")

        val netOnly = RemoteSettings.parse("{\"net\":{\"homeName\":\"x\"}}")
        TCheck.check("A net-only document is valid (rules stay null)",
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
        TCheck.check("Malformed documents throw IllegalArgumentException with a specific message",
            emptyBad && textBad && objBad && portBad && modeBad && numBad,
            "empty=" + emptyBad + " text=" + textBad + " obj=" + objBad
                + " port=" + portBad + " mode=" + modeBad + " num=" + numBad)

        // ---- Wrong value shapes: the key scanners judge the value that FOLLOWS
        //      the key's colon, never a bracket belonging to another key, and only
        //      the port keys ever parse a raw (unquoted) value as a number.
        val wrongRulesShape = RemoteSettings.parse(
            "{\"rules\":\"x\",\"bridges\":[\"webtunnel [2001:db8::1]:443 fp url=https://a.example/t ver=0.0.4\"]}")
        TCheck.check("A non-array rules value never yields rules - the bridges array stays bridges",
            wrongRulesShape.rules == null && wrongRulesShape.net == null
                && wrongRulesShape.bridges?.size == 1, "bridges=" + wrongRulesShape.bridges)

        var wrongRulesReject = false
        try { RemoteSettings.parse("{\"rules\":\"x\",\"meta\":[{\"route\":\"tor\",\"domain\":\".m.example\"}]}")
        } catch (e: IllegalArgumentException) { wrongRulesReject = e.message?.contains("no rules") == true }
        TCheck.check("A non-array rules value rejects the document instead of minting rules from a later array",
            wrongRulesReject, "rejected=$wrongRulesReject")

        val netWrongShape = RemoteSettings.parse(
            "{\"rules\":[{\"route\":\"tor\",\"domain\":\".r.example\"}],\"net\":\"x\","
                + "\"obj\":{\"homeName\":\"sneaky\"}}")
        val netNumValue = RemoteSettings.parse("{\"net\":123,\"rules\":[{\"route\":\"tor\",\"domain\":\".r.example\"}]}")
        TCheck.check("A non-object net value never yields a net block - no later '{' in the document is scanned as it",
            netWrongShape.net == null && netWrongShape.rules?.size() == 1
                && netNumValue.net == null && netNumValue.rules?.size() == 1,
            "net1=" + netWrongShape.net + " net2=" + netNumValue.net)

        val unknownNetShapes = RemoteSettings.parse(
            "{\"net\":{\"torPort\":9050,\"someFlag\":true,\"tags\":[\"a,b\",\"c\"],\"note\":null}}")
        TCheck.check("Unknown net keys are ignored regardless of the value shape (bool/array/null), the known port still parses",
            unknownNetShapes.net?.torPort == 9050, "torPort=" + unknownNetShapes.net?.torPort)

        val strPort = RemoteSettings.parse("{\"net\":{\"torPort\":\"9050\",\"relayTpwsPort\":\"8445\"}}")
        var strPortBad = false
        try { RemoteSettings.parse("{\"net\":{\"tpwsPort\":\"abc\"}}")
        } catch (e: IllegalArgumentException) { strPortBad = e.message?.contains("tpwsPort") == true }
        TCheck.check("String-form ports follow the same number policy: numeric strings parse, others are rejected",
            strPort.net?.torPort == 9050 && strPort.net?.relayTpwsPort == 8445 && strPortBad,
            "torPort=" + strPort.net?.torPort + " relayTpwsPort=" + strPort.net?.relayTpwsPort)

        TCheck.check("isPrivateHttpUrl - http only for LAN shapes, https anywhere, other schemes never",
            RemoteSettings.isPrivateHttpUrl("http://127.0.0.1:8095/f")
                && RemoteSettings.isPrivateHttpUrl("http://localhost:8095/f")
                && RemoteSettings.isPrivateHttpUrl("http://mybox.local/f")
                && RemoteSettings.isPrivateHttpUrl("https://example.com/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://8.8.8.8/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://example.com/settings.json")
                && !RemoteSettings.isPrivateHttpUrl("http://172.32.0.1/f")
                && !RemoteSettings.isPrivateHttpUrl("ftp://192.0.2.1/f"), "")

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
        TCheck.check("mergeRemote re-routes an existing pattern in place (order kept), appends new ones, counts untouched as 0",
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
        TCheck.check("mergeRemote of an already-applied file changes nothing and persists nothing",
            uc7.mergeRemote(remoteSame) == 0 && rec7.saved.size == saves7,
            "saves=" + rec7.saved.size)

        // The settings-fetch double-tap: two workers merge the SAME document at the
        // same time - under the merge lock each pattern must land exactly once (an
        // unsynchronised find-then-add let both workers append the same pattern).
        val concUc = RulesUseCase(Rules(), RecordingSaver())
        val concDoc = Rules.parseJson("[" + (1..100).joinToString(",") {
            "{\"route\":\"tor\",\"domain\":\".conc${it}.example\"}" } + "]")
        val concGo = CountDownLatch(1)
        val concErr = AtomicReference<Throwable?>(null)
        val concWorkers = List(4) { thread(isDaemon = true, start = false) {
            concGo.await()
            try { concUc.mergeRemote(concDoc) } catch (e: Throwable) { concErr.compareAndSet(null, e) }
        } }
        concWorkers.forEach { it.start() }
        concGo.countDown()
        concWorkers.forEach { it.join(30_000) }
        val concDups = concUc.all().groupingBy { it.pattern }.eachCount().count { it.value > 1 }
        TCheck.check("two concurrent fetches of the same document leave each pattern exactly once (double-tap race)",
            concErr.get() == null && concUc.size() == 100 && concDups == 0
                && concWorkers.all { !it.isAlive },
            "err=" + concErr.get() + " size=" + concUc.size() + " dups=" + concDups)

        // ---- The "bridges" key of the settings file (pure core parse) and
        //      the append-only fingerprint merge behind the settings-fetch bridge pull.
        val fpB7 = "0123456789abcdef0123456789abcdef01234567"
        val wtB7a = "webtunnel [2001:db8::1]:443 $fpB7 url=https://a.example/t1 ver=0.0.4"
        val wtB7b = "webtunnel [2001:db8::2]:443 ${"b".repeat(40)} url=https://b.example/t2 ver=0.0.4"
        val withBridges = RemoteSettings.parse("{\"rules\":[{\"route\":\"tor\",\"domain\":\".claude.ai\"}],"
            + "\"bridges\":[\"$wtB7a\",\"$wtB7b\"]}")
        TCheck.check("The wrapper carries rules and the full bridge lines verbatim",
            run {
                val r = withBridges.rules
                r != null && r.size() == 1
                    && withBridges.net == null
                    && withBridges.bridges == listOf(wtB7a, wtB7b)
            },
            "bridges=" + withBridges.bridges)

        val bridgesOnly = RemoteSettings.parse("{\"bridges\":[]}")
        TCheck.check("A bridges-only document is valid (an empty array parses to empty, rules/net stay null)",
            run {
                val b = bridgesOnly.bridges
                bridgesOnly.rules == null && bridgesOnly.net == null
                    && b != null && b.isEmpty()
            }, "")

        val bridgesOdd = RemoteSettings.parse("{\"rules\":[{\"route\":\"tor\",\"domain\":\".odd7x2.org\"}],"
            + "\"bridges\":[1,2]}")
        TCheck.check("A non-string bridges array parses to null bridges - the rules still merge, no crash",
            run {
                val r = bridgesOdd.rules
                bridgesOdd.bridges == null && r != null && r.size() == 1
                    && bridgesOdd.net == null
            }, "")

        TCheck.check("A document without the bridges key parses to null bridges",
            wrap.bridges == null && netOnly.bridges == null && arr.bridges == null, "")

        var bridgesOnlyBad = false
        var bridgesNumBad = false
        try { RemoteSettings.parse("{\"bridges\":\"not an array\"}")
        } catch (e: IllegalArgumentException) { bridgesOnlyBad = true }
        try { RemoteSettings.parse("{\"bridges\":[1,2]}")
        } catch (e: IllegalArgumentException) { bridgesNumBad = true }
        TCheck.check("A document whose only key is a broken bridges value is rejected as a whole",
            bridgesOnlyBad && bridgesNumBad, "")

        // ---- The LAN guard is RESOLVE-based, not prefix-based (finding C-2): a name
        //      that merely starts with a private-looking token is judged by the
        //      addresses it resolves to, and redirect targets are re-validated.
        //      The resolver is injected here so the oracle stays DNS-free.
        val resolveLan = RemoteSettings.isPrivateHttpUrl("http://127.evil.com/settings.json") { _ ->
            listOf(java.net.InetAddress.getByName("8.8.8.8"))
        }
        val resolveLanOk = RemoteSettings.isPrivateHttpUrl("http://nas.home/", LanResolver(
            mapOf("nas.home" to listOf("127.0.0.20", "127.0.0.5"))))
        val resolveMixed = RemoteSettings.isPrivateHttpUrl("http://dual.home/", LanResolver(
            mapOf("dual.home" to listOf("127.0.0.20", "8.8.8.8"))))
        val resolveEmpty = RemoteSettings.isPrivateHttpUrl("http://ghost.home/", LanResolver(emptyMap()))
        TCheck.check("isPrivateHttpUrl refuses a prefix-lookalike name that resolves public (127.evil.com)",
            !resolveLan, "resolveLan=$resolveLan")
        TCheck.check("isPrivateHttpUrl accepts a hostname whose EVERY address is LAN-bound",
            resolveLanOk, "resolveLanOk=$resolveLanOk")
        TCheck.check("isPrivateHttpUrl refuses a dual-stack hostname carrying one public address",
            !resolveMixed, "resolveMixed=$resolveMixed")
        TCheck.check("isPrivateHttpUrl fails closed on an unresolvable hostname",
            !resolveEmpty, "resolveEmpty=$resolveEmpty")
        TCheck.check("isPrivateHttpUrl (default resolver) refuses http://127.evil.com/ - public or unresolvable alike",
            !RemoteSettings.isPrivateHttpUrl("http://127.evil.com/"), "")
        TCheck.check("isPrivateHttpUrl judges IPv6 literals by address: loopback and ULA in, global out",
            RemoteSettings.isPrivateHttpUrl("http://[::1]/f")
                && RemoteSettings.isPrivateHttpUrl("http://[fd12:3456::1]:8095/f")
                && !RemoteSettings.isPrivateHttpUrl("http://[2001:db8::1]/f"), "")

        //      Regression (LAN-guard bypass via getByName): a NAME must never reach
        //      getByName - for a hostname it resolves and judges only the FIRST
        //      address, so a LAN-first/public-second name would pass on its first
        //      answer and skip the all-addresses check. The fake below answers
        //      LAN-first/public-second for the JVM's own hostname - which the
        //      container resolver maps to a site-local address - so a getByName-first
        //      guard accepts the URL while the resolve-based one must refuse it.
        val selfName = try { java.net.InetAddress.getLocalHost().hostName.lowercase() } catch (e: Exception) { "" }
        val dualSelf = RemoteSettings.isPrivateHttpUrl("http://$selfName/f", LanResolver(
            mapOf(selfName to listOf("127.0.0.20", "8.8.8.8"))))
        val lanSelf = RemoteSettings.isPrivateHttpUrl("http://$selfName/f", LanResolver(
            mapOf(selfName to listOf("127.0.0.20", "127.0.0.5"))))
        TCheck.check("isPrivateHttpUrl judges a hostname by EVERY resolved address, never by getByName's first answer",
            selfName.isNotEmpty() && !dualSelf && lanSelf,
            "selfName=$selfName dual=$dualSelf lan=$lanSelf")
        val rsSrc = String(Files.readAllBytes(Paths.get("src/io/github/veerway/core/RemoteSettings.kt")), Charsets.UTF_8)
        TCheck.check("RemoteSettings source pin - getByName sits behind the syntactic literal gate (bracketed IPv6 / IPv4 quad); names go to resolve() only",
            rsSrc.contains("if (hostPort.startsWith(\"[\") || isIpv4Quad(host)) {")
                && rsSrc.contains("addrs.all { it.isLanAddress() }"),
            "")

        // redirectAllowed: pure - https never downgrades to http, an http origin never
        // upgrades to https, every target re-passes the LAN guard.
        TCheck.check("redirectAllowed refuses an https->http downgrade even to a LAN target",
            !RemoteSettings.redirectAllowed("https://ok.example/f", "http://127.0.0.5/f")
                && !RemoteSettings.redirectAllowed("https://ok.example/f", "http://8.8.8.8/f"), "")
        TCheck.check("redirectAllowed accepts a LAN->LAN hop and https->https, refuses http->public",
            RemoteSettings.redirectAllowed("http://127.0.0.1/f", "http://127.0.0.6/f")
                && RemoteSettings.redirectAllowed("https://ok.example/f", "https://cdn.example/f")
                && !RemoteSettings.redirectAllowed("http://127.0.0.1/f", "http://8.8.8.8/f"), "")
        TCheck.check("redirectAllowed refuses an http->https hop - a LAN origin must not redirect off-LAN by naming an https target",
            !RemoteSettings.redirectAllowed("http://127.0.0.5/f", "https://attacker.example/f")
                && !RemoteSettings.redirectAllowed("http://127.0.0.1:8095/f", "https://127.0.0.1:8443/f"), "")

        // HttpSettingsFetcher: automatic redirects are OFF and every hop is re-validated.
        // A canned loopback HTTP server (the suite stays network-free beyond loopback)
        // drives the real fetcher through the redirect paths.
        val fetcherSrc = String(Files.readAllBytes(
            Paths.get("src/io/github/veerway/data/HttpSettingsFetcher.kt")), Charsets.UTF_8)
        TCheck.check("HttpSettingsFetcher disables auto-redirects, pins the validated address and re-validates every hop with the LAN guard",
            fetcherSrc.contains("instanceFollowRedirects = false")
                && !fetcherSrc.contains("instanceFollowRedirects = true")
                && fetcherSrc.contains("RemoteSettings.pinLanTarget(current, resolve)")
                && fetcherSrc.contains("RemoteSettings.redirectAllowed(current, next)"), "")

        val fetcher = HttpSettingsFetcher()
        var fetchGuardMsg = ""
        try { fetcher.fetch("http://8.8.8.8/settings.json") } catch (e: Exception) { fetchGuardMsg = e.message ?: "" }
        TCheck.check("HttpSettingsFetcher guards even the first URL - a public http target never gets a socket",
            fetchGuardMsg.contains("refusing non-LAN"), "msg=$fetchGuardMsg")

        // 302 -> a PUBLIC http target: refused at the hop, body never fetched.
        val srvPublic = StubHttpServer()
        var redirectMsg = ""
        try {
            srvPublic.responds.add(Triple(302, "http://8.8.8.8/steal.json", ""))
            fetcher.fetch("http://127.0.0.1:${srvPublic.port}/settings.json")
        } catch (e: Exception) { redirectMsg = e.message ?: "" } finally { srvPublic.close() }
        TCheck.check("HttpSettingsFetcher refuses a redirect to a non-LAN target instead of following it",
            redirectMsg.contains("refusing redirect"), "msg=$redirectMsg")

        // 302 -> a PUBLIC https target: refused at the hop - an http LAN origin must
        // not be able to name a public https host and pull its document.
        val srvUpgrade = StubHttpServer()
        var upgradeMsg = ""
        try {
            srvUpgrade.responds.add(Triple(302, "https://public.example/steal.json", ""))
            fetcher.fetch("http://127.0.0.1:${srvUpgrade.port}/settings.json")
        } catch (e: Exception) { upgradeMsg = e.message ?: "" } finally { srvUpgrade.close() }
        TCheck.check("HttpSettingsFetcher refuses an http origin redirecting to a public https target",
            upgradeMsg.contains("refusing redirect"), "msg=$upgradeMsg")

        // A LAN-only redirect chain IS followed (the guard allows LAN->LAN hops).
        val srvChain = StubHttpServer()
        val chainBody = try {
            srvChain.responds.add(Triple(302, "http://127.0.0.1:${srvChain.port}/second", ""))
            srvChain.responds.add(Triple(200, null, "chain-ok"))
            fetcher.fetch("http://127.0.0.1:${srvChain.port}/settings.json")
        } catch (e: Exception) { "ERR:" + (e.message ?: "") } finally { srvChain.close() }
        TCheck.check("HttpSettingsFetcher follows a redirect that stays inside the LAN",
            chainBody == "chain-ok", "body=$chainBody")

        // A self-referencing loop is cut off at the hop cap.
        val srvLoop = StubHttpServer()
        var loopMsg = ""
        try {
            repeat(8) { srvLoop.responds.add(Triple(302, "http://127.0.0.1:${srvLoop.port}/again", "")) }
            fetcher.fetch("http://127.0.0.1:${srvLoop.port}/settings.json")
        } catch (e: Exception) { loopMsg = e.message ?: "" } finally { srvLoop.close() }
        TCheck.check("HttpSettingsFetcher cuts a redirect loop off at the hop cap",
            loopMsg.contains("too many redirects"), "msg=$loopMsg")

        // qva-yvv2: DNS check-then-connect TOCTOU - the guard resolved the hostname
        // and URL.openConnection() resolved it AGAIN independently, so a TTL-0
        // attacker could answer the check with a LAN address and the dial with a
        // public one. The fetcher now resolves once and pins the validated address.
        var pinResolutions = 0
        val pinnedHop = RemoteSettings.pinLanTarget("http://nas.home:8080/settings.json") {
            pinResolutions++
            listOf(java.net.InetAddress.getByName("127.0.0.5"))
        }
        TCheck.check("pinLanTarget resolves a hostname exactly once and pins the validated LAN address, keeping the original Host",
            pinResolutions == 1
                && pinnedHop?.connectUrl == "http://127.0.0.5:8080/settings.json"
                && pinnedHop.hostHeader == "nas.home:8080",
            "resolutions=$pinResolutions pinned=$pinnedHop")
        // rebind: the resolver flips LAN -> public on its SECOND call for the same
        // name; pinning must never make that second call, and the socket must land
        // on loopback (StubHttpServer) even though the hostname is unresolvable
        val rebindSeen = mutableSetOf<String>()
        val rebindFetcher = HttpSettingsFetcher { host ->
            if (rebindSeen.add(host)) listOf(java.net.InetAddress.getByName("127.0.0.1"))
            else listOf(java.net.InetAddress.getByName("8.8.8.8"))
        }
        val rebindBody = try {
            val srvRebind = StubHttpServer()
            try {
                srvRebind.responds.add(Triple(200, null, "pinned-ok"))
                rebindFetcher.fetch("http://flip.testhost:${srvRebind.port}/settings.json")
            } finally { srvRebind.close() }
        } catch (e: Exception) { "ERR:" + (e.message ?: "") }
        TCheck.check("HttpSettingsFetcher dials the resolver-validated address - a TTL-0 rebind on a second lookup cannot move the socket off the LAN",
            rebindBody == "pinned-ok" && rebindSeen == setOf("flip.testhost"),
            "body=$rebindBody seen=$rebindSeen")
        val dualPin = RemoteSettings.pinLanTarget("http://dual.home/f") {
            listOf(java.net.InetAddress.getByName("127.0.0.20"), java.net.InetAddress.getByName("8.8.8.8"))
        }
        // an address-bound target must NEVER consult the resolver - a call is a failure
        val noDns: (String) -> List<java.net.InetAddress> = { _ -> error("resolver must not be consulted for an address-bound target") }
        TCheck.check("pinLanTarget refuses a hostname carrying one public address and leaves address-bound targets unpinned",
            dualPin == null
                && RemoteSettings.pinLanTarget("https://example.com/f", noDns)?.connectUrl == "https://example.com/f"
                && RemoteSettings.pinLanTarget("https://example.com/f", noDns)?.hostHeader == null
                && RemoteSettings.pinLanTarget("http://localhost:8095/f", noDns)?.connectUrl == "http://localhost:8095/f"
                && RemoteSettings.pinLanTarget("http://mybox.local/f", noDns)?.connectUrl == "http://mybox.local/f"
                && RemoteSettings.pinLanTarget("http://127.0.0.10:8095/f", noDns)?.connectUrl == "http://127.0.0.10:8095/f"
                && RemoteSettings.pinLanTarget("http://8.8.8.8/f", noDns) == null,
            "dualPin=$dualPin")

        // mergeByFingerprint: append-only, dedup by 40-hex fingerprint, no-fingerprint
        // lines skipped - the same philosophy as the loadRaw seed-merge.
        val curB7 = "webtunnel [2001:db8::9]:443 ${"a".repeat(40)} url=https://keep.example/x ver=0.0.4"
        val (mergedB7, addedB7) = BridgeStore.mergeByFingerprint(curB7, listOf(
            wtB7a,                                                     // new fingerprint: appended
            curB7,                                                     // same fingerprint as saved: skipped
            wtB7a.replace("t1", "t1dup"),                              // same fingerprint as the line above: skipped
            "snowflake 192.0.2.8:443",                                 // no fingerprint: skipped
            "   ",                                                     // blank: skipped
            wtB7b))                                                    // new fingerprint: appended
        TCheck.check("mergeByFingerprint appends only unseen fingerprints, keeps saved lines, counts the appended ones",
            addedB7 == 2 && mergedB7 == "$curB7\n$wtB7a\n$wtB7b", "added=" + addedB7)
        TCheck.check("mergeByFingerprint of an empty list changes nothing",
            run {
                val (m, a) = BridgeStore.mergeByFingerprint(curB7, emptyList())
                m == curB7 && a == 0
            }, "")

        // The optional seed asset: assets/bridges.txt was dropped on purpose (seed
        // bridges age quickly) and no replacement ships - the code must degrade
        // honestly without it. android's Context/AssetManager cannot be instantiated
        // on the oracle JVM, so the missing-asset path is pinned from source (the
        // existing static-check style) and the merge semantics run on the pure seam.
        val bsSrcX = TestSources.bsSrc
        TCheck.check("A missing seed asset never hard-fails - readAsset swallows any asset error into an empty seed, and loadRaw returns it read-only (no store write on the load path)",
            Regex("""catch \(e: Exception\) \{\s*return ""\s*\}""").containsMatchIn(bsSrcX)
                && run {
                    val loadAt = bsSrcX.indexOf("fun loadRaw")
                    val saveAt = bsSrcX.indexOf("fun saveRaw")
                    val loadBody = if (loadAt >= 0 && saveAt > loadAt) bsSrcX.substring(loadAt, saveAt) else ""
                    loadBody.contains("return seed") && !loadBody.contains(".edit(")
                }, "")
        TCheck.check("The no-asset case of the never-touches-the-store guarantee - a keyless document merges nothing into the empty seedless store (nothing appended), and mergeIntoSaved's conditional write keeps the store unwritten",
            run {
                val (m, a) = BridgeStore.mergeByFingerprint("", emptyList())
                m == "" && a == 0 && bsSrcX.contains("if (added > 0) saveRaw(ctx, text)")
            }, "")

        // ---- 11. Transport hardening - the report-only findings from the
        //      transport/ migration: Bridges.parse obfs4 fingerprint validation,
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
        TCheck.check("Bridges.parse keeps valid obfs4 fingerprints, drops malformed ones",
            parsedX.contains(goodObfs4)
                && parsedX.contains("obfs4 192.0.2.2:9130 ${fp40.uppercase()}")
                && parsedX.none { it.startsWith("obfs4 192.0.2.4") || it.startsWith("obfs4 192.0.2.5")
                    || it.startsWith("obfs4 192.0.2.6") || it.startsWith("obfs4 192.0.2.7") },
            "parsed=" + parsedX.size)
        TCheck.check("Bridge type keyword is matched case-insensitively, the line is kept verbatim",
            parsedX.contains("OBFS4 192.0.2.3:9130 $fp40")
                && parsedX.contains("Webtunnel [2001:db8::1]:443 $fp40 url=https://front.example/p"),
            "parsed=" + parsedX.size)
        TCheck.check("Webtunnel/snowflake lines are not held to the obfs4 fingerprint rule",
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
        TCheck.check("On the real hello both helpers stay inside the declared record end",
            extPosCleanX >= 0 && extPosCleanX + 2 <= recEndX
                && sniInternal("serverNameExt", helloX) in 0 until recEndX,
            "extPos=$extPosCleanX recEnd=$recEndX size=${helloX.size}")
        // The record end is the shared bound: shrink recLen so the declared record ends
        // before the extensions area - extensionsLengthPos must NOT walk past it the way
        // it used to (bounds against data.size while serverNameExt bounded at 5+recLen).
        val tamperedX = helloX.copyOf()
        tamperedX[3] = 0
        tamperedX[4] = 64                       // recLen = 64 -> record end = 69
        TCheck.check("extensionsLengthPos stops at the record end, agreeing with serverNameExt",
            sniInternal("extensionsLengthPos", tamperedX) == -1
                && sniInternal("serverNameExt", tamperedX) == -1
                && SniParser.parse(tamperedX) == null,
            "extPos=${sniInternal("extensionsLengthPos", tamperedX)} recEnd=69 size=${tamperedX.size}")

        // ---- 12. Rules thread-safety (audit finding C-1): tunnel workers (TCP/UDP/DNS
        //      pools) read via routeFor()/all() while the UI writes via RulesUseCase and
        //      AutoPilot. A plain ArrayList table let a concurrent add/remove surface as
        //      ConcurrentModificationException mid-iteration. COW + snapshot reads fix it;
        //      the last-match-wins semantics must not change.

        // a) Source pin: the table is a CopyOnWriteArrayList and all() must hand out a
        //      snapshot, never the live list.
        val rulesSrcX = TestSources.rulesKt
        TCheck.check("Rules keeps its table in a CopyOnWriteArrayList and all() hands out a snapshot, not the live list",
            rulesSrcX.contains("CopyOnWriteArrayList<Rule>()")
                && rulesSrcX.contains("fun all(): List<Rule> = rules.toList()")
                && !rulesSrcX.contains("private val rules = ArrayList"),
            "")

        // a2) Source pin: the whole-table replace is a single atomic swap - Rules.replaceAll
        //     exists, and the use case must not fall back to a clear()+addAll() pair.
        val ucSrcX = TestSources.rulesUseCaseKt
        TCheck.check("whole-table replaces are one atomic Rules.replaceAll swap, never a clear()+addAll() pair",
            rulesSrcX.contains("fun replaceAll(snapshot: List<Rule>)")
                && ucSrcX.contains("current.replaceAll(")
                && !ucSrcX.contains(".clear()")
                && !ucSrcX.contains(".addAll("),
            "")

        // b) Deterministic regression for the live-list leak: with the old all() that
        //      returned the backing list, a write between snapshot and check mutated the
        //      caller's view in place (and a concurrent iteration could throw CME).
        val snapRules = Rules()
        snapRules.add(Rules.Route.DIRECT, ".a.com", null)
        val snapView = snapRules.all()
        snapRules.add(Rules.Route.TOR, ".b.com", null)
        snapRules.removeRule(snapRules.find(".a.com"))
        TCheck.check("all() hands out a frozen snapshot - later UI writes cannot mutate or break the caller's view",
            snapView.size == 1 && snapView[0].pattern == ".a.com" && snapRules.size() == 1,
            "snap=" + snapView.size + " live=" + snapRules.size())

        // c) The routing semantics the fix must not touch: last match wins (privoxy).
        val lmwRules = Rules()
        lmwRules.add(Rules.Route.TOR, ".example.com", null)
        lmwRules.add(Rules.Route.TPWS, "api.example.com", null)
        TCheck.check("last-match-wins survives the thread-safety fix: the last matching rule decides the route",
            lmwRules.routeFor("api.example.com") == Rules.Route.TPWS
                && lmwRules.routeFor("cdn.example.com") == Rules.Route.TOR
                && lmwRules.routeFor("unrelated.net") == Rules.Route.DIRECT,
            "")

        // d) Concurrency hammer: readers loop routeFor()/all() while writers add/remove
        //      rules - the exact worker-pools-read/UI-writes pattern from the finding.
        //      No exception (CME included) and a consistent table at the end.
        val hammerRules = Rules()
        repeat(20) { i -> hammerRules.add(Rules.Route.TOR, ".hammer${i}.example", null) }
        val hammerErr = AtomicReference<Throwable?>(null)
        val hammerGo = CountDownLatch(1)
        val hammerWorkers = List(6) { worker -> thread(isDaemon = true, start = false) {
            hammerGo.await()
            try {
                if (worker < 4) {
                    repeat(2000) { i ->
                        val host = "host${i % 30}.hammer${i % 20}.example"
                        hammerRules.routeFor(host)
                        for (r in hammerRules.all()) if (r.pattern.isEmpty()) throw AssertionError("empty pattern")
                    }
                } else {
                    repeat(500) { i ->
                        hammerRules.add(Rules.Route.TPWS, ".wiggle${worker}.example", null)
                        hammerRules.removeRule(hammerRules.find(".wiggle${worker}.example"))
                        hammerRules.all()
                    }
                }
            } catch (e: Throwable) { hammerErr.compareAndSet(null, e) }
        } }
        hammerWorkers.forEach { it.start() }
        hammerGo.countDown()
        hammerWorkers.forEach { it.join(30_000) }
        TCheck.check("concurrent routeFor/all() reads against add/remove writes never throw and the table stays consistent",
            hammerErr.get() == null && hammerRules.size() == 20
                && hammerRules.routeFor("host7.hammer7.example") == Rules.Route.TOR
                && hammerWorkers.all { !it.isAlive },
            "err=" + hammerErr.get() + " size=" + hammerRules.size())

        // e) replaceAll() is ONE swap: a reader hammering routeFor()/all() while a writer
        //    replaces the whole table never sees the empty window clear()+addAll() left
        //    between its two ops (routeFor() would fall through to DIRECT).
        val repRules = Rules()
        repRules.add(Rules.Route.TOR, ".dual.example", null)
        val repErr = AtomicReference<Throwable?>(null)
        val repGo = CountDownLatch(1)
        val repStop = java.util.concurrent.atomic.AtomicBoolean(false)
        val repReader = thread(isDaemon = true, start = false) {
            repGo.await()
            try {
                while (!repStop.get()) {
                    if (repRules.routeFor("a.dual.example") == Rules.Route.DIRECT)
                        throw AssertionError("empty window: routeFor fell to DIRECT")
                    if (repRules.all().size != 1) throw AssertionError("torn snapshot: size != 1")
                }
            } catch (e: Throwable) { repErr.compareAndSet(null, e) }
        }
        repReader.start()
        repGo.countDown()
        repeat(2000) {
            repRules.replaceAll(listOf(Rules.Rule(Rules.Route.TOR, ".dual.example", null)))
            repRules.replaceAll(listOf(Rules.Rule(Rules.Route.TPWS, ".dual.example", null)))
        }
        repStop.set(true)
        repReader.join(10_000)
        TCheck.check("replaceAll() swaps the whole table atomically - a concurrent reader never sees the empty window (DIRECT) nor a torn snapshot",
            repErr.get() == null && !repReader.isAlive
                && repRules.routeFor("a.dual.example") == Rules.Route.TPWS,
            "err=" + repErr.get())

        // f) The use-case replaces inherit the atomic swap: doomed/keep split from ONE
        //    snapshot (one all() scan), and a reader during removeUserRules never sees
        //    the empty window.
        val repUcRules = Rules()
        repeat(3) { i -> repUcRules.add(Rules.Route.TOR, ".user${i}.example", null) }
        repUcRules.add(Rules.Route.TPWS, ".keep.example", null)
        repUcRules.add(Rules.Route.TOR, ".keep2.example", null)
        val repUcRec = RecordingSaver()
        val repUc = RulesUseCase(repUcRules, repUcRec)
        val repDoomed = repUc.removeUserRules { it.pattern.startsWith(".user") }
        TCheck.check("removeUserRules splits doomed/keep from one snapshot, replaces atomically and persists once",
            repDoomed == 3
                && repUc.all().map { it.pattern } == listOf(".keep.example", ".keep2.example")
                && repUcRec.saved.size == 1
                && repUc.current.routeFor("x.keep.example") == Rules.Route.TPWS,
            "doomed=$repDoomed saved=${repUcRec.saved.size}")
        val repUcErr = AtomicReference<Throwable?>(null)
        val repUcGo = CountDownLatch(1)
        val repUcStop = java.util.concurrent.atomic.AtomicBoolean(false)
        val repUcReader = thread(isDaemon = true, start = false) {
            repUcGo.await()
            try {
                while (!repUcStop.get()) {
                    if (repUc.current.routeFor("x.keep.example") == Rules.Route.DIRECT)
                        throw AssertionError("empty window during removeUserRules")
                }
            } catch (e: Throwable) { repUcErr.compareAndSet(null, e) }
        }
        repUcReader.start()
        repUcGo.countDown()
        try {
            repeat(200) {
                repUc.add(Rules.Route.TPWS, ".user.example", null)
                if (repUc.removeUserRules { it.pattern.startsWith(".user") } != 1)
                    throw AssertionError("doomed != 1")
            }
        } catch (e: Throwable) { repUcErr.compareAndSet(null, e) }
        repUcStop.set(true)
        repUcReader.join(10_000)
        TCheck.check("removeUserRules under a concurrent reader: every cycle drops exactly the one user rule and the keeper never routes DIRECT",
            repUcErr.get() == null && !repUcReader.isAlive
                && repUc.all().map { it.pattern } == listOf(".keep.example", ".keep2.example")
                && repUc.current.routeFor("x.keep.example") == Rules.Route.TPWS,
            "err=" + repUcErr.get())

        println(if (TCheck.fails == 0) "UNIT ALL PASS" else "UNIT FAILS=" + TCheck.fails)
        System.exit(if (TCheck.fails == 0) 0 else 1)
    }

    /** The LAN-guard resolver fake: maps hostnames to literal addresses parsed
     *  without DNS; an unknown host throws UnknownHostException (the guard must
     *  then fail closed). */
    class LanResolver(private val table: Map<String, List<String>>) :
        (String) -> List<java.net.InetAddress> {
        override fun invoke(host: String): List<java.net.InetAddress> =
            (table[host.lowercase()] ?: throw java.net.UnknownHostException(host))
                .map { java.net.InetAddress.getByName(it) }
    }

    /** Canned-response HTTP server for the fetcher redirect tests: every connection
     *  gets one request/response pair from [responds] (status, Location, body) and
     *  is closed silently when the queue runs dry. Ephemeral loopback port, daemon
     *  threads - the suite stays network-free beyond loopback. */
    class StubHttpServer : AutoCloseable {
        val responds = mutableListOf<Triple<Int, String?, String>>()
        private val server = java.net.ServerSocket(0)
        val port: Int = server.localPort
        private val running = java.util.concurrent.atomic.AtomicBoolean(true)

        init {
            kotlin.concurrent.thread(isDaemon = true) {
                while (running.get()) {
                    val sock = try { server.accept() } catch (e: Exception) { break }
                    kotlin.concurrent.thread(isDaemon = true) {
                        try {
                            val input = sock.getInputStream().bufferedReader()
                            while (true) {   // consume the request line + headers
                                val line = input.readLine() ?: break
                                if (line.isEmpty()) break
                            }
                            val next = synchronized(responds) {
                                if (responds.isEmpty()) null else responds.removeAt(0)
                            }
                            if (next == null) { sock.close(); return@thread }
                            val (code, location, body) = next
                            val head = StringBuilder()
                            head.append("HTTP/1.1 $code X\r\n")
                            head.append("Content-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n")
                            head.append("Connection: close\r\n")
                            if (location != null) head.append("Location: $location\r\n")
                            head.append("\r\n")
                            val out = sock.getOutputStream()
                            out.write(head.toString().toByteArray(Charsets.ISO_8859_1))
                            out.write(body.toByteArray(Charsets.UTF_8))
                            out.flush()
                            sock.close()
                        } catch (e: Exception) { try { sock.close() } catch (_: Exception) {} }
                    }
                }
            }
        }

        override fun close() {
            running.set(false)
            try { server.close() } catch (_: Exception) {}
        }
    }

    /** Config identical to `c` except relayTorPort - withNetwork() is the only public rebind
     *  that reaches the relay ports, so all eight arguments ride along unchanged. */
    private fun withNetwork(c: Config, relayTorPort: Int, relayTpwsPort: Int): Config {
        return c.withNetwork(c.relayHost, c.publicHost, c.torPort, c.tpwsPort, relayTorPort,
            relayTpwsPort, c.homeName, c.lanMode)
    }

    /** Config identical to `c` except tpwsPort - the Network-tab Save can move this
     *  field alone, so all eight withNetwork() arguments ride along unchanged. */
    private fun withTpwsPort(c: Config, port: Int): Config {
        return c.withNetwork(c.relayHost, c.publicHost, c.torPort, port,
            c.relayTorPort, c.relayTpwsPort, c.homeName, c.lanMode)
    }

    /** After reset() a milestone that was already announced may fire again
     *  (a full pilot stop/start is a fresh session). */
    private fun resetFiresAgain(): Boolean {
        val t = TransitionTracker()
        val fired = t.torMilestone(50) == 50
        t.reset()
        return fired && t.torMilestone(50) == 50 && t.homeFlip(true) && !t.homeFlip(true)
    }
}