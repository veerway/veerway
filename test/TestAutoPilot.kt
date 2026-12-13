package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.service.AutoPilot
import io.github.veerway.service.TunnelService
import io.github.veerway.transport.TorLibProcess
import io.github.veerway.transport.WebtunnelProxy
import java.net.ServerSocket

/** tic-1923: the AutoPilot area of the old Test.main() (sections 28d..28j, 31d..32e,
 *  34b..34j, 39, 40). Checks and order verbatim from test/Test.java. The shared state
 *  (r, rj from SniRules; wtLines, guardMsgDone from Tunnel/TorLib; bdFront, bdEmpty from
 *  Creds; gsdBody from UiPins) lives in TestCtx, so this area runs after all of those.
 *  AutoPilot writes no shared state; it closes bdFront where the original main() did. */
object TestAutoPilot {
    @JvmStatic
    fun run(ctx: TestCtx) {
        val r = ctx.r
        val rj = ctx.rj
        val wtLines = ctx.wtLines
        val guardMsgDone = ctx.guardMsgDone
        val bdEmpty = ctx.bdEmpty
        val bdFront = ctx.bdFront
        val gsdBody = ctx.gsdBody
        val apSrc = TestSources.apSrc
        val tmSrc = TestSources.tmSrc
        val libSrc = TestSources.libSrc
        val tsSrc = TestSources.tsSrc
        val mcSrc = TestSources.mcSrc
        val cfgKt = TestSources.cfgKt

        // 28d. AutoPilot is the loop that would knock on start() every 20 s; its tick must
        //      consult the same flag, otherwise qva-jve3 regrows into a retry storm.
        val apCall = apSrc.indexOf("tor.start(")
        val apGate = apSrc.indexOf("tor.libRunMainDone()")
        val apNotRunning = apSrc.indexOf("if (!tor!!.isRunning()) {")
        val retryBlock = if (apNotRunning < 0 || apCall <= apNotRunning) ""
            else apSrc.substring(apNotRunning, apCall)
        TCheck.check("AutoPilot gates the per-tick restart on tor.libRunMainDone() before tor.start()",
            apGate >= 0 && retryBlock.contains("tor.libRunMainDone()")
                && apSrc.contains("libtor уже завершила runMain() в этом процессе"),
            "gate at " + apGate + ", tor.start() at " + apCall + ", block=" + retryBlock.length)

        // 28h. qva-319u: the reason must be STICKY. setState() only dedups by equality and the
        //      same tick later overwrites `state` with the relay line (AutoPilot.tick step 3),
        //      so a guard message written every 20 s tick alternates with the relay text and the
        //      UI (refresh() every 3 s) almost never shows the reason. Pinned from source: the
        //      setState inside the libRunMainDone branch must sit behind a one-shot flag whose
        //      only write raises it - the transport fall-through to PUBLIC_RELAY is untouched.
        val guardBrace = apSrc.indexOf("{", apGate)
        val guardClose = if (guardBrace < 0) -1 else TestFixtures.braceClose(apSrc, guardBrace)
        val guardBody = if (guardClose < 0) "" else apSrc.substring(guardBrace + 1, guardClose)
        val reasonAt = guardBody.indexOf("setState(\"вне LAN: libtor уже")
        val stickyIf = if (reasonAt < 0) -1 else guardBody.lastIndexOf("if (!", reasonAt)
        val stickyFlag = if (stickyIf < 0) ""
            else guardBody.substring(stickyIf + 5, guardBody.indexOf(")", stickyIf + 5)).trim()
        TCheck.check("qva-319u: AutoPilot states the runMain-once reason ONCE (sticky flag), not on every tick",
            reasonAt >= 0 && !stickyFlag.isEmpty()
                && !stickyFlag.contains(" ")
                && apSrc.contains("var " + stickyFlag)
                && guardBody.contains(stickyFlag + " = true"),
            "flag=" + (if (stickyFlag.isEmpty()) "(none)" else stickyFlag)
                + " guardBody=" + guardBody.length + " reasonAt=" + reasonAt)

        // 28i. qva-pwnc: the bootstrap-stall branch must NOT stop libtor. reference device/cellular twice:
        //      bootstrap 25-50% -> "остановка libtor: 250 OK" -> "tor завершился, код 0" -> every
        //      later start reads "libtor уже завершила runMain() в этом процессе", i.e. Tor is
        //      gone for the rest of the app session and no tunnel is ever built. The branch also
        //      paid that price for a refresh that never happened (BridgeStore.loadBridges only
        //      re-merges the saved list with the asset seed). Pinned from source: the brace body
        //      of `... > STALL_MS) {` has no tor.stop( in it and still reaches the relay probe.
        val stallAt = apSrc.indexOf("> STALL_MS) {")
        val stallBrace = if (stallAt < 0) -1 else stallAt + "> STALL_MS) {".length - 1
        val stallBody = if (stallBrace < 0) ""
            else apSrc.substring(stallBrace + 1, TestFixtures.braceClose(apSrc, stallBrace))
        TCheck.check("qva-pwnc: the STALL_MS branch keeps libtor up - its brace body has no tor.stop( and still "
                + "calls tryPublicRelay() - so one cellular stall no longer burns the one-shot runMain",
            stallAt >= 0 && !stallBody.contains("tor.stop(")
                && stallBody.contains("tryPublicRelay(")
                && stallBody.contains("держим libtor")
                // the fast-retry wording it replaced is gone, not just moved
                && !stallBody.contains("перезапускаем Tor с обновлёнными мостами"),
            "stallAt=" + stallAt + " body=" + stallBody.length
                + " torStop=" + stallBody.contains("tor.stop(")
                + " relayProbe=" + stallBody.contains("tryPublicRelay("))

        // 28j. qva-pwnc A3: the relay probe's outcome has to reach the log. The two writes at
        //      AutoPilot.java:236/:238 were bare `state =`, which never call Log, so "relay closed"
        //      and "no transport" were both nothing in /tmp/qva-*.log and the cellular run had to
        //      be diagnosed from the ABSENCE of a 'tunnel build:' line. The transport/active/
        //      applyPrivateDomainRule/startTunnel semantics the qva-jve3 fallback depends on stay pinned here too.
        val relayFunAt = apSrc.indexOf("private fun tryPublicRelay(): Boolean {")
        val relayBody = if (relayFunAt < 0) ""
            else apSrc.substring(relayFunAt, TestFixtures.braceClose(apSrc, apSrc.indexOf("{", relayFunAt)))
        TCheck.check("qva-pwnc: the public-relay probe is one method called from BOTH the tick's step 3 and the stall branch, reports every outcome through setState() (Log-visible) instead of a bare `state =`, and still sets active/transport/applyPrivateDomainRule/startTunnel",
            relayFunAt >= 0
                && relayBody.contains("setState(\"вне LAN: публичный релей ")
                && relayBody.contains("setState(\"вне LAN: транспорт — публичный SNI-релей ")
                && relayBody.contains("setState(\"релей снаружи доступен")
                && !relayBody.contains("state = ")
                && relayBody.contains("active = relay")
                && relayBody.contains("transport = Transport.PUBLIC_RELAY")
                && relayBody.contains("applyPrivateDomainRule(false)")
                && relayBody.contains("startTunnel(relay)")
                // the extraction is not dead code: step 3 and the stall branch each call it
                && apSrc.indexOf("if (tryPublicRelay()) return") >= 0
                && apSrc.indexOf("tryPublicRelay()") >= 0,
            "relayFunAt=" + relayFunAt + " body="
                + relayBody.replace(Regex("\\s+"), " ").substring(0, minOf(240, relayBody.length))
                + " bareStateWrite=" + relayBody.contains("state = "))

        // 28e. the seam AutoPilot reads must forward the real flag, not a constant: a
        //      `fun libRunMainDone() = false` keeps the compile green and the retry storm back.
        TCheck.check("TorManager.libRunMainDone() forwards TorLibProcess.runMainDone()",
            tmSrc.contains("fun libRunMainDone(): Boolean = lib.runMainDone()"),
            "forwarder=" + (tmSrc.lines().filter { it.contains("libRunMainDone") }.firstOrNull() ?: "(none)"))

        // 28f. qva-ni7q (reviewer 35ed04a4, P1 on 1579819): the guard READ sat above the start()
        //      body while the claim WRITE lived only in the tor thread's finally, so they were
        //      NOT one critical section. Between `torRunning = false` (which alone makes
        //      isRunning() false) and the finally store, a MainActivity TOR tap, an AutoPilot
        //      tick or a second start() racing the first still passed the guard and entered a
        //      SECOND runMain() in the same process - the destroyed-mutex SIGABRT qva-jve3
        //      exists to prevent. This host cannot run libtor, so the fix is pinned from the
        //      source text: the claim must sit inside the SAME synchronized(this) block as the
        //      guard read (the lock usableBridges()/stopProxies() already use), after every
        //      early return and before the thread is started.
        val startAt = libSrc.indexOf("fun start(cfg: Config")
        val syncAt = libSrc.indexOf("synchronized(this) {", startAt)
        val syncOpen = if (syncAt < 0) -1 else syncAt + "synchronized(this) {".length - 1
        val syncClose = if (syncOpen < 0) -1 else TestFixtures.braceClose(libSrc, syncOpen)
        val readAt = libSrc.indexOf("if (runMainDone)", startAt)          // the guard READ
        val readDepth = TestFixtures.braceDepth(libSrc, readAt)           // its lexical level
        var claimAt = -1                                                  // start()'s own claim
        var c = libSrc.indexOf("runMainDone = true", startAt)
        while (c >= 0) {
            // a deeper store is the belt inside the tor-lib thread object (pinned by 28c);
            // start()'s claim has to be at the guard read's own level, inside the lock
            if (c > syncOpen && c < syncClose && TestFixtures.braceDepth(libSrc, c) == readDepth) {
                claimAt = c
                break
            }
            c = libSrc.indexOf("runMainDone = true", c + 1)
        }
        val assignAt = libSrc.indexOf("thread = libThread", startAt)
        val spawnAt = libSrc.indexOf("libThread.start()", startAt)
        val ctxAt = libSrc.indexOf("if (ctx == null)", startAt)
        val libAt = libSrc.indexOf("if (!libraryAvailable())", startAt)
        val portAt = libSrc.indexOf("if (socksPort == 0)", startAt)
        val rcAt = libSrc.indexOf("if (rc == null)", startAt)
        TCheck.check("qva-ni7q: start() reads the guard AND claims runMainDone in ONE synchronized(this)",
            syncAt >= 0 && syncClose > syncOpen && claimAt >= 0
                && readAt > syncOpen && readAt < syncClose && claimAt > readAt,
            "lock=" + syncAt + ".." + syncClose + " read=" + readAt + " claim=" + claimAt
                + " (no claim inside the lock = the double-runMain race is back)")
        TCheck.check("qva-ni7q: the claim is taken before the tor thread is created/started, so runMain() cannot be entered twice",
            claimAt >= 0 && claimAt < assignAt && claimAt < spawnAt,
            "claim=" + claimAt + " thread=libThread=" + assignAt + " libThread.start()=" + spawnAt)
        TCheck.check("qva-ni7q: no pre-spawn early return (no Context / no libtor / busy SOCKS / torrc failure) burns the claim",
            claimAt >= 0 && ctxAt >= 0 && libAt >= 0 && portAt >= 0 && rcAt >= 0
                && ctxAt < claimAt && libAt < claimAt && portAt < claimAt && rcAt < claimAt,
            "ctx=" + ctxAt + " lib=" + libAt + " port=" + portAt + " torrc=" + rcAt + " claim=" + claimAt)

        // 28g. behavioural half of the same race. NOT observable on this host: runMain()
        //      itself - System.loadLibrary("tor") fails here (no x86_64 libtor), so start()
        //      returns before the claim line and a real "two tor-lib threads, two runMain()"
        //      can only be proven on the reference device. Observable here: racing start() calls are
        //      serialised by the lock and neither throws, a pre-spawn failure (the ctx == null
        //      return, the earliest one) leaves runMainDone false - a claim taken before the
        //      Context check would burn it and fail this - and once the claim is up every
        //      caller takes the guard path, so the `thread` field never gets a tor-lib thread.
        val race = TorLibProcess(null)
        var raceFlag: java.lang.reflect.Field? = null
        var raceStarted: java.lang.reflect.Field? = null
        var raceThread: java.lang.reflect.Field? = null
        var reflErr = ""
        try {
            val f1 = TorLibProcess::class.java.getDeclaredField("runMainDone")
            f1.setAccessible(true)
            raceFlag = f1
            val f2 = TorLibProcess::class.java.getDeclaredField("runMainStarted")
            f2.setAccessible(true)
            raceStarted = f2
            val f3 = TorLibProcess::class.java.getDeclaredField("thread")
            f3.setAccessible(true)
            raceThread = f3
        } catch (e: Throwable) {   // NoClassDefFoundError is an Error, not an Exception
            reflErr = e.toString()
        }
        val noCtxMsg = "нет Context — libtor не может создать каталог tor-data"
        val noCtxBefore = TestFixtures.logCount(noCtxMsg)
        val round1 = TestFixtures.twoStarts(race, Config.defaults(), wtLines)
        val claimedEarly = raceFlag?.getBoolean(race) == true
        val spawned = raceThread?.get(race) != null
        TCheck.check("qva-ni7q: two racing start() calls both return false and a pre-spawn failure does NOT burn the one-shot claim",
            reflErr.isEmpty() && round1.contains("ret=[false, false]") && round1.contains("err=[, ]")
                && !claimedEarly && !spawned && TestFixtures.logCount(noCtxMsg) - noCtxBefore == 2L,
            round1 + " noCtxMsgs=" + (TestFixtures.logCount(noCtxMsg) - noCtxBefore)
                + " claimBurned=" + claimedEarly + " torLibThread=" + (if (spawned) "created" else "null"))
        val flagF = raceFlag
        val startedF = raceStarted
        if (flagF != null && startedF != null) {
            flagF.setBoolean(race, true)   // the state runMain() leaves behind
            startedF.setBoolean(race, true)  // qva-319u: runMain() really ran -> "уже завершила"
            val guardBefore = TestFixtures.logCount(guardMsgDone)
            val round2 = TestFixtures.twoStarts(race, Config.defaults(), wtLines)
            val spawned2 = raceThread?.get(race) != null
            TCheck.check("qva-ni7q: after the claim every racing start() takes the guard: false + pinned restart-app text, no thread spawned",
                round2.contains("ret=[false, false]") && round2.contains("err=[, ]")
                    && guardMsgDone == race.lastError()
                    && TestFixtures.logCount(guardMsgDone) - guardBefore == 2L && !spawned2,
                round2 + " guardMsgs=" + (TestFixtures.logCount(guardMsgDone) - guardBefore)
                    + " lastError=" + race.lastError() + " torLibThread=" + (if (spawned2) "created" else "null"))
        }
        // the same contract on the proxy itself, with an ephemeral port (no fixed-port flake)
        val spare = ServerSocket(0)
        val wtLocal = spare.localPort
        spare.close()
        val single = WebtunnelProxy("127.0.0.1", "/Path", wtLocal)
        val started = single.start()
        val held = !TestFixtures.canBind(wtLocal)
        single.stop()
        // stop() hands the port back synchronously (server.close()), but on a busy shared host the
        // kernel or another process can transiently hold that just-freed ephemeral port for a few ms
        // - a single immediate rebind then races and reads "rebinding=false" for a port that IS
        // released (seen flaking in build.sh step 2 while oracle passed the SAME binary). Poll
        // briefly instead: a genuinely leaked listener never frees the port inside this budget, so
        // the check still catches the leak it exists to catch.
        var rebound = false
        var attempt = 0
        while (attempt < 20 && !rebound) {
            rebound = TestFixtures.canBind(wtLocal)
            if (!rebound) {
                try {
                    Thread.sleep(100)
                } catch (ie: InterruptedException) {
                    break
                }
            }
            attempt++
        }
        TCheck.check("WebtunnelProxy.stop() releases its listen port and leaves no live socket",
            started && held && rebound && single.liveSockets() == 0,
            "started=" + started + " heldBeforeStop=" + held + " rebinding=" + rebound)

        // 31d. AutoPilot must be able to TAKE a new base: a final field (or a setter that is
        //      never called) is exactly the qva-1bd1 defect, and a non-volatile field would let
        //      the 20 s tick loop keep reading the pre-Save reference on another thread.
        val bdIfAt = apSrc.indexOf("if (t.isRunning()) {")
        val bdIfOpen = if (bdIfAt < 0) -1 else bdIfAt + "if (t.isRunning()) {".length - 1
        val bdBranch = if (bdIfOpen < 0) "" else apSrc.substring(bdIfOpen + 1, TestFixtures.braceClose(apSrc, bdIfOpen))
        TCheck.check("qva-1bd1: AutoPilot.base is a volatile field behind setBase(Config), and startTunnel's running branch really calls sameTunnel() before stopVpn()",
            apSrc.contains("private var base: Config") && !apSrc.contains("final Config base")
                && apSrc.contains("fun setBase(cfg: Config?)")
                && bdBranch.contains("sameTunnel(activeCfg, TunnelService.runningConfig)")
                && bdBranch.contains("t.stopVpn()")
                && bdBranch.contains("пересоздаю туннель под"),   // the rebuild branch, byte-identical log string
            "fieldVolatile=" + apSrc.contains("private var base: Config")
                + " setter=" + apSrc.contains("fun setBase(cfg: Config?) {")
                + " branch=" + bdBranch.length + " stopVpn=" + bdBranch.contains("t.stopVpn()"))

        // 31e/31f. the rebuilt-vs-keep decision, both directions: a creds-only change MUST rebuild
        //      (the tunnel was dialing the auth front without auth), identical creds MUST NOT
        //      (a rebuild every 20 s tick would tear down a working tunnel).
        val bdTunBase = Config("127.0.0.1", 9050, 1, 1, 1, 1, 1, "", "", "127.0.0.1")
        val bdTunUser = bdTunBase.withTorCreds("toruser", "")
        val bdTunPass = bdTunBase.withTorCreds("", "s3cret")
        val bdTunBoth = bdTunBase.withTorCreds("toruser", "s3cret")
        TCheck.check("qva-1bd1: a creds-only change is NOT the same tunnel (user alone, pass alone, both, either direction) so the next tick rebuilds FlowHandler",
            !AutoPilot.sameTunnel(bdTunUser, bdTunBase) && !AutoPilot.sameTunnel(bdTunBase, bdTunUser)
                && !AutoPilot.sameTunnel(bdTunPass, bdTunBase) && !AutoPilot.sameTunnel(bdTunBase, bdTunPass)
                && !AutoPilot.sameTunnel(bdTunBase, bdTunBoth) && !AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorCreds("toruser", "")),
            "userOnly=" + AutoPilot.sameTunnel(bdTunUser, bdTunBase)
                + " passOnly=" + AutoPilot.sameTunnel(bdTunBase, bdTunPass)
                + " both=" + AutoPilot.sameTunnel(bdTunBoth, bdTunBase))
        TCheck.check("qva-1bd1: unchanged creds stay the same tunnel (no rebuild every tick); qva-8dtf: the port clause is now real (9150, not the no-op 9050 the base already had) and a port change must say different, like torHost/relayHost/null still do",
            AutoPilot.sameTunnel(bdTunUser.withTorCreds("toruser", ""), bdTunUser)
                && AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorCreds("toruser", "s3cret"))
                && !AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorCreds("toruser", "s3cret").withTorPort(9150))
                && !AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorHost("192.0.2.161"))
                && !AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withRelayHost("198.51.100.1"))
                && !AutoPilot.sameTunnel(bdTunBoth, null) && !AutoPilot.sameTunnel(null, bdTunBoth),
            "retyped=" + AutoPilot.sameTunnel(bdTunUser.withTorCreds("toruser", ""), bdTunUser)
                + " torPortSwitch=" + AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorPort(9150))
                + " torHostSwitch=" + AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withTorHost("192.0.2.161"))
                + " relaySwitch=" + AutoPilot.sameTunnel(bdTunBoth, bdTunBoth.withRelayHost("198.51.100.1")))
        bdFront.close()

        // ---- 32. qva-8dtf: qva-1bd1 review close-out (port-blind identity, Save ordering) ----
        // 32a/32b. libtor may rebind off a taken 9050 to 9150/9151 (TorLibProcess.pickSocksPort,
        // AutoPilot.java:186-188). A tunnel built against 9050 that still reads as "the same" sends
        // every TOR-routed flow to a dead SOCKS endpoint until an unrelated field changes.
        val bdSockSwap = TestFixtures.withPorts(bdTunBoth, 9150, bdTunBoth.relayTorPort, bdTunBoth.relayTpwsPort)
        val bdRelayTor = TestFixtures.withPorts(bdTunBoth, bdTunBoth.torPort, 8443, bdTunBoth.relayTpwsPort)
        val bdRelayTpws = TestFixtures.withPorts(bdTunBoth, bdTunBoth.torPort, bdTunBoth.relayTorPort, 8445)
        val bdSamePorts = TestFixtures.withPorts(bdTunBoth, 9050, 1, 1)   // same numbers, a new object
        TCheck.check("qva-8dtf: a port-only change is NOT the same tunnel - each of torPort 9050->9150, relayTorPort 1->8443, relayTpwsPort 1->8445 reddens the predicate in both directions, so the next tick rebuilds FlowHandler",
            !AutoPilot.sameTunnel(bdTunBoth, bdSockSwap) && !AutoPilot.sameTunnel(bdSockSwap, bdTunBoth)
                && !AutoPilot.sameTunnel(bdTunBoth, bdRelayTor) && !AutoPilot.sameTunnel(bdRelayTor, bdTunBoth)
                && !AutoPilot.sameTunnel(bdTunBoth, bdRelayTpws) && !AutoPilot.sameTunnel(bdRelayTpws, bdTunBoth),
            "socks=" + AutoPilot.sameTunnel(bdTunBoth, bdSockSwap)
                + " relayTor=" + AutoPilot.sameTunnel(bdTunBoth, bdRelayTor)
                + " relayTpws=" + AutoPilot.sameTunnel(bdTunBoth, bdRelayTpws))
        TCheck.check("qva-8dtf: identical ports (a freshly built Config carrying the same 9050/8443-as-1/1) still read as the same tunnel - otherwise every 20 s tick would tear down a working tunnel",
            AutoPilot.sameTunnel(bdTunBoth, bdSamePorts) && AutoPilot.sameTunnel(bdSamePorts, bdTunBoth),
            "forward=" + AutoPilot.sameTunnel(bdTunBoth, bdSamePorts)
                + " torPort=" + bdTunBoth.torPort + "==" + bdSamePorts.torPort)

        // 32e. setBase(null): a fresh AutoPilot has active==null, so activeConfig() IS the base;
        //      a guard-less setter would leave it null and NPE every tick of run()'s catch.
        val bdNullPilot = AutoPilot(null, bdEmpty, null, r, "bridges.txt")
        bdNullPilot.setBase(null)
        TCheck.check("qva-8dtf: AutoPilot.setBase(null) is ignored and keeps the last good base - a null base would NPE on every 20 s tick",
            bdNullPilot.activeConfig() === bdEmpty,
            "active=" + bdNullPilot.activeConfig())

        // 34b. the mutation-catching half, on objects: the front switch MainActivity performs is
        //      `cfg = ...; pilot.setBase(cfg)`. An AutoPilot whose base was refreshed hands the new
        //      host to TunnelService.pendingConfig (AutoPilot.java:293); one whose base never got
        //      the refresh - the pre-fix state, where only the SOCKS Save called setBase - keeps
        //      dialing the old front until the process restarts. No sockets, no sleep.
        val p1FrontX = Config.defaults().withTorHost("10.0.0.1")   // arg1 of the 10-arg ctor is relayHost
        val p1FrontY = p1FrontX.withTorHost("10.0.0.2")             // so build the host with withTorHost
        val p1Rebind = AutoPilot(null, p1FrontX, null, r, "bridges.txt")   // onCreate: base = X
        val p1Missed = AutoPilot(null, p1FrontX, null, r, "bridges.txt")    // nobody called setBase
        p1Rebind.setBase(p1FrontY)
        val p1PrevPending = TunnelService.pendingConfig                            // static, restore below
        TunnelService.pendingConfig = p1Rebind.activeConfig()                         // what the service gets
        val p1RebindHost = TunnelService.pendingConfig?.torHost ?: "none"
        TunnelService.pendingConfig = p1Missed.activeConfig()                         // the un-refreshed half
        val p1MissedHost = TunnelService.pendingConfig?.torHost ?: "none"
        TunnelService.pendingConfig = p1PrevPending
        TCheck.check("qva-p1wc: a host rebind that reaches AutoPilot.setBase() publishes 10.0.0.2 to TunnelService.pendingConfig, while an AutoPilot whose base was never refreshed still hands the OLD front 10.0.0.1 - and the two do not read as the same tunnel, so the next tick rebuilds it",
            "10.0.0.2" == p1RebindHost && "10.0.0.1" == p1MissedHost
                && !AutoPilot.sameTunnel(p1FrontY, p1FrontX) && !AutoPilot.sameTunnel(p1FrontX, p1FrontY),
            "rebind=" + p1RebindHost + " missed=" + p1MissedHost + " sameTunnel="
                + AutoPilot.sameTunnel(p1FrontY, p1FrontX))

        // 34c-34f. qva-gsdj: never publish a front that is not up. After a manual stop the pilot
        //      has transport NONE/active null and activeConfig() is the LAN base again, so the
        //      tunnel went out against 192.0.2.161:9050 while libtor still listened on
        //      127.0.0.1:9050 (reference device, cellular: 63 TOR-flow SocketTimeouts in 2 min, UI kept
        //      reading "Транспорт: not selected"). MainActivity cannot be instantiated here, so
        //      the CALL SITE is pinned as text (34e/34g) and AutoPilot's front builder is run on
        //      objects (34c/34d/34e). `tor == null` is the oracle's "no libtor": the boolean
        //      overload of holdoverFront() is what makes the two branches provable at all.
        val gsdBase = Config.defaults()                       // LAN relay, torHost 192.0.2.161
        val gsdPilot = AutoPilot(null, gsdBase, null, r, "bridges.txt")
        val gsdLocalFront = gsdPilot.holdoverFront(true)       // loopback usable (circuit: OK)
        TCheck.check("qva-gsdj: with no transport and a usable loopback front the front that goes out is the "
                + "loopback SOCKS port 127.0.0.1:9050, not the LAN relay 192.0.2.161 the pilot "
                + "just proved unreachable (and it is a different tunnel, so the next tick rebuilds it)",
            "127.0.0.1" == gsdLocalFront.torHost
                && gsdLocalFront.torPort == gsdBase.torPort
                && !gsdBase.relayHost.equals(gsdLocalFront.torHost)
                && !AutoPilot.sameTunnel(gsdBase, gsdLocalFront),
            "front=" + gsdLocalFront.torHost + ":" + gsdLocalFront.torPort
                + " base=" + gsdBase.torHost + ":" + gsdBase.torPort
                + " relayHost=" + gsdLocalFront.relayHost)

        // 34d. qva-gsdj + qva-cihi #2: with nothing usable locally the front that goes out is the
        //      public box named by base.publicHost - the shipped base says 198.51.100.1 (its
        //      identity is pinned by "public host survives" in 18) - but only after a TCP probe of
        //      base.torPort, the port FlowHandler dials. The oracle has no dependable route to that
        //      IP, so the public box is stood in by "localhost": an open stub port is a reachable
        //      relay, port 1 a closed one. torHost is left equal to relayHost exactly as
        //      Config.defaults() does, so withRelayHost() moves both the same way.
        val cihiRelayStub = ServerSocket(0)   // listening, never accepted
        val cihiRelayPort = cihiRelayStub.localPort
        val cihiProbeBase = Config("192.0.2.161", "localhost", cihiRelayPort, 9889, 8443, 8445,
            5353, 9051, 8444, 8446, "", "", "192.0.2.161", arrayOf("1.1.1.1"))
        val cihiClosedBase = cihiProbeBase.withTorPort(1)      // nothing listens on localhost:1
        val cihiProbeBefore = TestFixtures.logCount("не отвечает на TCP-пробу")
        val cihiOpenFront = AutoPilot(null, cihiProbeBase, null, r, "bridges.txt")
            .holdoverFront(false)                             // probe says the relay is reachable
        val cihiClosedFront = AutoPilot(null, cihiClosedBase, null, r, "bridges.txt")
            .holdoverFront(false)                             // probe says it is not
        val cihiProbeAfter = TestFixtures.logCount("не отвечает на TCP-пробу")
        val cihiProbeLog = Log.dump()
        cihiRelayStub.close()
        TCheck.check("qva-gsdj: with no transport and NO usable local tor the front that goes out is the public "
                + "relay named by base.publicHost (stood in here by the reachable localhost stub "
                + "port, 198.51.100.1 on the shipped base) on base.torPort, never the LAN base - "
                + "this half only shows what is published when the probe ANSWERS; the "
                + "probe-before-publish order itself is the closed-stub half below plus 34g",
            "localhost" == cihiOpenFront.torHost
                && cihiOpenFront.torPort == cihiProbeBase.torPort
                && !cihiProbeBase.relayHost.equals(cihiOpenFront.torHost)
                && !AutoPilot.sameTunnel(cihiProbeBase, cihiOpenFront),
            "front=" + cihiOpenFront.torHost + ":" + cihiOpenFront.torPort
                + " base=" + cihiProbeBase.torHost + ":" + cihiProbeBase.torPort)
        TCheck.check("qva-cihi: a public relay that fails the probe of the port we would dial is NOT published - "
                + "the holdover hands back the unchanged base (sameTunnel=true, the front "
                + "activeConfig() already returned) instead of black-holing every TOR flow, and "
                + "the refusal is logged ONCE naming host:port, so the next tick can heal it",
            cihiClosedFront.torHost == cihiClosedBase.torHost
                && cihiClosedFront.torPort == cihiClosedBase.torPort
                && AutoPilot.sameTunnel(cihiClosedBase, cihiClosedFront)
                && cihiProbeAfter == cihiProbeBefore + 1
                && cihiProbeLog.contains("публичный релей localhost:1 не отвечает на TCP-пробу"),
            "front=" + cihiClosedFront.torHost + ":" + cihiClosedFront.torPort
                + " base=" + cihiClosedBase.torHost + ":" + cihiClosedBase.torPort
                + " probeLines=" + (cihiProbeAfter - cihiProbeBefore)
                + " log=" + (cihiProbeLog.lines().filter { it.contains("не отвечает на TCP-пробу") }
                    .firstOrNull() ?: "(none)").replace("\n", " "))

        // 34g. qva-cihi #2: the probe must sit INSIDE the no-loopback branch, not merely be written
        //      somewhere in the file: braceClose extraction is what makes that provable. Hoisting
        //      tcpOpen above the `if (!loopbackUsable)` guard, or moving it into the loopback
        //      branch, both leave every string present and only this containment notices. It has
        //      to probe base.torPort - the port FlowHandler.kt dials as plaintext SOCKS5 -
        //      not the 8443 (base.relayTorPort) that tick step 3 probes, and the closed-port path
        //      must return `base` (nothing published) rather than the unprobed relay front.
        //      Mutation m2 (delete the probe, return relay unconditionally) reddens it.
        val cihiHoldFunAt = apSrc.indexOf("fun holdoverFront(loopbackUsable: Boolean)")
        val cihiHoldOpen = if (cihiHoldFunAt < 0) -1 else apSrc.indexOf("{", cihiHoldFunAt)
        val cihiHoldBody = if (cihiHoldOpen < 0) ""
            else apSrc.substring(cihiHoldOpen + 1, TestFixtures.braceClose(apSrc, cihiHoldOpen))
        val cihiGuardAt = cihiHoldBody.indexOf("if (!loopbackUsable) {")
        val cihiGuardOpen = if (cihiGuardAt < 0) -1 else cihiHoldBody.indexOf("{", cihiGuardAt)
        val cihiGuardBody = if (cihiGuardOpen < 0) ""
            else cihiHoldBody.substring(cihiGuardOpen + 1, TestFixtures.braceClose(cihiHoldBody, cihiGuardOpen))
        val cihiProbeIf = cihiGuardBody.indexOf("if (!tcpOpen(")
        val cihiProbeBrace = if (cihiProbeIf < 0) -1 else cihiGuardBody.indexOf("{", cihiProbeIf)
        val cihiProbeFail = if (cihiProbeBrace < 0) ""
            else cihiGuardBody.substring(cihiProbeBrace + 1, TestFixtures.braceClose(cihiGuardBody, cihiProbeBrace))
        TCheck.check("qva-cihi: holdoverFront(boolean) - the overload the oracle can call and the one "
                + "holdoverFront() delegates to - probes the public front BEFORE publishing it: "
                + "the tcpOpen call "
                + "is inside the `!loopbackUsable` brace body (not ahead of that guard), names "
                + "base.publicHost and base.torPort (the port FlowHandler dials, never "
                + "base.relayTorPort/8443), the closed-port path returns `base` with one Russian "
                + "Log line naming host:port instead of the unprobed relay front, and the loopback "
                + "branch still hands 127.0.0.1",
            cihiHoldFunAt >= 0 && cihiGuardAt >= 0 && cihiProbeIf >= 0
                && cihiGuardBody.contains("tcpOpen(base.publicHost, base.torPort")
                // exactly one probe in that branch, aimed at the dialable port: counting
                // tcpOpen( is comment-proof, a `contains("relayTorPort")` ban was not
                && TestFixtures.countOf(cihiGuardBody, "tcpOpen(") == 1
                && cihiProbeFail.contains("return base")
                && !cihiProbeFail.contains("return relay")
                && cihiProbeFail.contains("Log.log(")
                && cihiProbeFail.contains("base.publicHost") && cihiProbeFail.contains("base.torPort")
                && cihiGuardBody.indexOf("return relay") > cihiProbeIf
                && cihiHoldBody.contains("withTorHost(Config.LOOPBACK_HOST)"),
            "fun=" + cihiHoldFunAt + " guard=" + cihiGuardAt + " probeIf=" + cihiProbeIf
                + " failBody=" + cihiProbeFail.replace(Regex("\\s+"), " ")
                    .substring(0, minOf(160, cihiProbeFail.length))
                + " relayAfterProbe=" + (cihiGuardBody.indexOf("return relay") > cihiProbeIf))

        // 34h. qva-cihi #3: "libtor is running" is a THREAD-alive flag (TorManager.kt:80), not a
        //      usable transport - a listener parked at 25-50% bootstrap still eats the CONNECT. The
        //      pilot's one honest readiness signal is tick()'s report.contains("circuit: OK"), whose
        //      branch re-stamps lastBootstrapPct = 100 with lastBootstrapAt - the bootstrap-percent
        //      tracking (:83-85/:271-273) writes the same pair too, so that stamp only means "100 was
        //      seen recently", not "the circuit is up now". Pin that the
        //      no-arg front builder gates loopback on that stamp plus its freshness, not on
        //      isRunning() alone: reverting to `holdoverFront(tor != null && tor.isRunning())`
        //      (mutation m3) drops the stamp and reddens this.
        val cihiNoArgAt = apSrc.indexOf("fun holdoverFront(): Config {")
        val cihiNoArgOpen = if (cihiNoArgAt < 0) -1 else apSrc.indexOf("{", cihiNoArgAt)
        val cihiNoArgBody = if (cihiNoArgOpen < 0) ""
            else apSrc.substring(cihiNoArgOpen + 1, TestFixtures.braceClose(apSrc, cihiNoArgOpen))
        TCheck.check("qva-cihi: the no-arg holdoverFront() takes the loopback front only when circuit: OK was "
                + "last seen - tor.isRunning() is ANDed with lastBootstrapPct == 100 and a "
                + "System.currentTimeMillis() - lastBootstrapAt < STALL_MS freshness window (tick()'s "
                + "circuit: OK branch re-stamps that pair with 100; bootstrap-percent tracking can "
                + "write 100 too, so freshness is only a proxy), says so in Russian when libtor "
                + "listens but the circuit is unconfirmed, and still routes the choice through "
                + "the provable boolean overload",
            cihiNoArgAt >= 0 && cihiNoArgBody.contains("tor.isRunning()")
                && cihiNoArgBody.contains("lastBootstrapPct == 100")
                && cihiNoArgBody.contains("System.currentTimeMillis() - lastBootstrapAt < STALL_MS")
                && cihiNoArgBody.indexOf("lastBootstrapPct == 100") > cihiNoArgBody.indexOf("tor.isRunning()")
                && cihiNoArgBody.contains("circuit: OK")
                && cihiNoArgBody.contains("holdoverFront(loopbackUsable)"),
            "fun=" + cihiNoArgAt + " stamp=" + cihiNoArgBody.contains("lastBootstrapPct == 100")
                + " fresh=" + cihiNoArgBody.contains("lastBootstrapAt < STALL_MS")
                + " body=" + cihiNoArgBody.replace(Regex("\\s+"), " ")
                    .substring(0, minOf(200, cihiNoArgBody.length)))

        // 34i. qva-cihi #5: the harness can only pass tor == null (34c), so the FALLBACK half of
        //      `tor != null ? tor.localSocksPort() : base.torPort` is the only half ever executed -
        //      swapping the ternary for plain base.torPort (losing the qva-8dtf 9050->9151 rebind)
        //      left every check green. No behaviour can prove that half here, so pin the call as
        //      text inside the same brace body 34g extracted (38c/38d braceClose style).
        TCheck.check("qva-cihi: holdoverFront(boolean)'s own brace body still reads the libtor SOCKS port via "
                + "tor.localSocksPort() - the only remaining witness for the tor != null half of "
                + "the ternary, which the oracle can never execute (TorManager needs a real "
                + "Context, so 34c always runs the base.torPort fallback)",
            cihiHoldBody.contains("tor.localSocksPort()")
                && cihiHoldBody.contains("if (tor != null) tor.localSocksPort() else base.torPort"),
            "socksLine=" + (cihiHoldBody.lines().filter { it.contains("localSocksPort") }
                .firstOrNull() ?: "(none)").trim())

        // 34j. qva-cihi P1 (review of parts A/B): holdoverFront()'s public-relay probe runs ON the
        //      UI thread - MainActivity.java:151 button -> connectVpn() -> doConnectVpn() ->
        //      holdoverFront() (:529), and doConnectVpn() has no runHeavy wrapper - so an
        //      unbounded probe freezes the panel: with the part-A 6000 ms argument a black-holed
        //      198.51.100.1:9050 held the Connect tap ~6 s, over the 5 s input-dispatch budget
        //      MainActivity.java:583-586 cites for the manual stop. Pin BOTH halves, because either
        //      alone leaves the tap unbounded: the front decision stays inline in doConnectVpn()
        //      (no runHeavy( in its brace body), AND the timeout argument of the probe inside the
        //      `!loopbackUsable` body is the PROBE_TIMEOUT_MS constant - never a numeric literal -
        //      declared under the 5 s budget and under the 6000 ms tick()'s daemon thread keeps for
        //      its own relay probe (tryPublicRelay, AutoPilot.java:314).
        //      shortcut: text-parsed - the arg list is read up to the first ')' and split on ',', so
        //      a call written with nested parens reads wrong and reddens; the mutations below are
        //      plain reverts, which is what this pin is for.
        //      Mutations: argument back to the literal 6000 -> arg=6000, uiMs>=tickMs both false;
        //      wrapping the front block in runHeavy("vpn-старт", ...) -> uiInline=false.
        val cihiProbeParen = if (cihiProbeIf < 0) -1 else cihiGuardBody.indexOf("(", cihiProbeIf + 3)
        val cihiParenClose = if (cihiProbeParen < 0) -1 else cihiGuardBody.indexOf(")", cihiProbeParen)
        val cihiProbeArgs = if (cihiProbeParen < 0 || cihiParenClose < 0) ""
            else cihiGuardBody.substring(cihiProbeParen + 1, cihiParenClose)
        val cihiProbeArgList = cihiProbeArgs.split(",")
        val cihiTimeoutArg = if (cihiProbeArgList.size < 3) ""
            else cihiProbeArgList[cihiProbeArgList.size - 1].trim()
        val probeDeclAt = apSrc.indexOf("PROBE_TIMEOUT_MS = ")
        val uiProbeMs = if (probeDeclAt < 0) -1
            else TestFixtures.firstIntAt(apSrc, probeDeclAt + "PROBE_TIMEOUT_MS = ".length)
        val tickProbeCall = "if (!tcpOpen(base.publicHost, base.relayTorPort, "
        val tickProbeAt = apSrc.indexOf(tickProbeCall)
        val tickProbeMs = if (tickProbeAt < 0) -1 else TestFixtures.firstIntAt(apSrc, tickProbeAt + tickProbeCall.length)
        // qva-cihi P1: strip the '//' lines first - doConnectVpn()'s own qva-cihi comment NAMES the
        // runHeavy shape as the alternative, and a bare contains("runHeavy(") would read that comment
        // as a wrapper that is not there.
        val cihiUiExec = StringBuilder()
        for (cihiUiRow in gsdBody.split("\n")) {
            if (!cihiUiRow.trim().startsWith("//")) cihiUiExec.append(cihiUiRow).append("\n")
        }
        val cihiUiExecStr = cihiUiExec.toString()
        val cihiUiInline = cihiUiExecStr.contains("front = pilot.holdoverFront()")
            && !cihiUiExecStr.contains("runHeavy(")
        TCheck.check("qva-cihi P1: the Подключить tap takes the holdover front ON THE UI THREAD - "
                + "doConnectVpn() has no runHeavy wrapper - so the TCP probe that guards the "
                + "public-relay front must fit the 5 s input budget: its timeout argument is "
                + "the PROBE_TIMEOUT_MS constant (never a numeric literal), that constant is "
                + "declared under 5000 ms, and tick()'s daemon-thread relay probe in "
                + "tryPublicRelay() still gets the longer 6000 ms",
            cihiProbeIf >= 0 && cihiParenClose > cihiProbeParen
                && "PROBE_TIMEOUT_MS" == cihiTimeoutArg
                && uiProbeMs > 0 && uiProbeMs < 5000
                && tickProbeMs > uiProbeMs
                && cihiUiInline,
            "uiInline=" + cihiUiInline + " arg=[" + cihiTimeoutArg + "] uiMs=" + uiProbeMs
                + " tickMs=" + tickProbeMs + " guardBody=" + cihiGuardBody.length)

        // ---- 39. qva-w4rt: configurable home network + LAN proxies; autopilot REDIRECTs to the
        //      LAN proxies instead of tearing the tunnel down. Layers: the persisted round trip
        //      (FakePrefs is the real SharedPreferences shape), the pure mode decision, the tick
        //      branch containment (REDIRECT keeps the tunnel, STOP keeps the shipped stopAll),
        //      and the two readers (MainActivity, TunnelService) + the UI writer.
        val netPrefs = FakePrefs()
        netPrefs.edit()
            .putString(Config.PREF_NET_RELAY_HOST, "10.0.0.7")
            .putString(Config.PREF_NET_PUBLIC_HOST, "203.0.113.9")
            .putInt(Config.PREF_NET_TOR_PORT, 19050)
            .putInt(Config.PREF_NET_TPWS_PORT, 19889)
            .putInt(Config.PREF_NET_RELAY_TOR_PORT, 18443)
            .putInt(Config.PREF_NET_RELAY_TPWS_PORT, 18445)
            .putString(Config.PREF_HOME_NAME, "test-home")
            .putString(Config.PREF_LAN_MODE, Config.LAN_MODE_REDIRECT)
            .apply()
        val netSaved = Config.withSavedNet(Config.defaults(), netPrefs)
        TCheck.check("qva-w4rt: the saved net settings survive a prefs round trip - hosts, all four proxy ports, the home name and REDIRECT come back exactly as written",
            netSaved.relayHost == "10.0.0.7" && netSaved.publicHost == "203.0.113.9"
                && netSaved.torPort == 19050 && netSaved.tpwsPort == 19889
                && netSaved.relayTorPort == 18443 && netSaved.relayTpwsPort == 18445
                && netSaved.homeName == "test-home"
                && netSaved.lanMode == Config.LanMode.REDIRECT,
            netSaved.toString())
        val netFresh = Config.withSavedNet(Config.defaults(), FakePrefs())
        TCheck.check("qva-w4rt: empty prefs keep the shipped defaults - 192.0.2.161:9050/9889/8443/8445, 198.51.100.1, empty home name, STOP (the historical home behavior)",
            netFresh.relayHost == "192.0.2.161" && netFresh.publicHost == "198.51.100.1"
                && netFresh.torPort == 9050 && netFresh.tpwsPort == 9889
                && netFresh.relayTorPort == 8443 && netFresh.relayTpwsPort == 8445
                && netFresh.homeName.isEmpty() && netFresh.lanMode == Config.LanMode.STOP,
            netFresh.toString())
        val netCreds = netSaved.withTorCreds("u1", "p1")
        val netBack = Config.withSavedNet(netCreds, netPrefs)
        TCheck.check("qva-w4rt: withSavedNet on top of saved creds keeps BOTH - a service-initiated start (withSavedCreds then withSavedNet) does not lose either layer",
            netBack.torUser == "u1" && netBack.torPass == "p1"
                && netBack.relayHost == "10.0.0.7"
                && netBack.lanMode == Config.LanMode.REDIRECT,
            netBack.toString())
        val netMut = Config.defaults().withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889, 18443, 18445,
            "home", Config.LanMode.REDIRECT)
        TCheck.check("qva-w4rt: withNetwork() rebinds exactly the net fields and leaves everything else (ports 5353/9051/8444/8446, DNS, cookie/binary, creds, homeName passthrough) untouched",
            netMut.torDnsPort == 5353 && netMut.controlPort == 9051
                && netMut.relayHttpTorPort == 8444 && netMut.relayHttpTpwsPort == 8446
                && netMut.dnsServers.size == 2 && "1.1.1.1" == netMut.dnsServers[0]
                && netMut.homeName == "home" && netMut.lanMode == Config.LanMode.REDIRECT
                && Config.defaults().lanMode == Config.LanMode.STOP
                && Config.defaults().homeName.isEmpty(),
            netMut.toString())
        // qva-lcxv: torHost must FOLLOW the new relay host when it was following the old one
        // (the constructor materializes torHost := relayHost and NetTab has no torHost field);
        // passing the stale value through left the TOR front dialing the old placeholder.
        TCheck.check("qva-lcxv: withNetwork() drags torHost along when it was following relayHost - the saved LAN address becomes the TOR front, not the stale placeholder",
            Config.defaults().withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889, 18443, 18445,
                    "home", Config.LanMode.REDIRECT).torHost == "10.0.0.7"
                && netSaved.torHost == "10.0.0.7",
            "mut=" + netMut.torHost + " saved=" + netSaved.torHost)
        TCheck.check("qva-lcxv: withNetwork() keeps an explicit torHost override (e.g. 127.0.0.1 for libtor) - only the follow-by-default case moves",
            Config.defaults().withTorHost("127.0.0.1")
                .withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889, 18443, 18445,
                        "home", Config.LanMode.REDIRECT).torHost == "127.0.0.1",
            "")
        TCheck.check("qva-w4rt: AutoPilot.lanRedirect() is the pure decision - false for null and for the default STOP base, true only for REDIRECT",
            !AutoPilot.lanRedirect(null)
                && !AutoPilot.lanRedirect(Config.defaults())
                && AutoPilot.lanRedirect(netMut),
            "null=" + AutoPilot.lanRedirect(null)
                + " stop=" + AutoPilot.lanRedirect(Config.defaults())
                + " redirect=" + AutoPilot.lanRedirect(netMut))
        TCheck.check("qva-w4rt: the state line names the mode - toString() carries lanMode and a non-empty home name, and never invents one when empty",
            Config.defaults().toString().contains("lanMode=stop")
                && !Config.defaults().toString().contains("home=")
                && netMut.toString().contains("lanMode=redirect")
                && netMut.toString().contains("home=home"),
            netMut.toString())
        // qva-lastgood: the LAN success handling moved verbatim out of tick() into
        // lanRelayUp() so the fast path (tryLastGood) can reuse it; the containment pins
        // follow the method, and tick() must still hand its LAN probe success to it.
        val w4rtTickAt = apSrc.indexOf("private fun tick() {")
        val w4rtTickOpen = if (w4rtTickAt < 0) -1 else apSrc.indexOf("{", w4rtTickAt)
        val w4rtTickSrc = if (w4rtTickOpen < 0) ""
            else apSrc.substring(w4rtTickOpen, TestFixtures.braceClose(apSrc, w4rtTickOpen))
        val w4rtLanAt = apSrc.indexOf("private fun lanRelayUp() {")
        val w4rtLanOpen = if (w4rtLanAt < 0) -1 else apSrc.indexOf("{", w4rtLanAt)
        val w4rtTickBody = if (w4rtLanOpen < 0) ""
            else apSrc.substring(w4rtLanOpen, TestFixtures.braceClose(apSrc, w4rtLanOpen))
        val w4rtDecideAt = w4rtTickBody.indexOf("if (lanRedirect(base))")
        val w4rtStopAt = w4rtTickBody.indexOf("stopAll(\"Tor в LAN")
        TCheck.check("qva-w4rt: the LAN success handling decides BEFORE it stops - if (lanRedirect(base)) sits above the shipped stopAll(\"Tor в LAN ...\") line inside lanRelayUp()'s braces (extracted verbatim for the qva-lastgood fast path), tick() hands its LAN probe success to lanRelayUp(), the REDIRECT arm publishes the LAN front with startTunnel(base), and lanRedirect is a public static predicate the oracle can pin",
            w4rtDecideAt >= 0 && w4rtStopAt > w4rtDecideAt
                && w4rtTickBody.contains("startTunnel(base)")
                && w4rtTickSrc.contains("lanRelayUp()")
                && apSrc.contains("fun lanRedirect(cfg: Config?)"),
            "tick=" + w4rtTickAt + " lanUp=" + w4rtLanAt + " decide=" + w4rtDecideAt + " stopAll=" + w4rtStopAt)
        TCheck.check("qva-w4rt: the STOP arm is the shipped behavior unchanged - the same stopAll reason, transport back to LAN_RELAY and applyPrivateDomainRule(true) after it",
            w4rtTickBody.contains("stopAll(\"Tor в LAN доступен (\" + base.relayHost")
                && w4rtTickBody.contains("transport = Transport.LAN_RELAY")
                && w4rtTickBody.contains("applyPrivateDomainRule(true)"),
            "stopAllArm=" + w4rtTickBody.contains("applyPrivateDomainRule(true)"))
        TCheck.check("qva-w4rt: TunnelService's service-initiated start reads the saved net settings on top of the saved creds - a boot/restart rebuild does not fall back to the shipped 192.0.2.161 after the user moved the proxies",
            tsSrc.contains("Config.withSavedNet(Config.withSavedCreds(Config.defaults(), sp), sp)"),
            "ts=" + tsSrc.contains("Config.withSavedNet("))
        TCheck.check("qva-w4rt: the UI writes all eight net keys and reads them back through withSavedNet (one vocabulary with Config/TunnelService)",
            mcSrc.contains("Config.withSavedNet(cfg, prefs)")
                && mcSrc.contains(".putString(Config.PREF_NET_RELAY_HOST, cfg.relayHost)")
                && mcSrc.contains(".putString(Config.PREF_NET_PUBLIC_HOST, cfg.publicHost)")
                && mcSrc.contains(".putInt(Config.PREF_NET_TOR_PORT, cfg.torPort)")
                && mcSrc.contains(".putInt(Config.PREF_NET_TPWS_PORT, cfg.tpwsPort)")
                && mcSrc.contains(".putInt(Config.PREF_NET_RELAY_TOR_PORT, cfg.relayTorPort)")
                && mcSrc.contains(".putInt(Config.PREF_NET_RELAY_TPWS_PORT, cfg.relayTpwsPort)")
                && mcSrc.contains(".putString(Config.PREF_HOME_NAME, cfg.homeName)")
                && mcSrc.contains(".putString(Config.PREF_LAN_MODE,"),
            "ui=" + mcSrc.contains("Config.withSavedNet(cfg, prefs)"))
        TCheck.check("qva-w4rt: the net settings rebind goes through setBaseConfig (AutoPilot's base) and the save button validates hosts+ports before writing",
            mcSrc.contains("setBaseConfig(cfg.withNetwork(")
                && mcSrc.contains("fun okPort(v: Int?) = v != null && v in 1..65535")
                && mcSrc.contains("R.string.log_net_invalid"),   // qva-p7xn: the validation log is localized now
            "rebind=" + mcSrc.contains("setBaseConfig(cfg.withNetwork("))
        TCheck.check("qva-w4rt: Config.kt owns the on-disk key names and the mode spelling (PREF_NET_*/PREF_HOME_NAME/PREF_LAN_MODE, stop|redirect) - the literals live in the layer that reads/writes them",
            cfgKt.contains("const val PREF_HOME_NAME = \"home_name\"")
                && cfgKt.contains("const val PREF_LAN_MODE = \"lan_mode\"")
                && cfgKt.contains("const val PREF_NET_RELAY_HOST = \"net_relay_host\"")
                && cfgKt.contains("const val LAN_MODE_STOP = \"stop\"")
                && cfgKt.contains("const val LAN_MODE_REDIRECT = \"redirect\"")
                && cfgKt.contains("enum class LanMode { STOP, REDIRECT }"),
            "cfg=" + cfgKt.contains("enum class LanMode"))

        // ---- 40. qva-kqv9: the private domain comes from Config (default .example.com
        //      placeholder), not a
        //      hardcoded placeholder: AutoPilot toggles it by location, the value validates and
        //      persists through the same PREF store as the other net settings.
        // 40a. the runtime toggle: a null-ctx/null-tor pilot (the same seam as 28c) never gets
        //      touched by applyPrivateDomainRule - only `rules` and `base.privateDomain` are.
        val kdRules = Rules()
        val kdPilot = AutoPilot(null, Config.defaults(), null, kdRules, "")
        val kdApply = AutoPilot::class.java.getDeclaredMethod("applyPrivateDomainRule", java.lang.Boolean.TYPE)
        kdApply.setAccessible(true)
        kdApply.invoke(kdPilot, true)   // home, rule absent: add DIRECT
        kdApply.invoke(kdPilot, false)  // off home: toggle to RELAY_TOR
        val kdMidRule = kdRules.find(".example.com")
        val kdMidRoute = kdMidRule?.route   // SNAPSHOT: Rule.route is mutable, the reference below would read the post-toggle value
        kdApply.invoke(kdPilot, true)   // home again: DIRECT
        val kdFinalRule = kdRules.find(".example.com")
        TCheck.check("qva-kqv9: applyPrivateDomainRule toggles the default .example.com rule - add-if-missing as DIRECT at home, RELAY_TOR off home, DIRECT back (one rule, no duplicates)",
            kdMidRoute == Rules.Route.RELAY_TOR
                && kdFinalRule != null
                && kdFinalRule.route == Rules.Route.DIRECT
                && kdRules.size() == 1
                && kdRules.routeFor("nas.example.com") == Rules.Route.DIRECT
                && kdRules.routeFor("example.com") == Rules.Route.DIRECT,
            if (kdMidRule == null) "no rule" else "mid=" + kdMidRoute + " size=" + kdRules.size())
        val kdRulesOff = Rules()
        val kdPilotOff = AutoPilot(null, Config.defaults(), null, kdRulesOff, "")
        kdApply.invoke(kdPilotOff, false)   // off home first: add-if-missing lands on RELAY_TOR
        val kdOffRule = kdRulesOff.find(".example.com")
        TCheck.check("qva-kqv9: add-if-missing off home creates the rule with RELAY_TOR (not DIRECT)",
            kdOffRule != null
                && kdOffRule.route == Rules.Route.RELAY_TOR
                && kdRulesOff.size() == 1,
            "rule=" + (if (kdOffRule == null) "absent" else kdOffRule.route))
        val kdRulesCustom = Rules()
        val kdPilotCustom = AutoPilot(null, Config.defaults().withPrivateDomain(".my.lan"),
                null, kdRulesCustom, "")
        kdApply.invoke(kdPilotCustom, false)
        val kdCustomRule = kdRulesCustom.find(".my.lan")
        TCheck.check("qva-kqv9: a custom privateDomain drives the rule - .my.lan gets RELAY_TOR, no placeholder rule appears",
            kdCustomRule != null
                && kdCustomRule.route == Rules.Route.RELAY_TOR
                && kdRulesCustom.find(".example.com") == null
                && kdRulesCustom.size() == 1,
            "size=" + kdRulesCustom.size())
        // 40b. validation: null -> shipped default, empty -> the legacy placeholder, malformed -> default
        TCheck.check("qva-kqv9: privateDomain validation - default .example.com, empty -> legacy .example.com (same value now), malformed -> default, leading dot valid, lowercased",
            Config.defaults().privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain(null).privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain("").privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain("  ").privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain("bad domain!!").privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain(".").privateDomain == ".example.com"
                && Config.defaults().withPrivateDomain(".MyLAN").privateDomain == ".mylan"
                && Config.defaults().withPrivateDomain("example.com").privateDomain == "example.com",
            "def=" + Config.defaults().privateDomain
                + " empty=" + Config.defaults().withPrivateDomain("").privateDomain
                + " bad=" + Config.defaults().withPrivateDomain("bad domain!!").privateDomain)
        // 40c. persistence: the same PREF store as the net_* keys (absent -> base, empty -> legacy)
        val kdPrefs = FakePrefs()
        kdPrefs.edit().putString(Config.PREF_PRIVATE_DOMAIN, ".home.lan").apply()
        val kdSaved = Config.withSavedNet(Config.defaults(), kdPrefs)
        val kdFresh = Config.withSavedNet(Config.defaults(), FakePrefs())
        kdPrefs.edit().putString(Config.PREF_PRIVATE_DOMAIN, "").apply()
        val kdEmpty = Config.withSavedNet(Config.defaults(), kdPrefs)
        TCheck.check("qva-kqv9: private_domain round-trips through the prefs - a saved value comes back, an absent key keeps the .example.com default, an empty one falls back to the legacy .example.com (the same value now)",
            kdSaved.privateDomain == ".home.lan"
                && kdFresh.privateDomain == ".example.com"
                && kdEmpty.privateDomain == ".example.com",
            "saved=" + kdSaved.privateDomain + " fresh=" + kdFresh.privateDomain
                + " empty=" + kdEmpty.privateDomain)
        // 40d. copies: the qva-wkf1 discipline - the value must survive EVERY Config.with* copy
        val kdSrc = Config.defaults().withPrivateDomain(".x.lan")
        TCheck.check("qva-kqv9: privateDomain survives every Config.with* copy (the torUser/torPass qva-wkf1 discipline extends to it)",
            kdSrc.withTorCreds("u", "p").privateDomain == ".x.lan"
                && kdSrc.withCookie("c").privateDomain == ".x.lan"
                && kdSrc.withTorHost("127.0.0.1").privateDomain == ".x.lan"
                && kdSrc.withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889, 18443, 18445,
                        "home", Config.LanMode.REDIRECT).privateDomain == ".x.lan"
                && kdSrc.withTorPort(9150).privateDomain == ".x.lan"
                && kdSrc.withRelayHttpPorts(8444, 8446).privateDomain == ".x.lan",
            "creds=" + kdSrc.withTorCreds("u", "p").privateDomain
                + " net=" + kdSrc.withNetwork("10.0.0.7", "203.0.113.9", 19050, 19889,
                        18443, 18445, "home", Config.LanMode.REDIRECT).privateDomain)
        // 40e. the shipped ruleset stays neutral: no private-domain rule ships in the builtin
        //      set or the asset - the neutral .example.com default lives only in Config, and
        //      the rule appears at runtime via the AutoPilot toggle above
        val kdBuiltinRule = Rules.builtin().find(".example.com")
        val kdAssetRule = rj.find(".example.com")
        TCheck.check("qva-kqv9: the shipped builtin/asset ruleset carries no private-domain rule - the neutral .example.com default lives only in Config and the rule is added at runtime by the toggle",
            kdBuiltinRule == null
                && kdAssetRule == null,
            "builtin=" + (if (kdBuiltinRule == null) "absent" else kdBuiltinRule.route)
                + " asset=" + (if (kdAssetRule == null) "absent" else kdAssetRule.route))
        // 40f. source pins: the literal is gone from AutoPilot, the key/defaults live in Config.kt
        TCheck.check("qva-kqv9: AutoPilot routes by cfg.privateDomain - no hardcoded .example.com string literal left in AutoPilot.kt (a comment mention of the default is fine)",
            !apSrc.contains("\".example.com\"") && apSrc.contains("base.privateDomain"),
            "literal=" + apSrc.contains("\".example.com\"")
                + " field=" + apSrc.contains("base.privateDomain"))
        TCheck.check("qva-kqv9: Config.kt owns the on-disk key and both fallbacks (private_domain / .example.com default, now equal to the legacy fallback)",
            cfgKt.contains("const val PREF_PRIVATE_DOMAIN = \"private_domain\"")
                && cfgKt.contains("const val DEFAULT_PRIVATE_DOMAIN = \".example.com\"")
                && cfgKt.contains("const val LEGACY_PRIVATE_DOMAIN = \".example.com\""),
            "cfg=" + cfgKt.contains("PREF_PRIVATE_DOMAIN"))
        TCheck.check("qva-kqv9: the UI persists private_domain together with the other net settings (one vocabulary with Config.withSavedNet)",
            mcSrc.contains(".putString(Config.PREF_PRIVATE_DOMAIN, cfg.privateDomain)"),
            "ui=" + mcSrc.contains("Config.PREF_PRIVATE_DOMAIN"))
    }
}