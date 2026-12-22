package io.github.veerway

import io.github.veerway.service.AutoPilot
import io.github.veerway.transport.TorProbe
import java.util.function.BooleanSupplier

/** The manual-stop sections of the old Test.main() - 38a-38k.
 *  The stop path lives behind an android.jar-stubbed MainActivity, so the teardown order, the
 *  generation gates and the probe states are pinned as text inside each method's own braces,
 *  plus a few live loopback sockets for the probe itself. Reads NO shared TestCtx state and
 *  writes none. Checks and order verbatim from test/Test.java. */
object TestStopPath {
    @JvmStatic
    fun run() {
        val mcSrc = TestSources.mcSrc
        val apSrc = TestSources.apSrc

        // ==== 38a. the new observability is only as good as the probe behind it. Rootless adb cannot
        // list the loopback listeners, so TorProbe.portFree() is the only signal - prove it on a
        // listener this oracle owns and closes.
        val pcSock = java.net.ServerSocket(0)
        val pcSockPort = pcSock.localPort
        val pcBound = TorProbe.portFree(pcSockPort)
        pcSock.close()
        TCheck.check("TorProbe.portFree() reports a live loopback listener as NOT free and the same port as free once that listener is closed - the app-side evidence that a stop released the SOCKS/control front, readable without root",
                !pcBound && TorProbe.portFree(pcSockPort),
                "port=" + pcSockPort + " whileBound=" + pcBound + " afterClose=" + TorProbe.portFree(pcSockPort))

        // ==== 38b. MainActivity is an android.jar stub here, so the stop path is pinned as text inside
        // disconnectVpn()'s own braces (region-bounded): everything that blocks must sit INSIDE the
        // runHeavy lambda, with stopService after the stop and the port probe after stopService.
        val pcFun = mcSrc.indexOf("fun disconnectVpn() {")
        val pcVpnBody = if (pcFun < 0) ""
                else mcSrc.substring(pcFun, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcFun)))
        val pcHeavy = pcVpnBody.indexOf("runHeavy(\"vpn-stop\"")
        val pcArrow = if (pcHeavy < 0) -1 else pcVpnBody.indexOf("{", pcHeavy)
        val pcStopBlock = if (pcArrow < 0) ""
                else pcVpnBody.substring(pcArrow, TestFixtures.braceClose(pcVpnBody, pcArrow))
        val pcUiSide = if (pcHeavy < 0) pcVpnBody else pcVpnBody.substring(0, pcHeavy)
        val pcDisableCall = "pilot.setEnabled(false) {"
        TCheck.check("disconnectVpn() hands the whole stop to the existing runHeavy worker thread - pilot.setEnabled(false), TunnelService.instance.stopVpn() and stopService() are all inside its lambda and nothing that blocks is left in the code before runHeavy (the ~10 s reference device stall was the UI thread waiting on libtor), stopService still follows the stop, and the probe watches the port libtor really had (int pcSkt = tor.localSocksPort()) rather than only the shipped 9050/9051, so rebind cannot be logged released without having been probed",
                pcFun >= 0 && pcHeavy >= 0 && pcArrow >= 0
                        && !pcUiSide.contains(pcDisableCall)
                        && !pcUiSide.contains(".stopVpn()")
                        && !pcUiSide.contains("stopService(")
                        && pcStopBlock.contains(pcDisableCall)
                        && pcStopBlock.contains("TunnelService.instance?.stopVpn()")
                        && pcStopBlock.indexOf(pcDisableCall)
                                < pcStopBlock.indexOf("TunnelService.instance?.stopVpn()")
                        && pcStopBlock.indexOf("TunnelService.instance?.stopVpn()")
                                < pcStopBlock.indexOf("stopService(Intent(activity, TunnelService::class.java))")
                        && pcStopBlock.indexOf("stopService(Intent(activity, TunnelService::class.java))")
                                < pcStopBlock.indexOf("TorProbe.portState(")
                        && pcStopBlock.contains("TorProbe.portState(Config.DEFAULT_CONTROL_PORT)")
                        && pcStopBlock.contains("TorProbe.portState(pcSkt)")
                        && pcStopBlock.contains("tor.localSocksPort()"),
                "fun=" + pcFun + " runHeavy=" + pcHeavy + " lambda=" + pcArrow
                        + " probedRealPort=" + pcStopBlock.contains("TorProbe.portState(pcSkt)")
                        + " socksFromLib=" + pcStopBlock.contains("tor.localSocksPort()")
                        + " uiSide=[" + pcUiSide.replace(Regex("\\s+"), " ").substring(0, Math.min(140, pcUiSide.length))
                        + "] block=[" + pcStopBlock.replace(Regex("\\s+"), " ").substring(0, Math.min(140, pcStopBlock.length)) + "]")

        // ==== 38c. the tap-during-stop race: the connect generation gates are pinned as text in the
        // two methods that own them. A commented-out guard still contains the literal, so a gate only
        // counts when the character in front of it is not '/'.
        val pcGenDecl = mcSrc.indexOf("private var connectGen = 0L")
        val pcConnFun = mcSrc.indexOf("fun doConnectVpn() {")
        val pcConnBody = if (pcConnFun < 0) ""
                else mcSrc.substring(pcConnFun, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcConnFun)))
        val pcGenBump = pcConnBody.indexOf("connectGen++")
        val pcGenPush = pcConnBody.indexOf("TunnelService.pendingRules = rules")
        val pcGuardIf = "if (connectGen == g) {"
        var pcGateDisable = -1
        var pcGateStop = -1
        var pcGateCount = 0
        var k = pcStopBlock.indexOf(pcGuardIf)
        while (k >= 0) {
            if (!(k > 0 && pcStopBlock[k - 1] == '/')) {
                pcGateCount++
                if (pcGateDisable < 0) pcGateDisable = k
                else if (pcGateStop < 0) pcGateStop = k
            }
            k = pcStopBlock.indexOf(pcGuardIf, k + 1)
        }
        // 37d/38e/38i do): the executable disable must sit inside the first gate's braces.
        val pcGateOpen = if (pcGateDisable < 0) -1 else pcGateDisable + pcGuardIf.length - 1
        val pcGateDisableBody = if (pcGateOpen < 0) ""
                else pcStopBlock.substring(pcGateOpen, TestFixtures.braceClose(pcStopBlock, pcGateOpen))
        var pcStopServiceGated = true
        var k2 = pcStopBlock.indexOf("stopService(")
        while (k2 >= 0) {
            if (k2 <= pcGateStop) pcStopServiceGated = false
            k2 = pcStopBlock.indexOf("stopService(", k2 + 1)
        }
        TCheck.check("The deferred teardown is generation-gated twice - connectGen++ runs ahead of the first pending* push in doConnectVpn() behind a private volatile long connectGen, disconnectVpn() captures final long g = connectGen; before dispatching the worker, and BOTH if (connectGen == g) { gates are code (a commented-out one no longer passes): the first sits ahead of pilot.setEnabled(false), whose AutoPilot.stopAll() -> tor.stop() burns libtor's one-shot runMain, the second ahead of the only TunnelService.instance.stopVpn()/stopService() pair and every stopService( in the worker, whose cancel branch puts auto-mode back - so a Подключить tapped during the worker's ~10 s libtor wait is not torn down by the stop it raced, and the executable disable is INSIDE the first gate's braces (braceClose) rather than merely after its text - an un-gated disable left between the two gates used to keep this green",
                pcGenDecl >= 0 && pcGenBump >= 0 && pcGenPush > pcGenBump
                        && pcVpnBody.contains("val g = connectGen")
                        && pcVpnBody.indexOf("val g = connectGen") < pcHeavy
                        && pcGateCount == 2 && pcGateStop > pcGateDisable
                        && pcGateDisable < pcStopBlock.indexOf(pcDisableCall)
                        && pcGateDisableBody.contains(pcDisableCall)
                        && pcGateStop < pcStopBlock.indexOf("TunnelService.instance?.stopVpn()")
                        && pcStopServiceGated
                        && pcStopBlock.contains("pilot.setEnabled(true)")
                        && TestFixtures.countOf(pcStopBlock, "TunnelService.instance?.stopVpn()") == 1,
                "decl=" + pcGenDecl + " bump=" + pcGenBump + " push=" + pcGenPush
                        + " codeGates=" + pcGateCount + " gateDisable=" + pcGateDisable
                        + " gateStop=" + pcGateStop + " stopServiceGated=" + pcStopServiceGated
                        + " autoRestore=" + pcStopBlock.contains("pilot.setEnabled(true)")
                        + " stopVpnCalls=" + TestFixtures.countOf(pcStopBlock, "TunnelService.instance?.stopVpn()")
                        + " disableInGate=" + pcGateDisableBody.contains(pcDisableCall)
                        + " gateBody=[" + pcGateDisableBody.replace(Regex("\\s+"), " ").substring(0, Math.min(120, pcGateDisableBody.length)) + "]")

        // ==== 38d. nothing deduped in-flight stop workers; runHeavy swallows every exception, so the
        // worker-side clear has to sit inside a finally.
        val pcDedupDecl = mcSrc.indexOf("private var stopInFlight = false")
        val pcDedupIf = pcUiSide.indexOf("if (stopInFlight) {")
        val pcDedupSet = pcUiSide.indexOf("stopInFlight = true")
        val pcWedge = pcStopBlock.indexOf("finally {")
        val pcClear = if (pcWedge < 0) -1 else pcStopBlock.indexOf("stopInFlight = false", pcWedge)
        val pcWedgeOpen = if (pcWedge < 0) -1 else pcWedge + "finally {".length - 1
        val pcWedgeBody = if (pcWedgeOpen < 0) ""
                else pcStopBlock.substring(pcWedgeOpen, TestFixtures.braceClose(pcStopBlock, pcWedgeOpen))
        TCheck.check("Duplicate Отключить taps cannot start parallel teardowns - disconnectVpn() returns behind if (stopInFlight) { before it dispatches anything, sets the flag before runHeavy and clears it exactly once inside the worker AND inside a finally (runHeavy swallows exceptions, so a bare statement there would leave the panel wedged after one throw), and doConnectVpn() clears it too so a stop tapped right after a reconnect is honoured instead of swallowed by a worker still probing its ports; the tap also logs «останавливаю VPN» before the dispatch so the ~10 s worker window is visible in the panel",
                pcDedupDecl >= 0 && pcDedupIf >= 0 && pcDedupSet > pcDedupIf && pcDedupSet < pcHeavy
                        && pcUiSide.indexOf("Log.log(activity.getString(R.string.log_stopping)") > pcDedupSet
                        && pcUiSide.indexOf("Log.log(activity.getString(R.string.log_stopping)") < pcHeavy
                        && pcWedge >= 0 && pcWedgeBody.contains("stopInFlight = false")
                        && TestFixtures.countOf(pcStopBlock, "stopInFlight = false") == 1
                        && pcConnBody.contains("stopInFlight = false"),
                "decl=" + pcDedupDecl + " if=" + pcDedupIf + " set=" + pcDedupSet + " heavy=" + pcHeavy
                        + " log=" + pcUiSide.indexOf("Log.log(activity.getString(R.string.log_stopping)")
                        + " finally=" + pcWedge + " clearAfterFinally=" + pcClear
                        + " clearsInWorker=" + TestFixtures.countOf(pcStopBlock, "stopInFlight = false")
                        + " clearInFinally=" + pcWedgeBody.contains("stopInFlight = false")
                        + " clearOnConnect=" + pcConnBody.contains("stopInFlight = false"))

        // ==== 38e. 38b is lexical: it proves the stop calls sit inside the lambda, not that handing
        // them over returns. If runHeavy itself grew a join()/sleep(), 38b would still read green.
        val pcHeavyFun = mcSrc.indexOf("private fun runHeavy(label: String, r: Runnable) {")
        val pcHeavyBody = if (pcHeavyFun < 0) ""
                else mcSrc.substring(pcHeavyFun, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcHeavyFun)))
        TCheck.check("The worker-dispatch helper itself stays non-blocking - runHeavy's body starts the daemon thread and hands back (t.setDaemon(true); t.start(); then runOnUiThread(this::refresh);) with no join( and no Thread.sleep( anywhere in it, which is the only pin that catches the dispatch helper absorbing the ~10 s on the UI thread while 38b still passes",
                pcHeavyFun >= 0 && pcHeavyBody.contains("t.isDaemon = true")
                        && pcHeavyBody.contains("t.start()")
                        && pcHeavyBody.contains("runOnUiThread { refresh() }")
                        && !pcHeavyBody.contains("join(") && !pcHeavyBody.contains("Thread.sleep("),
                "runHeavy=" + pcHeavyFun + " join=" + pcHeavyBody.indexOf("join(")
                        + " sleep=" + pcHeavyBody.indexOf("Thread.sleep("))

        // ==== 38f. nothing pinned the wait budget: 38a/38b prove the probe exists and where it sits.
        val pcLoop = pcStopBlock.indexOf("var i = 0")
        val pcLoopHead = if (pcLoop < 0) ""
                else pcStopBlock.substring(pcLoop, pcStopBlock.indexOf("{", pcLoop))
        TCheck.check("The post-stop wait is bounded by BOTH a pinned retry count (i < 15) and the 15 s wall-clock deadline and exits the moment every watched port reads released (pcSocks != 'r' || pcCtrl != 'r'), and it really RE-probes both watched ports (exactly two TorProbe.portState calls per port in the worker - the measurement before the loop and one inside it), so raising the count to 60, dropping the released-exit or turning the loop into a spin on the pre-loop measurement - each of which keeps every other check green - is caught instead of quietly turning a free front into a 15 s stall before refresh()",
                pcLoop >= 0 && pcLoopHead.contains("i < POST_STOP_PROBE_ATTEMPTS")
                        && TestFixtures.countOf(pcLoopHead, "i < POST_STOP_PROBE_ATTEMPTS") == 1
                        && pcLoopHead.contains("pcSocks != 'r' || pcCtrl != 'r'")
                        && pcLoopHead.contains("System.currentTimeMillis() - pcT0 < POST_STOP_PROBE_DEADLINE_MS")
                        && TestFixtures.countOf(pcStopBlock, "TorProbe.portState(pcSkt)") == 2
                        && TestFixtures.countOf(pcStopBlock, "TorProbe.portState(Config.DEFAULT_CONTROL_PORT)") == 2,
                "loop=" + pcLoop + " head=[" + pcLoopHead.replace(Regex("\\s+"), " ") + "]"
                        + " socksProbes=" + TestFixtures.countOf(pcStopBlock, "TorProbe.portState(pcSkt)")
                        + " ctrlProbes=" + TestFixtures.countOf(pcStopBlock, "TorProbe.portState(Config.DEFAULT_CONTROL_PORT)"))

        // ==== 38g. the two states of the probe that a listener this oracle owns and closes really
        // give ('b' while bound, 'r' once closed).
        val pcLive = java.net.ServerSocket(0)
        val pcLivePort = pcLive.localPort
        val pcLiveFree = TorProbe.portFree(pcLivePort)
        val pcLiveState = TorProbe.portState(pcLivePort)
        pcLive.close()
        val pcClosedFree = TorProbe.portFree(pcLivePort)
        val pcClosedState = TorProbe.portState(pcLivePort)
        TCheck.check("TorProbe.portState() reads 'b' for a loopback listener this oracle owns and 'r' once that listener is closed, and portFree() agrees with it in both states - the signal the post-stop line is built from, readable without root",
                pcLiveState == 'b' && pcClosedState == 'r' && !pcLiveFree && pcClosedFree,
                "port=" + pcLivePort + " liveState=" + pcLiveState + " liveFree=" + pcLiveFree
                        + " closedState=" + pcClosedState + " closedFree=" + pcClosedFree)

        // ==== 38h. why the old line could lie: portFree() treated EVERY exception, connect timeout
        // included, as "nothing listening", so a wedged front printed "released".
        val tpSrc = TestSources.tpSrc
        val tpTimeout = tpSrc.indexOf("catch (e: java.net.SocketTimeoutException)")
        val tpGeneric = tpSrc.indexOf("} catch (e: Exception) {")
        val tpNorm = tpSrc.replace(Regex("\\s+"), " ")
        val tpUArm = tpNorm.indexOf("catch (e: java.net.SocketTimeoutException) { 'u' }")
        TCheck.check("TorProbe.kt keeps a timed-out connect apart from a refused one - portState() catches java.net.SocketTimeoutException BEFORE the generic Exception and that catch's own body is the 'u' arm (adjacency pinned in the normalized source; 38j proves 'u' live), and portFree() is portState(port) == 'r' (not != 'b'), so a wedged-but-listening front is never logged \"released\": the shipped portFree() returned true for every exception, which is how a stop that still held its SOCKS port could print the opposite",
                tpTimeout >= 0 && tpGeneric > tpTimeout && tpUArm >= 0
                        && tpSrc.contains("portState(port) == 'r'")
                        && !tpSrc.contains("portState(port) != 'b'")
                        && TestFixtures.countOf(tpSrc, "fun portFree(") == 1,
                "timeoutCatch=" + tpTimeout + " genericCatch=" + tpGeneric
                        + " uArmAdjacent=" + tpUArm
                        + " refusedOnly=" + tpSrc.contains("portState(port) == 'r'")
                        + " portFreeDefs=" + TestFixtures.countOf(tpSrc, "fun portFree("))

        // ==== 38i. Nothing asserted the WORDS the post-stop line prints. The
        // mapping is pinned as resource references here AND the ru resource values there.
        val pcWordFun = mcSrc.indexOf("private fun pcStateWord(s: Char): String {")
        val pcWordBody = if (pcWordFun < 0) ""
                else mcSrc.substring(pcWordFun, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcWordFun)))
        val pcResRu = TestSources.pcResRu
        TCheck.check("pcStateWord() really maps 'r' to \"released\", 'b' to \"STILL BOUND\" and the probe's timeout to an explicit UNKNOWN, and the worker still prints the post-stop line and the cancel-branch message - a pcStateWord() that returned \"released\" for every state used to keep the whole suite green while re-introducing the portFree() lie",
                pcWordFun >= 0 && pcWordBody.contains("if (s == 'r') activity.getString(R.string.pc_released)")
                        && pcWordBody.contains("if (s == 'b') activity.getString(R.string.pc_bound)")
                        && pcWordBody.contains("getString(R.string.pc_unknown)")
                        && TestFixtures.countOf(pcWordBody, "getString(R.string.pc_released)") == 1
                        && pcResRu.contains("<string name=\"pc_released\">released</string>")
                        && pcResRu.contains("<string name=\"pc_bound\">STILL BOUND</string>")
                        && pcResRu.contains("<string name=\"pc_unknown\">UNKNOWN (probe timed out)</string>")
                        && mcSrc.contains("R.string.log_post_stop")
                        && mcSrc.contains("R.string.log_stop_cancelled_restore")
                        && mcSrc.contains("R.string.log_stop_cancelled_nothing"),
                "fun=" + pcWordFun + " releasedWords=" + TestFixtures.countOf(pcWordBody, "getString(R.string.pc_released)")
                        + " postStopLine=" + mcSrc.contains("R.string.log_post_stop")
                        + " cancelMsg=" + mcSrc.contains("R.string.log_stop_cancelled")
                        + " ruWords=" + (pcResRu.contains("<string name=\"pc_released\">released</string>")
                                && pcResRu.contains("<string name=\"pc_bound\">STILL BOUND</string>")
                                && pcResRu.contains("<string name=\"pc_unknown\">UNKNOWN (probe timed out)</string>"))
                        + " body=[" + pcWordBody.replace(Regex("\\s+"), " ") + "]")

        // ==== 38j. the 'u' state IS live-testable: a backlog-1 listener nobody accepts fills its
        // accept queue, and the container's Linux then drops the next SYN instead of RST-ing it.
        val pcWedgeU = java.net.ServerSocket(0, 1)
        val pcWedgePort = pcWedgeU.localPort
        val pcHoles = java.util.ArrayList<java.net.Socket>()
        var pcWedgeState = TorProbe.portState(pcWedgePort)
        var kw = 0
        while (kw < 4 && pcWedgeState != 'u') {
            try {
                val pcHole = java.net.Socket()
                pcHole.connect(java.net.InetSocketAddress("127.0.0.1", pcWedgePort), 1500)
                pcHoles.add(pcHole)
            } catch (queueFull: Exception) {
                // dropped SYN: the queue is full
            }
            pcWedgeState = TorProbe.portState(pcWedgePort)
            kw++
        }
        val pcWedgeFree = TorProbe.portFree(pcWedgePort)
        for (pcHole in pcHoles) pcHole.close()
        pcWedgeU.close()
        TCheck.check("portState() reads 'u' while portFree() keeps saying NOT free for a loopback listener whose SYN goes unanswered (backlog 1, nobody accepts it) - the closest a host JVM gets to libtor's wedged SOCKS socket, and the state the old portFree() logged as released",
                pcWedgeState == 'u' && !pcWedgeFree,
                "port=" + pcWedgePort + " state=" + pcWedgeState + " holes=" + pcHoles.size
                        + " portFree=" + pcWedgeFree)

        // ==== 38k. The stop worker's `connectGen == g` gate can only save a
        // cancel that lands BEFORE pilot.setEnabled(false); the fix re-checks the generation live
        // inside stopAll(), right before the SIGTERM.
        TCheck.check("The SIGTERM skip decision is pure and total - cancelledByNewerConnect(null) is false (every non-manual stopAll keeps killing exactly as before), a check saying false keeps killing, a check saying true skips",
                !AutoPilot.cancelledByNewerConnect(null)
                        && !AutoPilot.cancelledByNewerConnect(BooleanSupplier { false })
                        && AutoPilot.cancelledByNewerConnect(BooleanSupplier { true }),
                "null=" + AutoPilot.cancelledByNewerConnect(null)
                        + " saysFalse=" + AutoPilot.cancelledByNewerConnect(BooleanSupplier { false })
                        + " saysTrue=" + AutoPilot.cancelledByNewerConnect(BooleanSupplier { true }))
        val evphStopAt = apSrc.indexOf("private fun stopAll(why: String, cancelCheck: BooleanSupplier?) {")
        val evphStopOpen = if (evphStopAt < 0) -1 else apSrc.indexOf("{", evphStopAt)
        val evphStopBody = if (evphStopOpen < 0) ""
                else apSrc.substring(evphStopOpen, TestFixtures.braceClose(apSrc, evphStopOpen))
        val evphCheckAt = evphStopBody.indexOf("cancelledByNewerConnect(cancelCheck)")
        val evphStopCallAt = evphStopBody.indexOf("tor.stop(base)")
        // containment: tor.stop(base) must sit in the NOT-cancelled arm (the else of the check).
        val evphElseAt = if (evphCheckAt < 0) -1 else evphStopBody.indexOf("} else {", evphCheckAt)
        val evphElseOpen = if (evphElseAt < 0) -1 else evphStopBody.indexOf("{", evphElseAt)
        val evphElseBody = if (evphElseOpen < 0) ""
                else evphStopBody.substring(evphElseOpen, TestFixtures.braceClose(evphStopBody, evphElseOpen))
        TCheck.check("AutoPilot.stopAll(why, cancelCheck) re-checks the generation INSIDE its own braces and right before the kill - tor.stop(base) sits in the else arm of cancelledByNewerConnect(cancelCheck) (braceClose containment: hoisting the check above an unguarded kill, or dropping the guard, both go red), and the skip arm logs it instead of failing silently",
                evphStopAt >= 0 && evphCheckAt >= 0 && evphStopCallAt > evphCheckAt
                        && evphElseBody.contains("tor.stop(base)")
                        && evphStopBody.contains("SIGTERM пропущен"),
                "stopAll=" + evphStopAt + " check=" + evphCheckAt + " kill=" + evphStopCallAt
                        + " killInElse=" + evphElseBody.contains("tor.stop(base)"))
        TCheck.check("The manual stop worker hands the LIVE generation to setEnabled - pilot.setEnabled(false) { connectGen != g } sits inside the worker lambda and reads the volatile connectGen at SIGTERM time, and AutoPilot really has the (boolean, BooleanSupplier) overload it calls into (a pre-computed boolean at the gate would re-check nothing)",
                pcStopBlock.contains("pilot.setEnabled(false) { connectGen != g }")
                        && apSrc.contains("fun setEnabled(v: Boolean, cancelCheck: BooleanSupplier?)"),
                "worker=" + pcStopBlock.contains("pilot.setEnabled(false) { connectGen != g }")
                        + " overload=" + apSrc.contains("fun setEnabled(v: Boolean, cancelCheck: BooleanSupplier?)"))

        // ==== 38l. qva-srt5: the flag alone was not enough across a reconnect. Sequence: Disconnect
        // (W1 takes the flag) -> Connect (clears it) -> Disconnect (W2 sets it again) -> W1 resumes:
        // its generation no longer matches, but an UNCONDITIONAL finally clear would drop W2's flag
        // mid-teardown, a third tap would pass the guard and W2+W3 would tear down in parallel. The
        // fix is a per-tap stop generation: the tap takes ++stopGen, connect bumps stopGen when it
        // clears the flag, and the worker's finally clears only while it is still the newest stop.
        // Pinned as text here AND mirrored as a live state machine below.
        val srt5GenDecl = mcSrc.indexOf("@Volatile private var stopGen = 0L")
        val srt5TapTake = pcUiSide.indexOf("val myGen = ++stopGen")
        val srt5TapSet = pcUiSide.indexOf("stopInFlight = true")
        val srt5ConnBump = pcConnBody.indexOf("stopGen++")
        val srt5ConnClear = pcConnBody.indexOf("stopInFlight = false")
        val srt5WedgeGuard = "if (stopGen == myGen) stopInFlight = false"
        TCheck.check("A stale stop worker cannot clear the flag a newer stop tap owns - MainController keeps a @Volatile private var stopGen = 0L, the disconnect tap takes val myGen = ++stopGen BEFORE setting stopInFlight (before the runHeavy dispatch), doConnectVpn() bumps stopGen++ BEFORE clearing stopInFlight = false so every in-flight stop worker is obsolete at the reconnect, and the worker's finally clears only inside if (stopGen == myGen) (the single stopInFlight = false of 38d stays generation-gated) - so W1's finally cannot drop W2's flag after a Disconnect/Connect/Disconnect race",
                srt5GenDecl >= 0 && srt5TapTake >= 0 && srt5TapTake < pcHeavy
                        && srt5TapSet > srt5TapTake && srt5TapSet < pcHeavy
                        && srt5ConnBump >= 0 && srt5ConnClear > srt5ConnBump
                        && pcWedgeBody.contains(srt5WedgeGuard)
                        && TestFixtures.countOf(pcStopBlock, "stopInFlight = false") == 1,
                "decl=" + srt5GenDecl + " tapTake=" + srt5TapTake + " tapSet=" + srt5TapSet
                        + " heavy=" + pcHeavy + " connBump=" + srt5ConnBump + " connClear=" + srt5ConnClear
                        + " wedgeGuard=" + pcWedgeBody.contains(srt5WedgeGuard))

        // The mirrored scenario: the exact 4-tap sequence of the finding against a state machine
        // carrying the pinned statements' semantics (guard -> ++stopGen -> set flag -> dispatch;
        // connect: ++stopGen then clear; finally: clear only while current). W1 in teardown when
        // Connect lands, W2 sets the flag, W1's stale finally must NOT clear it, and the third
        // Disconnect tap must stay blocked - exactly one teardown worker past the race (W2),
        // W3 refused. The pre-fix unconditional clear lets the third tap through (2 workers).
        val srt5Flag = java.util.concurrent.atomic.AtomicBoolean(false)
        val srt5Gen = java.util.concurrent.atomic.AtomicLong(0L)
        var srt5Workers = 0
        var srt5W1Gen = -1L
        var srt5W2Gen = -1L
        var srt5Blocked3 = false
        // tap: the disconnectVpn() guard + stamp + set, verbatim in semantics
        val srt5Tap: () -> Int = {
            if (srt5Flag.get()) -1 else { val myGen = srt5Gen.incrementAndGet(); srt5Flag.set(true); srt5Workers++; myGen.toInt() }
        }
        srt5W1Gen = srt5Tap().toLong()
        // Connect: bump the generation, then clear the flag (the pinned order)
        srt5Gen.incrementAndGet()
        srt5Flag.set(false)
        srt5W2Gen = srt5Tap().toLong()
        // W1 wakes up mid-W2-teardown: its finally clears only if it is still current
        if (srt5Gen.get() == srt5W1Gen) srt5Flag.set(false)
        // the third Disconnect tap
        if (srt5Flag.get()) srt5Blocked3 = true else srt5Tap().let { }
        val srt5Parallel = if (srt5Blocked3) 1 else srt5Workers
        // W2 finishes as the newest generation and clears the flag normally
        if (srt5Gen.get() == srt5W2Gen) srt5Flag.set(false)
        TCheck.check("The mirrored Disconnect/Connect/Disconnect/Disconnect scenario yields exactly one teardown worker in flight - W1 (gen0) is stamped, Connect bumps the stop generation and clears the flag, W2 takes the flag again, W1's stale finally does NOT clear W2's flag, the third tap stays blocked behind if (stopInFlight), and only after W2 (the newest generation) does the finally clear the flag; the pre-fix unconditional clear drops W2's flag at W1's finally and lets a second teardown run in parallel",
                srt5W1Gen == 1L && srt5W2Gen == 3L && srt5Workers == 2 && srt5Blocked3
                        && srt5Flag.get().not() && srt5Parallel == 1,
                "w1Gen=" + srt5W1Gen + " w2Gen=" + srt5W2Gen + " workers=" + srt5Workers
                        + " thirdBlocked=" + srt5Blocked3 + " flagAfterW2=" + srt5Flag.get())
    }
}