package io.github.veerway

import io.github.veerway.service.AutoPilot
import io.github.veerway.transport.TorProbe
import java.util.function.BooleanSupplier

/** tic-1923: the manual-stop sections of the old Test.main() - 38a-38k (qva-pctp/qva-evph).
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
        TCheck.check("qva-pctp: TorProbe.portFree() reports a live loopback listener as NOT free and the same port as free once that listener is closed - the app-side evidence that a stop released the SOCKS/control front, readable without root",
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
        TCheck.check("qva-pctp: disconnectVpn() hands the whole stop to the existing runHeavy worker thread - pilot.setEnabled(false), TunnelService.instance.stopVpn() and stopService() are all inside its lambda and nothing that blocks is left in the code before runHeavy (the ~10 s reference device stall was the UI thread waiting on libtor), stopService still follows the stop, and the probe watches the port libtor really had (int pcSkt = tor.localSocksPort()) rather than only the shipped 9050/9051, so a qva-8dtf rebind cannot be logged released without having been probed",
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
        TCheck.check("qva-pctp: the deferred teardown is generation-gated twice - connectGen++ runs ahead of the first pending* push in doConnectVpn() behind a private volatile long connectGen, disconnectVpn() captures final long g = connectGen; before dispatching the worker, and BOTH if (connectGen == g) { gates are code (a commented-out one no longer passes): the first sits ahead of pilot.setEnabled(false), whose AutoPilot.stopAll() -> tor.stop() burns libtor's one-shot runMain (qva-pwnc), the second ahead of the only TunnelService.instance.stopVpn()/stopService() pair and every stopService( in the worker, whose cancel branch puts auto-mode back - so a Подключить tapped during the worker's ~10 s libtor wait is not torn down by the stop it raced, and the executable disable is INSIDE the first gate's braces (braceClose) rather than merely after its text - an un-gated disable left between the two gates used to keep this green",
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
        TCheck.check("qva-pctp: duplicate Отключить taps cannot start parallel teardowns - disconnectVpn() returns behind if (stopInFlight) { before it dispatches anything, sets the flag before runHeavy and clears it exactly once inside the worker AND inside a finally (runHeavy swallows exceptions, so a bare statement there would leave the panel wedged after one throw), and doConnectVpn() clears it too so a stop tapped right after a reconnect is honoured instead of swallowed by a worker still probing its ports; the tap also logs «останавливаю VPN» before the dispatch so the ~10 s worker window is visible in the panel",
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
        TCheck.check("qva-pctp: the worker-dispatch helper itself stays non-blocking - runHeavy's body starts the daemon thread and hands back (t.setDaemon(true); t.start(); then runOnUiThread(this::refresh);) with no join( and no Thread.sleep( anywhere in it, which is the only pin that catches the dispatch helper absorbing the ~10 s on the UI thread while 38b still passes",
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
        TCheck.check("qva-pctp: the post-stop wait is bounded by BOTH a pinned retry count (i < 15) and the 15 s wall-clock deadline and exits the moment every watched port reads released (pcSocks != 'r' || pcCtrl != 'r'), and it really RE-probes both watched ports (exactly two TorProbe.portState calls per port in the worker - the measurement before the loop and one inside it), so raising the count to 60, dropping the released-exit or turning the loop into a spin on the pre-loop measurement - each of which keeps every other check green - is caught instead of quietly turning a free front into a 15 s stall before refresh()",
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
        TCheck.check("qva-pctp: TorProbe.portState() reads 'b' for a loopback listener this oracle owns and 'r' once that listener is closed, and portFree() agrees with it in both states - the signal the post-stop line is built from, readable without root",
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
        TCheck.check("qva-pctp: TorProbe.kt keeps a timed-out connect apart from a refused one - portState() catches java.net.SocketTimeoutException BEFORE the generic Exception and that catch's own body is the 'u' arm (adjacency pinned in the normalized source; 38j proves 'u' live), and portFree() is portState(port) == 'r' (not != 'b'), so a wedged-but-listening front is never logged \"released\": the shipped portFree() returned true for every exception, which is how a stop that still held its SOCKS port could print the opposite",
                tpTimeout >= 0 && tpGeneric > tpTimeout && tpUArm >= 0
                        && tpSrc.contains("portState(port) == 'r'")
                        && !tpSrc.contains("portState(port) != 'b'")
                        && TestFixtures.countOf(tpSrc, "fun portFree(") == 1,
                "timeoutCatch=" + tpTimeout + " genericCatch=" + tpGeneric
                        + " uArmAdjacent=" + tpUArm
                        + " refusedOnly=" + tpSrc.contains("portState(port) == 'r'")
                        + " portFreeDefs=" + TestFixtures.countOf(tpSrc, "fun portFree("))

        // ==== 38i. qva-pctp review P1-3: nothing asserted the WORDS the post-stop line prints. The
        // mapping is pinned as resource references here AND the ru resource values there.
        val pcWordFun = mcSrc.indexOf("private fun pcStateWord(s: Char): String {")
        val pcWordBody = if (pcWordFun < 0) ""
                else mcSrc.substring(pcWordFun, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcWordFun)))
        val pcResRu = TestSources.pcResRu
        TCheck.check("qva-pctp: pcStateWord() really maps 'r' to \"released\", 'b' to \"STILL BOUND\" and the probe's timeout to an explicit UNKNOWN, and the worker still prints the post-stop line and the cancel-branch message - a pcStateWord() that returned \"released\" for every state used to keep the whole suite green while re-introducing the portFree() lie",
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
        TCheck.check("qva-pctp: portState() reads 'u' while portFree() keeps saying NOT free for a loopback listener whose SYN goes unanswered (backlog 1, nobody accepts it) - the closest a host JVM gets to libtor's wedged SOCKS socket, and the state the old portFree() logged as released",
                pcWedgeState == 'u' && !pcWedgeFree,
                "port=" + pcWedgePort + " state=" + pcWedgeState + " holes=" + pcHoles.size
                        + " portFree=" + pcWedgeFree)

        // ==== 38k. qva-evph (variant A): the stop worker's `connectGen == g` gate can only save a
        // cancel that lands BEFORE pilot.setEnabled(false); the fix re-checks the generation live
        // inside stopAll(), right before the SIGTERM.
        TCheck.check("qva-evph: the SIGTERM skip decision is pure and total - cancelledByNewerConnect(null) is false (every non-manual stopAll keeps killing exactly as before), a check saying false keeps killing, a check saying true skips",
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
        TCheck.check("qva-evph: AutoPilot.stopAll(why, cancelCheck) re-checks the generation INSIDE its own braces and right before the kill - tor.stop(base) sits in the else arm of cancelledByNewerConnect(cancelCheck) (braceClose containment: hoisting the check above an unguarded kill, or dropping the guard, both go red), and the skip arm logs it instead of failing silently",
                evphStopAt >= 0 && evphCheckAt >= 0 && evphStopCallAt > evphCheckAt
                        && evphElseBody.contains("tor.stop(base)")
                        && evphStopBody.contains("SIGTERM пропущен"),
                "stopAll=" + evphStopAt + " check=" + evphCheckAt + " kill=" + evphStopCallAt
                        + " killInElse=" + evphElseBody.contains("tor.stop(base)"))
        TCheck.check("qva-evph: the manual stop worker hands the LIVE generation to setEnabled - pilot.setEnabled(false) { connectGen != g } sits inside the worker lambda and reads the volatile connectGen at SIGTERM time, and AutoPilot really has the (boolean, BooleanSupplier) overload it calls into (a pre-computed boolean at the gate would re-check nothing)",
                pcStopBlock.contains("pilot.setEnabled(false) { connectGen != g }")
                        && apSrc.contains("fun setEnabled(v: Boolean, cancelCheck: BooleanSupplier?)"),
                "worker=" + pcStopBlock.contains("pilot.setEnabled(false) { connectGen != g }")
                        + " overload=" + apSrc.contains("fun setEnabled(v: Boolean, cancelCheck: BooleanSupplier?)"))
    }
}