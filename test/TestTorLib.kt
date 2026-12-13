package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Log
import io.github.veerway.transport.TorProbe
import io.github.veerway.transport.TorLibProcess
import io.github.veerway.transport.Torrc
import java.net.ServerSocket

/** tic-1923: the TorLibProcess/Torrc/TorProbe sections of the old Test.main()
 *  (10., 27b, 28., 28b, 28c2). Checks and order verbatim from test/Test.java; the shared
 *  state (lib, wtLines, guardMsgDone) lives in TestCtx exactly where the local variables of
 *  the giant main() used to live. */
object TestTorLib {
    @JvmStatic
    fun run(ctx: TestCtx) {
        // 10. tic-0010: one torrc builder and one readiness probe.
        val torrc = Torrc.build(Config.defaults(), listOf(
            "obfs4 127.0.0.1:9130 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "127.0.0.1:9201 BBBB"), 9050, "/tmp/tor-data", true, null)
        TCheck.check("torrc socks/dns/control ports",
            torrc.contains("SocksPort 9050") && torrc.contains("DNSPort 5353")
                && torrc.contains("ControlPort 9051"),
            torrc.replace("\n", " | ").trim())
        TCheck.check("torrc UseBridges + bridges",
            torrc.contains("UseBridges 1") && torrc.contains("Bridge obfs4"), "bridges present")
        val librc = Torrc.build(Config.defaults(), emptyList(), 9150,
            "/tmp/t", false, listOf("ClientTransportPlugin webtunnel exec /x"))
        TCheck.check("libtor torrc: no cookie, no bridges, chosen port",
            librc.contains("CookieAuthentication 0") && !librc.contains("UseBridges")
                && librc.contains("SocksPort 9150") && librc.contains("ClientTransportPlugin"),
            librc.replace("\n", " | ").trim())
        val listener = ServerSocket(0)
        val lp = listener.localPort
        TCheck.check("portFree sees a bound port", !TorProbe.portFree(lp), "port=" + lp)
        TCheck.check("plain socket is not tor SOCKS", !TorProbe.socksLooksLikeTor(lp), "no SOCKS reply")
        listener.close()
        TCheck.check("portFree after close", TorProbe.portFree(lp), "port=" + lp)

        // 27b. qva-mmrj: start() must report a missing Context through lastError, not NPE
        //      on ctx!! - the UI can call start() before the service has a Context.
        TCheck.check("start() with a null Context returns false and sets lastError, no NPE",
            !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && "нет Context — libtor не может создать каталог tor-data" == ctx.lib.lastError(),
            "lastError=" + ctx.lib.lastError())
        // The oracle host has no libtor (x86_64 container), so the thread itself cannot
        // run here - pin the wiring it must have, or qva-bkky regrows.
        val libSrc = TestSources.libSrc
        val torThread = libSrc.substring(libSrc.indexOf("Thread(\"tor-lib\")"),
            libSrc.indexOf("libThread.start()"))
        val finAt = torThread.indexOf("finally {")
        val freeAt = torThread.indexOf("mainConfigurationFree")
        val inFinally = if (finAt < 0 || freeAt <= finAt) ""
            else torThread.substring(finAt, freeAt)   // qva-rsxp: only the finally body counts
        TCheck.check("the tor-lib thread releases the proxies inside its finally, not only in stop()",
            finAt >= 0 && inFinally.contains("stopProxies()"),
            "stopProxies inside finally=" + inFinally.contains("stopProxies()"))
        TCheck.check("stopProxies() is not moved before the finally block (ports held on the throw path)",
            finAt >= 0 && torThread.indexOf("stopProxies()") >= finAt,
            "stopProxies at " + torThread.indexOf("stopProxies()") + ", finally at " + finAt)
        // 28. qva-jve3: reference device root cause (worker 4702961c) - the FIRST stop of libtor is
        //     clean (exit 0), a SECOND runMain() bootstraps to 100% and SIGABRTs in
        //     tor_cond_wait when it is stopped: runMain's exit destroyed libtor's own
        //     global mutex/cond. So the app must never re-enter runMain() in one process.
        //     The oracle host has no libtor (x86_64 container, JNI link fails), so the
        //     tor thread cannot actually run here: the wiring is pinned by source text and
        //     the start() gate is proven behaviourally by flipping the @Volatile flag.
        val flagSetAt = torThread.indexOf("runMainDone = true")
        val releaseAt = torThread.indexOf("stopProxies()")   // the qva-bkky release, inside the finally
        TCheck.check("runMainDone is set in the tor-lib thread's finally, BEFORE the proxies are released",
            finAt >= 0 && flagSetAt >= finAt && flagSetAt < releaseAt,
            "finally=$finAt flagSet=$flagSetAt stopProxies=$releaseAt"
                + " (flag set outside the finally = second runMain is reachable)")
        val startBody = libSrc.substring(libSrc.indexOf("fun start(cfg: Config"),
            libSrc.indexOf("libThread.start()"))
        val gateAt = startBody.indexOf("if (runMainDone)")
        TCheck.check("start() consults runMainDone before it can reach runMain()",
            gateAt >= 0 && gateAt < startBody.indexOf("service!!.runMain()"),
            "gate at $gateAt, runMain at " + startBody.indexOf("service!!.runMain()"))
        // 28b. the user-facing text is pinned: rewording it silently would leave the user
        //      tapping "Запустить Tor" on a tor that can never come back in this process.
        //      qva-319u: two variants - "уже завершила" only when runMain() actually returned,
        //      "уже запускала" when just the one-shot claim/finally fired (a JNI reject before
        //      runMain()); both end with the same restart-app instruction.
        val guardTail = " — второй запуск tor внутри приложения небезопасен: " +
            "перезапустите приложение (полностью закройте Veerway и откройте заново)"
        val guardMsgDone = "libtor уже завершила runMain() в этом процессе" + guardTail
        val guardMsgNever = "libtor уже запускала runMain() в этом процессе" + guardTail
        ctx.guardMsgDone = guardMsgDone
        TCheck.check("the guard names runMain() and the restart-app fix in both pinned Russian variants",
            libSrc.contains("libtor уже завершила runMain() в этом процессе")
                && libSrc.contains("libtor уже запускала runMain() в этом процессе")
                && libSrc.contains("перезапустите приложение"),
            "message=" + (libSrc.lines()
                .filter { l -> l.contains("уже завершила runMain")
                    || l.contains("уже запускала runMain") }
                .firstOrNull() ?: "(no message)"))
        // 28c. behavioural: with the claim up, start() must NOT fall through to the
        //      Context/port path - that path ends in runMain(). ctx is still null here,
        //      so reaching the ctx branch would prove the guard is after it (and a
        //      re-entrant runMain on device). setAccessible is the only way to raise the
        //      flags without libtor.
        // 28c2. qva-319u: runMainStarted is what selects the wording, so the pair is raised
        //      here by reflection: (done,started) = the state runMain() leaves behind,
        //      (done,true claim only, started=false) = a pre-runMain JNI reject.
        var doneField: java.lang.reflect.Field? = null
        var startedField: java.lang.reflect.Field? = null
        var flipFail = ""
        try {
            val done = TorLibProcess::class.java.getDeclaredField("runMainDone")
            done.setAccessible(true)
            val started = TorLibProcess::class.java.getDeclaredField("runMainStarted")
            started.setAccessible(true)
            doneField = done
            startedField = started
        } catch (e: Throwable) {   // NoClassDefFoundError is an Error, not an Exception
            flipFail = e.toString()
        }
        var doneWording = false
        var claimWording = false
        if (doneField != null && startedField != null) {
            startedField.setBoolean(ctx.lib, true)   // runMain() really ran and returned
            doneField.setBoolean(ctx.lib, true)
            doneWording = !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && guardMsgDone == ctx.lib.lastError() && Log.dump().contains(guardMsgDone)
            startedField.setBoolean(ctx.lib, false)  // claim only: runMain() was never reached
            doneField.setBoolean(ctx.lib, true)
            val claimBefore = TestFixtures.logCount(guardMsgNever)
            claimWording = !ctx.lib.start(Config.defaults(), ctx.wtLines)
                && guardMsgNever == ctx.lib.lastError()
                && TestFixtures.logCount(guardMsgNever) - claimBefore == 1L
        }
        TCheck.check("a start() after the one-shot claim returns false with no re-entry, and runMainStarted picks the truthful variant",
            doneWording && claimWording,
            "flip=$flipFail runMain-done-variant=$doneWording"
                + " claim-only-variant=$claimWording lastError=" + ctx.lib.lastError())
    }
}