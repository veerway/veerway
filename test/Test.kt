package io.github.veerway

/** tic-1923: the migrated Test runner entry point.
 *
 *  The old test/Test.java carried the whole suite as one monolithic main(); it is now split into the
 *  per-area objects below (TestSniRules, TestFlow, ... , TestStopPath) sharing [TCheck] for the
 *  pass/fail bookkeeping and [TestCtx] for the cross-area state. This stays the thin dispatcher that
 *  keeps the io.github.veerway.Test entry point scripts/oracle.sh launches.
 *
 *  Area order is the TestCtx dependency graph -- every lateinit field is written by its producer
 *  before any consumer reads it (SniRules produces r/rj, Flow produces u/t, Tunnel produces
 *  lib/wtLines, TorLib produces guardMsgDone, Creds produces bdEmpty/bdFront, UiPins produces
 *  gsdBody, and AutoPilot consumes all of them). SocksDns and Config are ctx-free; StopPath is
 *  ctx-free and runs last. Checks and the ALL PASS summary are verbatim from test/Test.java. */
object Test {
    @JvmStatic
    fun main(args: Array<String>) {
        TestFixtures.useSelfSignedFrontKeystore()
        val ctx = TestCtx(args)
        TestSniRules.run(ctx)
        TestFlow.run(ctx)
        TestTunnel.run(ctx)
        TestTorLib.run(ctx)
        TestSocksDns.run(ctx)
        TestConfig.run(ctx)
        TestCreds.run(ctx)
        TestUiPins.run(ctx)
        TestAutoPilot.run(ctx)
        TestStopPath.run()
        println(if (TCheck.fails == 0) "ALL PASS" else "FAILS=" + TCheck.fails)
        System.exit(if (TCheck.fails == 0) 0 else 1)
    }
}