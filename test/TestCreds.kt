package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver
import io.github.veerway.core.Rules
import io.github.veerway.service.AutoPilot
import io.github.veerway.service.TunnelService
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.HealthCheck
import io.github.veerway.transport.TorManager
import io.github.veerway.tunnel.FlowHandler
import java.net.Socket

/** tic-1923: the SOCKS-credentials area of the old Test.main() - sections 30 (qva-wkf1 RFC1929),
 *  30a..30n, 31 (qva-1bd1 saved creds reach the running tunnel), 31b and 33a..33e (qva-3tab
 *  TorManager.exitIpCached identity). Checks, order and needles are verbatim from test/Test.java.
 *  Cross-area: `r` is read from [TestCtx]; the section-31 `bdFront`/`bdEmpty` are handed out
 *  through [TestCtx.bdFront]/[TestCtx.bdEmpty] because the AutoPilot section closes bdFront and
 *  reuses bdEmpty (so this area must run before the AutoPilot one, and does NOT close bdFront). */
object TestCreds {
    @JvmStatic
    fun run(ctx: TestCtx) {
        val r = ctx.r

        // ---- 30. qva-wkf1: SOCKS5 username/password (RFC1929) for the TOR front ----
        val wkPeers = mutableListOf<Socket>()
        val wkEv = mutableListOf<String>()
        val wkAuth = TestFixtures.socksFront("auth", "toruser", "s3cret", wkPeers, wkEv)
        // The auth error is grepped for the two field names it quotes; they are written as
        // escapes so the check cannot drift with the file's encoding.
        val wkLogin = "логин"   // login
        val wkPasswd = "пароль" // password

        // 30a. (a) credentials configured -> the handshake completes, the CONNECT reaches the front
        //      and the pipe carries its bytes: the flow the phone could not open at all.
        val wkA = TestFixtures.socksAttempt(wkAuth.localPort, "toruser", "s3cret", "Example.COM", wkEv)
        val wkAev = TestFixtures.lastEvent(wkEv)
        TCheck.check("qva-wkf1: with torUser/torPass an auth-requiring front handshakes, takes its CONNECT and pipes the bytes",
            wkA[0].contains("203.0.113.7") && wkA[1].isEmpty()
                && wkAev.contains("offer=000102") && wkAev.contains("chosen=02")
                && wkAev.contains("auth=ok") && wkAev.contains("connect=example.com:443"),
            "pipe=" + wkA[0].trim() + " err=" + wkA[1] + " stub=" + wkAev)

        // 30b. (b) a front that insists on 0x02 while the app has no credentials must fail with the
        //      login/password message (empty user/pass are still sent, status 1 comes back) - never
        //      as a silent success and never as the old meaningless 'socks auth required: 2'.
        val wkB = TestFixtures.socksAttempt(wkAuth.localPort, "", "", "example.com", wkEv)
        val wkBev = TestFixtures.lastEvent(wkEv)
        TCheck.check("qva-wkf1: a front that picks 0x02 with empty creds answers the login/password error, not a silent connect",
            wkB[1].contains(wkLogin) /* login */ && wkB[1].contains(wkPasswd) /* password */
                && !wkB[1].contains("socks auth required") && wkB[0].isEmpty()
                && wkBev.contains("offer=0001") && wkBev.contains("chosen=02")
                && wkBev.contains("auth-reject=/0"),
            "err=" + wkB[1] + " pipe=" + wkB[0].trim() + " stub=" + wkBev)

        // 30c. (d) wrong password: RFC1929 status 0x01 surfaces the SAME distinct error.
        val wkC = TestFixtures.socksAttempt(wkAuth.localPort, "toruser", "wrongpw", "example.com", wkEv)
        val wkCev = TestFixtures.lastEvent(wkEv)
        TCheck.check("qva-wkf1: a wrong SOCKS password (RFC1929 status 0x01) fails with the same login/password error",
            wkC[1].contains(wkLogin) && wkC[1].contains(wkPasswd)
                && !wkC[1].contains("socks auth required") && wkC[0].isEmpty()
                && wkCev.contains("auth-reject=toruser/7"),
            "err=" + wkC[1] + " stub=" + wkCev)

        // 30d. (c) the regression pin for the default empty-creds config: a front that answers
        //      05 00 to the two-method offer still handshakes and CONNECTs.
        val wkEvNo = mutableListOf<String>()
        val wkNo = TestFixtures.socksFront("noauth", "", "", wkPeers, wkEvNo)
        val wkD = TestFixtures.socksAttempt(wkNo.localPort, "", "", "Example.COM", wkEvNo)
        val wkDev = TestFixtures.lastEvent(wkEvNo)
        TCheck.check("qva-wkf1: a 05 00 front still handshakes and CONNECTs on the two-method offer (default empty creds)",
            wkD[0].contains("203.0.113.7") && wkD[1].isEmpty()
                && wkDev.contains("offer=0001") && wkDev.contains("chosen=00")
                && wkDev.contains("connect=example.com:443"),
            "pipe=" + wkD[0].trim() + " err=" + wkD[1] + " stub=" + wkDev)

        // 30e. (c) tpws 9889, libtor 9050 and privoxy only know 0x00 as no-auth (measured: 05 FF to
        //      a 0x01-only offer). Offering 0x01 alone would break every tor/tpws flow on the phone.
        val wkEv00 = mutableListOf<String>()
        val wk00 = TestFixtures.socksFront("only00", "", "", wkPeers, wkEv00)
        val wkE = TestFixtures.socksAttempt(wk00.localPort, "", "", "example.com", wkEv00)
        TCheck.check("qva-wkf1: fronts whose only no-auth method is 0x00 (tpws 9889, libtor, privoxy) still accept the offer",
            wkE[0].contains("203.0.113.7") && wkE[1].isEmpty()
                && TestFixtures.lastEvent(wkEv00).contains("offer=0001") && TestFixtures.lastEvent(wkEv00).contains("chosen=00"),
            "err=" + wkE[1] + " stub=" + TestFixtures.lastEvent(wkEv00))

        // 30f. RFC1929's own no-auth byte (0x01) is accepted back, so a front that chooses 0x01 is
        //      connected, not blocked - and 0x01 is never offered alone (see 30d/30e).
        val wkEvOne = mutableListOf<String>()
        val wkOne = TestFixtures.socksFront("one", "", "", wkPeers, wkEvOne)
        val wkF = TestFixtures.socksAttempt(wkOne.localPort, "", "", "example.com", wkEvOne)
        TCheck.check("qva-wkf1: a front that chooses 0x01 (RFC1929 no-auth) is connected, not read as auth-required",
            wkF[0].contains("203.0.113.7") && wkF[1].isEmpty()
                && TestFixtures.lastEvent(wkEvOne).contains("chosen=01"),
            "err=" + wkF[1] + " stub=" + TestFixtures.lastEvent(wkEvOne))

        // 30g. (e) relay.py's deny() reply to a peer outside the allowlist: 05 01 followed by a
        //      CONNECT-shaped 00 00 00 00. Old Socks5.kt called that 'socks auth required: 1'; the
        //      approved shape accepts 0x01 and reads the reply's VER 0 as the missing credentials.
        val wkEvDeny = mutableListOf<String>()
        val wkDeny = TestFixtures.socksFront("deny", "", "", wkPeers, wkEvDeny)
        val wkG = TestFixtures.socksAttempt(wkDeny.localPort, "", "", "example.com", wkEvDeny)
        TCheck.check("qva-wkf1: relay.py's deny reply (05 01 + a CONNECT-shaped 00 00 ...) is the login/password error",
            wkG[1].contains(wkLogin) && wkG[1].contains(wkPasswd)
                && !wkG[1].contains("ATYP") && !wkG[1].contains("socks connect failed"),
            "err=" + wkG[1] + " stub=" + TestFixtures.lastEvent(wkEvDeny))

        // 30h. (e) a front that accepts no offered method (05 FF) keeps the old generic message:
        //      that path is a front we cannot talk to at all, not a missing login.
        val wkEvFf = mutableListOf<String>()
        val wkFf = TestFixtures.socksFront("ff", "", "", wkPeers, wkEvFf)
        val wkH = TestFixtures.socksAttempt(wkFf.localPort, "", "", "example.com", wkEvFf)
        TCheck.check("qva-wkf1: 05 FF still reads as the generic 'socks auth required' - a method we did not offer",
            wkH[1].contains("socks auth required: -1") && !wkH[1].contains(wkLogin)
                && TestFixtures.lastEvent(wkEvFf).contains("chosen=ff"),
            "err=" + wkH[1] + " stub=" + TestFixtures.lastEvent(wkEvFf))

        // 30i. (f) a dropped pair would make an AutoPilot torHost switch silently go back to
        //      unauthenticated, which is exactly how the phone lost every tor-routed flow.
        val wkBase = Config.defaults().withTorCreds("toruser", "s3cret")
        val wkChain = wkBase.withRelayHost("198.51.100.1").withTorHost("127.0.0.1").withCookie("c")
            .withDns(arrayOf("9.9.9.9")).withTorBinary("/data/tor")
            .withRelayHttpPorts(18444, 18446).withTorPort(9150)
        TCheck.check("qva-wkf1: torUser/torPass survive every Config.with* copy the AutoPilot makes",
            wkChain.torUser == "toruser" && wkChain.torPass == "s3cret"
                && wkChain.torHost == "127.0.0.1" && wkChain.torPort == 9150
                && wkChain.dnsServers[0] == "9.9.9.9",
            "user=" + wkChain.torUser + " pass=" + wkChain.torPass + " torHost=" + wkChain.torHost)
        val wkLocal = wkBase.withTorHost("127.0.0.1")
        TCheck.check("qva-wkf1: the Orbot/libtor torHost switch keeps the creds instead of clearing them",
            wkLocal.torUser == "toruser" && wkLocal.torPass == "s3cret"
                && wkLocal.torHost == "127.0.0.1",
            "user=" + wkLocal.torUser + " pass=" + wkLocal.torPass + " torHost=" + wkLocal.torHost)
        val wkMask = Config.defaults().withTorCreds("toruser", "supersecretpass")
        TCheck.check("qva-wkf1: Config.toString() reports SOCKS auth without printing the password",
            wkMask.toString().contains("socksAuth=on")
                && !wkMask.toString().contains("supersecretpass")
                && Config.defaults().toString().contains("socksAuth=off"),
            wkMask.toString())

        // 30j. (g) the Tor diagnostic must not lie: with the right credentials exitIp() reaches an
        //      auth-requiring front; without them it says which field is missing.
        val wkIpOk = TorManager.exitIp(Config("127.0.0.1", wkAuth.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1").withTorCreds("toruser", "s3cret"))
        val wkIpNo = TorManager.exitIp(Config("127.0.0.1", wkAuth.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1"))
        TCheck.check("qva-wkf1: TorManager.exitIp() reaches an auth-requiring front with creds and names the login without them",
            "OK: 203.0.113.7" == wkIpOk
                && wkIpNo.contains(wkLogin) && wkIpNo.contains(wkPasswd),
            "ok=" + wkIpOk + " withoutCreds=" + wkIpNo)

        // 30k. (g) HealthCheck.kt is the other probe that used to drop the pair: with creds the
        //      Tor line fails at the TLS leg (the stub answers plaintext), never at the login leg.
        val wkDiagOk = Config("127.0.0.1", wkAuth.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1").withTorCreds("toruser", "s3cret")
        val wkDiagNo = Config("127.0.0.1", wkAuth.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1")
        val wkTorOkLine = HealthCheck.run(wkDiagOk, BuiltinClientHello.get()).split("\n")[0]
        val wkTorNoLine = HealthCheck.run(wkDiagNo, BuiltinClientHello.get()).split("\n")[0]
        TCheck.check("qva-wkf1: the Tor line of the diagnostics uses torUser/torPass - it never blames the login when they are set",
            wkTorNoLine.contains(wkLogin) && wkTorNoLine.contains(wkPasswd)
                && !wkTorOkLine.contains("логин") /* login */
                && !wkTorOkLine.contains("пароль") /* password */
                && wkTorOkLine.startsWith("Tor SOCKS 127.0.0.1:"),
            "withCreds=" + wkTorOkLine + " | without=" + wkTorNoLine)

        // 30m. spec item 4: FlowHandler builds the tor front from the pair (torSocks), so a tor
        //      flow survives a front that demands 0x02. Drop the forward and this is exactly the
        //      state that killed every tor-routed flow on the phone.
        val wkFhPeers = mutableListOf<Socket>()
        val wkFhEv = mutableListOf<String>()
        val wkFhFront = TestFixtures.socksFront("auth", "toruser", "s3cret", wkFhPeers, wkFhEv)
        val wkHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", wkFhFront.localPort, 1, 1, 1, 1, 1, "", "", "127.0.0.1")
                .withTorCreds("toruser", "s3cret"))
        val wkFh = wkHandler.probeFallback("qva-wkf1.example", 443, 0xC6120000.toInt(), Rules.Route.TOR)
        TestFixtures.waitOneEvent(wkFhEv)
        TCheck.check("qva-wkf1: FlowHandler hands the pair to the tor front - the flow is carried, not auth-rejected",
            wkFh.contains("route=TOR")
                && wkFh.contains("front=tor@127.0.0.1:" + wkFhFront.localPort)
                && !wkFh.contains("failed:")
                && TestFixtures.lastEvent(wkFhEv).contains("auth=ok")
                && TestFixtures.lastEvent(wkFhEv).contains("connect=qva-wkf1.example:443"),
            wkFh + " stub=" + TestFixtures.lastEvent(wkFhEv))

        // 30n. and the same front without credentials fails with a reason that names the fields,
        //      not with a bare timeout - the phone's log said 'socks auth required: 2', which told
        //      the operator nothing.
        val wkNoCredHandler = FlowHandler(r, DnsResolver(),
            Config("127.0.0.1", wkFhFront.localPort, 1, 1, 1, 1, 1, "", "", "127.0.0.1"))
        val wkFhNo = wkNoCredHandler.probeFallback("qva-wkf1-b.example", 443, 0xC6120000.toInt(), Rules.Route.TOR)
        TestFixtures.waitOneEvent(wkFhEv)
        TCheck.check("qva-wkf1: a tor flow without credentials fails with the login/password reason, not a silent timeout",
            wkFhNo.contains("failed:") && wkFhNo.contains(wkLogin) && wkFhNo.contains(wkPasswd),
            wkFhNo + " stub=" + TestFixtures.lastEvent(wkFhEv))
        wkFhFront.close()

        wkAuth.close()
        wkNo.close()
        wk00.close()
        wkOne.close()
        wkDeny.close()
        wkFf.close()

        // ---- 31. qva-1bd1: saved SOCKS creds must reach the RUNNING tunnel ----
        val bdPeers = mutableListOf<Socket>()
        val bdEv = mutableListOf<String>()
        val bdFront = TestFixtures.socksFront("auth", "toruser", "s3cret", bdPeers, bdEv)
        val bdEmpty = Config("127.0.0.1", bdFront.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1")                       // what empty prefs produce in onCreate
        ctx.bdFront = bdFront   // the AutoPilot section closes it and reuses bdEmpty
        ctx.bdEmpty = bdEmpty
        val bdPilot = AutoPilot(null, bdEmpty, null, r, "bridges.txt")
        val bdStale = AutoPilot(null, bdEmpty, null, r, "bridges.txt")  // nobody called setBase
        val bdSaved = bdEmpty.withTorCreds("toruser", "s3cret")               // Save: cfg = cfg.withTorCreds(u, p)
        bdPilot.setBase(bdSaved)
        val bdPrevPending = TunnelService.pendingConfig                        // static, restore below
        TunnelService.pendingConfig = bdPilot.activeConfig()                      // MainActivity:516
        val bdHandler = FlowHandler(r, DnsResolver(), TunnelService.pendingConfig!!)  // TunnelService:226
        val bdProbe = bdHandler.probeFallback("qva-1bd1.example", 443, 0xC6120000.toInt(), Rules.Route.TOR)
        TestFixtures.waitOneEvent(bdEv)
        val bdTun = TestFixtures.lastEvent(bdEv)
        TCheck.check("qva-1bd1: after Save hands the pair to AutoPilot.setBase(), the Config reaching TunnelService and FlowHandler authenticates at the auth-requiring front",
            TunnelService.pendingConfig!!.torUser == "toruser"
                && TunnelService.pendingConfig!!.torPass == "s3cret"
                && bdProbe.contains("route=TOR")
                && bdProbe.contains("front=tor@127.0.0.1:" + bdFront.localPort)
                && !bdProbe.contains("failed:")
                && bdTun.contains("offer=000102") && bdTun.contains("auth=ok")
                && bdTun.contains("connect=qva-1bd1.example:443"),
            "pending=" + TunnelService.pendingConfig + " probe=" + bdProbe + " stub=" + bdTun)

        // 31b. control: the SAME front reached through the un-refreshed base. Without this the
        //      check above could be satisfied by the stub alone - this is the state the phone was
        //      in after Save before the fix: no 0x02 offered, flow refused, log silent.
        val bdStaleHandler = FlowHandler(r, DnsResolver(), bdStale.activeConfig())
        val bdStaleProbe = bdStaleHandler.probeFallback("qva-1bd1-b.example", 443, 0xC6120000.toInt(), Rules.Route.TOR)
        TestFixtures.waitOneEvent(bdEv)
        val bdStaleTun = TestFixtures.lastEvent(bdEv)
        TCheck.check("qva-1bd1: an AutoPilot whose base was never refreshed still hands the empty pair to the front - the exact inert-creds state this ticket fixes",
            bdStale.activeConfig() === bdEmpty && bdStale.activeConfig().torUser.isEmpty()
                && bdStaleProbe.contains("failed:")
                && !bdStaleTun.contains("offer=000102") && bdStaleTun.contains("auth-reject=/0"),
            "active=" + bdStale.activeConfig() + " probe=" + bdStaleProbe + " stub=" + bdStaleTun)
        TunnelService.pendingConfig = bdPrevPending

        // 33a-33c. TorManager.exitIpCached() is where "Check connection to Tor"
        // (MainActivity.checkTorConnection -> TorManager.connectivityReport) gets its exit-IP. The
        // old cache was one static slot with no front in its identity, so wrong-but-Saved creds or
        // a libtor rebind 9050->9150 kept printing the previous front's OK for up to 120 s.
        // Loopback SOCKS stubs only: no internet, no sleep, deterministic.
        val tbPeers = mutableListOf<Socket>()
        val tbEv = mutableListOf<String>()
        val tbFrontA = TestFixtures.socksFront("auth", "toruser", "s3cret", tbPeers, tbEv)
        val tbPeersB = mutableListOf<Socket>()
        val tbEvB = mutableListOf<String>()
        val tbFrontB = TestFixtures.socksFront("ff", "toruser", "s3cret", tbPeersB, tbEvB)
        val tbLogin = "логин"      // login
        val tbPasswd = "пароль"   // password
        val tbA = Config("127.0.0.1", tbFrontA.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1").withTorCreds("toruser", "s3cret")
        val tbOk = TorManager.exitIpCached(tbA)
        TestFixtures.waitOneEvent(tbEv)   // the stub logs its probe in its own finally, a moment after EOF
        val tbAgain = TorManager.exitIpCached(tbA)   // identical front: must come from the cache
        TCheck.check("qva-3tab: the 120 s reuse is still there - the same front (host+port+creds) is answered from the cache without a second SOCKS probe",
            "OK: 203.0.113.7" == tbOk && tbOk == tbAgain && tbEv.size == 1,
            "first=" + tbOk + " again=" + tbAgain + " probes=" + tbEv.size)

        // 33b. a different port, same host and creds: the panel has to dial THAT port. A cached OK
        //      about front A says nothing about front B, which answers 05 FF (nothing acceptable).
        val tbB = Config("127.0.0.1", tbFrontB.localPort, 1, 1, 1, 1, 1,
            "", "", "127.0.0.1").withTorCreds("toruser", "s3cret")
        val tbPortKey = TorManager.exitIpCached(tbB)
        TestFixtures.waitOneEvent(tbEvB)
        TCheck.check("qva-3tab: a cached OK for front A does not mask front B - a different SOCKS port (same host, same creds) is probed live and reports its own 05 FF refusal",
            tbPortKey.contains("socks auth required: -1") && !tbPortKey.contains("203.0.113.7")
                && tbEvB.size == 1 && tbEv.size == 1,
            "frontB=" + tbPortKey + " probesB=" + tbEvB.size + " probesA=" + tbEv.size)

        // 33c. the same front, WRONG creds: the report must name the RFC1929 rejection and must not
        //      print the exit-IP cached for the good pair - that was "wrong saved creds still say OK".
        val tbCredsKey = TorManager.exitIpCached(tbA.withTorCreds("toruser", "wrongpw"))
        TestFixtures.waitOneEvent(tbEv)
        TCheck.check("qva-3tab: wrong saved creds against the same front report the логин/пароль rejection, never the exit-IP cached for the good pair",
            tbCredsKey.startsWith("FAIL: ") && tbCredsKey.contains(tbLogin) && tbCredsKey.contains(tbPasswd)
                && !tbCredsKey.contains("203.0.113.7") && tbEv.size == 2,
            "wrongCreds=" + tbCredsKey + " probesA=" + tbEv.size)

        // 33d. qva-f3ec item 3(a): the same front, a different LOGIN only. 33b varies the port and
        //      33c the password; 33d keeps 33c's password and changes ONLY the login, which is the
        //      variant nothing else varies. The cache is one slot, so with cfg.torUser quietly
        //      dropped from the key this exact question matches the record 33c just stored: cached
        //      answer, no probe, tbEv stays at 2 instead of 3.
        val tbUserQ = tbA.withTorCreds("toruser2", "wrongpw")   // 33c's password, a new login
        val tbUserKey = TorManager.exitIpCached(tbUserQ)
        TestFixtures.waitOneEvent(tbEv)
        TCheck.check("qva-3tab: a torUser-only creds change (same front, same password) is a new question - it is dialled live and reports the логин/пароль rejection, never the answer cached for the old login",
            tbUserKey.startsWith("FAIL: ") && tbUserKey.contains(tbLogin) && tbUserKey.contains(tbPasswd)
                && !tbUserKey.contains("203.0.113.7") && tbEv.size == 3,
            "userOnly=" + tbUserKey + " probesA=" + tbEv.size + " (a torUser-blind key answers from 33c's record and leaves 2)")

        // 33e. qva-f3ec item 3(b): the rebuild hook has to FORGET, not just exist. The record 33d
        //      just stored is a fresh, valid answer for that exact front, so the ask before the clear
        //      is a cache hit (no new event); only clearExitIpCache() - the call startVpn() makes
        //      when it publishes a new runningConfig - makes the panel dial the rebuilt tunnel's own
        //      circuits again. Same stub front, same event list: the probe count is the witness, and
        //      it is measured against the count 33d left, not a literal, so M-d cannot borrow this red.
        val tbEvBase = tbEv.size
        val tbHit = TorManager.exitIpCached(tbUserQ)
        val tbEvHeld = tbEv.size
        TorManager.clearExitIpCache()
        val tbReprobe = TorManager.exitIpCached(tbUserQ)
        TestFixtures.waitOneEvent(tbEv)
        TCheck.check("qva-3tab: clearExitIpCache() drops the record so the SAME front is probed live again (a rebuilt tunnel has new circuits, so the old exit-IP is not an answer about it), while that same front is still served from the cache before the clear - the 120 s reuse is not thrown away",
            tbEvHeld == tbEvBase && tbHit == tbUserKey
                && tbEv.size == tbEvHeld + 1
                && tbReprobe.startsWith("FAIL: ") && tbReprobe.contains(tbLogin)
                && !tbReprobe.contains("203.0.113.7"),
            "held=" + tbEvHeld + "/" + tbEvBase + " hit=" + tbHit + " reprobe=" + tbReprobe
                + " probesA=" + tbEv.size + " (a no-op clear leaves " + tbEvHeld + ")")
        tbFrontA.close()
        tbFrontB.close()
    }
}