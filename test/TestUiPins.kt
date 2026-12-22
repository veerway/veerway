package io.github.veerway

/** The UI-pin sections of the old Test.main() - 30l, 31c, 32c/32d, 33f-33i, 34a, 34f,
 *  35d-35f, 37c/37d, 41, 42 (the C-4 ownership split - process-scoped pilot, no
 *  tunnel teardown from the Activity) and 43 (the C-5 connect-side worker split - the
 *  front pick dispatches on runHeavy with a double-tap guard). MainActivity/TunnelService are
 *  android.jar stubs here, so the UI wiring is proven by scanning the shipped Kotlin source
 *  (TestSources) instead of driving the View. Reads NO shared TestCtx state; it only WRITES
 *  [TestCtx.gsdBody] (34f), which TestAutoPilot (34j) scans afterwards - hence this section
 *  runs before TestAutoPilot. Checks and order verbatim from test/Test.java. */
object TestUiPins {
    @JvmStatic
    fun run(ctx: TestCtx) {
        val mcSrc = TestSources.mcSrc
        val miUi = TestSources.miUi
        val uiAll = TestSources.uiAll
        val tsSrc = TestSources.tsSrc
        val cfgKt = TestSources.cfgKt
        val tmSrc = TestSources.tmSrc
        val rulesKt = TestSources.rulesKt

        // ==== 30l: the fields and the prefs round-trip live in MainActivity, which the
        // oracle cannot instantiate (android.jar stubs), so the shipped UI code is pinned by text.
        val wkLoadAt = mcSrc.indexOf("private fun loadSocksCreds() {")
        val wkLoadBody = if (wkLoadAt < 0) ""
                else mcSrc.substring(wkLoadAt, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", wkLoadAt)))
        TCheck.check("The controller declares and round-trips the tor_user/tor_pass prefs before AutoPilot is built",
                mcSrc.contains("PREF_TOR_USER = Config.PREF_TOR_USER")
                        && mcSrc.contains("PREF_TOR_PASS = Config.PREF_TOR_PASS")
                        && cfgKt.contains("const val PREF_TOR_USER = \"tor_user\"") && cfgKt.contains("const val PREF_TOR_PASS = \"tor_pass\"")
                        && cfgKt.contains("prefs.getString(PREF_TOR_USER") && mcSrc.contains(".putString(PREF_TOR_USER, cfg.torUser)")
                        && cfgKt.contains("prefs.getString(PREF_TOR_PASS") && mcSrc.contains(".putString(PREF_TOR_PASS, cfg.torPass)")
                        && miUi.contains("PasswordVisualTransformation")
                        && mcSrc.indexOf("loadSocksCreds()") < mcSrc.indexOf("pilot = AutoPilot(")
                        && wkLoadBody.contains("Config.withSavedCreds(cfg, prefs)") && wkLoadBody.contains("setBaseConfig(c)"),
                "load=" + mcSrc.indexOf("loadSocksCreds()") + " pilot=" + mcSrc.indexOf("pilot = AutoPilot(")
                        + " passField=" + miUi.contains("PasswordVisualTransformation")
                        + " loadBody=" + wkLoadBody.length)

        // ==== 31c: MainActivity cannot be instantiated (android.jar stubs), so the
        // wiring the defect lived in is pinned as text: rebound cfg -> committed prefs -> setBase.
        val bdHandlerAt = mcSrc.indexOf("val u = socksUserText.value.trim()")
        val bdCredAt = mcSrc.indexOf("setBaseConfig(cfg.withTorCreds(u, p))", bdHandlerAt)
        val bdSaveAt = mcSrc.indexOf("saveSocksCreds()", bdCredAt)
        val bdSetAt = mcSrc.indexOf("pilot.setBase(c)")
        TCheck.check("The SOCKS Save handler rebinds cfg and AutoPilot's base through setBaseConfig() first, then writes the prefs - the pair is live for the next tick before it is on disk",
                bdHandlerAt >= 0 && bdCredAt > bdHandlerAt && bdSaveAt > bdCredAt
                        && bdSetAt > 0 && mcSrc.lastIndexOf("pilot.setBase(c)") == bdSetAt,
                "creds=" + bdCredAt + " save=" + bdSaveAt + " setBase=" + bdSetAt)

        // ==== 32c: TunnelService is an android.jar stub here, so the publish order of
        // the identity is pinned by text: runningConfig has to be written before running = true.
        val tsHandler = tsSrc.indexOf("handler = FlowHandler(rules, dns, cfg)")
        val tsPublish = tsSrc.indexOf("runningConfig = cfg")
        val tsRunning = tsSrc.indexOf("running = true")
        TCheck.check("TunnelService publishes runningConfig before setting running = true (single publish site), so a tick cannot see a running tunnel with a null/stale identity and stopVpn() the tunnel it just built",
                tsHandler >= 0 && tsPublish > tsHandler && tsRunning > tsPublish
                        && tsSrc.lastIndexOf("runningConfig = cfg") == tsPublish,
                "handler=" + tsHandler + " publish=" + tsPublish + " running=" + tsRunning)

        // ==== 32d: the Save click must not fsync before pilot.setBase(cfg).
        TCheck.check("The SOCKS Save uses apply() like every other pref write in MainActivity, so the prefs write cannot delay setBase behind an inline fsync",
                mcSrc.contains(".putString(PREF_TOR_PASS, cfg.torPass).apply()") && !uiAll.contains(".commit()"),
                "commit=" + uiAll.indexOf(".commit()") + " apply=" + mcSrc.indexOf("cfg.torPass).apply())"))

        // ==== 33f: the call site itself. All three indices come from ONE
        // comment-stripped copy ( P1 loop), so a commented-out clear call cannot fake
        // the ordering: the clear must land AFTER runningConfig is published and BEFORE running.
        var tsSrcExec = ""
        for (tsExecRow in tsSrc.split("\n")) {
            if (!tsExecRow.trim().startsWith("//")) tsSrcExec += tsExecRow + "\n"
        }
        val tsExecPublish = tsSrcExec.indexOf("runningConfig = cfg")
        val tsExecRunning = tsSrcExec.indexOf("running = true")
        val tsClear = tsSrcExec.indexOf("TorManager.clearExitIpCache()")
        TCheck.check("TunnelService.startVpn() clears the exit-IP cache between publishing runningConfig and declaring the tunnel running (running = true), and it is the only clear call in the file - a rebuilt tunnel re-probes its own exit-IP instead of printing the previous tunnel's for 120 s",
                tsExecPublish >= 0 && tsClear > tsExecPublish && tsExecRunning > tsClear
                        && tsSrcExec.lastIndexOf("TorManager.clearExitIpCache()") == tsClear,
                "publish=" + tsExecPublish + " clear=" + tsClear + " running=" + tsExecRunning
                        + " dupClear=" + (tsSrcExec.indexOf("TorManager.clearExitIpCache()")
                                != tsSrcExec.lastIndexOf("TorManager.clearExitIpCache()")))

        // tmSrc is TorManager.kt: the report line must go through the keyed helper, the key must
        // carry all four fields, and the panel must prefer the tunnel's own identity.
        val kcAt = tmSrc.indexOf("fun exitIpCached")
        val kcBody = if (kcAt < 0) "" else tmSrc.substring(kcAt, TestFixtures.braceClose(tmSrc, tmSrc.indexOf("{", kcAt)))
        TCheck.check("exitIpCached() keys the cache on the whole question - the key line names torHost, torPort, torUser and torPass, and the 120 s window is still there",
                kcBody.contains("cfg.torHost") && kcBody.contains("cfg.torPort")
                        && kcBody.contains("cfg.torUser") && kcBody.contains("cfg.torPass")
                        && kcBody.contains("120000"),
                "keyLine=" + kcBody.replace(Regex("\\s+"), " ").substring(0, Math.min(200, kcBody.length)))

        // ==== 33g: key/value/timestamp used to be three separate plain vars; the record
        // is pinned by text: one immutable record, stored by one reference assignment.
        TCheck.check("exitIpCached() keeps key+value+timestamp in ONE @Volatile record whose fields are val (ExitIpRecord(val key...)), read as a snapshot behind key == rec.key and stored by one reference assignment exitIpRec = ExitIpRecord(key, live, now), so a concurrent reader cannot see a torn cache entry",
                kcBody.contains("exitIpRec = ExitIpRecord(")
                        && tmSrc.contains("@Volatile private var exitIpRec")
                        && tmSrc.contains("ExitIpRecord(val key")
                        && kcBody.contains("key == rec.key"),
                "oneAssign=" + kcBody.contains("exitIpRec = ExitIpRecord(")
                        + " volatile=" + tmSrc.contains("@Volatile private var exitIpRec")
                        + " valFields=" + tmSrc.contains("ExitIpRecord(val key")
                        + " snapshotRead=" + kcBody.contains("key == rec.key"))
        val trAt = tmSrc.indexOf("fun connectivityReport")
        val trEnd = tmSrc.indexOf("companion object")
        val trBody = if (trAt < 0 || trEnd <= trAt) "" else tmSrc.substring(trAt, trEnd)
        TCheck.check("connectivityReport() asks the front-keyed helper for the exit-IP instead of reading the unkeyed static slot the panel used to answer from",
                trBody.contains("append(exitIpCached(cfg))") && !trBody.contains("exitIpCache != null"),
                "helper=" + trBody.contains("append(exitIpCached(cfg))")
                        + " oldSlotRead=" + trBody.contains("exitIpCache != null"))
        val pcAt = mcSrc.indexOf("private fun panelConfig(): Config {")
        val pcBody = if (pcAt < 0) "" else mcSrc.substring(pcAt, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", pcAt)))
        val ctcAt = mcSrc.indexOf("private fun checkTorConnection()")
        val dgAt = mcSrc.indexOf("fun diagnose()")
        val ctcBody = if (ctcAt < 0) "" else mcSrc.substring(ctcAt, mcSrc.indexOf("\n    }", ctcAt))
        val dgBody = if (dgAt < 0) "" else mcSrc.substring(dgAt, mcSrc.indexOf("\n    }", dgAt))
        TCheck.check("The panel describes the tunnel that is up - panelConfig() prefers TunnelService.runningConfig (falling back to cfg), checkTorConnection() and diagnose() dial it, and the 'front tor' label/probe now carries the real bound port instead of the literal 127.0.0.1:9050",
                pcBody.contains("TunnelService.runningConfig") && pcBody.contains("ts.isRunning")
                        && pcBody.contains("live else cfg")
                        && ctcBody.contains("panelConfig()") && !ctcBody.contains("tor.isRunning() ? cfg.")
                        && dgBody.contains("val front = ") && dgBody.contains("panelConfig()")
                        && dgBody.contains("append(front.torHost)") && dgBody.contains("append(front.torPort)")
                        && dgBody.contains("open(front.torHost, front.torPort)")
                        && !dgBody.contains("\"127.0.0.1\", 9050") && !dgBody.contains("cfg.withTorHost(\"127.0.0.1\")"),
                "panelConfig=" + pcAt + " runningConfigRef=" + pcBody.contains("TunnelService.runningConfig")
                        + " diagnoseHardcodes=" + dgBody.contains("\"127.0.0.1\", 9050"))

        // ==== 33h: only the HOST is pinned to loopback, the PORT comes from the running
        // libtor - the same source AutoPilot uses (tor.localSocksPort()).
        TCheck.check("checkTorConnection() pins only the HOST to loopback and takes the PORT from the running libtor (base.withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort())), so the panel probe dials the port libtor actually bound instead of the normalized 9050",
                ctcBody.contains("base.withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort())"),
                "torPortFromLib=" + ctcBody.contains("base.withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort())"))

        // ==== 33i: the Diag. tab's diagnose() must carry the same port fix as
        // checkTorConnection(), computed on a COMMENT-STRIPPED copy then whitespace-normalized.
        var miUiExec = ""
        for (miUiRow in uiAll.split("\n")) {
            if (!miUiRow.trim().startsWith("//")) miUiExec += miUiRow + "\n"
        }
        val dgExecAt = miUiExec.indexOf("fun diagnose()")
        val dgExecNorm = (if (dgExecAt < 0) ""
                else miUiExec.substring(dgExecAt, miUiExec.indexOf("\n    }", dgExecAt)))
                .replace(Regex("\\s+"), " ")
        TCheck.check("Диаг./diagnose() dials the port libtor really bound - the front is built by the guard `if (tor.isRunning()) panelConfig().withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort()) else panelConfig()`, so with libtor up and NO tunnel it no longer reads/dials the shipped 9050 hidden in panelConfig()'s cfg fallback",
                dgExecNorm.contains("if (tor.isRunning()) panelConfig().withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort()) else panelConfig()"),
                "diagTernary=" + dgExecNorm.contains("if (tor.isRunning()) panelConfig().withTorHost(Config.LOOPBACK_HOST).withTorPort(tor.localSocksPort()) else panelConfig()"))

        // ==== 34a: setBaseConfig is the ONLY place that writes the cfg field and the
        // ONLY caller of pilot.setBase. The writer scan finds every 'cfg<spaces>=' that is code,
        // not javadoc prose; only whole-line comments ('*' or '//') are skipped.
        val p1HelperAt = uiAll.indexOf("private fun setBaseConfig(c: Config?) {")
        val p1Body = if (p1HelperAt < 0) ""
                else uiAll.substring(p1HelperAt, TestFixtures.braceClose(uiAll, uiAll.indexOf("{", p1HelperAt)))
        val p1SetFirst = uiAll.indexOf("pilot.setBase(")
        var p1CfgWrites = 0
        var p1CfgWriteAt = -1
        var pi = uiAll.indexOf("cfg")
        while (pi >= 0) {
            var p1Eq = pi + 3
            while (p1Eq < uiAll.length && (uiAll[p1Eq] == ' ' || uiAll[p1Eq] == '\t'
                    || uiAll[p1Eq] == '\n' || uiAll[p1Eq] == '\r')) p1Eq++
            var p1IsWrite = true
            if (p1Eq >= uiAll.length || uiAll[p1Eq] != '=') p1IsWrite = false               // a read: cfg.torUser
            if (p1Eq + 1 < uiAll.length && uiAll[p1Eq + 1] == '=') p1IsWrite = false        // cfg == null
            if (pi > 0 && Character.isJavaIdentifierPart(uiAll[pi - 1])) p1IsWrite = false  // 'xcfg=', not ours
            val p1Lead = uiAll.substring(uiAll.lastIndexOf('\n', pi) + 1, pi).trim()
            if (p1Lead.startsWith("*") || p1Lead.startsWith("//")) p1IsWrite = false        // doc prose
            if (p1IsWrite) {
                p1CfgWrites++
                if (p1CfgWriteAt < 0) p1CfgWriteAt = pi
            }
            pi = uiAll.indexOf("cfg", pi + 1)
        }
        // the call-site count runs on space-free source, so 'pilot .setBase(c)' cannot dodge it.
        val p1Sq = uiAll.replace(" ", "").replace("\n", "").replace("\r", "")
        var p1SetCalls = 0
        var pj = p1Sq.indexOf("pilot.setBase(")
        while (pj >= 0) { p1SetCalls++; pj = p1Sq.indexOf("pilot.setBase(", pj + 1) }
        // the SOCKS Save handler must really CALL the helper, anchored by its unique log call.
        val p1SaveAt = mcSrc.indexOf("getString(R.string.log_socks_reset)")
        val p1SaveOpen = if (p1SaveAt < 0) -1 else mcSrc.lastIndexOf("{", p1SaveAt)
        val p1SaveBody = if (p1SaveOpen < 0) "" else mcSrc.substring(p1SaveOpen, TestFixtures.braceClose(mcSrc, p1SaveOpen))
        // 'setBaseConfig(c);' must sit inside startLocalTor(), where the local-tor start rebinds cfg.
        val p1TorAt = mcSrc.indexOf("fun startLocalTor() {")
        val p1TorBody = if (p1TorAt < 0) ""
                else mcSrc.substring(p1TorAt, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", p1TorAt)))
        TCheck.check("setBaseConfig() is the only writer of cfg and the only pilot.setBase call site, and the SOCKS Save lambda, startLocalTor and loadSocksCreds all really call it",
                p1HelperAt >= 0 && p1Body.contains("cfg = c") && p1Body.contains("pilot.setBase(c)")
                        && p1Body.contains("if (c == null) return")
                        && mcSrc.indexOf("if (::pilot.isInitialized) pilot.setBase(c)") >= 0
                        && p1SetFirst >= p1HelperAt && p1SetFirst < p1HelperAt + p1Body.length
                        && p1SetCalls == 1 && p1CfgWrites == 1
                        && p1CfgWriteAt > p1HelperAt && p1CfgWriteAt < p1HelperAt + p1Body.length
                        && p1SaveBody.contains("setBaseConfig(")
                        && mcSrc.contains("setBaseConfig(Config.defaults())")
                        && mcSrc.contains("setBaseConfig(cfg.withTorCreds(u, p))")
                        && p1TorAt >= 0 && p1TorBody.contains("setBaseConfig(c)")
                        && mcSrc.indexOf("setBaseConfig(Config.defaults())") < mcSrc.indexOf("pilot = AutoPilot("),
                "helper=" + p1HelperAt + " bodyLen=" + p1Body.length
                        + " setBaseFirst=" + p1SetFirst + " setBaseCalls=" + p1SetCalls
                        + " cfgWrites=" + p1CfgWrites + " cfgWriteAt=" + p1CfgWriteAt
                        + " saveLambda=" + p1SaveBody.length
                        + " startLocalTor=" + p1TorAt + "/" + p1TorBody.length)

        // ==== 34f: the call site itself, as text. gsdBody is written to
        // ctx so 34j (TestAutoPilot) can scan it for the holdover/cancel wiring.
        val gsdFunAt = mcSrc.indexOf("fun doConnectVpn() {")
        val gsdBody = if (gsdFunAt < 0) ""
                else mcSrc.substring(gsdFunAt, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", gsdFunAt)))
        ctx.gsdBody = gsdBody
        TCheck.check("doConnectVpn() asks the pilot for the holdover front only when it has no " +
                        "transport (pilot != null && transport == NONE) - so a manual connect with no " +
                        "AutoPilot, or one with a transport up, still pushes the UI-edited cfg verbatim " +
                        "through the `else cfg` branch of the pinned if/else - pushes the SAME variable it " +
                        "computed to TunnelService.pendingConfig, and logs which front went out",
                gsdFunAt >= 0
                        && gsdBody.contains("var front = if (::pilot.isInitialized) pilot.activeConfig() else cfg")
                        && gsdBody.contains("::pilot.isInitialized && pilot.transport() == AutoPilot.Transport.NONE")
                        && gsdBody.contains("front = pilot.holdoverFront()")
                        && gsdBody.contains("TunnelService.pendingConfig = front")
                        && gsdBody.contains("R.string.log_front_local")
                        && gsdBody.contains("R.string.log_front_public")
                        && gsdBody.indexOf("TunnelService.pendingConfig = front")
                                > gsdBody.indexOf("front = pilot.holdoverFront()")
                        && !gsdBody.contains("TunnelService.pendingConfig = pilot != null"),
                "fun=" + gsdFunAt + " body="
                        + gsdBody.replace(Regex("\\s+"), " ").substring(0, Math.min(200, gsdBody.length)))

        // ==== 35d-35f: the wiring is pinned by text INSIDE onStartCommand()'s own braces.
        val fpOsc = tsSrc.indexOf("override fun onStartCommand(intent: Intent?, flags: Int, sequence: Int): Int {")
        val fpOscBody = if (fpOsc < 0) ""
                else tsSrc.substring(fpOsc, TestFixtures.braceClose(tsSrc, tsSrc.indexOf("{", fpOsc)))
        val fpSelfPrefs = fpOscBody.indexOf("val sp = Rules.prefs(this)")
        val fpSelfRules = fpOscBody.indexOf("var r = pendingRules ?: Rules.loadSaved(sp)")
        val fpNullBack = fpOscBody.indexOf("if (r == null) r = Rules.builtin()")
        val fpSelfCfg = fpOscBody.indexOf("pendingConfig ?: Config.withSavedNet(Config.withSavedCreds(Config.defaults(), sp), sp)")
        val fpCall = fpOscBody.indexOf("startVpn(r, c)")
        TCheck.check("TunnelService.onStartCommand() self-loads the saved store before startVpn - Rules.prefs(this) once, Rules.loadSaved(sp) as the pendingRules==null branch, Rules.builtin() ONLY behind the null test, and the Config from Config.withSavedCreds(Config.defaults(), sp), so a system-initiated start cannot run the builtin 22 or drop the saved SOCKS creds",
                fpOsc >= 0 && fpSelfPrefs >= 0 && fpSelfRules > fpSelfPrefs && fpNullBack > fpSelfRules
                        && fpSelfCfg >= 0 && fpCall > fpNullBack
                        && TestFixtures.countOf(fpOscBody, "Rules.prefs(this)") == 1
                        && !fpOscBody.contains("pendingRules != null ? pendingRules : Rules.builtin()")
                        && !fpOscBody.contains("? pendingConfig : Config.defaults();")
                        && !fpOscBody.contains(": Rules.builtin();"),
                "prefs=" + fpSelfPrefs + " rules=" + fpSelfRules + " null=" + fpNullBack
                        + " cfg=" + fpSelfCfg + " startVpn=" + fpCall + " body=" + fpOscBody.length)

        // 35f anti-duplication: one definition of the reader/merge, referenced by BOTH callers.
        val fpRulesSide = rulesKt + uiAll + tsSrc
        val fpCfgSide = cfgKt + uiAll + tsSrc
        TCheck.check("The saved-table reader and merge are defined exactly ONCE across core+ui+service (Rules.kt) and the creds reader exactly once (Config.kt) - the UI's old merge loop and a second service-side parse are gone - while MainActivity AND TunnelService both call the shared helpers",
                TestFixtures.countOf(fpRulesSide, "fun loadSaved(") + TestFixtures.countOf(fpRulesSide, "Rules loadSaved(") == 1
                        && TestFixtures.countOf(fpRulesSide, "fun mergeTgCidrs(") + TestFixtures.countOf(fpRulesSide, "void mergeTgCidrs(") == 1
                        && TestFixtures.countOf(fpCfgSide, "fun withSavedCreds(") + TestFixtures.countOf(fpCfgSide, "Config withSavedCreds(") == 1
                        && !uiAll.contains("r.add(b.route, b.pattern, b.note)")
                        && !tsSrc.contains("Rules.parseJson(")
                        && uiAll.contains("Rules.loadSaved(prefs)") && tsSrc.contains("Rules.loadSaved(sp)")
                        && uiAll.contains("Config.withSavedCreds(cfg, prefs)") && tsSrc.contains("Config.withSavedCreds(Config.defaults(), sp)"),
                "loadDefs=" + (TestFixtures.countOf(fpRulesSide, "fun loadSaved(") + TestFixtures.countOf(fpRulesSide, "Rules loadSaved("))
                        + " mergeDefs=" + (TestFixtures.countOf(fpRulesSide, "fun mergeTgCidrs(") + TestFixtures.countOf(fpRulesSide, "void mergeTgCidrs("))
                        + " credDefs=" + (TestFixtures.countOf(fpCfgSide, "fun withSavedCreds(") + TestFixtures.countOf(fpCfgSide, "Config withSavedCreds("))
                        + " uiMergeLoop=" + uiAll.contains("r.add(b.route, b.pattern, b.note)")
                        + " svcParse=" + tsSrc.contains("Rules.parseJson("))

        // ==== 37c: the lifecycle wiring is pinned as text inside each method's braces -
        // the pushed front dies with the service; stopVpn() itself touches neither.
        val avDest = tsSrc.indexOf("override fun onDestroy() {")
        val avDestBody = if (avDest < 0) ""
                else tsSrc.substring(avDest, TestFixtures.braceClose(tsSrc, tsSrc.indexOf("{", avDest)))
        val avRev = tsSrc.indexOf("override fun onRevoke() {")
        val avRevBody = if (avRev < 0) ""
                else tsSrc.substring(avRev, TestFixtures.braceClose(tsSrc, tsSrc.indexOf("{", avRev)))
        val avStopFn = tsSrc.indexOf("fun stopVpn() {")
        val avStopBody = if (avStopFn < 0) ""
                else tsSrc.substring(avStopFn, TestFixtures.braceClose(tsSrc, tsSrc.indexOf("{", avStopFn)))
        val avClearR = "pendingRules = null"
        val avClearC = "pendingConfig = null"
        TCheck.check("The pushed front dies with the service - onDestroy() and onRevoke() each clear pendingRules and pendingConfig exactly once and BEFORE stopVpn(), stopVpn() itself touches neither (AutoPilot.startTunnel() stops and immediately re-pushes, so clearing there would make the rebuild read prefs instead of the table that was just pushed)",
                avDest >= 0 && avRev >= 0 && avStopFn >= 0
                        && TestFixtures.countOf(avDestBody, avClearR) == 1 && TestFixtures.countOf(avDestBody, avClearC) == 1
                        && TestFixtures.countOf(avRevBody, avClearR) == 1 && TestFixtures.countOf(avRevBody, avClearC) == 1
                        && TestFixtures.countOf(tsSrc, avClearR) == 2 && TestFixtures.countOf(tsSrc, avClearC) == 2
                        && avDestBody.indexOf(avClearR) < avDestBody.indexOf("stopVpn()")
                        && avDestBody.indexOf(avClearC) < avDestBody.indexOf("stopVpn()")
                        && avRevBody.indexOf(avClearR) < avRevBody.indexOf("stopVpn()")
                        && avRevBody.indexOf(avClearC) < avRevBody.indexOf("stopVpn()")
                        && !avStopBody.contains("pendingRules =")
                        && !avStopBody.contains("pendingConfig ="),
                "dest=" + avDest + " revoke=" + avRev + " stopVpn=" + avStopFn
                        + " clearsR=" + TestFixtures.countOf(tsSrc, avClearR) + " clearsC=" + TestFixtures.countOf(tsSrc, avClearC)
                        + " destBody=" + avDestBody.replace(Regex("\\s+"), " ").substring(0, Math.min(160, avDestBody.length)))

        // ==== 37d: the other stale-front window - the consent dialog is CANCELLED. The
        // deny branch moved into MainController.onVpnConsentDenied(); the controller keeps the pin.
        val avOar = miUi.indexOf("private val vpnConsentLauncher = registerForActivityResult(")
        val avOarBody = if (avOar < 0) ""
                else miUi.substring(avOar, TestFixtures.braceClose(miUi, miUi.indexOf("{", avOar)))
        val avDelDeny = avOarBody.indexOf("controller.onVpnConsentDenied()")
        val avDen = mcSrc.indexOf("fun onVpnConsentDenied() {")
        val avDenyBody = if (avDen < 0) ""
                else mcSrc.substring(avDen, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", avDen)))
        val avDenyNorm = avDenyBody.replace(Regex("\\s+"), " ")
        TCheck.check("The VPN-consent-denied branch clears TunnelService.pendingRules AND pendingConfig before it refreshes - a cancelled dialog must not leave the front an earlier push left in those statics for the next system-initiated start",
                avOar >= 0 && avDelDeny >= 0 && avDen >= 0
                        && avDenyBody.contains("TunnelService.pendingRules = null")
                        && avDenyBody.contains("TunnelService.pendingConfig = null")
                        && avDenyBody.indexOf("TunnelService.pendingConfig = null")
                                < avDenyBody.indexOf("refresh()"),
                "oar=" + avOar + " deny=" + avDen
                        + " body=" + avDenyNorm.substring(0, Math.min(180, avDenyNorm.length)))

        // ==== 41: MainActivity is a pure View now - the non-View orchestration lives in
        // ui/MainController.kt behind the same semantics. Pinned as text like every other unit.
        TCheck.check("MainActivity keeps only View + ViewModel observation - no SharedPreferences/runHeavy/tor-and-autopilot init text left in it - and MainController.kt carries the moved bootstrap, the runHeavy workers and generation flags",
                !miUi.contains("runHeavy(")
                        && !miUi.contains("getSharedPreferences(")
                        && !miUi.contains(".putString(")
                        && !miUi.contains(".putBoolean(")
                        && !miUi.contains("TorManager(")
                        && !miUi.contains("AutoPilot(")
                        && !miUi.contains("loadSocksCreds")
                        && !miUi.contains("saveNetSettings")
                        && !miUi.contains("connectGen")
                        && miUi.contains("MainController(this)")
                        && mcSrc.contains("fun bootstrap()")
                        && mcSrc.contains("private fun runHeavy(label: String, r: Runnable) {")
                        && mcSrc.contains("private var connectGen = 0L")
                        && mcSrc.contains("private var stopInFlight = false"),
                "miUiRunHeavy=" + miUi.contains("runHeavy(")
                        + " miUiPrefs=" + miUi.contains("getSharedPreferences(")
                        + " miUiGen=" + miUi.contains("connectGen")
                        + " mcBootstrap=" + mcSrc.contains("fun bootstrap()")
                        + " mcHeavy=" + mcSrc.contains("private fun runHeavy(label: String, r: Runnable) {")
                        + " mcGen=" + mcSrc.contains("private var connectGen = 0L"))

        // ==== 42: the C-4 ownership split. The Activity must never tear down the tunnel -
        // stopVpn/halt-libtor belong to the user's explicit disconnect (or process death) -
        // and the AutoPilot is ONE process-scoped instance that a recreated Activity
        // re-attaches to. MainActivity/TunnelService are android.jar stubs here, so every
        // claim is pinned as text (executable region where it matters), like the rest.
        val miDest = miUi.indexOf("override fun onDestroy() {")
        val miDestBody = if (miDest < 0) ""
                else miUi.substring(miDest, TestFixtures.braceClose(miUi, miUi.indexOf("{", miDest)))
        TCheck.check("MainActivity.onDestroy() cancels only the Activity's own bindings (super clears the VM store) and never stops the pilot or the tunnel - the old stopPilot() call that muted a live VPN on system-driven destruction is gone from the Activity and from the controller",
                miDest >= 0 && miDestBody.contains("super.onDestroy()")
                        && !miDestBody.contains("stopPilot") && !miDestBody.contains("pilot.stop")
                        && !miDestBody.contains("stopVpn") && !miDestBody.contains("stopService")
                        && !mcSrc.contains("fun stopPilot()"),
                "dest=" + miDest + " body=" + miDestBody.replace(Regex("\\s+"), " ").substring(0, Math.min(120, miDestBody.length)))
        TCheck.check("The AutoPilot is ONE process-scoped instance: a single build site stores it in sharedPilot, buildPilot() re-attaches to the existing one (pilot = existing + setBase refresh) instead of constructing a competitor, and the pilot is built on the application context so it never retains a destroyed Activity",
                TestFixtures.countOf(mcSrc, "pilot = AutoPilot(") == 1
                        && mcSrc.contains("@Volatile private var sharedPilot: AutoPilot? = null")
                        && TestFixtures.countOf(mcSrc, "sharedPilot = pilot") == 1
                        && mcSrc.contains("pilot = existing") && mcSrc.contains("setBaseConfig(cfg)")
                        && mcSrc.contains("AutoPilot(activity.applicationContext, cfg, tor, initialRules, \"bridges.txt\")")
                        && !mcSrc.contains("AutoPilot(activity, cfg"),
                "builds=" + TestFixtures.countOf(mcSrc, "pilot = AutoPilot(")
                        + " stores=" + TestFixtures.countOf(mcSrc, "sharedPilot = pilot"))
        TCheck.check("The rules table is process-scoped together with the pilot (the mutated/published table is one object per process), and a re-attached pilot the user switched off is NOT restarted by the Activity bootstrap - only an explicit connect re-enables it (maybeStartPilot gated on isEnabled(), start() left as the fresh-pilot path)",
                mcSrc.contains("@Volatile private var sharedRules: Rules? = null")
                        && mcSrc.contains("initialRules = sharedRules ?: loadRules().also { sharedRules = it }")
                        && mcSrc.contains("if (!pilot.isEnabled()) return")
                        && mcSrc.indexOf("if (!pilot.isEnabled()) return") < mcSrc.indexOf("pilot.start()")
                        && mcSrc.indexOf("if (!pilot.isEnabled()) return")
                                > mcSrc.indexOf("private fun maybeStartPilot()"),
                "shared=" + mcSrc.contains("sharedRules") + " gate=" + mcSrc.indexOf("if (!pilot.isEnabled()) return"))
        val tsTask = tsSrc.indexOf("override fun onTaskRemoved(")
        val tsTaskBody = if (tsTask < 0) ""
                else tsSrc.substring(tsTask, TestFixtures.braceClose(tsSrc, tsSrc.indexOf("{", tsTask)))
        val tsTaskNorm = tsTaskBody.replace(Regex("\\s+"), " ")
        TCheck.check("Swipe from recents keeps the live tunnel: TunnelService.onTaskRemoved() is overridden as a deliberate no-op - the default Service behaviour (stopSelf -> onDestroy -> stopVpn) must not fire, and super must not be called",
                tsTask >= 0 && !tsTaskBody.contains("super.onTaskRemoved")
                        && !tsTaskBody.contains("stopSelf") && !tsTaskBody.contains("stopVpn")
                        && !tsTaskBody.contains("stopService"),
                "task=" + tsTask + " body=" + tsTaskNorm.substring(0, Math.min(120, tsTaskNorm.length)))

        // ==== 43: the C-5 connect-side worker split. doConnectVpn() hands the blocking front
        // pick to runHeavy (34j proves the split against AutoPilot); this section pins the
        // click-handler half around it: the double-tap guard (set before the dispatch, cleared
        // in the worker's finally because runHeavy swallows exceptions - the stopInFlight shape
        // of 38d), the immediate «picking front» feedback logged BEFORE the dispatch, and the
        // stop-during-probe cancel check inside the worker. Pinned as text like every other
        // unit; the strings are pinned in the ru resource file (the en twin ships the same keys).
        val anr5Decl = mcSrc.indexOf("@Volatile private var connectInFlight = false")
        val anr5GuardIf = gsdBody.indexOf("if (connectInFlight) {")
        val anr5GuardLog = gsdBody.indexOf("R.string.log_connect_inflight")
        val anr5SetAt = gsdBody.indexOf("connectInFlight = true")
        val anr5PickAt = gsdBody.indexOf("R.string.log_front_picking")
        val anr5HeavyAt = gsdBody.indexOf("runHeavy(\"vpn-start\"")
        val anr5HeavyOpen = if (anr5HeavyAt < 0) -1 else gsdBody.indexOf("{", anr5HeavyAt)
        val anr5WorkerBody = if (anr5HeavyOpen < 0) ""
                else gsdBody.substring(anr5HeavyOpen, TestFixtures.braceClose(gsdBody, anr5HeavyOpen))
        val anr5UiSide = if (anr5HeavyAt < 0) gsdBody else gsdBody.substring(0, anr5HeavyAt)
        val anr5FinallyAt = anr5WorkerBody.indexOf("finally {")
        val anr5CancelAt = anr5WorkerBody.indexOf("connectGen != g || stopInFlight")
        val anr5CancelLog = anr5WorkerBody.indexOf("R.string.log_connect_cancelled")
        val anr5ResRu = TestSources.pcResRu
        TCheck.check("A second Подключить tap while the connect worker probes cannot start a second connect - doConnectVpn() returns behind if (connectInFlight) { behind a @Volatile flag set BEFORE the runHeavy dispatch (and the tap logs the skip), the flag is cleared inside the worker's finally (runHeavy swallows exceptions, so a bare statement there would wedge the panel after one throw), the «picking front» feedback is logged BEFORE the dispatch so the worker window is visible, and the worker re-checks its generation and stopInFlight before publishing the front - a Disconnect tapped during the probe cancels the start instead of racing it",
                anr5Decl >= 0 && anr5GuardIf >= 0 && anr5GuardLog > anr5GuardIf
                        && anr5GuardIf < anr5HeavyAt && anr5SetAt > anr5GuardIf && anr5SetAt < anr5HeavyAt
                        && anr5PickAt >= 0 && anr5PickAt < anr5HeavyAt
                        && anr5FinallyAt >= 0
                        && anr5WorkerBody.substring(anr5FinallyAt).contains("connectInFlight = false")
                        && TestFixtures.countOf(anr5WorkerBody, "connectInFlight = false") == 1
                        && anr5CancelAt >= 0 && anr5CancelLog > anr5CancelAt
                        && anr5WorkerBody.indexOf("TunnelService.pendingConfig = front") > anr5CancelAt
                        && anr5UiSide.indexOf("startForegroundService(") < 0
                        && anr5ResRu.contains("<string name=\"log_front_picking\"")
                        && anr5ResRu.contains("<string name=\"log_connect_inflight\"")
                        && anr5ResRu.contains("<string name=\"log_connect_cancelled\"")
                        && anr5GuardLog < anr5HeavyAt,   // the skip line is logged on the UI side, never dropped
                "decl=" + anr5Decl + " guardIf=" + anr5GuardIf + " set=" + anr5SetAt
                        + " pick=" + anr5PickAt + " heavy=" + anr5HeavyAt
                        + " finally=" + anr5FinallyAt + " cancel=" + anr5CancelAt
                        + " uiStart=" + anr5UiSide.indexOf("startForegroundService("))

        // ==== 44: the auto-toggle in-flight guard - the Off-then-On race. The Off tap
        // dispatches the ~10 s stopAll teardown on runHeavy while syncAutoFlag() flips the UI
        // to off immediately, so an On tap inside that window would call setEnabled(true)
        // (start()) into the teardown still in flight - the disconnect/connect guards (38d/43)
        // had no auto-mode twin. Same shape as the connectInFlight pin of 43: @Volatile
        // declaration, set BEFORE the dispatch, cleared inside the worker's finally (runHeavy
        // swallows exceptions), the skip logged through the ru-pinned string, and the guard
        // ahead of BOTH branches so no tap dispatches while the worker runs.
        val atDecl = mcSrc.indexOf("@Volatile private var autoOffInFlight = false")
        val atFnAt = mcSrc.indexOf("fun onAutoToggle() {")
        val atFnBody = if (atFnAt < 0) ""
                else mcSrc.substring(atFnAt, TestFixtures.braceClose(mcSrc, mcSrc.indexOf("{", atFnAt)))
        val atGuardAt = atFnBody.indexOf("if (autoOffInFlight) {")
        val atGuardLog = atFnBody.indexOf("R.string.log_auto_inflight")
        val atSetAt = atFnBody.indexOf("autoOffInFlight = true")
        val atHeavyAt = atFnBody.indexOf("runHeavy(\"auto-off\"")
        val atHeavyOpen = if (atHeavyAt < 0) -1 else atFnBody.indexOf("{", atHeavyAt)
        val atWorkerBody = if (atHeavyOpen < 0) ""
                else atFnBody.substring(atHeavyOpen, TestFixtures.braceClose(atFnBody, atHeavyOpen))
        val atFinallyAt = atWorkerBody.indexOf("finally {")
        val atOnAt = atFnBody.indexOf("vm.setAutoMode(true)")
        TCheck.check("Off-then-On: a tap while the auto-off worker's ~10 s stopAll teardown is in flight is skipped (logged through log_auto_inflight) instead of dispatched - a repeated Off tap must not start a second stopAll and an On tap must not call setEnabled(true)/start() into the teardown: the guard is a @Volatile autoOffInFlight checked at the TOP of onAutoToggle() (ahead of both branches and the runHeavy dispatch), set BEFORE the dispatch, the Off worker clears it inside its finally (runHeavy swallows exceptions, so a bare statement there would wedge the toggle after one throw), and the On branch keeps the plain setAutoMode(true) once the window is clear",
                atDecl >= 0 && atFnAt >= 0 && atGuardAt >= 0
                        && atGuardLog > atGuardAt && atGuardLog < atSetAt
                        && atSetAt < atHeavyAt && atHeavyAt >= 0
                        && atOnAt > atGuardAt
                        && atFinallyAt >= 0
                        && atWorkerBody.substring(atFinallyAt).contains("autoOffInFlight = false")
                        && TestFixtures.countOf(atWorkerBody, "autoOffInFlight = false") == 1
                        && TestFixtures.countOf(atWorkerBody, "vm.setAutoMode(false)") == 1
                        && TestFixtures.countOf(mcSrc, "autoOffInFlight = true") == 1
                        && TestSources.pcResRu.contains("<string name=\"log_auto_inflight\""),
                "decl=" + atDecl + " guard=" + atGuardAt + " log=" + atGuardLog
                        + " set=" + atSetAt + " heavy=" + atHeavyAt + " on=" + atOnAt
                        + " finally=" + atFinallyAt)
    }
}