package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Rules
import io.github.veerway.transport.BuiltinClientHello
import io.github.veerway.transport.SniParser
import java.nio.file.Files
import java.nio.file.Paths

/** The SNI / rules sections of the old Test.main() (1., 2., 3., 4., 9., 9b.,
 *  35a-35c, 35g, 37a, 37b). Checks and order verbatim from test/Test.java; the shared state
 *  (r, rj) lives in TestCtx exactly where the local variables of the giant main() used to
 *  live, and the source pins read through TestSources (the files never change mid-run). */
object TestSniRules {
    @JvmStatic
    fun run(ctx: TestCtx) {
        // 1. SNI from a real ClientHello intercepted by the relay
        val ch = Files.readAllBytes(Paths.get(ctx.args[0]))
        val sni = SniParser.parse(ch)
        TCheck.check("SniParser real ClientHello", "claude.ai" == sni, "sni=" + sni)

        // 2. last-match-wins (like Privoxy): the local .example.com last
        val r = Rules.builtin()
        ctx.r = r
        TCheck.check("route claude.ai", r.routeFor("claude.ai") == Rules.Route.TOR, r.routeFor("claude.ai").toString())
        TCheck.check("route api.anthropic.com", r.routeFor("api.anthropic.com") == Rules.Route.TOR, "")
        TCheck.check("route discord.com tpws", r.routeFor("discord.com") == Rules.Route.TPWS, "")
        TCheck.check("route cdn.discord.media direct", r.routeFor("cdn.discord.media") == Rules.Route.DIRECT, "")
        TCheck.check("route googlevideo direct", r.routeFor("www.googlevideo.com") == Rules.Route.DIRECT, "")

        // 3. importing switchy.action
        val action = String(Files.readAllBytes(Paths.get(ctx.args[1])), Charsets.UTF_8)
        val rs = Rules.parseSwitchyAction(action)
        // Exact pin, not a lower bound: 233 = every non-comment line under a block header
        // (duplicates included - the parser does not dedupe). A fixture edit that moves this
        // number is an intentional fixture change, not a parser fix.
        TCheck.check("switchy import size", rs.size() == 233, "size=" + rs.size())
        TCheck.check("switchy claude -> tor", rs.routeFor("claude.ai") == Rules.Route.TOR, rs.routeFor("claude.ai").toString())
        TCheck.check("switchy unknown domain falls to the last direct rule", rs.routeFor("catalog.example.com") == Rules.Route.DIRECT, rs.routeFor("catalog.example.com").toString())
        // One route check per forward-override block of the fixture. Each host is the
        // block's first domain whose LAST matching rule is still this block (privoxy
        // last-match-wins), so a block that loses its rules or gets re-routed fails here.
        val switchyBlocks = listOf(
            Pair("couchsurfing.com", Rules.Route.DIRECT),       // direct exit section
            Pair("snapchat.com", Rules.Route.TPWS),             // tpws 9889 section
            Pair("youtubei.googleapis.com", Rules.Route.TOR),   // socks5 9050 section
            Pair("openrouter.ai", Rules.Route.TOR),
            Pair("anthropic.com", Rules.Route.TOR),             // claude/anthropic section
            Pair("metamask.io", Rules.Route.TOR),               // crypto wallets section
            Pair("static.snapchat.com", Rules.Route.TOR),       // snapchat static: tor over tpws
            Pair("strava.com", Rules.Route.TOR),
            Pair("web-assets.strava.com", Rules.Route.DIRECT),  // strava assets: direct over tor
            Pair("cloudflareclient.com", Rules.Route.TOR),      // WARP API
            Pair("gemini.google.com", Rules.Route.DIRECT),      // google AI: direct over tor
            Pair("bleachbit.org", Rules.Route.TOR),
            Pair("pdfgear.com", Rules.Route.TOR),
            Pair("revanced.app", Rules.Route.TOR),
            Pair("patchmypc.com", Rules.Route.TOR),
            Pair("www.example.com", Rules.Route.DIRECT),        // local services, MUST stay last
        )
        for ((host, want) in switchyBlocks) {
            TCheck.check("switchy " + host + " -> " + want, rs.routeFor(host) == want,
                "route=" + rs.routeFor(host))
        }

        // 4. JSON rules from assets
        val rj = Rules.parseJson(String(Files.readAllBytes(Paths.get(ctx.args[2])), Charsets.UTF_8))
        ctx.rj = rj
        TCheck.check("json rules size", rj.size() > 100, "size=" + rj.size())
        TCheck.check("json telegram tor", rj.routeFor("web.telegram.org") == Rules.Route.TOR, "")
        // The Telegram DC IPs themselves are blocked by the upstream RU WAN
        // (measured: 0/9 DC IPs connect on 80/443), so the 9 official IPv4 CIDRs must go to
        // tor, not to the default direct (which burns the doomed 8 s openWithFallback try).
        val tgCidr = arrayOf(
            arrayOf("91.108.4.0/22", "91.108.4.0", "91.108.4.160", "91.108.7.255"),
            arrayOf("91.108.8.0/22", "91.108.8.0", "91.108.9.20", "91.108.11.255"),
            arrayOf("91.108.12.0/22", "91.108.12.1", "91.108.13.13", "91.108.15.255"),
            arrayOf("91.108.16.0/22", "91.108.16.8", "91.108.17.17", "91.108.19.255"),
            arrayOf("91.108.20.0/22", "91.108.20.9", "91.108.21.21", "91.108.23.255"),
            arrayOf("91.108.56.0/22", "91.108.56.20", "91.108.57.22", "91.108.59.255"),
            arrayOf("91.105.192.0/23", "91.105.192.10", "91.105.193.14", "91.105.193.255"),
            arrayOf("149.154.160.0/20", "149.154.160.1", "149.154.167.99", "149.154.175.255"),
            arrayOf("185.76.151.0/24", "185.76.151.7", "185.76.151.100", "185.76.151.255"),
            arrayOf("95.161.64.0/20", "95.161.64.0", "95.161.76.100", "95.161.79.255"),   // AS62041 DC2 alt, missing from cidr.txt
        )
        for (t in tgCidr) {
            for (k in 1 until t.size) {
                TCheck.check("cidr " + t[0] + " covers " + t[k],
                    rj.routeFor(t[k]) == Rules.Route.TOR, "host=" + t[k] + " route=" + rj.routeFor(t[k]))
            }
        }
        // just outside every range (91.108.4.0-23.255 and 56.0-59.255 are the two /22 blocks
        // that run consecutively, so the low/high address is taken from the gap around them)
        val tgOff = arrayOf("91.108.3.255", "91.108.24.0", "91.108.55.255", "91.108.60.0",
            "91.105.191.255", "91.105.194.0", "149.154.159.255", "149.154.176.0",
            "185.76.150.255", "185.76.152.0",
            "95.161.63.255", "95.161.80.0")
        for (o in tgOff) {
            TCheck.check("cidr misses " + o + " (stays direct)",
                rj.routeFor(o) == Rules.Route.DIRECT, "host=" + o + " route=" + rj.routeFor(o))
        }
        TCheck.check("8.8.8.8 route unchanged", rj.routeFor("8.8.8.8") == Rules.Route.DIRECT, "route=" + rj.routeFor("8.8.8.8"))
        TCheck.check("1.1.1.1 route unchanged", rj.routeFor("1.1.1.1") == Rules.Route.DIRECT, "route=" + rj.routeFor("1.1.1.1"))
        TCheck.check("domain suffix still matches next to cidr", rj.routeFor("a.x.com") == Rules.Route.TOR,
            "a.x.com route=" + rj.routeFor("a.x.com"))
        TCheck.check("rules.json = 229 domains + 10 cidr", rj.size() == 239, "size=" + rj.size())
        val tgTrip = Rules.parseJson(rj.toJson())   // the UI table round-trips through this
        TCheck.check("cidr survives the toJson round trip", tgTrip.size() == rj.size()
            && tgTrip.routeFor("149.154.167.99") == Rules.Route.TOR,
            "size=" + tgTrip.size() + " route=" + tgTrip.routeFor("149.154.167.99"))
        // The asset alone never reaches an install that already saved
        // its own PREF_RULES table, and never reaches the reset button / the no-rules service
        // default. The same 10 CIDR rows must sit in RulesBuiltin and be merged into prefs.
        val kb = Rules.builtin()
        val kbDc = arrayOf("149.154.167.99", "91.108.4.160", "91.105.192.10", "91.108.57.22", "95.161.76.100")
        var kbTor = true
        var kbBad = ""
        for (ip in kbDc) if (kb.routeFor(ip) != Rules.Route.TOR) { kbTor = false; kbBad = ip }
        TCheck.check("builtin() sends telegram DC IPs to tor",
            kbTor && kb.routeFor("95.161.80.1") != Rules.Route.TOR && kb.routeFor("149.154.176.0") != Rules.Route.TOR,
            "firstMiss=" + if (kbTor) "95.161.80.1=" + kb.routeFor("95.161.80.1") else kbBad)
        val kbRows = kb.all()
        val rjRows = rj.all()
        var kbCidr = 0
        var rjCidr = 0
        var kbRowsMatchAsset = true
        for (k in kbRows.indices) {
            val kr = kbRows[k]
            if (kr.pattern.indexOf('/') < 0) continue
            kbCidr++
            val asset = rj.find(kr.pattern)
            if (kr.route != Rules.Route.TOR || asset == null || asset.route != Rules.Route.TOR) {
                kbRowsMatchAsset = false; kbBad = kr.pattern
            }
        }
        for (ar in rjRows) if (ar.pattern.indexOf('/') >= 0) rjCidr++
        TCheck.check("builtin cidr rows == the asset cidr rows, all route tor",
            kbRowsMatchAsset && kbCidr == 10 && rjCidr == 10,
            "kbCidr=$kbCidr rjCidr=$rjCidr mismatch=$kbBad")
        // order is load-bearing (last-match-wins): a typo that drops a cidr row into the middle
        // of the asset silently changes which rule wins, so the 10 must stay the last 10 rows.
        val tail = rjRows.size - 10
        var tailIsCidr = tail > 1 && rjRows[tail - 1].pattern.indexOf('/') < 0
        for (k in tail until rjRows.size) {
            if (!tailIsCidr) break
            val tr = rjRows[k]
            tailIsCidr = tr.pattern.indexOf('/') >= 0 && tr.route == Rules.Route.TOR
        }
        TCheck.check("asset cidr rows are the LAST 10 rows (order-sensitive)",
            tailIsCidr && "91.108.4.0/22" == rjRows[tail].pattern
                && "95.161.64.0/20" == rjRows[rjRows.size - 1].pattern,
            "tail=" + (if (tail > 1) rjRows[tail].pattern + ".." + rjRows[rjRows.size - 1].pattern else "?")
                + " prev=" + (if (tail > 1) rjRows[tail - 1].pattern else "?"))
        // the UI and the one-time prefs migration live in MainActivity, which the oracle cannot
        // instantiate (android.jar stubs), so their shipped code is pinned by text.
        // MainActivity is Kotlin (Compose) now - every needle below follows the Kotlin
        // spelling (no trailing ';' at statement end, property access, trailing lambdas, ...).
        val miUi = TestSources.miUi
        // The non-View orchestration (prefs/IO, bootstrap, runHeavy workers, the
        // connect/stop generations) moved out of MainActivity into ui/MainController.kt, so the
        // pins below scan the extracted file too. uiAll keeps the uniqueness/negation pins
        // meaningful across the pair (a needle banned in one file stays banned in both).
        val mcSrc = TestSources.mcSrc
        val uiAll = TestSources.uiAll
        // The saved-table reader and the qc3w merge now live in the core layer, so the
        // pins below scan those sources as well (Rules.kt = rules+store, Config.kt = SOCKS creds).
        val rulesKt = TestSources.rulesKt
        val cfgKt = TestSources.cfgKt
        // The rules tab moved out of MainActivity into ui/RulesScreen.kt, so the
        // add-rule normalization needle is scanned there now (the pin keeps its exact meaning:
        // the line must exist and appear exactly once in the shipped UI code).
        val rsUi = TestSources.rsUi
        TCheck.check("Add-rule leaves a cidr pattern undotted",
            rsUi.contains("if (!d.startsWith(\".\") && !d.contains(\"/\")) d = \".\$d\"")
                && rsUi.indexOf("d = \".\$d\"") == rsUi.lastIndexOf("d = \".\$d\""),
            "dotLines=" + rsUi.lines().filter { l -> l.contains("d = \".\$d\"") }.count())
        val kbGuard = rulesKt.indexOf("if (prefs.getBoolean(PREF_TG_CIDRS_MERGED, false)) return")
        val kbAdd = rulesKt.indexOf("r.add(b.route, b.pattern, b.note)")
        val kbSave = rulesKt.indexOf(".putString(PREF_RULES, r.toJson())")
        // kbGuard < kbAdd was the missing half - with the return below the .apply() every
        // launch re-appends the Telegram CIDRs and qc3w's no-resurrection guarantee is gone, while
        // kbSave > kbAdd alone still reads true.
        TCheck.check("The PREF_RULES merge is flag-guarded ABOVE the append and appends before it saves - the guard has to precede r.add(), otherwise a launch re-appends a CIDR the user deleted (mergeTgCidrs() moved into Rules.kt so TunnelService can call the SAME copy)",
            kbGuard >= 0 && kbAdd >= 0 && kbGuard < kbAdd && kbSave > kbAdd
                && rulesKt.indexOf("mergeTgCidrs(prefs, r)") < rulesKt.indexOf("return r"),
            "guard=$kbGuard add=$kbAdd save=$kbSave"
                + " guardBeforeAdd=" + (kbGuard >= 0 && kbAdd >= 0 && kbGuard < kbAdd))
        // Follow-up: FakePrefs.apply() is an override that does
        // nothing, so NO behaviour in this oracle can tell the PREF_RULES write from a delete -
        // deleting ".apply()" from Rules.kt:116 left all 292 checks green (mutation log
        // /tmp2-m3-before.log). Only the literal is left to witness that the merged
        // table is committed to the on-disk SharedPreferences on the phone.
        TCheck.check("The table write really carries .apply() - FakePrefs makes apply() a no-op, so this literal, not behaviour, is the only evidence the merged rule table is committed to disk",
            TestFixtures.countOf(rulesKt, "r.toJson()).apply()") == 1,
            "writes=" + TestFixtures.countOf(rulesKt, "r.toJson()).apply()"))
        var junk: Rules? = null
        var junkThrew = false
        try {
            junk = Rules.parseJson("[{\"route\":\"tor\",\"domain\":\"149.154.160.0/33\"}," +
                "{\"route\":\"tor\",\"domain\":\"abc/8\"}," +
                "{\"route\":\"tor\",\"domain\":\"149.154.160.0/\"}," +
                "{\"route\":\"tor\",\"domain\":\"/20\"}," +
                "{\"route\":\"tor\",\"domain\":\"1.2.3.4/2a\"}," +
                "{\"route\":\"tor\",\"domain\":\"256.1.1.1/8\"}]")
        } catch (e: Exception) {
            junkThrew = true
        }
        TCheck.check("malformed cidr rows parse without throwing", !junkThrew && junk != null && junk.size() == 6,
            "threw=$junkThrew size=" + (junk?.size() ?: -1))
        TCheck.check("malformed cidr rows match no IP", junk != null
            && junk.routeFor("149.154.167.99") == Rules.Route.DIRECT
            && junk.routeFor("149.154.160.0") == Rules.Route.DIRECT
            && junk.routeFor("1.2.3.4") == Rules.Route.DIRECT
            && junk.routeFor("256.1.1.1") == Rules.Route.DIRECT
            // "256.1.1.1/8" would otherwise read as 0.0.0.0/8 once the octet is
            // truncated to 8 bits, so 0.1.1.1 has to stay direct
            && junk.routeFor("0.1.1.1") == Rules.Route.DIRECT,
            "tg=" + (junk?.routeFor("149.154.167.99") ?: "null")
                + " 0.1.1.1=" + (junk?.routeFor("0.1.1.1") ?: "null"))
        // An array under a non-domain key is metadata, not a domain list: only the
        // domain/domains/pattern keys may collect array elements into rules.
        val arrRules = Rules.parseJson("[{\"route\":\"tor\",\"note\":[\"evil.example\",\"x.test\"]}," +
            "{\"route\":\"tpws\",\"domains\":[\"a.test\",\"b.test\"],\"note\":\"arr\"}]")
        TCheck.check("array-valued note creates no rules, array-valued domains still do",
            arrRules.size() == 2
                && arrRules.find("evil.example") == null && arrRules.find("x.test") == null
                && arrRules.routeFor("evil.example") == Rules.Route.DIRECT
                && arrRules.routeFor("x.test") == Rules.Route.DIRECT
                && arrRules.find("a.test")?.route == Rules.Route.TPWS
                && arrRules.find("b.test")?.route == Rules.Route.TPWS
                && arrRules.find("a.test")?.note == "arr",
            "size=" + arrRules.size() + " evil=" + arrRules.find("evil.example")
                + " a=" + arrRules.find("a.test"))
        // The Java side uses Rules.Route/Rule, ALL_ROUTES/ROUTE_LABELS,
        // toJson and an in-place `rule.route = ...` - all of that now lives in Kotlin.
        val ui = Rules.builtin()
        TCheck.check("builtin rules", ui.size() == 22, "size=" + ui.size())   // 12 domains + 10 telegram cidr
        TCheck.check("route labels match routes", Rules.ROUTE_LABELS.size == Rules.ALL_ROUTES.size,
            "labels=" + Rules.ROUTE_LABELS.size)
        var namesOk = true
        for (rt in Rules.ALL_ROUTES) namesOk = namesOk && Rules.routeName(rt).isNotEmpty()
        TCheck.check("routeName covers every route", namesOk, "routes=" + Rules.ALL_ROUTES.size)
        val cr = ui.find(".claude.ai")
        cr!!.route = Rules.Route.TPWS                       // UI edits a rule in place
        TCheck.check("find + writable Rule.route", ui.routeFor("claude.ai") == Rules.Route.TPWS,
            "route=" + ui.routeFor("claude.ai"))
        val trip = Rules.parseJson(ui.toJson())         // toJson -> parseJson round trip
        TCheck.check("toJson round trip", trip.size() == ui.size() && trip.routeFor("web.telegram.org") == Rules.Route.TOR,
            "size=" + trip.size() + " telegram=" + trip.routeFor("web.telegram.org"))
        ui.removeRule(cr)
        ui.clear()
        TCheck.check("removeRule + clear", ui.isEmpty(), "size=" + ui.size())

        // 9. The captured ClientHello can be retargeted to any SNI and
        //    stays structurally valid (record length == body length).
        val hello = BuiltinClientHello.get()
        TCheck.check("builtin hello has SNI", "claude.ai" == SniParser.parse(hello), "sni=" + SniParser.parse(hello))
        // get() has no stub fallback any more - a corrupt constant throws.
        TCheck.check("builtin hello is the real capture, not a stub fallback",
            hello.size == 1594 && hello[0].toInt() == 0x16, "len=" + hello.size)
        TCheck.check("builtin hello record length valid",
            ((hello[3].toInt() and 0xff) shl 8 or (hello[4].toInt() and 0xff)) == (((hello[6].toInt() and 0xff) shl 16) or ((hello[7].toInt() and 0xff) shl 8) or (hello[8].toInt() and 0xff)) + 4,
            "recLen=" + ((hello[3].toInt() and 0xff) shl 8 or (hello[4].toInt() and 0xff)) + " msgLen="
                + (((hello[6].toInt() and 0xff) shl 16) or ((hello[7].toInt() and 0xff) shl 8) or (hello[8].toInt() and 0xff)))
        val ret = BuiltinClientHello.withSni(hello, "discord.com")
        TCheck.check("SNI rewrite", "discord.com" == SniParser.parse(ret), "sni=" + SniParser.parse(ret))
        TCheck.check("rewritten record length valid",
            ((ret[3].toInt() and 0xff) shl 8 or (ret[4].toInt() and 0xff)) ==
                (((ret[6].toInt() and 0xff) shl 16) or ((ret[7].toInt() and 0xff) shl 8) or (ret[8].toInt() and 0xff)) + 4,
            "recLen=" + ((ret[3].toInt() and 0xff) shl 8 or (ret[4].toInt() and 0xff)) + " msgLen="
                + (((ret[6].toInt() and 0xff) shl 16) or ((ret[7].toInt() and 0xff) shl 8) or (ret[8].toInt() and 0xff)))
        val shorter = BuiltinClientHello.withSni(hello, "a.it")
        TCheck.check("shorter SNI rewrite",
            "a.it" == SniParser.parse(shorter) && shorter.size == hello.size - 5,
            "sni=" + SniParser.parse(shorter) + " len=" + shorter.size)
        val longer = BuiltinClientHello.withSni(hello, "very-long-example-hostname.example")
        TCheck.check("longer SNI rewrite",
            "very-long-example-hostname.example" == SniParser.parse(longer)
                && ((longer[3].toInt() and 0xff) shl 8 or (longer[4].toInt() and 0xff)) ==
                   (((longer[6].toInt() and 0xff) shl 16) or ((longer[7].toInt() and 0xff) shl 8) or (longer[8].toInt() and 0xff)) + 4,
            "len=" + longer.size)

        // 9b. serverNameExt only guarantees ext + 4 <= data.size, so parse()
        // must not read the name-length at ext + 7 of a hello cut right after the
        // server_name header. Every prefix of the captured hello must parse or return
        // null - never throw, never invent a host.
        val nameAt = String(hello, Charsets.ISO_8859_1).indexOf("claude.ai")   // 1 byte per char
        val ext = nameAt - 9                                              // header = type(2) + len(2)
        var headerOnlyOk: Boolean
        try {
            headerOnlyOk = SniParser.parse(java.util.Arrays.copyOf(hello, ext + 4)) == null
        } catch (e: Exception) {
            headerOnlyOk = false
        }
        TCheck.check("ClientHello truncated after the SNI header: null, no throw", headerOnlyOk,
            "len=" + (ext + 4) + " of " + hello.size)
        var throwingPrefix = -1
        for (k in hello.indices) {
            if (throwingPrefix >= 0) break
            try {
                SniParser.parse(java.util.Arrays.copyOf(hello, k))
            } catch (e: Exception) {
                throwingPrefix = k
            }
        }
        TCheck.check("no prefix of a real ClientHello makes parse throw", throwingPrefix < 0,
            if (throwingPrefix < 0) "all " + hello.size + " prefixes safe" else "len=" + throwingPrefix)
        // withSni carries the same prefix-safety contract: a hello cut inside or
        // right after the server_name body must come back unchanged, never throw.
        val cutHello = java.util.Arrays.copyOf(hello, ext + 4)
        val cutSni = BuiltinClientHello.withSni(cutHello, "discord.com")
        TCheck.check("withSni on a hello truncated after the SNI header returns it unchanged", cutSni === cutHello,
            "len=" + (ext + 4) + " of " + hello.size)
        var withSniThrowingPrefix = -1
        for (k in hello.indices) {
            if (withSniThrowingPrefix >= 0) break
            try {
                BuiltinClientHello.withSni(java.util.Arrays.copyOf(hello, k), "discord.com")
            } catch (e: Exception) {
                withSniThrowingPrefix = k
            }
        }
        TCheck.check("no prefix of a real ClientHello makes withSni throw", withSniThrowingPrefix < 0,
            if (withSniThrowingPrefix < 0) "all " + hello.size + " prefixes safe" else "len=" + withSniThrowingPrefix)

        // 35a. behavioural. Rules.loadSaved() and Config.withSavedCreds() are EXACTLY the calls
        //      onStartCommand makes; SharedPreferences is an interface, so the shipped reader runs
        //      here against a real in-memory store (FakePrefs at the bottom of this file).
        val fpStore = FakePrefs()
        val fpSaved = Rules.builtin()                          // the 22 rows a fresh install ships
        fpSaved.add(Rules.Route.RELAY_TPWS, "user-rule.test", "the user's own row")
        fpStore.edit().putString("rules_json", fpSaved.toJson()).apply()
        val fpSrv = Rules.loadSaved(fpStore)
        TCheck.check("The service-side reader returns the SAVED table (23 rows, the user's own RELAY_TPWS row routed, telegram CIDR still tor), not Rules.builtin()'s 22 where that row is DIRECT, and flag+rewrite still happen inside the one copy",
            fpSrv != null && fpSrv.size() == 23 && Rules.builtin().size() == 22
                && fpSrv.routeFor("user-rule.test") == Rules.Route.RELAY_TPWS
                && Rules.builtin().routeFor("user-rule.test") == Rules.Route.DIRECT
                && fpSrv.routeFor("149.154.167.99") == Rules.Route.TOR
                && fpStore.getBoolean("tg_cidrs_merged", false)
                && fpStore.getString("rules_json", "")!!.contains("95.161.64.0/20"),
            "loaded=" + (fpSrv?.size() ?: "null")
                + " builtin=" + Rules.builtin().size()
                + " flag=" + fpStore.getBoolean("tg_cidrs_merged", false))
        // 35b. the Config half - the on-device window showed builtin 23 AND socksAuth=off.
        fpStore.edit().putString("tor_user", "wp56login").putString("tor_pass", "s3cret").apply()
        val fpCfg = Config.withSavedCreds(Config.defaults(), fpStore)
        val fpFresh = Config.withSavedCreds(Config.defaults(), FakePrefs())
        TCheck.check("withSavedCreds() carries the saved SOCKS login/password into the tunnel Config (toString reports socksAuth=on, never prints the password) and keeps every other field of the base, while an install that never saved creds stays on defaults/socksAuth=off",
            "wp56login" == fpCfg.torUser && "s3cret" == fpCfg.torPass
                && fpCfg.toString().contains("socksAuth=on") && !fpCfg.toString().contains("s3cret")
                && fpCfg.relayHost == Config.defaults().relayHost
                && fpCfg.torPort == Config.defaults().torPort && fpCfg.torHost == Config.defaults().torHost
                && fpFresh.torUser.isEmpty() && fpFresh.torPass.isEmpty()
                && fpFresh.toString().contains("socksAuth=off"),
            "saved=$fpCfg fresh=$fpFresh")
        // 35c. builtin() is reserved for "nothing usable was ever saved".
        val fpBlank = FakePrefs(); fpBlank.edit().putString("rules_json", "").apply()
        val fpJson0 = FakePrefs(); fpJson0.edit().putString("rules_json", "[]").apply()
        TCheck.check("loadSaved() yields null - the only state in which the service may fall back to Rules.builtin() - for an absent key, an empty string and an empty saved table, and a real table for a saved one",
            Rules.loadSaved(FakePrefs()) == null && Rules.loadSaved(fpBlank) == null
                && Rules.loadSaved(fpJson0) == null && Rules.loadSaved(fpStore) != null
                && Rules.loadSaved(fpStore)!!.size() == 23,
            "absent=" + Rules.loadSaved(FakePrefs()) + " blank=" + Rules.loadSaved(fpBlank)
                + " emptyTable=" + Rules.loadSaved(fpJson0) + " saved=" + (fpSrv?.size() ?: "null"))

        // 35g. the key names and the store name live in exactly one file each: a rename in one
        //      caller would otherwise leave the other reading an empty store (= builtin 22).
        TCheck.check("rules_json/tg_cidrs_merged live in Rules.kt and tor_user/tor_pass in Config.kt, each spelled once (the store itself is 'veerway' - renamed without migration, nothing was ever published), and neither MainActivity nor TunnelService opens SharedPreferences itself - both go through Rules.prefs(this)",
            TestFixtures.countOf(rulesKt, "\"rules_json\"") == 1 && TestFixtures.countOf(rulesKt, "\"tg_cidrs_merged\"") == 1
                && TestFixtures.countOf(rulesKt, "\"veerway\"") == 1
                && TestFixtures.countOf(cfgKt, "\"tor_user\"") == 1 && TestFixtures.countOf(cfgKt, "\"tor_pass\"") == 1
                && !uiAll.contains("\"rules_json\"") && !TestSources.tsSrc.contains("\"rules_json\"")
                && !uiAll.contains("getSharedPreferences(") && !TestSources.tsSrc.contains("getSharedPreferences(")
                && uiAll.contains("Rules.prefs(activity)") && TestSources.tsSrc.contains("Rules.prefs(this)"),   // The UI-side read is the controller's now
            "rulesKey=" + TestFixtures.countOf(rulesKt, "\"rules_json\"") + " store=" + TestFixtures.countOf(rulesKt, "\"veerway\"")
                + " uiGet=" + uiAll.contains("getSharedPreferences(")
                + " svcGet=" + TestSources.tsSrc.contains("getSharedPreferences("))

        // 37a. behavioural, the ADD path of merge. 35a could never run it: it seeded
        //      the fake store from Rules.builtin(), which already carries all 10 Telegram CIDRs, so
        //      mergeTgCidrs() added 0 rows and r.add() never executed. Seed what an install made
        //      BEFORE the CIDRs shipped (the 12 domain rows) and watch the saved string grow.
        val avSeed = Rules()
        for (b in Rules.builtin().all()) {
            if (b.pattern.indexOf('/') < 0) avSeed.add(b.route, b.pattern, b.note)
        }
        val avMerge = FakePrefs()
        avMerge.edit().putString("rules_json", avSeed.toJson()).apply()
        val avMergeBefore = avMerge.getString("rules_json", "")!!
        val avMerged = Rules.loadSaved(avMerge)
        TCheck.check("loadSaved() really runs the merge - a table saved before the Telegram CIDRs shipped (12 rows, no CIDR in the saved string) comes back as 22 rows with 95.161.64.0/20 present, tg_cidrs_merged true, a Telegram DC IP routing TOR and the SAVED string rewritten to carry that CIDR - the one thing seeding from Rules.builtin() can never prove",
            avSeed.size() == 12 && !avMergeBefore.contains("/20") && !avMergeBefore.contains("/22")
                && avMerged != null && avMerged.size() == 22
                && avMerged.find("95.161.64.0/20") != null
                && avMerged.routeFor("149.154.167.99") == Rules.Route.TOR
                && avMerge.getBoolean("tg_cidrs_merged", false)
                && avMerge.getString("rules_json", "")!!.contains("95.161.64.0/20"),
            "seeded=" + avSeed.size() + " loaded=" + (avMerged?.size() ?: "null")
                + " flag=" + avMerge.getBoolean("tg_cidrs_merged", false)
                + " seedCidr=" + avMergeBefore.contains("/20")
                + " savedCidr=" + avMerge.getString("rules_json", "")!!.contains("/20"))
        // 37b. the no-resurrection half: the guard is the FLAG, not a content scan. Seed the shipped
        //      table with ONE CIDR row already deleted and the flag set - the deleted DC must stay
        //      deleted and rules_json must not be rewritten at all.
        val avDel = Rules()
        for (b in Rules.builtin().all()) {
            if ("91.108.4.0/22" == b.pattern) continue   // what the user deleted
            avDel.add(b.route, b.pattern, b.note)
        }
        val avNoRes = FakePrefs()
        avNoRes.edit().putBoolean("tg_cidrs_merged", true)
            .putString("rules_json", avDel.toJson()).apply()
        val avNoResBefore = avNoRes.getString("rules_json", "")!!
        val avNoResLoaded = Rules.loadSaved(avNoRes)
        TCheck.check("A Telegram CIDR the user deleted stays deleted across a service-side load - with tg_cidrs_merged already true loadSaved() returns 21 rows, 91.108.4.0/22 absent, that DC IP (91.108.4.3) routing DIRECT where builtin() says TOR, and rules_json byte-for-byte what it was before the read",
            avNoResLoaded != null && avNoResLoaded.size() == 21
                && avNoResLoaded.find("91.108.4.0/22") == null
                && avNoResLoaded.routeFor("91.108.4.3") == Rules.Route.DIRECT
                && Rules.builtin().routeFor("91.108.4.3") == Rules.Route.TOR
                && avNoRes.getString("rules_json", "")!! == avNoResBefore,
            "loaded=" + (avNoResLoaded?.size() ?: "null")
                + " cidr=" + (if (avNoResLoaded == null) "?" else avNoResLoaded.find("91.108.4.0/22")?.toString() ?: "null")
                + " dc91.108.4.3=" + (avNoResLoaded?.routeFor("91.108.4.3") ?: "?")
                + " builtin91.108.4.3=" + Rules.builtin().routeFor("91.108.4.3")
                + " rewritten=" + !avNoRes.getString("rules_json", "")!!.contentEquals(avNoResBefore))
    }
}