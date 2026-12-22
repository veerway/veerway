package io.github.veerway.core

import android.content.Context
import android.content.SharedPreferences
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A routing rule = the analogue of a switchy.action section in Privoxy.
 * Rule order matters: the LAST match wins (like in Privoxy).
 */
class Rules {

    enum class Route { DIRECT, TOR, TPWS, RELAY_TOR, RELAY_TPWS }

    class Rule {
        @JvmField var route: Route      // changed from the UI table
        @JvmField val pattern: String   // "discord.com" or ".discord.com"
        @JvmField val note: String      // optional reason (like a comment in switchy.action)

        constructor(r: Route, p: String, n: String?) {
            route = r
            pattern = p
            note = n ?: ""
        }

        override fun toString(): String = "$pattern -> ${Rules.routeName(route)}"
    }

    // Tunnel workers (TCP/UDP/DNS pools) read via routeFor()/all() while the UI writes
    // (RulesUseCase, AutoPilot): a plain ArrayList let a concurrent add/remove surface as
    // ConcurrentModificationException mid-iteration. COW makes every read (iterator or
    // snapshot) safe against concurrent writes; the table is small and read-heavy, so the
    // copy-on-write cost is negligible. var, not val: replaceAll() swaps the whole list
    // in ONE volatile store - a clear()+addAll() pair would leave readers an empty-table
    // window in between (routeFor() would fall through to DIRECT).
    @Volatile
    private var rules = CopyOnWriteArrayList<Rule>()

    /** route names for the dropdown list and JSON */
    companion object {
        @JvmField val ALL_ROUTES = arrayOf(Route.DIRECT, Route.TOR, Route.TPWS, Route.RELAY_TOR, Route.RELAY_TPWS)
        @JvmField val ROUTE_LABELS = arrayOf(
            "direct (напрямую)", "tor (SOCKS 9050)", "tpws (SOCKS 9889)",
            "sni-релей -> tor (8443)", "sni-релей -> tpws (8445)"
        )

        @JvmStatic
        fun routeName(r: Route): String = when (r) {
            Route.TOR -> "tor"
            Route.TPWS -> "tpws"
            Route.RELAY_TOR -> "relay_tor"
            Route.RELAY_TPWS -> "relay_tpws"
            else -> "direct"
        }

        /** Matching a host against a pattern, Privoxy-compatible: domain or CIDR (IPv4). */
        private fun matches(host: String, pattern: String): Boolean {
            val h = host.lowercase()
            val p = pattern.lowercase()
            if (p.contains('/')) {
                val parts = p.split('/')
                if (parts.size == 2) {
                    val bits = parts[1].toIntOrNull()
                    val net = ipv4(parts[0])
                    if (net >= 0 && bits != null && bits in 0..32) {
                        val ip = ipv4(h)
                        if (ip >= 0) {
                            val mask = (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
                            return (net and mask) == (ip and mask)
                        }
                    }
                }
                // shortcut: malformed CIDR ("abc/8", "/20", "/33") or a hostname host falls
                // through to the domain path below, where such a pattern can never match.
            }
            if (p.startsWith(".")) {
                val s = p.substring(1)
                return h == s || h.endsWith("." + s)
            }
            return h == p || h.endsWith("." + p)
        }

        /** "a.b.c.d" -> number (4 octets of 8 bits); -1 if this is not an IPv4 literal (hostname, IPv6). */
        private fun ipv4(s: String): Long {
            val octets = s.split('.')
            if (octets.size != 4) return -1L
            var v = 0L
            for (o in octets) {
                val d = o.toLongOrNull()
                if (d == null || d < 0 || d > 255) return -1L
                v = v * 256 + d
            }
            return v
        }

        @JvmStatic
        fun builtin(): Rules = RulesBuiltin.builtin()

        // ---- The saved table, ONE reader for MainActivity and TunnelService ----
        // The store was renamed to veerway WITHOUT migration - nothing was ever
        // published, and test devices get uninstall+install anyway (the signing key changed).
        // The KEY names below are the on-disk names of every existing install; renaming them
        // would orphan the user's table and put the tunnel back on the builtin 23.
        const val PREF_STORE = "veerway"
        const val PREF_RULES = "rules_json"
        const val PREF_TG_CIDRS_MERGED = "tg_cidrs_merged"

        /** the store MainActivity writes and TunnelService must read - one call, one name */
        @JvmStatic
        fun prefs(ctx: Context): SharedPreferences = ctx.getSharedPreferences(PREF_STORE, 0)

        /** A table saved BEFORE the Telegram CIDR rows shipped is never re-read from
         *  the asset, so that install keeps DIRECT-routed DC IPs forever. Merged exactly once:
         *  the pref flag (not a content scan) means a CIDR rule the user deletes afterwards
         *  stays deleted instead of resurrecting on the next launch. */
        @JvmStatic
        fun mergeTgCidrs(prefs: SharedPreferences, r: Rules) {
            if (prefs.getBoolean(PREF_TG_CIDRS_MERGED, false)) return
            var added = 0
            for (b in builtin().all()) {
                if (b.pattern.contains("/") && r.find(b.pattern) == null) {   // only CIDR rows carry '/'
                    r.add(b.route, b.pattern, b.note)
                    added++
                }
            }
            prefs.edit().putBoolean(PREF_TG_CIDRS_MERGED, true)
                    .putString(PREF_RULES, r.toJson()).apply()
            if (added > 0) Log.log("добавлено $added CIDR-правил Telegram в сохранённую таблицу")
        }

        /** MainActivity calls it in loadRules(), TunnelService in onStartCommand when
         *  nobody pushed pendingRules (boot, restart after kill, AutoPilot rebuild) - without that
         *  read the whole window runs on the builtin 23. null = nothing usable was ever saved,
         *  which each caller resolves its own way (asset vs builtin). */
        @JvmStatic
        fun loadSaved(prefs: SharedPreferences): Rules? {
            val saved = prefs.getString(PREF_RULES, null)
            if (saved == null || saved.isEmpty()) return null
            val r = parseJson(saved)
            if (r.isEmpty()) return null
            mergeTgCidrs(prefs, r)
            return r
        }

        /**
         * Parsing JSON of the form:
         * [{"route":"tor","domains":[".claude.ai"],"note":"geo-block"}, ...]
         * or {"route":"tpws","domain":"discord.com"}
         */
        @JvmStatic
        fun parseJson(text: String): Rules {
            val rs = Rules()
            val toks = tokenize(text)
            var i = 0
            while (i < toks.size) {
                val t = toks[i]
                if (t.type != "{") {
                    i += 1
                    continue
                }
                var route: Route? = null
                val domains = ArrayList<String>()
                var note = ""
                i += 1
                while (i < toks.size && toks[i].type != "}") {
                    if (toks[i].type != "\"") {
                        i += 1
                        continue
                    }
                    val key = toks[i].value
                    if (i + 1 >= toks.size || toks[i + 1].type != ":") {
                        i += 1
                        continue
                    }
                    i += 2
                    if (i >= toks.size) break
                    val value = toks[i]
                    if (value.type == "\"") {
                        if (key == "route") route = routeFromName(value.value)
                        else if (key == "domain" || key == "domains" || key == "pattern") domains.add(value.value)
                        else if (key == "note") note = value.value
                        i += 1
                    } else if (value.type == "[") {
                        // only the domain keys may collect array elements: an array under any
                        // other key (note, ...) is metadata, not a domain list
                        val domainKey = key == "domain" || key == "domains" || key == "pattern"
                        i += 1
                        while (i < toks.size && toks[i].type != "]") {
                            if (domainKey && toks[i].type == "\"") domains.add(toks[i].value)
                            i += 1
                        }
                        i += 1 // ']'
                    } else {
                        i += 1
                    }
                }
                i += 1 // '}'
                if (route != null) for (d in domains) rs.add(route, d, note)
            }
            return rs
        }

        /**
         * Direct import of switchy.action from the server.
         * {+forward-override{forward .}} -> DIRECT
         * {+forward-override{forward-socks5 ...9889 .}} -> TPWS
         * {+forward-override{forward-socks5t ...9050 .}} -> TOR
         * without override ({-block} etc.) -> DIRECT (we just remove the block)
         */
        @JvmStatic
        fun parseSwitchyAction(text: String): Rules {
            val rs = Rules()
            var pending: Route? = null
            for (line in text.split("\n")) {
                val l = line.trim()
                if (l.isEmpty() || l.startsWith("#")) continue
                if (l.startsWith("{")) {
                    val lower = l.lowercase()
                    if (lower.contains("forward-override")) {
                        pending = when {
                            // tied to the shipped tpws port (Config is the single source):
                            // the rule text carries that port after forward-socks5 ...
                            lower.contains(Config.DEFAULT_TPWS_PORT.toString()) -> Route.TPWS
                            lower.contains("socks5") || lower.contains("tor") -> Route.TOR
                            else -> Route.DIRECT
                        }
                    } else {
                        pending = Route.DIRECT // -block / -filter: the domain stays direct
                    }
                    continue
                }
                if (pending != null) rs.add(pending, l, "switchy.action")
            }
            return rs
        }

        private class Token(val type: String, val value: String)

        private fun tokenize(s: String): List<Token> {
            val out = ArrayList<Token>()
            var i = 0
            val n = s.length
            while (i < n) {
                val c = s[i]
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                    i += 1
                    continue
                }
                if (c == '{' || c == '}' || c == '[' || c == ']' || c == ':') {
                    out.add(Token(c.toString(), ""))
                    i += 1
                } else if (c == '"') {
                    var j = i + 1
                    val sb = StringBuilder()
                    while (j < n) {
                        val d = s[j]
                        if (d == '\\') {
                            if (j + 1 < n) {
                                sb.append(s[j + 1])
                                j += 2
                                continue
                            }
                        }
                        if (d == '"') break
                        sb.append(d)
                        j += 1
                    }
                    out.add(Token("\"", sb.toString()))
                    i = j + 1
                } else {
                    var j = i
                    while (j < n && s[j] != ',' && s[j] != '}' && s[j] != ']') j += 1
                    val raw = s.substring(i, j).trim()
                    if (raw.isNotEmpty()) out.add(Token("raw", raw))
                    i = j
                    if (i < n && s[i] == ',') i += 1
                }
            }
            return out
        }

        private fun routeFromName(s: String): Route {
            val l = s.lowercase()
            if (l.contains("relay_tor") || l.contains("relay-tor")) return Route.RELAY_TOR
            if (l.contains("relay_tpws") || l.contains("relay-tpws")) return Route.RELAY_TPWS
            if (l.contains("tpws") || l.contains("desync") || l.contains("zapret")) return Route.TPWS
            if (l.contains("tor")) return Route.TOR
            return Route.DIRECT
        }
    }

    /** Like routeFor(): the last matching rule wins (privoxy semantics). */
    fun find(pattern: String): Rule? {
        var found: Rule? = null
        for (r in rules) if (r.pattern.equals(pattern, ignoreCase = true)) found = r
        return found
    }

    fun removeRule(rule: Rule?) {
        if (rule != null) rules.remove(rule)
    }

    /** Undo support - re-insert a rule at an exact position; table order is
     *  routing priority (last match wins), so undo must restore the slot, not append. */
    fun insertAt(index: Int, rule: Rule) {
        val list = rules   // one capture: size-check and insert must hit the same generation
        list.add(index.coerceIn(0, list.size), rule)
    }

    fun clear() { rules.clear() }

    /** Atomic whole-table replacement - ONE swap of the backing list, so a concurrent
     *  routeFor()/all() reader sees either the whole old table or the whole new one,
     *  never the empty window a clear()+addAll() pair leaves between its two ops. */
    fun replaceAll(snapshot: List<Rule>) { rules = CopyOnWriteArrayList(snapshot) }

    /** Round-trip: UI rules -> JSON that parseJson() reads */
    fun toJson(): String {
        val table = rules   // one capture: the empty-check and the loop must see the same generation
        if (table.isEmpty()) return "[]"
        val sb = StringBuilder("[\n")
        for (r in table) {
            sb.append("  {\"route\":\"").append(routeName(r.route))
                .append("\",\"domain\":\"").append(esc(r.pattern))
                .append("\",\"note\":\"").append(esc(r.note))
                .append("\"},\n")
        }
        sb.setLength(sb.length - 2)   // drop the ",\n" of the last one
        sb.append("\n]")
        return sb.toString()
    }

    private fun esc(s: String?): String =
        if (s == null) "" else s.replace("\\", "\\\\").replace("\"", "\\\"")

    fun add(r: Route, pattern: String, note: String?) {
        val p = pattern.trim()
        if (p.isEmpty() || p.startsWith("#")) return
        rules.add(Rule(r, p, note?.trim()))
    }

    fun size(): Int = rules.size

    fun isEmpty(): Boolean = rules.isEmpty()

    fun addAll(rs: List<Rule>) { rules.addAll(rs) }

    /** Snapshot, never the live list: a caller iterating the result must not observe a
     *  UI-thread mutation mid-iteration (CME or an inconsistent half-updated view). */
    fun all(): List<Rule> = rules.toList()

    /** last-match-wins, like in Privoxy. The COW iterator walks a frozen array snapshot,
     *  so a concurrent UI write can neither throw CME here nor reorder this lookup. */
    fun routeFor(host: String): Route {
        var best = Route.DIRECT
        for (r in rules) {
            if (matches(host, r.pattern)) best = r.route
        }
        return best
    }
}
