package io.github.veerway.core

/**
 * The personal settings file published on the home LAN and pulled by the
 * Network tab (URL field + Fetch button). Pure core - no android.*, no sockets, no
 * live DNS in the tests (the LAN guard's resolver is injectable) - so the
 * parse/validate/merge logic is unit-testable on the plain JVM oracle.
 *
 * Accepted formats (both):
 *  1. plain rules array - the exact shape of assets/rules.json:
 *     `[{"route":"tor","domain":".claude.ai","note":"..."}, ...]`
 *  2. wrapper object - rules plus optional network-key overrides and the owner's
 *     bridge lines:
 *     `{"rules":[...], "net":{"relayHost":"...", "publicHost":"...",
 *       "torPort":9050, "tpwsPort":9889, "relayTorPort":8443, "relayTpwsPort":8445,
 *       "homeName":"myhome", "lanMode":"stop"|"redirect"},
 *       "bridges":["webtunnel [2001:db8::1]:443 <fp> url=https://front/path ver=0.0.4", ...]}`
 *
 * The "bridges" key is a plain array of full bridge lines (the assets/bridges.txt
 * format, which no longer ships in the APK). Any other shape - absent, or not an
 * array of strings - parses to null: the caller then keeps the saved bridges
 * untouched. An empty array is valid and simply merges nothing.
 *
 * JSON is read with the project's own tolerant scanners (Rules.parseJson for the
 * rule objects, a small key scanner for the net block) - the file stays hand-editable
 * on the LAN share, comments are not supported but trailing commas/whitespace are.
 *
 * Merge semantics: a remote rule whose pattern already
 * exists re-routes IN PLACE (table order is routing priority), unknown patterns are
 * appended; net keys override only the keys present in the file. A replace would
 * drop the curated builtin table whenever the file is partial - never desirable.
 */
class RemoteSettings private constructor(
    /** null when the document carries no rules at all (net-only file) */
    val rules: Rules?,
    /** null when the document carries no "net" block */
    val net: NetPatch?,
    /** Null when the "bridges" key is absent, empty or not an array of
     *  strings (a non-string shape is not an error - it just means "no bridges") */
    val bridges: List<String>?,
) {

    /** The "net" block as nullable fields: null = "key absent, keep the current value". */
    class NetPatch(
        val relayHost: String?,
        val publicHost: String?,
        val torPort: Int?,
        val tpwsPort: Int?,
        val relayTorPort: Int?,
        val relayTpwsPort: Int?,
        val homeName: String?,
        val lanMode: Config.LanMode?,
    )

    /** [base] rebound with the keys present in the patch; absent keys keep [base].
     *  withNetwork() carries torHost-follows rule, so a relayHost change
     *  moves a following torHost exactly like the Network-tab save button does. */
    fun applyNet(base: Config): Config = base.withNetwork(
        net?.relayHost ?: base.relayHost,
        net?.publicHost ?: base.publicHost,
        net?.torPort ?: base.torPort,
        net?.tpwsPort ?: base.tpwsPort,
        net?.relayTorPort ?: base.relayTorPort,
        net?.relayTpwsPort ?: base.relayTpwsPort,
        net?.homeName ?: base.homeName,
        net?.lanMode ?: base.lanMode)

    companion object {
        /**
         * Parse + validate a settings document. Throws IllegalArgumentException with a
         * specific message on any malformed input - the caller shows it verbatim as the
         * fetch-failure detail and keeps the current table/config (fallback, no crash).
         */
        @JvmStatic
        fun parse(text: String): RemoteSettings {
            val t = text.trim()
            if (t.isEmpty()) throw IllegalArgumentException("empty settings document")
            val first = t[0]
            if (first != '[' && first != '{') {
                throw IllegalArgumentException("expected a JSON array of rules or an object with \"rules\"/\"net\"")
            }
            // Rules.parseJson only understands a FLAT array of rule objects: handed the
            // wrapper it would read "rules": [...] as a key/value pair and swallow every
            // quoted token as a domain. So the rules array is extracted first and parsed
            // on its own; a bare array (the assets/rules.json shape) goes in as-is.
            val rulesText = if (first == '{') extractRulesArray(t) ?: t else t
            val parsed = Rules.parseJson(rulesText)
            val net = if (t.contains("\"net\"")) parseNet(t) else null
            val bridges = if (first == '{' && t.contains("\"bridges\"")) extractStringArray(t, "bridges") else null
            // an empty "bridges" array is a VALID document (the key was recognized,
            // there is just nothing to merge); only a document with none of the three
            // usable keys is rejected.
            if (parsed.isEmpty() && net == null && bridges == null) {
                throw IllegalArgumentException("no rules, no \"net\" and no usable \"bridges\" keys found in the document")
            }
            return RemoteSettings(if (parsed.isEmpty()) null else parsed, net, bridges)
        }

        /**
         * The LAN guard for the fetch URL: https:// is always accepted (public hosts
         * must be TLS), http:// ONLY for provably LAN-bound targets. The check is
         * resolve-based, NOT prefix-based: an IP literal is judged by its parsed
         * address, a hostname by the addresses its resolver returns - a name that
         * merely LOOKS private ("127.evil.com") is refused when it resolves outside
         * the LAN. A host that cannot be resolved fails closed: a plaintext fetch
         * must never leave the LAN.
         */
        @JvmStatic
        fun isPrivateHttpUrl(url: String): Boolean = isPrivateHttpUrl(url, ::resolveHosts)

        /** [resolve] maps a hostname to its addresses; the oracle injects a fake and
         *  production uses [resolveHosts] (real DNS). It is never consulted for IP
         *  literals, localhost or .local - those need no resolver. */
        @JvmStatic
        fun isPrivateHttpUrl(url: String, resolve: (String) -> List<java.net.InetAddress>): Boolean {
            val u = url.trim()
            if (u.startsWith("https://", ignoreCase = true)) return true
            if (!u.startsWith("http://", ignoreCase = true)) return false
            val hostPort = u.substring("http://".length).substringBefore('/')
            // bracketed IPv6 literals ("[fd00::1]:8080") keep their brackets in the
            // host:port token - strip them before parsing the address
            val host = if (hostPort.startsWith("[")) {
                val end = hostPort.indexOf(']')
                if (end < 0) return false
                hostPort.substring(1, end)
            } else {
                hostPort.substringBefore(':')
            }.lowercase()
            if (host.isEmpty()) return false
            // resolved by convention, never by DNS: the loopback alias and the mDNS
            // realm (.local is not answerable via plain DNS)
            if (host == "localhost" || host.endsWith(".local")) return true
            // An IP literal is recognized SYNTACTICALLY - a bracketed IPv6 or an IPv4
            // dotted-quad - and only then parsed. getByName() must never see a
            // hostname: for a name it resolves and judges only the FIRST address, so
            // a LAN-first/public-second name would pass here and skip the
            // all-addresses check below. A literal that fails to parse fails closed.
            if (hostPort.startsWith("[") || isIpv4Quad(host)) {
                val literal = try {
                    java.net.InetAddress.getByName(host)
                } catch (e: java.net.UnknownHostException) {
                    null
                }
                return literal != null && literal.isLanAddress()
            }
            // hostname: EVERY resolved address must be LAN-bound - a dual-stack name
            // carrying one public address would let the plaintext fetch leave the LAN
            return try {
                val addrs = resolve(host)
                addrs.isNotEmpty() && addrs.all { it.isLanAddress() }
            } catch (e: Exception) {
                false   // unresolvable fails closed
            }
        }

        /** One resolved hop of the fetch: the URL the socket must dial - the
         *  validated address pinned as an IP literal, or the original URL when
         *  no pinning is needed - plus the Host header that keeps the original
         *  origin visible to the server (null = let the URL's own host ride). */
        data class PinnedTarget(val connectUrl: String, val hostHeader: String?)

        /**
         * Resolve + validate + pin in ONE resolution - the check-then-connect
         * antidote for the LAN guard. [isPrivateHttpUrl] judges a hostname by
         * resolving it, and a subsequent URL.openConnection() resolves it AGAIN,
         * independently: a TTL-0 attacker answers the check with a LAN address
         * and the dial with a public one, and the plaintext fetch leaves the LAN.
         * This function resolves a hostname EXACTLY ONCE, requires EVERY returned
         * address to be LAN-bound (the same all-addresses rule as the guard), and
         * pins the first validated address into the returned connect URL as an
         * IP literal - the socket then never consults DNS after validation. The
         * original host[:port] token comes back as [PinnedTarget.hostHeader] so
         * the server still sees the origin it was configured with.
         *
         * Targets that are already address-bound need no pinning and come back
         * with connectUrl == url and hostHeader == null:
         *  - https:// - admitted by scheme alone (the guard's policy), and TLS
         *    needs the hostname for SNI, so pinning would break the handshake;
         *  - localhost / .local - resolved by convention, never by DNS;
         *  - IP literals - already an address, judged syntactically.
         * Anything the LAN guard would refuse (non-http scheme, empty host,
         * unresolvable hostname, any non-LAN address) comes back as null.
         */
        @JvmStatic
        fun pinLanTarget(url: String, resolve: (String) -> List<java.net.InetAddress>): PinnedTarget? {
            val u = url.trim()
            if (u.startsWith("https://", ignoreCase = true)) return PinnedTarget(u, null)
            if (!u.startsWith("http://", ignoreCase = true)) return null
            val hostPort = u.substring("http://".length).substringBefore('/')
            val path = u.substring("http://".length + hostPort.length)
            // bracketed IPv6 literals keep their brackets in the host:port token -
            // strip them before parsing the address (same shape as the guard)
            val host = if (hostPort.startsWith("[")) {
                val end = hostPort.indexOf(']')
                if (end < 0) return null
                hostPort.substring(1, end)
            } else {
                hostPort.substringBefore(':')
            }.lowercase()
            if (host.isEmpty()) return null
            if (host == "localhost" || host.endsWith(".local")) return PinnedTarget(u, null)
            if (hostPort.startsWith("[") || isIpv4Quad(host)) {
                // literal: no DNS, judged by the parsed address - fails closed
                val literal = try {
                    java.net.InetAddress.getByName(host)
                } catch (e: java.net.UnknownHostException) {
                    null
                }
                return if (literal != null && literal.isLanAddress()) PinnedTarget(u, null) else null
            }
            // hostname: resolve ONCE, EVERY address must be LAN-bound, pin the first
            val addrs = try {
                resolve(host)
            } catch (e: Exception) {
                return null   // unresolvable fails closed
            }
            if (addrs.isEmpty() || !addrs.all { it.isLanAddress() }) return null
            val addrText = addrs.first().hostAddress ?: return null
            val literalHost = if (addrText.contains(':')) "[$addrText]" else addrText
            // keep the original port (if any) behind the pinned literal
            val portSuffix = when {
                hostPort.startsWith("[") -> hostPort.substring(hostPort.indexOf(']') + 1)
                hostPort.contains(':') -> hostPort.substring(hostPort.indexOf(':'))
                else -> ""
            }
            return PinnedTarget("http://$literalHost$portSuffix$path", hostPort)
        }

        /** LAN-bound address: IPv4 loopback and RFC 1918 (via the JDK predicates),
         *  IPv6 loopback and ULA fc00::/7 (first byte fc or fd). */
        private fun java.net.InetAddress.isLanAddress(): Boolean {
            if (isLoopbackAddress || isSiteLocalAddress) return true
            val b = address
            return b.size == 16 && (b[0].toInt() and 0xFE) == 0xFC
        }

        /** The production resolver - real DNS (never touched by IP literals).
         *  Public so callers that fuse guard+dial (HttpSettingsFetcher) can inject
         *  it as their default; tests inject a fake instead. */
        fun resolveHosts(host: String): List<java.net.InetAddress> =
            java.net.InetAddress.getAllByName(host).toList()

        /** Syntactic IPv4 dotted-quad: exactly 4 numeric parts, each 0..255. The
         *  literal gate for the LAN guard - anything else is a hostname and must go
         *  through the resolver, never through getByName(). */
        private fun isIpv4Quad(host: String): Boolean {
            val parts = host.split('.')
            return parts.size == 4 && parts.all { p ->
                p.length in 1..3 && p.all { it.isDigit() } && p.toInt() <= 255
            }
        }

        /**
         * May a redirect away from [from] follow [to]? Three independent rules:
         *  - an http origin NEVER upgrades to https: a plaintext LAN server must not
         *    be able to redirect the fetch to an arbitrary public https host - the
         *    hop stays http and the LAN guard judges the target;
         *  - an https origin NEVER downgrades to plaintext http, not even to a LAN
         *    target (the hop would throw away the TLS the origin demanded);
         *  - the target itself must pass the same LAN guard as the fetch URL -
         *    every hop is re-validated, a redirect is not a free pass off-LAN.
         */
        @JvmStatic
        fun redirectAllowed(from: String, to: String): Boolean {
            val f = from.trim()
            val t = to.trim()
            if (f.startsWith("http://", ignoreCase = true) && !t.startsWith("http://", ignoreCase = true)) {
                return false
            }
            if (f.startsWith("https://", ignoreCase = true) && t.startsWith("http://", ignoreCase = true)) {
                return false
            }
            return isPrivateHttpUrl(t)
        }

        /** the substring "[...]" of the "rules" key, or null when the key is absent
         *  or its value is not an array (a wrapper may carry net-only) */
        private fun extractRulesArray(text: String): String? {
            val key = "\"rules\""
            var k = text.indexOf(key)
            while (k >= 0) {
                var j = k + key.length
                while (j < text.length && text[j].isWhitespace()) j++
                if (j < text.length && text[j] == ':') {
                    j++
                    while (j < text.length && text[j].isWhitespace()) j++
                    // the array must be the value ITSELF: an indexOf('[', j) jump
                    // would grab a bracket belonging to another key ("rules":"x"
                    // beside "bridges":[...] would return the bridges array)
                    if (j < text.length && text[j] == '[') {
                        val end = blockEnd(text, j, '[', ']')
                        if (end > j) return text.substring(j, end + 1)
                    }
                }
                k = text.indexOf(key, k + key.length)
            }
            return null
        }

        // ---- the "bridges" key: a flat array of strings ----

        /**
         * The string array behind [key], or null when the key is absent, its value
         * is not an array, or the array holds a non-string element. Bridge lines
         * carry no quote characters themselves, so the scan stays simple and any
         * odd shape degrades to null instead of throwing.
         */
        private fun extractStringArray(text: String, key: String): List<String>? {
            val k0 = "\"$key\""
            var k = text.indexOf(k0)
            while (k >= 0) {
                var j = k + k0.length
                while (j < text.length && text[j].isWhitespace()) j++
                if (j < text.length && text[j] == ':') {
                    j++
                    while (j < text.length && text[j].isWhitespace()) j++
                    if (j < text.length && text[j] == '[') {
                        val end = blockEnd(text, j, '[', ']')
                        if (end > j) return parseStringArray(text.substring(j + 1, end))
                        return null   // unbalanced array: not ours, keep the saved bridges
                    }
                    return null   // the key exists but its value is not an array
                }
                k = text.indexOf(k0, k + k0.length)
            }
            return null
        }

        /** The body of a string array; null when any element is not a quoted string. */
        private fun parseStringArray(body: String): List<String>? {
            val out = ArrayList<String>()
            var i = 0
            while (i < body.length) {
                val c = body[i]
                if (c.isWhitespace() || c == ',') { i++; continue }
                if (c != '"') return null
                i++
                val sb = StringBuilder()
                while (i < body.length && body[i] != '"') { sb.append(body[i]); i++ }
                if (i >= body.length) return null   // unterminated string literal
                i++   // closing quote
                out.add(sb.toString())
            }
            return out
        }

        // ---- the "net" block: a flat {key: value} scanner (no nesting inside "net") ----

        /** The net keys whose value is a port number - the only keys whose raw
         *  (unquoted) text is ever parsed as a number. */
        private val PORT_KEYS = setOf("torPort", "tpwsPort", "relayTorPort", "relayTpwsPort")

        private fun parseNet(text: String): NetPatch? {
            val key = "\"net\""
            var k = text.indexOf(key)
            while (k >= 0) {
                // the key must be followed by ':' - a "net" inside a rule string is not a block
                var j = k + key.length
                while (j < text.length && text[j].isWhitespace()) j++
                if (j < text.length && text[j] == ':') {
                    j++
                    while (j < text.length && text[j].isWhitespace()) j++
                    // the object must be the value ITSELF: an indexOf('{', j) jump
                    // would grab a brace belonging to another key ("net":123 beside
                    // a rule object would scan that rule object as the net block)
                    if (j < text.length && text[j] == '{') {
                        val end = blockEnd(text, j, '{', '}')
                        if (end > j) return scanKeys(text.substring(j + 1, end))
                    }
                }
                k = text.indexOf(key, k + key.length)
            }
            return null
        }

        /** index of the [close] matching the [open] bracket at [open], or -1 when
         *  unbalanced; string literals (with \\ escapes) are skipped */
        private fun blockEnd(text: String, open: Int, openCh: Char, closeCh: Char): Int {
            var depth = 0
            var inStr = false
            var p = open
            while (p < text.length) {
                val c = text[p]
                when {
                    inStr && c == '\\' -> p++
                    c == '"' -> inStr = !inStr
                    !inStr && c == openCh -> depth++
                    !inStr && c == closeCh -> {
                        depth--
                        if (depth == 0) return p
                    }
                }
                p++
            }
            return -1
        }

        private fun scanKeys(body: String): NetPatch {
            var relayHost: String? = null
            var publicHost: String? = null
            var torPort: Int? = null
            var tpwsPort: Int? = null
            var relayTorPort: Int? = null
            var relayTpwsPort: Int? = null
            var homeName: String? = null
            var lanMode: Config.LanMode? = null
            var i = 0
            while (i < body.length) {
                if (body[i] != '"') { i++; continue }
                // key string
                var p = i + 1
                val kb = StringBuilder()
                while (p < body.length && body[p] != '"') { kb.append(body[p]); p++ }
                val key = kb.toString()
                i = p + 1
                // colon
                while (i < body.length && body[i] != ':') i++
                if (i >= body.length) break
                i++
                while (i < body.length && body[i].isWhitespace()) i++
                if (i >= body.length) break
                if (body[i] == '"') {
                    var q = i + 1
                    val vb = StringBuilder()
                    while (q < body.length && body[q] != '"') { vb.append(body[q]); q++ }
                    i = q + 1
                    when (key) {
                        "relayHost" -> relayHost = vb.toString().trim()
                        "publicHost" -> publicHost = vb.toString().trim()
                        "homeName" -> homeName = vb.toString().trim()
                        "lanMode" -> lanMode = when (vb.toString().trim().lowercase()) {
                            "stop" -> Config.LanMode.STOP
                            "redirect" -> Config.LanMode.REDIRECT
                            else -> throw IllegalArgumentException(
                                "net.lanMode: expected \"stop\" or \"redirect\", got \"${vb.toString().trim()}\"")
                        }
                        // a string-form port goes through the same number check as
                        // the unquoted form - it is never silently dropped
                        "torPort" -> torPort = portValue(key, vb.toString())
                        "tpwsPort" -> tpwsPort = portValue(key, vb.toString())
                        "relayTorPort" -> relayTorPort = portValue(key, vb.toString())
                        "relayTpwsPort" -> relayTpwsPort = portValue(key, vb.toString())
                    }
                } else {
                    // raw (unquoted) value. Only the port keys are numbers; every
                    // other key ignores its value regardless of shape - a nested
                    // block is skipped whole (blockEnd) so the scan stays aligned
                    // on the commas, a scalar just runs to the next ',' or '}'.
                    if (key !in PORT_KEYS && (body[i] == '{' || body[i] == '[')) {
                        val end = blockEnd(body, i, body[i], if (body[i] == '{') '}' else ']')
                        if (end < 0) break
                        i = end + 1
                        continue
                    }
                    var j = i
                    while (j < body.length && body[j] != ',' && body[j] != '}') j++
                    val raw = body.substring(i, j).trim()
                    i = j
                    when (key) {
                        "torPort" -> torPort = portValue(key, raw)
                        "tpwsPort" -> tpwsPort = portValue(key, raw)
                        "relayTorPort" -> relayTorPort = portValue(key, raw)
                        "relayTpwsPort" -> relayTpwsPort = portValue(key, raw)
                    }
                }
            }
            requireHost("relayHost", relayHost)
            requireHost("publicHost", publicHost)
            return NetPatch(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort, homeName, lanMode)
        }

        private fun requireHost(key: String, value: String?) {
            if (value != null && value.isEmpty()) {
                throw IllegalArgumentException("net.$key: empty value")
            }
        }

        /** A port value from its quoted or raw text: numbers only (one policy
         *  for both forms), range-checked like the unquoted form always was. */
        private fun portValue(key: String, raw: String): Int {
            val text = raw.trim()
            val port = text.toIntOrNull()
                ?: throw IllegalArgumentException("net.$key: expected a number, got \"$text\"")
            return checkedPort(key, port)
        }

        private fun checkedPort(key: String, port: Int): Int {
            if (port !in 1..65535) throw IllegalArgumentException("net.$key: port out of range 1..65535, got $port")
            return port
        }
    }
}