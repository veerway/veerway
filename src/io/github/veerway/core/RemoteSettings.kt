package io.github.veerway.core

/**
 * qva-rg7v: the personal settings file published on the home LAN and pulled by the
 * Network tab (URL field + Fetch button). Pure core - no android.*, no sockets - so
 * the parse/validate/merge logic is unit-testable on the plain JVM oracle.
 *
 * Accepted formats (both):
 *  1. plain rules array - the exact shape of assets/rules.json:
 *     `[{"route":"tor","domain":".claude.ai","note":"..."}, ...]`
 *  2. wrapper object - rules plus optional network-key overrides:
 *     `{"rules":[...], "net":{"relayHost":"...", "publicHost":"...",
 *       "torPort":9050, "tpwsPort":9889, "relayTorPort":8443, "relayTpwsPort":8445,
 *       "homeName":"myhome", "lanMode":"stop"|"redirect"}}`
 *
 * JSON is read with the project's own tolerant scanners (Rules.parseJson for the
 * rule objects, a small key scanner for the net block) - the file stays hand-editable
 * on the LAN share, comments are not supported but trailing commas/whitespace are.
 *
 * Merge semantics (see .tickets/qva-rg7v.md): a remote rule whose pattern already
 * exists re-routes IN PLACE (table order is routing priority), unknown patterns are
 * appended; net keys override only the keys present in the file. A replace would
 * drop the curated builtin table whenever the file is partial - never desirable.
 */
class RemoteSettings private constructor(
    /** null when the document carries no rules at all (net-only file) */
    val rules: Rules?,
    /** null when the document carries no "net" block */
    val net: NetPatch?,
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
     *  withNetwork() carries the qva-lcxv torHost-follows rule, so a relayHost change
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
            if (parsed.isEmpty() && net == null) {
                throw IllegalArgumentException("no rules and no \"net\" keys found in the document")
            }
            return RemoteSettings(if (parsed.isEmpty()) null else parsed, net)
        }

        /**
         * The LAN guard for the fetch URL: https:// is always accepted (public hosts
         * must be TLS), http:// ONLY for LAN-shaped targets - loopback, RFC 1918
         * ranges, localhost and .local (mDNS). A public http:// URL is refused before
         * any socket is opened: a plaintext fetch must never leave the LAN.
         */
        @JvmStatic
        fun isPrivateHttpUrl(url: String): Boolean {
            val u = url.trim()
            if (u.startsWith("https://", ignoreCase = true)) return true
            if (!u.startsWith("http://", ignoreCase = true)) return false
            val hostPort = u.substring("http://".length).substringBefore('/')
            val host = hostPort.substringBefore(':').lowercase()
            if (host.isEmpty()) return false
            if (host == "localhost" || host.endsWith(".local")) return true
            if (host.startsWith("127.") || host.startsWith("10.") || host.startsWith("192.168.")) return true
            if (host.startsWith("172.")) {
                val second = host.removePrefix("172.").substringBefore('.').toIntOrNull()
                if (second != null && second in 16..31) return true
            }
            return false
        }

        /** the substring "[...]" of the "rules" key, or null when the key is absent
         *  (a wrapper may carry net-only) */
        private fun extractRulesArray(text: String): String? {
            val key = "\"rules\""
            var k = text.indexOf(key)
            while (k >= 0) {
                var j = k + key.length
                while (j < text.length && text[j].isWhitespace()) j++
                if (j < text.length && text[j] == ':') {
                    val open = text.indexOf('[', j)
                    if (open >= 0) {
                        val end = blockEnd(text, open, '[', ']')
                        if (end > open) return text.substring(open, end + 1)
                    }
                }
                k = text.indexOf(key, k + key.length)
            }
            return null
        }

        // ---- the "net" block: a flat {key: value} scanner (no nesting inside "net") ----

        private fun parseNet(text: String): NetPatch? {
            val key = "\"net\""
            var k = text.indexOf(key)
            while (k >= 0) {
                // the key must be followed by ':' - a "net" inside a rule string is not a block
                var j = k + key.length
                while (j < text.length && text[j].isWhitespace()) j++
                if (j < text.length && text[j] == ':') {
                    val open = text.indexOf('{', j)
                    if (open >= 0) {
                        val end = blockEnd(text, open, '{', '}')
                        if (end > open) return scanKeys(text.substring(open + 1, end))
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
                    }
                } else {
                    // raw value up to the next ',' or '}' - numbers only, kept as text
                    var j = i
                    while (j < body.length && body[j] != ',' && body[j] != '}') j++
                    val raw = body.substring(i, j).trim()
                    i = j
                    val port = raw.toIntOrNull()
                        ?: throw IllegalArgumentException("net.$key: expected a number, got \"$raw\"")
                    when (key) {
                        "torPort" -> torPort = checkedPort(key, port)
                        "tpwsPort" -> tpwsPort = checkedPort(key, port)
                        "relayTorPort" -> relayTorPort = checkedPort(key, port)
                        "relayTpwsPort" -> relayTpwsPort = checkedPort(key, port)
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

        private fun checkedPort(key: String, port: Int): Int {
            if (port !in 1..65535) throw IllegalArgumentException("net.$key: port out of range 1..65535, got $port")
            return port
        }
    }
}