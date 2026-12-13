package io.github.veerway.transport

import java.util.ArrayList

/**
 * Parser for bridges (bridges.txt / Bridge=...) in the same format as in
 * /etc/nixos/configuration.nix on the server: obfs4, snowflake, webtunnel.
 */
object Bridges {

    // qva-xkld: bridge type keywords are matched case-insensitively - real-world bridge
    // lists mix "webtunnel" and "Webtunnel". The original line is kept verbatim for the
    // downstream consumers - only the keyword acceptance is case-insensitive.
    private val TYPE_RE =
        Regex("^(obfs4|snowflake|webtunnel|\\[webtunnel\\])\\s+\\S+.*", RegexOption.IGNORE_CASE)

    // qva-xkld: the obfs4 certificate fingerprint is 40 hex chars (what obfs4-server's
    // GetPluggableTransports prints). Case-insensitive, the same convention as
    // BridgeStore.fingerprint - tor prints it uppercase, seed files mix cases.
    private val OBFS4_FP_RE = Regex("^[0-9a-f]{40}$", RegexOption.IGNORE_CASE)

    private val WHITESPACE_RE = Regex("\\s+")

    @JvmStatic
    fun parse(text: String?): List<String> {
        val out = ArrayList<String>()
        if (text == null) return out
        for (line in text.split("\n")) {
            var l = line.trim()
            if (l.isEmpty() || l.startsWith("#")) continue
            if (l.startsWith("Bridge=")) l = l.substring(7).trim()
            // filter: only valid bridges (transport + address:port + fingerprint);
            // lines like "obfs4 exec ${pkgs.obfs4}/bin/lyrebird" are ClientTransportPlugin, not a bridge
            if (!l.matches(TYPE_RE) || l.contains("exec")) continue
            // qva-xkld: an obfs4 bridge without a valid 40-hex fingerprint is unusable -
            // drop it here instead of handing tor a line it would reject at bootstrap.
            // The fingerprint is the third token: "obfs4 <addr:port> <fingerprint> ...".
            val tok = l.split(WHITESPACE_RE)
            if (tok[0].equals("obfs4", ignoreCase = true)
                && !OBFS4_FP_RE.matches(tok.getOrElse(2) { "" })) continue
            if (!out.contains(l)) out.add(l)
        }
        return out
    }

    @JvmStatic
    fun summary(b: List<String>): String {
        var obfs4 = 0
        var snow = 0
        var web = 0
        for (x in b) {
            if (x.startsWith("obfs4")) obfs4++
            else if (x.startsWith("snowflake")) snow++
            else web++
        }
        return "мосты: " + b.size + " (obfs4=" + obfs4 + ", snowflake=" + snow + ", webtunnel=" + web + ")"
    }
}
