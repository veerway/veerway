package io.github.veerway.transport

import android.content.Context
import android.content.SharedPreferences
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * Bridges are no longer fixed in assets/bridges.txt: the user edits them in the
 * app (Tor tab). Edited bridges live in SharedPreferences; assets/bridges.txt is
 * only the seed used on the first run.
 */
class BridgeStore {

    /**
     * What a probe learned about a front (tic-0022): it never answered, it
     * answered but refuses the upgrade, or it is ready for tor.
     */
    enum class ProbeState { UNREACHABLE, REJECTS, READY }

    companion object {
        private const val PREF = "veerway-bridges"
        private const val KEY = "text"

        @JvmStatic
        fun loadRaw(ctx: Context, seedAsset: String): String {
            val sp: SharedPreferences = ctx.getSharedPreferences(PREF, 0)
            val saved = sp.getString(KEY, null)
            val seed = readAsset(ctx, seedAsset)
            if (saved == null || saved.trim().isEmpty()) return seed
            // fresh seed lines whose fingerprint is not in the edited list are added
            // automatically — front bridges die regularly
            val merged = StringBuilder(saved)
            for (line in seed.split("\n")) {
                val fp = fingerprint(line)
                if (fp == null) continue
                if (saved.lowercase().contains(fp)) continue
                merged.append("\n").append(line)
            }
            return merged.toString()
        }

        /** apply(), not commit(): the click must not wait for an fsync (tic-0011). */
        @JvmStatic
        fun saveRaw(ctx: Context, text: String) {
            ctx.getSharedPreferences(PREF, 0).edit().putString(KEY, text).apply()
        }

        @JvmStatic
        fun loadBridges(ctx: Context, seedAsset: String): List<String> = Bridges.parse(loadRaw(ctx, seedAsset))

        private const val CONNECT_TIMEOUT = 5000
        private const val READ_TIMEOUT = 8000
        // qva-dzi8: fetchFresh()'s HTTP budgets - wider than the probe ones above because the
        // bridge mirrors are third-party raw files, not the relay itself.
        private const val FETCH_CONNECT_TIMEOUT_MS = 10000
        private const val FETCH_READ_TIMEOUT_MS = 15000

        /** Reachability of every bridge from the phone (without tor): the real HTTP
         *  upgrade handshake for webtunnel, plain TCP for the other transports. */
        @JvmStatic
        fun probe(bridges: List<String>): String {
            val sb = StringBuilder()
            var i = 0
            for (b in bridges) {
                i++
                val host = frontHost(b)
                val port = frontPort(b)
                if (host == null) {
                    sb.append(i).append(": неопознанный формат — пропущен\n")
                    continue
                }
                sb.append(i).append(": ").append(b.split(" ")[0]).append(" ").append(host).append(":").append(port)
                    .append(stateLabel(probeHandshake(b))).append('\n')
            }
            return if (sb.length == 0) "мостов нет" else sb.toString()
        }

        /** The wording in the bridge status list - three states, not ok/unavailable. */
        @JvmStatic
        fun stateLabel(st: ProbeState): String = when (st) {
            ProbeState.READY -> " — доступен"
            ProbeState.REJECTS -> " — порт открыт, handshake отвергнут"
            else -> " — НЕдоступен"
        }

        /**
         * tic-0022: an open port is not a usable bridge — a webtunnel front can answer
         * 404/403 to the upgrade and tor will fail. webtunnel lines get the actual
         * TLS + upgrade handshake on frontHost():frontPort(); obfs4/snowflake keep
         * the TCP check. The socket is closed on every path (tic-0017).
         */
        @JvmStatic
        fun probeHandshake(bridge: String): ProbeState {
            val host = frontHost(bridge)
            val port = frontPort(bridge)
            if (host == null) return ProbeState.UNREACHABLE
            if (!isWebtunnel(bridge)) {
                return if (tcpOpen(host, port, CONNECT_TIMEOUT)) ProbeState.READY else ProbeState.UNREACHABLE
            }
            var raw: Socket? = null
            var tls: javax.net.ssl.SSLSocket? = null
            try {
                raw = Socket()
                raw.soTimeout = READ_TIMEOUT   // bounds the TLS handshake too
                raw.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT)
                tls = WebtunnelProxy.wrapTls(raw, host, port)
                tls.soTimeout = READ_TIMEOUT
                return handshake(tls, host, frontPath(bridge))
            } catch (e: Exception) {
                return ProbeState.UNREACHABLE
            } finally {
                close(tls)   // closing the TLS socket closes the raw one
                close(raw)
            }
        }

        /**
         * The header decision on a socket that is already connected — TLS-wrapped on
         * the phone, plain loopback in the oracle. A front that never answers the
         * upgrade at all cannot carry a tunnel either.
         */
        @JvmStatic
        fun handshake(s: Socket, host: String, path: String): ProbeState {
            try {
                s.outputStream.write(WebtunnelProxy.upgradeRequest(host, path).toByteArray(StandardCharsets.UTF_8))
                val headers: String? = WebtunnelProxy.readHeaders(s.inputStream)
                if (headers == null) return ProbeState.UNREACHABLE
                return if (WebtunnelProxy.upgradeAccepted(headers)) ProbeState.READY else ProbeState.REJECTS
            } catch (e: Exception) {
                return ProbeState.UNREACHABLE
            }
        }

        private fun isWebtunnel(bridge: String): Boolean {
            val t = bridge.trim().split(Regex("\\s+"))[0]
            return t == "webtunnel" || t == "[webtunnel]"
        }

        private fun close(s: Socket?) {
            if (s == null) return
            try {
                s.close()
            } catch (ignored: Exception) {
            }
        }

        /**
         * Host a bridge connects to: the webtunnel front for webtunnel lines, the
         * obfs4 host for obfs4, the bracketed IPv6 as a fallback.
         * "url=https://" is exactly 12 characters; slicing 10 used to leave
         * "//host/path", so the "host" became the bridge's IPv6 literal and probe
         * always reported the "unavailable" label.
         */
        @JvmStatic
        fun frontHost(bridge: String): String? {
            val parts = bridge.trim().split(Regex("\\s+"))
            val transport = parts[0]
            if (transport == "webtunnel" || transport == "[webtunnel]") {
                for (p in parts) {
                    if (p.startsWith("url=https://")) {
                        val u = p.substring(12)
                        val slash = u.indexOf('/')
                        return if (slash >= 0) u.substring(0, slash) else u
                    }
                }
                for (p in parts) {
                    if (p.startsWith("[")) {
                        val end = p.indexOf(']')
                        if (end > 1) return p.substring(1, end)
                    }
                }
                return if (parts.size > 1) parts[1] else null
            }
            if (parts.size > 1) {
                val hp = parts[1]
                val colon = hp.lastIndexOf(':')
                return if (colon > 0) hp.substring(0, colon) else hp
            }
            return null
        }

        /**
         * tic-0014: the webtunnel path is a case-sensitive secret. It must never be
         * lower-cased — the nginx fronts answer 404 for a lower-case path.
         */
        @JvmStatic
        fun frontPath(bridge: String): String {
            for (p in bridge.trim().split(Regex("\\s+"))) {
                if (p.startsWith("url=https://")) {
                    val u = p.substring(12)
                    val slash = u.indexOf('/')
                    return if (slash >= 0) u.substring(slash) else ""
                }
            }
            return ""
        }

        /** 40-hex fingerprint of a bridge line, or null when absent. */
        @JvmStatic
        fun fingerprint(bridge: String): String? {
            val m: Matcher = Pattern.compile("\\b[0-9a-f]{40}\\b", Pattern.CASE_INSENSITIVE)
                .matcher(bridge.lowercase())
            return if (m.find()) m.group() else null
        }

        /**
         * Front port. tic-0019: a webtunnel front is NOT always on 443 — real bridge
         * lines carry the port in the URL (url=https://host:8443/path) or in the
         * bridge's own host:port field. The URL wins, then the line, then 443.
         */
        @JvmStatic
        fun frontPort(bridge: String): Int {
            val parts = bridge.trim().split(Regex("\\s+"))
            val transport = parts[0]
            if (transport == "webtunnel" || transport == "[webtunnel]") {
                for (p in parts) {
                    if (p.startsWith("url=https://")) {
                        val u = p.substring(12)
                        val slash = u.indexOf('/')
                        val fromUrl = portOf(if (slash >= 0) u.substring(0, slash) else u)
                        if (fromUrl > 0) return fromUrl
                        if (parts.size > 1) {
                            val fromLine = portOf(parts[1])
                            if (fromLine > 0) return fromLine
                        }
                        return 443
                    }
                }
                if (parts.size > 1) {
                    val fromLine = portOf(parts[1])
                    if (fromLine > 0) return fromLine
                }
                return 443
            }
            if (parts.size > 1) {
                val p = portOf(parts[1])
                return if (p > 0) p else 9130   // obfs4 default, as before
            }
            return 443
        }

        /** Trailing port of "host:port" or "[v6]:port"; -1 when there is none. */
        private fun portOf(hp: String): Int {
            val colon = hp.lastIndexOf(':')
            if (colon <= 0) return -1
            return try {
                val p = Integer.parseInt(hp.substring(colon + 1))
                if (p > 0 && p <= 65535) p else -1
            } catch (ignored: NumberFormatException) {
                -1
            }
        }

        private fun tcpOpen(host: String, port: Int, timeoutMs: Int): Boolean = try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
                true
            }
        } catch (e: Exception) {
            false
        }

        private fun readAsset(ctx: Context, name: String): String {
            try {
                BufferedReader(InputStreamReader(ctx.assets.open(name), "UTF-8")).use { r ->
                    val sb = StringBuilder()
                    while (true) {
                        val line = r.readLine() ?: break
                        sb.append(line).append('\n')
                    }
                    return sb.toString()
                }
            } catch (e: Exception) {
                return ""
            }
        }

        /** Fresh bridges: the official source first, then the mirrors (updated hourly). */
        @JvmStatic
        fun fetchFresh(webtunnel: Boolean): String {
            val urls = if (webtunnel)
                arrayOf(
                    "https://bridges.torproject.org/bridges?transport=webtunnel&count=5",
                    "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/master/bridge/webtunnel_tested.txt",
                    "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/master/bridge/webtunnel.txt"
                )
            else
                arrayOf(
                    "https://bridges.torproject.org/bridges?transport=obfs4&count=5",
                    "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/master/bridge/obfs4_tested.txt",
                    "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/master/bridge/obfs4.txt"
                )
            for (url in urls) {
                try {
                    val c: HttpURLConnection = URL(url).openConnection() as HttpURLConnection
                    c.setRequestProperty("User-Agent", "Mozilla/5.0 (compatible; veerway/1.0)")
                    c.connectTimeout = FETCH_CONNECT_TIMEOUT_MS
                    c.readTimeout = FETCH_READ_TIMEOUT_MS
                    if (c.responseCode != 200) continue
                    BufferedReader(InputStreamReader(c.inputStream, "UTF-8")).use { r ->
                        val all = StringBuilder()
                        while (true) {
                            val line = r.readLine() ?: break
                            all.append(line).append('\n')
                        }
                        val out = ArrayList<String>()
                        val m = Pattern.compile("(obfs4|webtunnel|snowflake)\\s+[^\\n]*").matcher(all.toString())
                        while (m.find()) {
                            val g = m.group(0)
                            if (g != null) out.add(g)   // group() is never null after find()
                        }
                        if (out.isNotEmpty()) return out.joinToString("\n")
                    }
                } catch (ignored: Exception) {
                }
            }
            return ""
        }
    }
}
