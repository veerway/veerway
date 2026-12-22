package io.github.veerway.data

import io.github.veerway.core.RemoteSettings
import io.github.veerway.domain.repository.SettingsFetcher
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * Production [SettingsFetcher] - a bounded GET of the LAN settings file.
 * Always called from a runHeavy worker (MainViewModel.fetchRemoteSettings is invoked
 * inside runHeavy("settings-fetch")), never from the UI thread.
 *
 * Redirects are followed MANUALLY: every hop - including the very first URL - is
 * re-validated with the same LAN guard the ViewModel applies up-front, an https
 * origin never downgrades to plaintext http, and the hop count is capped.
 * HttpURLConnection's automatic redirect would carry the fetch to an arbitrary
 * (possibly public, possibly plaintext) target with no re-validation at all.
 *
 * The guard and the dial are fused into ONE resolution
 * ([RemoteSettings.pinLanTarget]): checking a hostname and then letting
 * [URL.openConnection] resolve it AGAIN would leave a check-then-connect TOCTOU -
 * a TTL-0 attacker answers the guard with a LAN address and the dial with a
 * public one, and the plaintext fetch leaves the LAN. The pinned connect URL
 * carries the validated address as an IP literal, so the socket never consults
 * DNS after validation; the original host[:port] rides along as the Host header.
 */
class HttpSettingsFetcher(
    /** the resolver the LAN guard/pin consults - production uses real DNS
     *  ([RemoteSettings.resolveHosts]), tests inject a fake */
    private val resolve: (String) -> List<InetAddress> = { host -> RemoteSettings.resolveHosts(host) }
) : SettingsFetcher {

    override fun fetch(url: String): String {
        var current = url
        var hops = 0
        while (true) {
            // guard EVERY hop AND pin the validated address in the SAME single
            // resolution: the socket dials the returned literal, never a second
            // DNS answer an attacker could rebind between check and connect
            val target = RemoteSettings.pinLanTarget(current, resolve)
                ?: throw IOException("refusing non-LAN target: $current")
            val conn = URL(target.connectUrl).openConnection() as HttpURLConnection
            target.hostHeader?.let { conn.setRequestProperty("Host", it) }
            val body: String
            val location: String?
            try {
                conn.requestMethod = "GET"
                conn.connectTimeout = CONNECT_TIMEOUT_MS
                conn.readTimeout = READ_TIMEOUT_MS
                conn.instanceFollowRedirects = false   // re-validate every hop ourselves
                val code = conn.responseCode
                if (code in 300..399) {
                    // a redirect: the target is re-validated below, the body is never read
                    location = conn.getHeaderField("Location")
                        ?: throw IOException("HTTP $code without a Location header")
                    body = ""
                } else {
                    location = null
                    if (code !in 200..299) throw IOException("HTTP $code")
                    // a settings file is small by design; refuse anything absurd before reading it
                    val len = conn.contentLengthLong
                    if (len > MAX_BYTES) throw IOException("document too large (over $MAX_BYTES bytes)")
                    val sb = StringBuilder()
                    conn.inputStream.bufferedReader(Charsets.UTF_8).use { r ->
                        val buf = CharArray(4096)
                        var total = 0L
                        while (true) {
                            val n = r.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > MAX_BYTES) throw IOException("document too large (over $MAX_BYTES bytes)")
                            sb.append(buf, 0, n)
                        }
                    }
                    body = sb.toString()
                }
            } finally {
                conn.disconnect()
            }
            if (location == null) return body
            if (hops >= MAX_REDIRECTS) throw IOException("too many redirects (over $MAX_REDIRECTS)")
            hops++
            // resolve the target against the CURRENT url (Location may be relative)
            val next = URL(URL(current), location).toString()
            // scheme-downgrade + off-LAN pre-check for the hop; the all-LAN judging
            // happens again in pinLanTarget below, on the resolution the socket
            // actually uses - a rebind here cannot move the dial off the LAN
            if (!RemoteSettings.redirectAllowed(current, next)) {
                throw IOException("refusing redirect to a non-LAN or downgraded target: $next")
            }
            current = next
        }
    }

    companion object {
        /** TCP connect budget - the LAN file server is either there or not */
        private const val CONNECT_TIMEOUT_MS = 5_000
        /** per-read budget - a stalled server must not pin the worker forever */
        private const val READ_TIMEOUT_MS = 10_000
        /** hard cap on the document size (a settings file is a few KB at most) */
        private const val MAX_BYTES = 1_048_576L
        /** redirect hop cap - a looping server must not pin the worker forever */
        private const val MAX_REDIRECTS = 5
    }
}