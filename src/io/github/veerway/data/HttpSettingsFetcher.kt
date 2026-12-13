package io.github.veerway.data

import io.github.veerway.domain.repository.SettingsFetcher
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * qva-rg7v: production [SettingsFetcher] - a bounded GET of the LAN settings file.
 * Always called from a runHeavy worker (MainViewModel.fetchRemoteSettings is invoked
 * inside runHeavy("settings-fetch")), never from the UI thread.
 */
class HttpSettingsFetcher : SettingsFetcher {

    override fun fetch(url: String): String {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "GET"
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.instanceFollowRedirects = true
            val code = conn.responseCode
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
            return sb.toString()
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        /** TCP connect budget - the LAN file server is either there or not */
        private const val CONNECT_TIMEOUT_MS = 5_000
        /** per-read budget - a stalled server must not pin the worker forever */
        private const val READ_TIMEOUT_MS = 10_000
        /** hard cap on the document size (a settings file is a few KB at most) */
        private const val MAX_BYTES = 1_048_576L
    }
}