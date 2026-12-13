package io.github.veerway

import io.github.veerway.core.DnsResolver
import io.github.veerway.transport.Socks5

/** qva-7ndu: interactive probe (never an oracle gate) - DNS + tpws socks path sanity
 *  printout against a local relay. Migrated from Debug.java verbatim. */
object Debug {
    @JvmStatic
    fun main(a: Array<String>) {
        val ip = DnsResolver.queryDns("127.0.0.1", 5353, "claude.ai")
        println("queryDns direct -> $ip")

        val s = Socks5("127.0.0.1", 9889).connect("discord.com", 443)
        println("tpws socks connected: " + s.isConnected)
        val buf = ByteArray(4096)
        val n = s.getInputStream().read(buf)
        println(
            "first bytes from tpws path: n=$n hex=" +
                (if (n > 0) java.util.Arrays.toString(java.util.Arrays.copyOf(buf, minOf(n, 16))) else "-")
        )
        s.close()
    }
}