package io.github.veerway

import io.github.veerway.transport.Socks5
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import java.nio.file.Files
import java.nio.file.Path

/** qva-7ndu: interactive probe (never an oracle gate) - a real ClientHello through the
 *  local tpws socks path vs a direct TLS handshake. From TpwsProbe.java.
 *  The unused `hello` string the Java copy read is dropped (dead code). */
object TpwsProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        val ch = Files.readAllBytes(Path.of("test/clienthello.bin"))
        for (host in arrayOf("discord.com", "www.snapchat.com", "web.snapchat.com")) {
            println("=== $host ===")
            // 1) SOCKS5 -> tpws, send a real ClientHello, look at the response
            try {
                val raw = Socks5("127.0.0.1", 9889).connect(host, 443)
                raw.getOutputStream().write(ch)
                raw.getOutputStream().flush()
                val buf = ByteArray(4096)
                val n = raw.getInputStream().read(buf)
                println("  tpws hello " + ch.size + " -> " + (if (n <= 0) "НЕТ ОТВЕТА" else "ответ $n Б"))
                raw.close()
            } catch (e: Exception) {
                println("  tpws FAIL $e")
            }
            // 2) TLS handshake directly
            try {
                val s = (SSLContext.getDefault().socketFactory.createSocket(host, 443) as SSLSocket)
                s.startHandshake()
                println("  direct TLS OK " + s.session.protocol)
                s.close()
            } catch (e: Exception) {
                println("  direct FAIL $e")
            }
        }
    }
}