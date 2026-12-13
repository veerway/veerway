package io.github.veerway

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/** qva-7ndu: interactive probe (never an oracle gate) - raw TLS through the SNI relay
 *  ports with a chosen SNI name. From TpwsTls.java. */
object TpwsTls {
    fun raw(relayHost: String, relayPort: Int, sni: String) {
        try {
            val raw = java.net.Socket(relayHost, relayPort)
            raw.soTimeout = 25000
            val s = (SSLContext.getDefault().socketFactory
                .createSocket(raw, sni, relayPort, false) as SSLSocket)
            s.startHandshake()
            println("PASS relay $relayPort sni=$sni :: " + s.session.protocol)
            s.close()
        } catch (e: Exception) {
            println("FAIL relay $relayPort sni=$sni :: $e")
        }
    }

    @JvmStatic
    fun main(a: Array<String>) {
        raw("127.0.0.1", 8443, "claude.ai")
        raw("127.0.0.1", 8445, "discord.com")
        raw("127.0.0.1", 8445, "api.snapchat.com")
        raw("127.0.0.1", 8443, "t.me")
    }
}