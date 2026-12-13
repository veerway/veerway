package io.github.veerway

import io.github.veerway.core.DnsResolver
import io.github.veerway.transport.Socks5
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Live check of the same paths the server uses:
 *  1) SOCKS5 -> Tor 9050    : TLS handshake with claude.ai
 *  2) SOCKS5 -> tpws 9889   : TLS handshake with discord.com (desync against TSPU)
 *  3) SNI relay 8443        : TLS handshake, the relay itself reads the SNI and picks the path
 *  4) Tor DNSPort 5353      : resolution through SOCKS5 UDP (anti DNS poisoning)
 *
 * qva-7ndu: migrated from E2E.java verbatim (interactive probe, never an oracle gate).
 */
object E2E {
    var ok = 0

    fun tlsThrough(raw: java.net.Socket, host: String) {
        try {
            val s = (SSLContext.getDefault().socketFactory
                .createSocket(raw, host, 443, false) as SSLSocket)
            s.soTimeout = 25000
            s.startHandshake()
            println("PASS TLS handshake $host :: " + s.session.protocol + " " + s.session.cipherSuite)
            ok++
            s.close()
        } catch (e: Exception) {
            println("FAIL TLS $host :: $e")
        }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val host = if (args.isNotEmpty()) args[0] else "192.0.2.161"

        try {
            val raw = Socks5(host, 9050).connect("claude.ai", 443)
            tlsThrough(raw, "claude.ai")
        } catch (e: Exception) {
            println("FAIL TOR socks5 :: $e")
        }

        try {
            val raw = Socks5(host, 9889).connect("discord.com", 443)
            tlsThrough(raw, "discord.com")
        } catch (e: Exception) {
            println("FAIL TPWS socks5 :: $e")
        }

        try {
            val raw = java.net.Socket(host, 8443)
            raw.soTimeout = 25000
            tlsThrough(raw, "claude.ai")
        } catch (e: Exception) {
            println("FAIL RELAY_TOR 8443 :: $e")
        }

        try {
            val ip = DnsResolver.queryDns(host, 5353, "claude.ai")
            println((if (ip != null) "PASS" else "FAIL") + " Tor DNS 5353 :: claude.ai -> $ip")
            if (ip != null) ok++
        } catch (e: Exception) {
            println("FAIL Tor DNS :: $e")
        }

        println("E2E ok=$ok/4")
    }
}