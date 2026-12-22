package io.github.veerway.transport

import io.github.veerway.core.Config
import io.github.veerway.core.DnsResolver

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import java.net.Socket

/**
 * Path diagnostics ("Diagnostics" button), exactly the same logic as on the server:
 *   - Tor: real TLS handshake through SOCKS5;
 *   - tpws / SNI relay: we send a real ClientHello (1.5 KB) and look
 *     whether there is a ServerHello. TSPU cuts the small JVM ClientHello (442 B) -
 *     verified on the server, so we probe "like the app does".
 */
object HealthCheck {

    @JvmStatic
    fun run(cfg: Config): String = run(cfg, BuiltinClientHello.get())

    @JvmStatic
    fun run(cfg: Config, hello: ByteArray): String {
        val sb = StringBuilder()
        sb.append("Tor SOCKS ").append(cfg.torHost).append(":").append(cfg.torPort)
            .append(" -> ").append(tlsThroughSocks(cfg.torHost, cfg.torPort, "claude.ai",
                cfg.torUser, cfg.torPass)).append('\n')   // Same creds the tunnel uses
        sb.append("tpws SOCKS ").append(cfg.relayHost).append(":").append(cfg.tpwsPort)
            .append(" -> ").append(helloProbe(cfg.relayHost, cfg.tpwsPort, "discord.com", hello, true)).append('\n')
        sb.append("relay Tor ").append(cfg.relayHost).append(":").append(cfg.relayTorPort)
            .append(" -> ").append(helloProbe(cfg.relayHost, cfg.relayTorPort, "claude.ai", hello, false)).append('\n')
        sb.append("relay tpws ").append(cfg.relayHost).append(":").append(cfg.relayTpwsPort)
            .append(" -> ").append(helloProbe(cfg.relayHost, cfg.relayTpwsPort, "www.snapchat.com", hello, false)).append('\n')
        // Tor DNS goes to torHost (like askTorDns in FlowHandler), not to relayHost
        sb.append("Tor DNS ").append(cfg.torHost).append(":").append(cfg.torDnsPort)
            .append(" -> ").append(DnsResolver.queryDns(cfg.torHost, cfg.torDnsPort, "claude.ai"))
        return sb.toString()
    }

    // A probe is a short-lived handshake. The old "waits no longer than the
    // connect did" is no longer true for a SOCKS front - that CONNECT is capped by
    // Socks5.HANDSHAKE_TIMEOUT_MS (8 s), so this 15 s is only the budget for what comes AFTER it
    // (TLS ServerHello / hello reply read). Kept at 15 s on purpose: a front that greets in time
    // and answers the TLS leg at 10 s must still report PASS, and clamping this to 8 s would make
    // "Check connection to Tor" fail fronts the tunnel itself still carries. A front that cannot
    // even finish the SOCKS CONNECT fails at 8 s whatever this constant says.
    // Not private: test/Test.java derives its probe-time bounds from this number.
    const val PROBE_TIMEOUT_MS = 15000

    private fun tlsThroughSocks(host: String, port: Int, target: String,
                               user: String = "", pass: String = ""): String {
        var raw: Socket? = null
        return try {
            raw = Socks5(host, port, user, pass).connect(target, 443)
            raw.soTimeout = PROBE_TIMEOUT_MS
            val s = SSLContext.getDefault().socketFactory
                .createSocket(raw, target, 443, false) as SSLSocket
            // Audit finding Ф-3: system-trust-only would let an active MITM with
            // any CA-issued certificate impersonate the target; bind the
            // certificate to the hostname before the handshake (the same rule
            // WebtunnelProxy.applyEndpointId enforces on every front socket).
            WebtunnelProxy.applyEndpointId(s)
            s.startHandshake()
            val r = s.session.protocol + " " + s.session.cipherSuite
            s.close()
            "PASS $r"
        } catch (e: Exception) {
            "FAIL: ${e.message}"
        } finally {
            // A handshake that throws must not leave the SOCKS socket open.
            if (raw != null) try {
                raw.close()
            } catch (ignored: Exception) {
            }
        }
    }

    /** SOCKS5 (tpws) or raw forwarder: send a real ClientHello, wait for ServerHello.
     *  The hello is retargeted, so the probe tests the SNI it claims to test. */
    private fun helloProbe(host: String, port: Int, sni: String, hello: ByteArray, viaSocks: Boolean): String {
        var s: Socket? = null
        return try {
            val probe = BuiltinClientHello.withSni(hello, sni)
            // Both branches open through Socks5.openTcp: the raw branch used to build a
            // plain Socket(), so protectHook never saw it - with the tun up, a relay
            // probe then loops back into the VPN instead of going out physically.
            s = if (viaSocks) {
                Socks5(host, port).connect(sni, 443)
            } else {
                Socks5.openTcp(host, port)
            }
            // Socks5 hands the tunnel socket back with soTimeout = 0; a probe that waits for
            // a ServerHello must not block forever on a relay that accepts TCP and says nothing.
            s.soTimeout = PROBE_TIMEOUT_MS
            s.outputStream.write(probe)
            s.outputStream.flush()
            val buf = ByteArray(4096)
            // One read() can return a short segment: a cut-off 2-byte reply used to reach
            // the header check on the zero-initialised tail, and ANY non-empty reply PASSed.
            // The header is judged only once all 3 bytes are really on the wire.
            var n = 0
            while (n < 3) {
                val r = s.inputStream.read(buf, n, buf.size - n)
                if (r < 0) break
                n += r
            }
            if (n == 0) return "FAIL: цели нет ответа (hello ${probe.size} Б, SNI $sni)"
            if (n < 3) return "FAIL: короткий ответ $n Б вместо заголовка ServerHello (SNI $sni)"
            // 0x16 0x03 = TLS handshake record, major version 3. The minor byte differs per
            // TLS version (a TLS 1.2 ServerHello record is 16 03 03), so it is not checked.
            if (buf[0].toInt() == 0x16 && buf[1].toInt() == 0x03) {
                "PASS ServerHello $n Б (SNI $sni)"
            } else {
                "FAIL: не ServerHello ($n Б, SNI $sni)"
            }
        } catch (e: Exception) {
            "FAIL: ${e.message}"
        } finally {
            if (s != null) try {
                s.close()
            } catch (ignored: Exception) {
            }
        }
    }
}
