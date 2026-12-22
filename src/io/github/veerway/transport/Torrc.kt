package io.github.veerway.transport

import io.github.veerway.core.Config


/**
 * Single torrc builder. TorProcess and TorLibProcess used to write
 * their own copies of the same lines, which drifted apart on every change.
 *
 * Loopback binding (audit F-2): every listener is bound explicitly to
 * 127.0.0.1. On Android the loopback interface is shared by every app on
 * the device, so without the explicit address tor could serve the
 * SOCKS/DNS/Control ports to foreign apps. The ControlPort is additionally
 * protected by cookie authentication: tor writes <DataDirectory>/
 * control_auth_cookie at startup and only a process that can read that file
 * (us) can pass AUTHENTICATE - libtor is the same tor, its TCP ControlPort
 * honours the cookie exactly like the host binary (verified 2026-12-13,
 * tor 0.4.9.18; the old "no cookies for libtor" note was about Orbot's JNI
 * unix ControlSocket with CookieAuthentication disabled, not about this
 * TCP ControlPort).
 */
object Torrc {

    /**
     * @param socksPort     SOCKS port actually used (libtor may pick 9150/9151)
     * @param dataDir       tor DataDirectory (the CookieAuthFile lives inside it)
     * @param transportLines extra "ClientTransportPlugin ..." lines, or null
     */
    @JvmStatic
    fun build(cfg: Config, bridges: List<String>?, socksPort: Int,
              dataDir: String, transportLines: List<String>?): String {
        val loop = Config.LOOPBACK_HOST
        val sb = StringBuilder()
        sb.append("SocksPort ").append(loop).append(':').append(socksPort).append('\n')
        sb.append("DNSPort ").append(loop).append(':').append(cfg.torDnsPort).append('\n')
        sb.append("ControlPort ").append(loop).append(':').append(cfg.controlPort).append('\n')
        sb.append("CookieAuthentication 1\n")
        sb.append("DataDirectory ").append(dataDir).append('\n')
        if (transportLines != null) {
            for (line in transportLines) sb.append(line).append('\n')
        }
        if (bridges != null && bridges.isNotEmpty()) {
            sb.append("UseBridges 1\n")
            for (b in bridges) sb.append("Bridge ").append(b).append('\n')
        }
        return sb.toString()
    }
}
