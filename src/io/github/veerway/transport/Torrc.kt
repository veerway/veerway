package io.github.veerway.transport

import io.github.veerway.core.Config


/**
 * Single torrc builder (tic-0010). TorProcess and TorLibProcess used to write
 * their own copies of the same lines, which drifted apart on every change.
 */
object Torrc {

    /**
     * @param socksPort     SOCKS port actually used (libtor may pick 9150/9151)
     * @param dataDir       tor DataDirectory
     * @param cookieAuth    true for an external tor binary (tor default),
     *                      false for libtor — the JNI control socket has no cookie
     * @param transportLines extra "ClientTransportPlugin ..." lines, or null
     */
    @JvmStatic
    fun build(cfg: Config, bridges: List<String>?, socksPort: Int,
              dataDir: String, cookieAuth: Boolean, transportLines: List<String>?): String {
        val sb = StringBuilder()
        sb.append("SocksPort ").append(socksPort).append('\n')
        sb.append("DNSPort ").append(cfg.torDnsPort).append('\n')
        sb.append("ControlPort ").append(cfg.controlPort).append('\n')
        sb.append("CookieAuthentication ").append(if (cookieAuth) 1 else 0).append('\n')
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
