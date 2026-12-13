package io.github.veerway.data

import io.github.veerway.domain.repository.LocalTorGateway
import io.github.veerway.domain.repository.TunnelGateway
import io.github.veerway.service.TunnelService
import io.github.veerway.transport.TorManager

/**
 * qva-mv4r: the tunnel seam - the same two statics the panel used to read inline
 * (`TunnelService.instance != null && TunnelService.instance.isRunning`).
 */
class ServiceTunnelGateway : TunnelGateway {
    override fun isTunnelUp(): Boolean {
        val t = TunnelService.instance
        return t != null && t.isRunning()
    }
}

/**
 * qva-mv4r: the local-libtor seam - TorManager behind the domain interface; null provider
 * result or a stopped libtor reads as "no SOCKS port" (the old `::tor.isInitialized &&
 * tor.isRunning()` guard).
 */
class LocalTorGatewayImpl(private val tor: () -> TorManager?) : LocalTorGateway {
    override fun socksPortIfRunning(): Int? {
        val t = tor() ?: return null
        return if (t.isRunning()) t.localSocksPort() else null
    }
}