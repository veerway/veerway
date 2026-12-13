package io.github.veerway.domain.repository

/**
 * qva-mv4r: is the VPN tunnel up right now (service/TunnelService seam). Pure interface.
 */
interface TunnelGateway {
    fun isTunnelUp(): Boolean
}