package io.github.veerway.domain.repository

/**
 * Is the VPN tunnel up right now (service/TunnelService seam). Pure interface.
 */
interface TunnelGateway {
    fun isTunnelUp(): Boolean
}