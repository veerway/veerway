package io.github.veerway.domain.repository

/**
 * The local libtor seam (transport/TorManager). Pure interface.
 */
interface LocalTorGateway {
    /** The SOCKS port libtor actually bound (rebind), or null when libtor is down. */
    fun socksPortIfRunning(): Int?
}