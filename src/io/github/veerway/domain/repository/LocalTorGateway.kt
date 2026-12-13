package io.github.veerway.domain.repository

/**
 * qva-mv4r: the local libtor seam (transport/TorManager). Pure interface.
 */
interface LocalTorGateway {
    /** The SOCKS port libtor actually bound (qva-8dtf rebind), or null when libtor is down. */
    fun socksPortIfRunning(): Int?
}