package io.github.veerway.data

import io.github.veerway.domain.model.Transport
import io.github.veerway.domain.repository.AutopilotGateway
import io.github.veerway.service.AutoPilot

/**
 * qva-mv4r: the autopilot seam - wraps the service-layer AutoPilot behind the domain
 * interface and maps its Transport enum onto the domain mirror. The provider returns null
 * until the Activity has built the pilot, which is exactly the old `::pilot.isInitialized`
 * guard the panel used to apply on every read.
 */
class AutoPilotGatewayImpl(private val pilot: () -> AutoPilot?) : AutopilotGateway {

    override fun setEnabled(on: Boolean) {
        pilot()?.setEnabled(on)
    }

    override fun isEnabled(): Boolean? = pilot()?.isEnabled()

    override fun state(): String? = pilot()?.state()

    override fun bootstrapPercent(): Int? = pilot()?.bootstrapPercent()

    override fun transport(): Transport? = pilot()?.let { p ->
        when (p.transport()) {
            AutoPilot.Transport.LAN_RELAY -> Transport.LAN_RELAY
            AutoPilot.Transport.LOCAL_TOR -> Transport.LOCAL_TOR
            AutoPilot.Transport.PUBLIC_RELAY -> Transport.PUBLIC_RELAY
            else -> Transport.NONE
        }
    }
}