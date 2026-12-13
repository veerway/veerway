package io.github.veerway.domain.model

/**
 * qva-mv4r: domain mirror of `AutoPilot.Transport` (service layer). The data-layer gateway
 * maps the service enum onto this one so the presentation layer never imports the service
 * layer just to name a transport. Pure by contract: no android.* / java.net.* imports.
 */
enum class Transport { LAN_RELAY, LOCAL_TOR, PUBLIC_RELAY, NONE }
