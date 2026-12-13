package io.github.veerway.domain.decision

import io.github.veerway.core.Config
import java.util.function.BooleanSupplier

/**
 * qva-mv4r: the autopilot's pure decisions, moved out of `service/AutoPilot.java` into the
 * domain layer so they are testable without Android (the oracle unit-tests them through the
 * AutoPilot statics, which now delegate here one-for-one). Bodies are verbatim ports:
 *
 * - sameTunnel: tunnel identity incl. SOCKS creds (qva-1bd1) and the rebound ports
 *   (qva-8dtf) - a creds-only Save must not read as "same", but unchanged creds must,
 *   or every 20 s tick would rebuild the tunnel.
 * - cancelledByNewerConnect (qva-evph): true only when a check exists AND says the stop
 *   was superseded; a null check never skips the kill.
 * - lanRedirect (qva-w4rt): the tunnel stays up with the LAN relay as the front only in
 *   REDIRECT; STOP (the default) keeps the shipped stopAll() path. null is false.
 */
object AutopilotDecisions {

    @JvmStatic
    fun sameTunnel(wanted: Config?, running: Config?): Boolean {
        return wanted != null && running != null
                && wanted.torHost == running.torHost
                && wanted.relayHost == running.relayHost
                && wanted.torUser == running.torUser
                && wanted.torPass == running.torPass
                && wanted.torPort == running.torPort
                && wanted.relayTorPort == running.relayTorPort
                && wanted.relayTpwsPort == running.relayTpwsPort
    }

    @JvmStatic
    fun cancelledByNewerConnect(cancelCheck: BooleanSupplier?): Boolean {
        return cancelCheck != null && cancelCheck.asBoolean
    }

    @JvmStatic
    fun lanRedirect(cfg: Config?): Boolean {
        return cfg != null && cfg.lanMode == Config.LanMode.REDIRECT
    }
}