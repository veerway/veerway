package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.core.Rules
import io.github.veerway.transport.TorLibProcess
import java.net.ServerSocket

/** tic-1923: the state the Test.main() sections used to share through local variables of one
 *  giant method. Every field keeps the Java declaration site's name and is produced by the
 *  section that declared it (same order as the old main(), so `lateinit` is always satisfied
 *  before a consumer runs - a broken order now fails loudly instead of passing a null on). */
class TestCtx(val args: Array<String>) {
    /** Rules.builtin() - declared by the SniRules section, read by Flow/Creds/AutoPilot. */
    lateinit var r: Rules
    /** Rules.parseJson(args[2]) - declared by the SniRules section, read by AutoPilot (40f). */
    lateinit var rj: Rules
    /** The TCP packet of 12.tic - the Tunnel section's ICMP pins wrap it. */
    lateinit var t: ByteArray
    /** The UDP packet of section 11. - the Tunnel section's ICMPv6 pins wrap it. */
    lateinit var u: ByteArray
    /** TorLibProcess(null) of the Tunnel section (26.) - reused by TorLib (27b/28c2). */
    lateinit var lib: TorLibProcess
    /** The webtunnel bridge lines of the Tunnel section (25f) - reused by TorLib/AutoPilot. */
    lateinit var wtLines: List<String>
    /** The runMainDone guard message of TorLib (28b) - counted by AutoPilot (28f). */
    lateinit var guardMsgDone: String
    /** The doConnectVpn() body of UiPins (34f) - scanned by AutoPilot (34g). */
    lateinit var gsdBody: String
    /** The empty-prefs Config of Creds (30m) - reused by AutoPilot (31d/32e). */
    lateinit var bdEmpty: Config
    /** The SOCKS front behind bdEmpty of Creds (30m) - closed by AutoPilot (31d). */
    lateinit var bdFront: ServerSocket
}