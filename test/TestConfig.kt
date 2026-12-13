package io.github.veerway

import io.github.veerway.core.Config

/** tic-1923: section 18 of the old Test.main() - every Config.with* helper keeps the fields
 *  it must not touch (tic-0023). Checks and order verbatim from test/Test.java. */
object TestConfig {
    @JvmStatic
    fun run(ctx: TestCtx) {
        // 18. tic-0023: every Config.with* helper keeps the fields it must not touch.
        val base = Config.defaults()
        val moved = base.withRelayHost("10.0.0.5").withTorHost("127.0.0.1")
            .withCookie("cookie123").withDns(arrayOf("9.9.9.9"))
            .withRelayHttpPorts(18444, 18446).withTorPort(9150)
        TCheck.check("relay host moved", "10.0.0.5" == moved.relayHost, "relay=" + moved.relayHost)
        TCheck.check("public host survives", "198.51.100.1" == moved.publicHost, "public=" + moved.publicHost)
        TCheck.check("tor host follows the relay when it was the relay",
            "10.0.0.5" == base.withRelayHost("10.0.0.5").torHost,
            "torHost=" + base.withRelayHost("10.0.0.5").torHost)
        TCheck.check("explicit tor host is kept", "127.0.0.1" == moved.torHost, "torHost=" + moved.torHost)
        TCheck.check("cookie survives", "cookie123" == moved.torCookie, "cookie=" + moved.torCookie)
        TCheck.check("dns survives", moved.dnsServers.size == 1 && "9.9.9.9" == moved.dnsServers[0],
            "dns=" + java.util.Arrays.toString(moved.dnsServers))
        TCheck.check("http relay ports survive", moved.relayHttpTorPort == 18444 && moved.relayHttpTpwsPort == 18446,
            "" + moved.relayHttpTorPort + "/" + moved.relayHttpTpwsPort)
        TCheck.check("tls relay ports untouched by a tor port change",
            moved.relayTorPort == 8443 && moved.relayTpwsPort == 8445,
            "" + moved.relayTorPort + "/" + moved.relayTpwsPort)
        TCheck.check("tor port changed", moved.torPort == 9150, "torPort=" + moved.torPort)
    }
}