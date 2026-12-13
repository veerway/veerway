package io.github.veerway.core

import android.content.SharedPreferences

/**
 * Configuration = the relay server's addresses and ports. Nothing else in the
 * app may hardcode a port: every number the tunnel or the diagnostics use comes
 * from this class (the shipped literals live in the DEFAULT_* constants of its
 * companion, and Config.defaults() is the only place they are assembled).
 *
 *   relayHost          192.0.2.161    server address inside the LAN (PLACEHOLDER — RFC 5737
 *                                     TEST-NET-1; set your own relay in the app settings)
 *   publicHost         198.51.100.1   the same server from outside (PLACEHOLDER — RFC 5737
 *                                     TEST-NET-2; set your own in the app settings)
 *   torPort            9050   SOCKS5 Tor   (forward-socks5t)
 *   tpwsPort           9889   SOCKS5 tpws  (nfqws desync, the zapret analog)
 *   relayTorPort       8443   SNI relay -> Tor      (tor-relay.py, TLS side)
 *   relayHttpTorPort   8444   the same relay for plain HTTP (port 80) traffic
 *   relayTpwsPort      8445   SNI relay -> tpws     (tpws-relay.py, TLS side)
 *   relayHttpTpwsPort  8446   the same relay for plain HTTP traffic
 *   torDnsPort         5353   Tor DNSPort (anti-DNS-poisoning)
 *   controlPort        9051   Tor ControlPort (NEWNYM/status)
 *   torHost            where SOCKS Tor lives: the server, or 127.0.0.1 (libtor)
 *   torUser/torPass    SOCKS5 RFC1929 login/password for that front (empty = no auth)
 *   dnsServers         DNS the app substitutes for the provider's DNS
 *
 * qva-w4rt: home-network/LAN settings - homeName is a display-only label for the home
 * network (detection stays the AutoPilot TCP probe, no SSID/permissions), lanMode decides
 * what AutoPilot does at home: STOP tears the tunnel down (the shipped behavior), REDIRECT
 * keeps it up with the LAN relay as the front. All of it persists via withSavedNet().
 *
 * qva-kqv9: privateDomain - the user's private domain (default .example.com placeholder). AutoPilot's
 * applyPrivateDomainRule() routes it DIRECT at home and RELAY_TOR outside; the value
 * persists via the same PREF store (PREF_PRIVATE_DOMAIN, read by withSavedNet()).
 */
class Config {

    /** qva-w4rt: what AutoPilot does when the home LAN probe succeeds. */
    enum class LanMode { STOP, REDIRECT }

    // @JvmField: transport/tunnel/ui read these as plain fields (cfg.torHost).
    @JvmField val relayHost: String
    @JvmField val publicHost: String
    @JvmField val torPort: Int
    @JvmField val tpwsPort: Int
    @JvmField val relayTorPort: Int
    @JvmField val relayTpwsPort: Int
    @JvmField val torDnsPort: Int
    @JvmField val controlPort: Int
    @JvmField val relayHttpTorPort: Int
    @JvmField val relayHttpTpwsPort: Int
    @JvmField val torCookie: String
    @JvmField val torBinary: String
    @JvmField val torHost: String
    @JvmField val torUser: String
    @JvmField val torPass: String
    @JvmField val dnsServers: Array<String>
    /** qva-w4rt: display-only home-network name (the Wi-Fi SSID label); detection is the probe */
    @JvmField val homeName: String
    /** qva-w4rt: home-LAN autopilot behavior (STOP = tear down, REDIRECT = keep tunnel on LAN front) */
    @JvmField val lanMode: LanMode
    /** qva-kqv9: the private domain AutoPilot toggles DIRECT (LAN) / RELAY_TOR (off-LAN) */
    @JvmField val privateDomain: String

    companion object {
        // ---- shipped defaults: change a value HERE, nowhere else in the app ----
        /** relay server address inside the LAN (RFC 5737 TEST-NET-1 placeholder) */
        const val DEFAULT_RELAY_HOST = "192.0.2.161"
        /** the same server from outside (RFC 5737 TEST-NET-2 placeholder) */
        const val DEFAULT_PUBLIC_HOST = "198.51.100.1"
        /** SOCKS5 Tor front (forward-socks5t) */
        const val DEFAULT_TOR_PORT = 9050
        /** SOCKS5 tpws front (nfqws desync, the zapret analog) */
        const val DEFAULT_TPWS_PORT = 9889
        /** SNI relay -> Tor (TLS side) */
        const val DEFAULT_RELAY_TOR_PORT = 8443
        /** SNI relay -> tpws (TLS side) */
        const val DEFAULT_RELAY_TPWS_PORT = 8445
        const val DEFAULT_HTTP_TOR_RELAY_PORT = 8444
        const val DEFAULT_HTTP_TPWS_RELAY_PORT = 8446
        /** Tor DNSPort (anti-DNS-poisoning) */
        const val DEFAULT_TOR_DNS_PORT = 5353
        /** Tor ControlPort (NEWNYM/status) */
        const val DEFAULT_CONTROL_PORT = 9051
        /** DNS the app substitutes for the provider's DNS */
        const val DEFAULT_DNS_PRIMARY = "1.1.1.1"
        const val DEFAULT_DNS_SECONDARY = "8.8.8.8"

        // ---- qva-kqv9: the private domain (AutoPilot's location-based toggle) ----
        /** the shipped private domain; replace it in the app settings with your own */
        const val DEFAULT_PRIVATE_DOMAIN = ".example.com"
        /** the historical placeholder: an EMPTY saved value falls back to it (old behavior) */
        const val LEGACY_PRIVATE_DOMAIN = ".example.com"
        /** qva-kqv9: the on-disk name of the persisted private domain (same store as the
         *  net_* keys, written by the UI and read by withSavedNet()) */
        const val PREF_PRIVATE_DOMAIN = "private_domain"
        /** qva-kqv9: a valid domain - an optional leading dot, then dot-separated labels
         *  (letters/digits/hyphen, hyphen not at the edges); leading-dot semantics match
         *  Rules.matches() (Privoxy): the pattern covers the root and every subdomain */
        private val PRIVATE_DOMAIN_RE =
            Regex("""\.?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*""",
                RegexOption.IGNORE_CASE)

        /** qva-kqv9: normalize the private domain: null -> the shipped default;
         *  empty (after trim) -> the legacy placeholder (.example.com, old behavior);
         *  malformed format -> the shipped default. */
        private fun normalizePrivateDomain(raw: String?): String {
            val t = raw?.trim() ?: return DEFAULT_PRIVATE_DOMAIN
            if (t.isEmpty()) return LEGACY_PRIVATE_DOMAIN
            return if (PRIVATE_DOMAIN_RE.matches(t)) t.lowercase() else DEFAULT_PRIVATE_DOMAIN
        }

        // ---- local (on-device) loopback: libtor/Orbot live here ----
        /** IPv4 loopback - libtor, Orbot and the local webtunnel proxies bind to it */
        const val LOOPBACK_HOST = "127.0.0.1"
        /** the loopback alias some stacks resolve; isTorLocal() accepts both */
        const val LOOPBACK_HOST_ALT = "localhost"

        // ---- libtor fallback SOCKS ports: tried in order when the configured port is taken ----
        val LIBTOR_FALLBACK_SOCKS_PORTS = intArrayOf(DEFAULT_TOR_PORT, 9150, 9151)

        // qva-fpib: the on-disk names of the persisted SOCKS5 login/password. Existing installs
        // already have these keys, so the literals must not drift (TunnelService reads them too).
        const val PREF_TOR_USER = "tor_user"
        const val PREF_TOR_PASS = "tor_pass"

        // qva-w4rt: on-disk names of the persisted home-network/LAN settings. The UI writes
        // exactly these keys, withSavedNet() reads them, and TunnelService's service-initiated
        // start reads the same store - one vocabulary, no drift.
        const val PREF_HOME_NAME = "home_name"
        const val PREF_LAN_MODE = "lan_mode"
        const val PREF_NET_RELAY_HOST = "net_relay_host"
        const val PREF_NET_PUBLIC_HOST = "net_public_host"
        const val PREF_NET_TOR_PORT = "net_tor_port"
        const val PREF_NET_TPWS_PORT = "net_tpws_port"
        const val PREF_NET_RELAY_TOR_PORT = "net_relay_tor_port"
        const val PREF_NET_RELAY_TPWS_PORT = "net_relay_tpws_port"
        /** the only two values lan_mode ever takes on disk */
        const val LAN_MODE_STOP = "stop"
        const val LAN_MODE_REDIRECT = "redirect"

        /** qva-fpib: `base` + the saved SOCKS5 creds - the only prefs->Config read. MainActivity
         *  (loadSocksCreds) and TunnelService (onStartCommand, when pendingConfig is null) both
         *  call it, so a service-initiated start never dials the front without the auth it saved. */
        @JvmStatic
        fun withSavedCreds(base: Config, prefs: SharedPreferences): Config =
            base.withTorCreds(prefs.getString(PREF_TOR_USER, "") ?: "",
                              prefs.getString(PREF_TOR_PASS, "") ?: "")

        /** qva-w4rt: `base` + the saved home-network/LAN settings - the only prefs->Config read
         *  for the net_* / home_name / lan_mode keys. Hosts/ports default to the values `base`
         *  already carries (so a caller that customized `base` first keeps them), lan_mode
         *  defaults to STOP. */
        @JvmStatic
        fun withSavedNet(base: Config, prefs: SharedPreferences): Config =
            base.withNetwork(
                prefs.getString(PREF_NET_RELAY_HOST, base.relayHost) ?: base.relayHost,
                prefs.getString(PREF_NET_PUBLIC_HOST, base.publicHost) ?: base.publicHost,
                prefs.getInt(PREF_NET_TOR_PORT, base.torPort),
                prefs.getInt(PREF_NET_TPWS_PORT, base.tpwsPort),
                prefs.getInt(PREF_NET_RELAY_TOR_PORT, base.relayTorPort),
                prefs.getInt(PREF_NET_RELAY_TPWS_PORT, base.relayTpwsPort),
                prefs.getString(PREF_HOME_NAME, base.homeName) ?: base.homeName,
                if ((prefs.getString(PREF_LAN_MODE, base.lanMode.toPref()) ?: "") == LAN_MODE_REDIRECT)
                    LanMode.REDIRECT else LanMode.STOP
            ).withPrivateDomain(
                // qva-kqv9: an ABSENT key keeps `base`'s value, a saved EMPTY one normalizes
                // to the legacy placeholder inside the constructor/withPrivateDomain()
                prefs.getString(PREF_PRIVATE_DOMAIN, base.privateDomain) ?: base.privateDomain
            )

        /** the on-disk spelling of a mode; withSavedNet() reads it back */
        fun LanMode.toPref(): String = if (this == LanMode.REDIRECT) LAN_MODE_REDIRECT else LAN_MODE_STOP

        /** The only place the shipped port literals are written down. The host addresses are
         *  RFC 5737 documentation placeholders (192.0.2.x / 198.51.100.x) — every user must
         *  enter their own relay addresses in the settings (qva-w4rt net fields). */
        @JvmStatic
        fun defaults(): Config = Config(
            DEFAULT_RELAY_HOST, DEFAULT_PUBLIC_HOST,
            DEFAULT_TOR_PORT, DEFAULT_TPWS_PORT, DEFAULT_RELAY_TOR_PORT, DEFAULT_RELAY_TPWS_PORT,
            DEFAULT_TOR_DNS_PORT, DEFAULT_CONTROL_PORT,
            DEFAULT_HTTP_TOR_RELAY_PORT, DEFAULT_HTTP_TPWS_RELAY_PORT,
            "", "", DEFAULT_RELAY_HOST, arrayOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY),
            "", ""                                  // no SOCKS login by default: the shipped
        )                                          // fronts (tor/tpws) answer 05 00
    }

    /** old call shape: publicHost = relayHost, default DNS, default HTTP relay ports */
    constructor(relayHost: String, torPort: Int, tpwsPort: Int, relayTorPort: Int, relayTpwsPort: Int,
                torDnsPort: Int, controlPort: Int, torCookie: String, torBinary: String, torHost: String) :
        this(relayHost, relayHost, torPort, tpwsPort, relayTorPort, relayTpwsPort, torDnsPort,
            controlPort, DEFAULT_HTTP_TOR_RELAY_PORT, DEFAULT_HTTP_TPWS_RELAY_PORT,
            torCookie, torBinary, torHost, arrayOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY))

    constructor(relayHost: String, publicHost: String, torPort: Int, tpwsPort: Int,
                relayTorPort: Int, relayTpwsPort: Int, torDnsPort: Int, controlPort: Int,
                torCookie: String?, torBinary: String?, torHost: String?, dnsServers: Array<String>?) :
        this(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort, torDnsPort,
            controlPort, DEFAULT_HTTP_TOR_RELAY_PORT, DEFAULT_HTTP_TPWS_RELAY_PORT,
            torCookie, torBinary, torHost, dnsServers)

    // @JvmOverloads: the two trailing credential params keep every pre-qva-wkf1 Java
    // call shape (10/12/14 args) compiling; only the UI writes real credentials.
    // qva-w4rt: homeName/lanMode carry defaults too, so every pre-existing call shape (the
    // 10/12/14/16-arg forms) keeps compiling untouched - only the net UI writes real values.
    @JvmOverloads
    constructor(relayHost: String, publicHost: String, torPort: Int, tpwsPort: Int,
                relayTorPort: Int, relayTpwsPort: Int, torDnsPort: Int, controlPort: Int,
                relayHttpTorPort: Int, relayHttpTpwsPort: Int,
                torCookie: String?, torBinary: String?, torHost: String?, dnsServers: Array<String>?,
                torUser: String? = null, torPass: String? = null,
                homeName: String? = null, lanMode: LanMode = LanMode.STOP,
                privateDomain: String? = null) {
        this.relayHost = relayHost
        this.publicHost = publicHost
        this.torPort = torPort
        this.tpwsPort = tpwsPort
        this.relayTorPort = relayTorPort
        this.relayTpwsPort = relayTpwsPort
        this.torDnsPort = torDnsPort
        this.controlPort = controlPort
        this.relayHttpTorPort = relayHttpTorPort
        this.relayHttpTpwsPort = relayHttpTpwsPort
        this.torCookie = torCookie ?: ""
        this.torBinary = torBinary ?: ""
        this.torHost = if (torHost == null || torHost.isEmpty()) relayHost else torHost
        this.torUser = torUser ?: ""
        this.torPass = torPass ?: ""
        this.dnsServers = dnsServers ?: arrayOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY)
        this.homeName = homeName ?: ""
        this.lanMode = lanMode
        this.privateDomain = normalizePrivateDomain(privateDomain)
    }

    fun withCookie(cookie: String): Config = copy(cookie, torHost, relayHost, dnsServers)

    fun withTorHost(host: String): Config = copy(torCookie, host, relayHost, dnsServers)

    /** move to another relay (e.g. the server's public address instead of the LAN one) */
    fun withRelayHost(host: String): Config {
        val th = if (torHost == relayHost) host else torHost
        return copy(torCookie, th, host, dnsServers)
    }

    fun withDns(servers: Array<String>): Config = copy(torCookie, torHost, relayHost, servers)

    /** path to an external tor binary - no UI field any more (qva-0374 dropped the
     *  Termux fallback); kept for Config copy-completeness and the builder pins. */
    fun withTorBinary(binary: String): Config = copy(torCookie, torHost, relayHost, dnsServers, binary)

    /** SOCKS5 RFC1929 creds for the Tor front (qva-wkf1); empty = no authentication. */
    fun withTorCreds(user: String, pass: String): Config =
        Config(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, relayHttpTorPort, relayHttpTpwsPort,
            torCookie, torBinary, torHost, dnsServers, user, pass, homeName, lanMode,
            privateDomain)

    /** qva-kqv9: rebind the private domain (validated like the constructor: null -> shipped
     *  default, empty -> the legacy placeholder, malformed -> the shipped default). */
    fun withPrivateDomain(domain: String?): Config =
        Config(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, relayHttpTorPort, relayHttpTpwsPort,
            torCookie, torBinary, torHost, dnsServers, torUser, torPass, homeName, lanMode,
            domain)

    /** qva-w4rt: the home-network/LAN rebind used by the net settings UI and withSavedNet() -
     *  hosts, the four proxy ports, the display name and the home-LAN mode, everything else kept.
     *  qva-lcxv: torHost FOLLOWS the new relayHost when it was following the old one - the same
     *  rule withRelayHost() applies. The constructor materializes torHost := relayHost (NetTab has
     *  no torHost field), so passing the stale value through left the TOR front dialing the old
     *  placeholder after a LAN-address change (FlowHandler: Socks5(cfg.torHost, cfg.torPort)) while
     *  AutoPilot's probe/status already used the new one. An explicit override (torHost !=
     *  relayHost, e.g. 127.0.0.1 for libtor) is kept. */
    fun withNetwork(relayHost: String, publicHost: String, torPort: Int, tpwsPort: Int,
                    relayTorPort: Int, relayTpwsPort: Int,
                    homeName: String, lanMode: LanMode): Config {
        val th = if (torHost == this.relayHost) relayHost else torHost
        return Config(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, relayHttpTorPort, relayHttpTpwsPort,
            torCookie, torBinary, th, dnsServers, torUser, torPass, homeName, lanMode,
            privateDomain)
    }

    /** the libtor SOCKS port may differ from the base one (9050 taken -> 9150) */
    fun withTorPort(port: Int): Config =
        Config(relayHost, publicHost, port, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, relayHttpTorPort, relayHttpTpwsPort,
            torCookie, torBinary, torHost, dnsServers, torUser, torPass, homeName, lanMode,
            privateDomain)

    fun withRelayHttpPorts(httpTorPort: Int, httpTpwsPort: Int): Config =
        Config(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, httpTorPort, httpTpwsPort,
            torCookie, torBinary, torHost, dnsServers, torUser, torPass, homeName, lanMode,
            privateDomain)

    private fun copy(cookie: String, torHost: String, relayHost: String, dns: Array<String>): Config =
        copy(cookie, torHost, relayHost, dns, torBinary)

    private fun copy(cookie: String, torHost: String, relayHost: String, dns: Array<String>, binary: String): Config =
        Config(relayHost, publicHost, torPort, tpwsPort, relayTorPort, relayTpwsPort,
            torDnsPort, controlPort, relayHttpTorPort, relayHttpTpwsPort,
            cookie, binary, torHost, dns, torUser, torPass, homeName, lanMode, privateDomain)

    /** Tor running on the phone itself (libtor/Orbot) rather than on the server */
    fun isTorLocal(): Boolean = torHost == LOOPBACK_HOST || torHost == LOOPBACK_HOST_ALT

    /** Which relay port a given destination port should go to. */
    fun relayPortFor(destinationPort: Int, tpws: Boolean): Int {
        // 80/8080 are plain-HTTP destinations: they go to the relay's HTTP-side ports,
        // everything else to the TLS-side relay ports.
        if (destinationPort == 80 || destinationPort == 8080) {
            return if (tpws) relayHttpTpwsPort else relayHttpTorPort
        }
        return if (tpws) relayTpwsPort else relayTorPort
    }

    override fun toString(): String =
        "relay=$relayHost, tor=$torPort@$torHost" +
            ", tpws=$tpwsPort, relay_tor=$relayTorPort/$relayHttpTorPort" +
            ", relay_tpws=$relayTpwsPort/$relayHttpTpwsPort" +
            ", torDNS=$torDnsPort, control=$controlPort" +
            ", dns=${dnsServers.contentToString()}" +
            // never print the password: this line lands in the on-device log
            ", socksAuth=${if (torUser.isEmpty()) "off" else "on"}" +
            ", lanMode=${lanMode.toPref()}" +
            (if (homeName.isEmpty()) "" else ", home=$homeName") +
            (if (isTorLocal()) " [Tor local]" else " [Tor server]")
}
