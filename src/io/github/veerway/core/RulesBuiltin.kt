package io.github.veerway.core

/** Minimal built-in rule set if assets/rules.json failed to load. */
object RulesBuiltin {

    @JvmStatic
    fun builtin(): Rules {
        val r = Rules()
        // order matters: last-match-wins, like in Privoxy
        r.add(Rules.Route.TOR, ".claude.ai", "геоблок Anthropic -> Tor")
        r.add(Rules.Route.TOR, ".anthropic.com", "API")
        r.add(Rules.Route.TOR, ".openai.com", "ChatGPT")
        r.add(Rules.Route.TOR, "chat.openai.com", "ChatGPT")
        r.add(Rules.Route.TOR, "android.chat.openai.com", "ChatGPT android")
        r.add(Rules.Route.TOR, ".threads.com", "Threads")
        r.add(Rules.Route.TOR, ".telegram.org", "Telegram")
        r.add(Rules.Route.TOR, "web.telegram.org", "Telegram web")
        r.add(Rules.Route.TPWS, "discord.com", "десинк вместо Tor (Tor 403)")
        r.add(Rules.Route.DIRECT, ".discord.media", "DTLS/UDP — релей не годится")
        r.add(Rules.Route.DIRECT, ".googlevideo.com", "CDN:Tor 403")
        r.add(Rules.Route.DIRECT, ".youtube.com", "одна армa, иначе GVS 403")
        // qva-qc3w: Telegram DC address blocks (core.telegram.org/resources/cidr.txt plus
        // AS62041, which cidr.txt misses). RU ISPs block the IP, not the domain, so these
        // must be here too: this list is the reset-button/fallback/no-rules default.
        r.add(Rules.Route.TOR, "91.108.4.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.108.8.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.108.12.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.108.16.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.108.20.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.108.56.0/22", "Telegram DC")
        r.add(Rules.Route.TOR, "91.105.192.0/23", "Telegram DC")
        r.add(Rules.Route.TOR, "149.154.160.0/20", "Telegram DC")
        r.add(Rules.Route.TOR, "185.76.151.0/24", "Telegram DC")
        r.add(Rules.Route.TOR, "95.161.64.0/20", "Telegram DC2 alt (AS62041)")
        return r
    }
}
