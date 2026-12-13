package io.github.veerway.domain.repository

/**
 * qva-mv4r: the bridge list seam (transport/BridgeStore + transport/Bridges). Pure interface.
 */
interface BridgeRepository {
    /** The raw bridge text (prefs, seeded from assets on first run). */
    fun loadRaw(): String
    fun saveRaw(text: String)
    /** Handshake-probe report for the edited bridge text. */
    fun probe(bridgesText: String): String
    /** Fetch fresh bridges from the webtunnel source; empty string when unreachable. */
    fun fetchFresh(webtunnel: Boolean): String
}