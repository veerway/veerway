package io.github.veerway.domain.repository

/**
 * The bridge list seam (transport/BridgeStore + transport/Bridges). Pure interface.
 */
interface BridgeRepository {
    /** The raw bridge text (prefs; the seed sources see BridgeStore). */
    fun loadRaw(): String
    fun saveRaw(text: String)
    /** Handshake-probe report for the edited bridge text. */
    fun probe(bridgesText: String): String
    /** Fetch fresh bridges from the webtunnel source; empty string when unreachable. */
    fun fetchFresh(webtunnel: Boolean): String

    /** Append-only merge of remote bridge lines (the settings.json
     *  "bridges" key) into the saved text, deduped by fingerprint; returns the
     *  number of lines appended. Saved lines are never removed or replaced. */
    fun mergeLines(lines: List<String>): Int
}