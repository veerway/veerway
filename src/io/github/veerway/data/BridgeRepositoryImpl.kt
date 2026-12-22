package io.github.veerway.data

import android.content.Context
import io.github.veerway.domain.repository.BridgeRepository
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges

/**
 * The bridge-list seam - BridgeStore/Bridges behind the domain interface. The
 * asset seed name ("bridges.txt") stays as the loadRaw seed argument; the asset itself
 * no longer ships in the APK, so the seed is simply empty and the real seed
 * sources are the settings.json "bridges" merge and fetchFresh().
 */
class BridgeRepositoryImpl(private val ctx: Context) : BridgeRepository {

    override fun loadRaw(): String = BridgeStore.loadRaw(ctx, SEED_ASSET)

    override fun saveRaw(text: String) {
        BridgeStore.saveRaw(ctx, text)
    }

    override fun probe(bridgesText: String): String = BridgeStore.probe(Bridges.parse(bridgesText))

    override fun fetchFresh(webtunnel: Boolean): String = BridgeStore.fetchFresh(webtunnel)

    // The settings.json "bridges" merge - append-only, fingerprint-deduped.
    override fun mergeLines(lines: List<String>): Int = BridgeStore.mergeIntoSaved(ctx, SEED_ASSET, lines)

    companion object {
        private const val SEED_ASSET = "bridges.txt"
    }
}