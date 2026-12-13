package io.github.veerway.data

import android.content.Context
import io.github.veerway.domain.repository.BridgeRepository
import io.github.veerway.transport.BridgeStore
import io.github.veerway.transport.Bridges

/**
 * qva-mv4r: the bridge-list seam - BridgeStore/Bridges behind the domain interface. The
 * asset seed name ("bridges.txt") is the one the Activity hands AutoPilot as well.
 */
class BridgeRepositoryImpl(private val ctx: Context) : BridgeRepository {

    override fun loadRaw(): String = BridgeStore.loadRaw(ctx, SEED_ASSET)

    override fun saveRaw(text: String) {
        BridgeStore.saveRaw(ctx, text)
    }

    override fun probe(bridgesText: String): String = BridgeStore.probe(Bridges.parse(bridgesText))

    override fun fetchFresh(webtunnel: Boolean): String = BridgeStore.fetchFresh(webtunnel)

    companion object {
        private const val SEED_ASSET = "bridges.txt"
    }
}