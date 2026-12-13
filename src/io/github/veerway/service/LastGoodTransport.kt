package io.github.veerway.service

import android.content.SharedPreferences

/**
 * qva-lastgood: memory of the last transport that worked.
 *
 * Before this, AutoPilot.tick() re-ran the full transport search (LAN probe -> local tor
 * -> public relay) at every start/connect. This class persists the last Transport that
 * was proven working (LAN probe ok / tor circuit OK / relay probe ok) in the app's
 * SharedPreferences store, so the next connect can try it FIRST with a short probe
 * inside the existing budgets (AutoPilot.PROBE_TIMEOUT_MS); only an empty memory or a
 * failed probe falls back to the full search, whose success overwrites the memory.
 *
 * The stored value is the AutoPilot.Transport enum name plus a wall-clock stamp of when
 * it last worked. The stamp is for the log/diagnostics only: the memory never expires -
 * a stale entry costs at most one short probe and is rewritten by the next success.
 *
 * Note (ticket item 4): the memory is deliberately NOT per network context - LAN_RELAY
 * is only valid at home, but validate-before-use by probe is enough (the LAN probe
 * outside home simply fails within the 3 s budget). A per-context alternative would key
 * on the home_name/lan_mode settings (qva-w4rt); the simple scheme was kept on purpose.
 */
class LastGoodTransport(private val prefs: SharedPreferences) {

    companion object {
        /** On-disk name of the remembered transport (an AutoPilot.Transport enum name).
         *  qva-dzi8 is still open, so the literal lives here in code style; when the
         *  constants centralization lands it moves to Config.kt with the other PREF_*. */
        const val PREF_LAST_GOOD_TRANSPORT = "last_good_transport"

        /** On-disk name of the wall-clock millis stamp of the remembered success. */
        const val PREF_LAST_GOOD_AT = "last_good_transport_at"
    }

    /** Remember `transport` (an AutoPilot.Transport name) as the last one that worked.
     *  apply(), never commit(): an inline fsync on the pilot thread would stall the tick. */
    fun save(transport: String) {
        prefs.edit()
            .putString(PREF_LAST_GOOD_TRANSPORT, transport)
            .putLong(PREF_LAST_GOOD_AT, System.currentTimeMillis())
            .apply()
    }

    /** The remembered transport name, or null when the memory is empty. */
    fun load(): String? = prefs.getString(PREF_LAST_GOOD_TRANSPORT, null)

    /** Wall-clock millis of the remembered success; 0 when nothing is remembered. */
    fun savedAt(): Long = prefs.getLong(PREF_LAST_GOOD_AT, 0L)
}