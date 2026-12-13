package io.github.veerway.data

import android.content.SharedPreferences
import io.github.veerway.core.Rules
import io.github.veerway.domain.repository.NetworkDiagnostics
import io.github.veerway.domain.repository.ProbeOutcome
import io.github.veerway.domain.repository.RulesSaver
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

/**
 * qva-mv4r: rules persistence - the Activity's old inline `saveRules()` writer
 * (`prefs.edit().putString(PREF_RULES, json).apply()`), behind the domain seam.
 * apply(), not commit(): an inline fsync here used to delay the AutoPilot rebind (qva-fpib).
 */
class PrefsRulesSaver(private val prefs: SharedPreferences) : RulesSaver {
    override fun save(json: String) {
        prefs.edit().putString(Rules.PREF_RULES, json).apply()
    }
}

/**
 * qva-mv4r: the Diag. tab's probes - the java.net code that used to sit inline in
 * MainActivity.open()/directCheck(), moved out so the presentation layer stays android-free.
 * The impl reports facts only; the ViewModel turns them into localized words.
 */
class NetworkDiagnosticsImpl : NetworkDiagnostics {

    companion object {
        // qva-dzi8: probe budgets; values identical to the old inline literals.
        /** TCP connect budget of the single-port probe */
        private const val PROBE_CONNECT_TIMEOUT_MS = 4_000
        /** connect/read budget of the direct-exit HTTP check */
        private const val DIRECT_CHECK_HTTP_TIMEOUT_MS = 8_000
    }

    override fun probe(host: String, port: Int): ProbeOutcome {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), PROBE_CONNECT_TIMEOUT_MS)
            }
            ProbeOutcome(true, null)
        } catch (e: Exception) {
            ProbeOutcome(false, e.message)
        }
    }

    override fun directCheck(): ProbeOutcome {
        return try {
            val u = URL("https://check.torproject.org/api/ip")
            val c = u.openConnection() as HttpURLConnection
            c.connectTimeout = DIRECT_CHECK_HTTP_TIMEOUT_MS
            c.readTimeout = DIRECT_CHECK_HTTP_TIMEOUT_MS
            ProbeOutcome(true, "HTTP " + c.responseCode)
        } catch (e: Exception) {
            ProbeOutcome(false, e.message)
        }
    }
}