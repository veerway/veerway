package io.github.veerway.domain.repository

/**
 * qva-mv4r: the Diag. tab's network probes (the java.net code that used to live inline in
 * MainActivity). Pure interface + outcome: the impl reports facts, the ViewModel localizes.
 * `detail` carries the exception message (or the "HTTP <code>" line) and may be null,
 * exactly like the old inline code passed e.message straight into the log line.
 */
data class ProbeOutcome(val ok: Boolean, val detail: String?)

interface NetworkDiagnostics {
    /** TCP-connect probe to host:port within 4 s. */
    fun probe(host: String, port: Int): ProbeOutcome
    /** HTTPS check of the direct (non-Tor) exit reachability. */
    fun directCheck(): ProbeOutcome
}