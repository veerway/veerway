package io.github.veerway.domain.repository

/**
 * qva-rg7v: seam for pulling the LAN settings file by URL (Network tab). The
 * ViewModel depends on this interface only; data/HttpSettingsFetcher is the
 * production impl, tests drive fakes. Implementations MUST throw on any failure
 * (network error, non-2xx, unreadable body) with a human-readable message - the
 * caller turns it into a localized status line and keeps the current settings.
 */
interface SettingsFetcher {
    @Throws(Exception::class)
    fun fetch(url: String): String
}