package io.github.veerway.domain.repository

/**
 * qva-mv4r: persistence seam for the rules table (the Activity's prefs store). Pure
 * interface; the data implementation is the SharedPreferences writer.
 */
interface RulesSaver {
    fun save(json: String)
}