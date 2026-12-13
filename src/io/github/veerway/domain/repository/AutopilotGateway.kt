package io.github.veerway.domain.repository

import io.github.veerway.domain.model.Transport

/**
 * qva-mv4r: the ViewModel's seam onto the autopilot (service/AutoPilot). Nullable returns
 * mean "the pilot does not exist yet" - the Activity builds AutoPilot after the ViewModel,
 * and every read in the panel guards on it exactly like the old `::pilot.isInitialized`.
 * Pure interface: no android.* / java.net.*.
 */
interface AutopilotGateway {
    fun setEnabled(on: Boolean)
    fun isEnabled(): Boolean?
    fun state(): String?
    fun bootstrapPercent(): Int?
    fun transport(): Transport?
}