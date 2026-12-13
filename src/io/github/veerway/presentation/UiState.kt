package io.github.veerway.presentation

import io.github.veerway.core.Config

/**
 * qva-mv4r: the whole panel's observable state as one immutable snapshot, exposed by
 * MainViewModel as a StateFlow and collected with collectAsState() in the Activity.
 * Field defaults keep the old shipped values (the Network-tab placeholders the mutableStateOf
 * fields started with) until loadNetSettings()/setFieldHints() overwrite them from prefs.
 */
data class UiState(
    val statusText: String = "",
    val bootstrapText: String = "",
    val torReport: String = "",
    val bridgeStatus: String = "",
    val logText: String = "",
    val autoEnabled: Boolean = false,
    // qva-c9l9: in-app toggle for the background transition notifications (default on;
    // the Activity persists it in the same prefs the posters read on every post)
    val transitionNotifs: Boolean = true,
    val tab: Int = 0,
    val rulesVersion: Int = 0,
    val bridgesText: String = "",
    val socksUser: String = "",
    val socksPass: String = "",
    // qva-w4rt: home-network/LAN settings fields (defaults = the shipped values until
    // setNetFields() overwrites them from the persisted prefs)
    val homeName: String = "",
    // qva-dzi8: the shipped defaults come from Config's companion constants - the single place
    // the literals live (toString() only because the UI fields are editable text).
    val relayHost: String = Config.DEFAULT_RELAY_HOST,
    val publicHost: String = Config.DEFAULT_PUBLIC_HOST,
    val torPort: String = Config.DEFAULT_TOR_PORT.toString(),
    val tpwsPort: String = Config.DEFAULT_TPWS_PORT.toString(),
    val relayTorPort: String = Config.DEFAULT_RELAY_TOR_PORT.toString(),
    val relayTpwsPort: String = Config.DEFAULT_RELAY_TPWS_PORT.toString(),
    val lanRedirectOn: Boolean = false,
    // qva-rg7v: LAN settings-file pull (Network tab) - the URL the user points at and
    // the last fetch status line; both persist-free in the snapshot (the Activity owns
    // the pref for the URL).
    val settingsUrl: String = "",
    val settingsStatus: String = "",
    val addDomain: String = "",
    val addRouteIdx: Int = 0,
    // qva-rulesux: Rules-tab search text and route filter (-1 = no filter, show all routes)
    val rulesQuery: String = "",
    val routeFilter: Int = -1,
    val switchy: String = "",
    val versionName: String = "?",
    val versionCode: Int = 0,
)