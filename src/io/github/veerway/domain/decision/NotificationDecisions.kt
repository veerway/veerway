package io.github.veerway.domain.decision

/**
 * qva-c9l9: the pure anti-spam core of the background transition notifications.
 *
 * The posters (service/TransitionNotifier, fed by AutoPilot and TunnelService on their
 * background threads) ask this file WHEN a state change deserves a notification, so the
 * decision logic is unit-testable without Android (the oracle JVM cannot construct
 * services/contexts - same split as AutopilotDecisions, qva-mv4r).
 *
 * Rules pinned by the ticket:
 * - a notification fires only on a CHANGE of state, never on every tick;
 * - Tor bootstrap milestones (25/50/75/100) fire once per cycle and dedup: a pct that
 *   repeats, dips inside the cycle, or restarts below a fired milestone stays silent;
 *   pct <= 0 starts a new cycle (a fresh bootstrap may announce again);
 * - home/remote mode (LAN_RELAY vs LOCAL_TOR/PUBLIC_RELAY) flips only between known
 *   states: NONE (transport not selected) carries no information and never fires;
 * - the in-app toggle key lives here so the Activity (writes it) and the posters (read
 *   it on every post) share one constant. Default is enabled.
 */

/** Shared constants of the transition-notification feature (readable from Java). */
object NotificationDecisions {

    /** SharedPreferences key of the in-app "transition notifications" toggle. */
    const val PREF_TRANSITION_NOTIFS = "transition_notifs_enabled"

    /** Bootstrap milestone step: 25 / 50 / 75 / 100. */
    const val MILESTONE_STEP = 25

    /** The bootstrap milestone at which Tor counts as ready. */
    const val MILESTONE_READY = 100

    /** Maps an AutoPilot.Transport name to the home/remote state it means:
     *  LAN_RELAY = at home, LOCAL_TOR/PUBLIC_RELAY = outside home, NONE/unknown = no
     *  information (never announced, never resets the last known state). */
    @JvmStatic
    fun homeOf(transport: String): Boolean? = when (transport) {
        "LAN_RELAY" -> true
        "LOCAL_TOR", "PUBLIC_RELAY" -> false
        else -> null
    }
}

/**
 * qva-c9l9: stateful dedup between two poster threads (the pilot tick and the bootstrap
 * percent loop run on different threads), hence every method is synchronized.
 */
class TransitionTracker {

    /** Highest bootstrap milestone announced in the current cycle, -1 = none yet. */
    private var lastMilestone = -1

    /** Last KNOWN home state; null until a transport with meaning was seen. */
    private var lastHome: Boolean? = null

    /** The highest bootstrap milestone [pct] crossed upward since the last announcement
     *  (25/50/75/100), or -1 when nothing new happened. pct <= 0 resets the cycle: a
     *  fresh Tor bring-up may announce its milestones again. */
    @Synchronized
    fun torMilestone(pct: Int): Int {
        if (pct <= 0) {
            lastMilestone = -1
            return -1
        }
        val milestone = pct / NotificationDecisions.MILESTONE_STEP * NotificationDecisions.MILESTONE_STEP
        if (milestone < NotificationDecisions.MILESTONE_STEP) return -1   // 0..24% is below the first milestone
        if (milestone <= lastMilestone) return -1
        lastMilestone = milestone
        return milestone
    }

    /** True when this call FLIPPED the home/remote state (first known state counts as a
     *  flip), false when the state merely repeats - the poster's anti-spam gate. */
    @Synchronized
    fun homeFlip(isHome: Boolean): Boolean {
        val prev = lastHome
        lastHome = isHome
        return prev != isHome
    }

    /** Drops all dedup memory (a full pilot stop/start is a fresh session). */
    @Synchronized
    fun reset() {
        lastMilestone = -1
        lastHome = null
    }
}