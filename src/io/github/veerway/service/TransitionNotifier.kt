package io.github.veerway.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import io.github.veerway.R
import io.github.veerway.core.Log
import io.github.veerway.core.Rules
import io.github.veerway.domain.decision.NotificationDecisions
import io.github.veerway.domain.decision.TransitionTracker
import io.github.veerway.ui.MainActivity

/**
 * qva-c9l9: background notifications about GLOBAL state transitions - Tor ready (100%),
 * VPN on/off, home/relay mode switch (LAN_RELAY <-> LOCAL_TOR/PUBLIC_RELAY).
 *
 * Posting rules (ticket qva-c9l9):
 * - called ONLY from background threads (the AutoPilot tick / bootstrap-percent threads
 *   and the TunnelService lifecycle), never from the UI thread (qva-anrm discipline);
 * - the dedup lives in the pure domain core (domain/decision/NotificationDecisions):
 *   a notification fires on a CHANGE of state, milestones dedup per cycle;
 * - a dedicated "Transitions" channel at IMPORTANCE_DEFAULT carries the events, while
 *   the ongoing FGS notification (TunnelService, IMPORTANCE_LOW) carries the live state;
 * - tapping any of them opens the app;
 * - with POST_NOTIFICATIONS not granted (API 33+) or the in-app toggle off, every post
 *   is silently skipped - never a crash.
 */
class TransitionNotifier(private val ctx: Context) {

    companion object {
        /** Channel of the important transition events (IMPORTANCE_DEFAULT). */
        private const val CHANNEL_ID = "veerway_transitions"

        /** All transition notifications replace each other in the tray (one tray slot). */
        private const val REQ_ID = 100
    }

    private val tracker = TransitionTracker()

    init {
        createChannel()
    }

    /** Highest bootstrap milestone crossed since the last announcement (25/50/75/100),
     *  -1 when nothing new - the dedup gate lives in the pure tracker. */
    fun torMilestone(pct: Int): Int = tracker.torMilestone(pct)

    /** True when this call flipped the home/remote state - the anti-spam gate. */
    fun noteHome(home: Boolean): Boolean = tracker.homeFlip(home)

    /** Posts the bootstrap milestone (progress 25/50/75 or "Tor ready" at 100). */
    fun postTorMilestone(milestone: Int) {
        if (!allowed()) return
        if (milestone >= NotificationDecisions.MILESTONE_READY) {
            post(ctx.getString(R.string.notif_tor_ready))
        } else {
            post(ctx.getString(R.string.notif_tor_progress, milestone))
        }
    }

    /** Posts the home/relay mode switch: at home vs outside home (local Tor / public
     *  relay named apart - the user should see WHICH remote transport carries the flow). */
    fun postMode(home: Boolean, t: AutoPilot.Transport) {
        if (!allowed()) return
        if (home) {
            post(ctx.getString(R.string.notif_home_mode))
        } else if (t == AutoPilot.Transport.LOCAL_TOR) {
            post(ctx.getString(R.string.notif_relay_local))
        } else {
            post(ctx.getString(R.string.notif_relay_public))
        }
    }

    /** Posts the VPN on/off transition. */
    fun postVpn(up: Boolean) {
        if (!allowed()) return
        post(ctx.getString(if (up) R.string.notif_vpn_up else R.string.notif_vpn_down))
    }

    /** Silent skip when the toggle is off or notifications are not allowed. */
    private fun allowed(): Boolean {
        try {
            if (!Rules.prefs(ctx).getBoolean(NotificationDecisions.PREF_TRANSITION_NOTIFS, true)) {
                return false
            }
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager?
            // API 33+: false while POST_NOTIFICATIONS is not granted; below 33 it is the
            // app-level switch - either way "not allowed" means a quiet skip.
            return nm == null || nm.areNotificationsEnabled()
        } catch (e: Exception) {
            Log.log("notifier: allowed() failed: $e")
            return false
        }
    }

    @Suppress("DEPRECATION")   // Notification.Builder(Context): channels need API 26, minSdk is 24
    private fun post(text: String) {
        try {
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager?
            if (nm == null) return
            val b = if (Build.VERSION.SDK_INT >= 26) {
                Notification.Builder(ctx, CHANNEL_ID)
            } else {
                Notification.Builder(ctx)
            }
            val n = b
                .setContentTitle(ctx.getString(R.string.notif_title))
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(appOpenIntent())
                .setAutoCancel(true)
                .build()
            nm.notify(REQ_ID, n)
        } catch (e: Exception) {
            Log.log("notifier: post failed: $e")
        }
    }

    /** qva-c9l9: tap opens the application. */
    private fun appOpenIntent(): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java)
        i.setAction(Intent.ACTION_MAIN)
        i.addCategory(Intent.CATEGORY_LAUNCHER)
        i.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(ctx, 0, i,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    private fun createChannel() {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager?
                if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                    nm.createNotificationChannel(NotificationChannel(
                        CHANNEL_ID, ctx.getString(R.string.notif_channel_transitions),
                        NotificationManager.IMPORTANCE_DEFAULT))
                }
            }
        } catch (e: Exception) {
            Log.log("notifier: channel failed: $e")
        }
    }
}