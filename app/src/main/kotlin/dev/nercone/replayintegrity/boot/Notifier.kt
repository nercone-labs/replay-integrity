package dev.nercone.replayintegrity.boot

import android.Manifest
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import dev.nercone.replayintegrity.R
import dev.nercone.replayintegrity.ui.MainActivity

/** Tells the user about a problem found without them: after a boot, or in a scheduled refresh. */
class Notifier(val context: Context) {
    /** Posts `text` under `id`, replacing an earlier notification of the same id. Without the permission, nothing is shown. */
    fun notify(id: Int, title: String, text: String) {
        if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val intent = PendingIntent.getActivity(context, 0, launch(), PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(intent)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(context).notify(id, notification)
    }

    fun cancel(id: Int) = NotificationManagerCompat.from(context).cancel(id)

    /**
     * Opens the application as its launcher icon does: brings its task to the front when it
     * runs, rather than starting a second screen, with a second view model, on top of it.
     */
    fun launch(): Intent = Intent(Intent.ACTION_MAIN)
        .addCategory(Intent.CATEGORY_LAUNCHER)
        .setClass(context, MainActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)

    companion object {
        const val CHANNEL = "status"
        const val BOOT = 1
        const val REFRESH = 2
        const val SETTINGS = 3
    }
}
