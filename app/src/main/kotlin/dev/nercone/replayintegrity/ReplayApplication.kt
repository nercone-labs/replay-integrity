package dev.nercone.replayintegrity

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import dev.nercone.replayintegrity.boot.Notifier
import dev.nercone.replayintegrity.privilege.ShizukuPrivilege
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class ReplayApplication : Application() {
    lateinit var replay: Replay

    override fun onCreate() {
        super.onCreate()
        ShizukuPrivilege.initialize(this)
        replay = Replay(this)
        // A process that ended in the middle of an operation may have left a downloaded keybox,
        // with its private keys, in the cache.
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch { replay.discardLeftovers() }
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(Notifier.CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_DEFAULT),
        )
        // The settings could not be read, so the defaults are in use; the user is told until a
        // change stores a document that reads.
        if (replay.settings.unreadable) {
            Notifier(this).notify(Notifier.SETTINGS, getString(R.string.app_name), getString(R.string.settings_unreadable))
        }
    }
}
