package dev.nercone.replayintegrity

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import dev.nercone.replayintegrity.boot.Notifier
import dev.nercone.replayintegrity.privilege.ShizukuPrivilege
import kotlinx.coroutines.launch

class ReplayApplication : Application() {
    lateinit var replay: Replay

    override fun onCreate() {
        super.onCreate()
        ShizukuPrivilege.initialize(this)
        replay = Replay(this)
        // A process that ended in the middle of an operation may have left a downloaded keybox,
        // or one the user chose, with its private keys, in the cache.
        replay.scope.launch { replay.discardLeftovers() }
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(Notifier.CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_DEFAULT),
        )
    }
}
