package dev.nercone.replayintegrity.boot

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import dev.nercone.replayintegrity.R
import dev.nercone.replayintegrity.ReplayApplication
import dev.nercone.replayintegrity.config.Settings
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException

/**
 * Asks the engine for a scheduled refresh (`replay-integrity refresh --if-due`), so the verdict
 * never decays: a keybox is replaced before it is revoked or expires, and a fresh Pixel
 * fingerprint replaces one whose build Google has stopped accepting. The engine decides whether a
 * refresh is due, from the preferences and the last refresh, so that this work and the package
 * watcher (which can schedule refreshes too) never refresh twice. A refresh with problems is
 * retried with a backoff; the user is notified when it still fails after the retries.
 */
class RefreshWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val replay = (applicationContext as ReplayApplication).replay
        val settings = replay.settings.values.value
        if (!settings.setUp || settings.refreshHours == 0) return Result.success()
        val notifier = Notifier(applicationContext)
        // The work may start the process in the background, before the Shizuku binder arrives.
        replay.awaitPrivilege()
        val problems = try {
            val scheduled = replay.refreshIfDue().value
            scheduled.report?.problems.orEmpty()
        } catch (error: CancellationException) {
            // WorkManager stopped the work; it runs again, and a stop is not a failed refresh.
            throw error
        } catch (error: Exception) {
            listOf(error.message ?: error.toString())
        }
        if (problems.isEmpty()) {
            notifier.cancel(Notifier.REFRESH)
            return Result.success()
        }
        if (runAttemptCount < MAX_RETRIES) return Result.retry()
        if (replay.settings.values.value.notifyFailures) {
            notifier.notify(Notifier.REFRESH, applicationContext.getString(R.string.app_name), applicationContext.getString(R.string.refresh_failed, problems.joinToString("\n")))
        }
        return Result.success()
    }

    companion object {
        const val NAME = "periodic-refresh"
        const val MAX_RETRIES = 3

        /**
         * Schedules the periodic work as `settings` say (as the application read the preferences
         * from the engine last), or cancels it when they turn the refresh off.
         * With `replace`, a changed interval or network constraint takes effect now; otherwise
         * an existing schedule is kept.
         */
        fun schedule(context: Context, settings: Settings.Values, replace: Boolean) {
            val manager = WorkManager.getInstance(context)
            if (settings.refreshHours <= 0) {
                manager.cancelUniqueWork(NAME)
                return
            }
            val network = if (settings.refreshUnmetered) NetworkType.UNMETERED else NetworkType.CONNECTED
            val request = PeriodicWorkRequestBuilder<RefreshWorker>(settings.refreshHours.toLong(), TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(network).build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
                .build()
            manager.enqueueUniquePeriodicWork(NAME, if (replace) ExistingPeriodicWorkPolicy.UPDATE else ExistingPeriodicWorkPolicy.KEEP, request)
        }
    }
}
