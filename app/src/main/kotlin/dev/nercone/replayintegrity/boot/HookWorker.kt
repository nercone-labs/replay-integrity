package dev.nercone.replayintegrity.boot

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import dev.nercone.replayintegrity.ReplayApplication
import kotlinx.coroutines.CancellationException

/**
 * Brings the engine up to date after an update of the application (`Replay.updated`): the
 * settings of an earlier version that kept them itself are taken over, and the boot hook is
 * installed again, so that the hook and the package watcher run the engine of this version.
 * Nothing else changes: no download, no apply, no restart. A failure (Shizuku has not started yet after the update,
 * say) is retried a few times with a backoff, and not notified, because nothing is worse than
 * before the update; the next refresh installs the hook again in any case.
 */
class HookWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val replay = (applicationContext as ReplayApplication).replay
        // Where the application was never set up, nothing is to be done, and root is not asked for:
        // the settings of an earlier version are taken over when the application is next opened.
        if (!replay.settings.values.value.reinstallsHook) return Result.success()
        replay.awaitPrivilege()
        return try {
            replay.updated()
            Result.success()
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            if (runAttemptCount < MAX_RETRIES) Result.retry() else Result.failure()
        }
    }

    companion object {
        const val NAME = "hook-after-update"
        const val MAX_RETRIES = 3
    }
}
