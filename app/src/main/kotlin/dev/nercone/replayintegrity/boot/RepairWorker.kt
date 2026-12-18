package dev.nercone.replayintegrity.boot

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import dev.nercone.replayintegrity.R
import dev.nercone.replayintegrity.ReplayApplication
import kotlinx.coroutines.CancellationException

/**
 * Repairs the attestation configuration after a boot (`replay-integrity repair`): rebuilds the
 * target list, applies the spoof flags and the security patch again, and removes stale persisted
 * keys. It restarts nothing the system has just started, unless it removed a key and restarts are
 * allowed: the keystore daemon may then hold the removed key. Whether the device is set up and the
 * user wants the repair is read from the engine (`Replay.repairAfterBoot`). A privilege that is
 * ready at once (su) is used at once; when Shizuku (or Sui) may provide it, its binder is awaited
 * first, because Shizuku starts after this application.
 */
class RepairWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val replay = (applicationContext as ReplayApplication).replay
        val notifier = Notifier(applicationContext)
        replay.awaitPrivilege()
        return try {
            replay.repairAfterBoot()
            notifier.cancel(Notifier.BOOT)
            Result.success()
        } catch (error: CancellationException) {
            // WorkManager stopped the work (a quota, a lost constraint, a battery manager); it is
            // not a failure of the repair and must reach WorkManager as a cancellation.
            throw error
        } catch (error: Exception) {
            if (replay.settings.values.value.notifyFailures) {
                notifier.notify(Notifier.BOOT, applicationContext.getString(R.string.app_name), applicationContext.getString(R.string.boot_failed, error.message ?: error.toString()))
            }
            Result.failure()
        }
    }

    companion object {
        const val NAME = "repair-after-boot"
    }
}
