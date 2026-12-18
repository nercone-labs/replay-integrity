package dev.nercone.replayintegrity.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.nercone.replayintegrity.Replay
import dev.nercone.replayintegrity.ReplayApplication
import dev.nercone.replayintegrity.boot.RefreshWorker
import dev.nercone.replayintegrity.config.Settings
import dev.nercone.replayintegrity.engine.Component
import dev.nercone.replayintegrity.engine.EngineJson
import dev.nercone.replayintegrity.engine.EngineSettings
import dev.nercone.replayintegrity.engine.EngineException
import dev.nercone.replayintegrity.engine.KeyRemovalReport
import dev.nercone.replayintegrity.engine.LogLine
import dev.nercone.replayintegrity.engine.Module
import dev.nercone.replayintegrity.engine.OutdatedKey
import dev.nercone.replayintegrity.engine.JSONMergePatch
import dev.nercone.replayintegrity.engine.KeyboxSource
import dev.nercone.replayintegrity.engine.Preferences
import dev.nercone.replayintegrity.engine.PreferencesReport
import dev.nercone.replayintegrity.engine.Protection
import dev.nercone.replayintegrity.engine.RefreshReport
import dev.nercone.replayintegrity.engine.RepairReport
import dev.nercone.replayintegrity.engine.StatusReport
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import dev.nercone.replayintegrity.privilege.PrivilegeStatus
import dev.nercone.replayintegrity.privilege.PrivilegeSelection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** An operation the user started, shown while it runs. Only one runs at a time. */
enum class Operation { PREPARING, CHECKING, REFRESHING, REPAIRING, RESTARTING, INSPECTING, INSTALLING, INSTALLING_MODULE, DISABLING_CONFLICTS, REMOVING_KEY, UNINSTALLING }

/** What the user is told about the last operation. */
sealed interface Outcome {
    data class Refreshed(val report: RefreshReport) : Outcome
    data class Repaired(val report: RepairReport) : Outcome
    data class Installed(val report: RepairReport) : Outcome
    data class Restarted(val restarted: Boolean) : Outcome
    data class ModuleInstalled(val output: String) : Outcome
    data class ConflictsDisabled(val modules: List<Module>) : Outcome
    data class KeyRemoved(val report: KeyRemovalReport) : Outcome

    /** The engine restored the device and removed its files; the system uninstaller is shown next. */
    data object Uninstalled : Outcome

    /** `kind` is the kind of the engine error, such as `restricted`, or `null` for other errors. */
    data class Failed(val text: String, val kind: String?) : Outcome {
        val restricted: Boolean get() = kind == EngineException.RESTRICTED

        companion object {
            fun of(error: Exception): Failed = when (error) {
                is EngineException -> Failed(error.message.orEmpty(), error.kind)
                else -> Failed(error.message ?: error.toString(), null)
            }
        }
    }
}

/**
 * An installed application: its package, its label, whether it came with the system, and the
 * package of the application that installed it (`InstallSourceInfo.installingPackageName`), `null`
 * when the system does not say.
 */
data class InstalledApp(val packageName: String, val label: String, val system: Boolean, val installer: String? = null)

data class UiState(
    val ready: Boolean = false,
    val operation: Operation? = null,
    val privilege: PrivilegeSelection? = null,
    val status: StatusReport? = null,
    /** Why the state of the device could not be read last, while a privilege is available. */
    val statusError: Outcome.Failed? = null,
    val outcome: Outcome? = null,
    val log: List<LogLine> = emptyList(),
    /** Whether the engine log is shown. */
    val logShown: Boolean = false,
    /** A file the user chose, checked and waiting for the user to install it. */
    val candidate: Replay.Candidate? = null,
    /** The installed applications, once loaded, by package. */
    val apps: Map<String, InstalledApp>? = null,
) {
    /** Whether an operation that needs root can be started now. */
    val idle: Boolean get() = ready && operation == null && privilege?.privilege != null
}

/**
 * What every screen shows: the state of the operations and of the device, with the preferences
 * the engine keeps, and the settings of the application, read together so that a screen never
 * mixes two moments.
 */
data class ScreenData(val state: UiState, val settings: Settings.Values) {
    /** The preferences, as the engine read them last; the defaults until the device was read. */
    val preferences: Preferences get() = state.status?.preferences ?: Preferences()

    /**
     * Whether the preferences can be changed now: the engine keeps them, so they are read and
     * changed through it, which needs a reading of the device with a privilege. Not while the
     * device is being restored: a change would reach the engine after it and make its store again.
     */
    val editable: Boolean get() = state.status != null && state.privilege?.privilege != null && state.operation != Operation.UNINSTALLING

    /** Whether the device was set up: a refresh applied the configuration at least once. */
    val setUp: Boolean get() = state.status?.setUp == true

    /**
     * Whether the settings of the preferences changed since they were last applied: the screens
     * then offer to apply them. Nothing is pending before the device was set up, or without a
     * reading of the device.
     */
    val pending: Boolean get() = state.status?.pending == true
}

class AppViewModel(application: Application) : AndroidViewModel(application) {
    val replay: Replay = (application as ReplayApplication).replay
    val settings: StateFlow<Settings.Values> = replay.settings.values
    val state = MutableStateFlow(UiState())
    private var loadingApps = false

    /** Orders the changes of the preferences, so that they reach the engine as the user made them. */
    private val changes = Mutex()

    /** The changes of the preferences not yet answered by the engine (`configure`). */
    private var unanswered = 0

    init {
        RefreshWorker.schedule(application, settings.value, replace = false)
        run(Operation.PREPARING) {
            state.update { it.copy(ready = true) }
            // Shizuku sends its binder once this application comes to the foreground; choosing
            // before it arrives would pass it over for su without asking for its permission.
            if (replay.awaitsShizuku()) replay.shizuku.awaitBinder(SHIZUKU_BINDER_TIMEOUT_MILLIS)
            check(interactive = true)
        }
    }

    /**
     * Runs `block` as `operation`, unless another operation runs. A failure becomes the outcome,
     * with the engine log of the attempt, and the state of the device is read again: an
     * operation that failed half-way may have changed it, and the screen must not show the state
     * from before.
     */
    fun run(operation: Operation, block: suspend () -> Unit) {
        if (state.value.operation != null && operation != Operation.PREPARING) return
        state.update { it.copy(operation = operation, outcome = null) }
        viewModelScope.launch {
            try {
                block()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                val log = (error as? EngineException)?.log.orEmpty()
                state.update { it.copy(outcome = Outcome.Failed.of(error), log = log) }
                // Checking the device and a file change nothing on it, so nothing is read again.
                if (operation !in UNCHANGING) {
                    try {
                        check()
                    } catch (again: CancellationException) {
                        throw again
                    } catch (_: Exception) {
                        // The failure of the operation is what the user is told; a reading
                        // that fails as well must not end the application.
                    }
                }
            } finally {
                state.update { it.copy(operation = null) }
            }
        }
    }

    /**
     * Reads the privilege and the device. With `interactive`, a missing permission is asked for
     * while the user is here; after an operation, no dialog is shown. A failure to read the
     * device is kept apart from the outcome of the operation, which stays as it was, except for
     * a restricted root, which the frame explains with a dialog of its own. The engine log of
     * the failed reading becomes the log, so that the user can read why.
     */
    suspend fun check(interactive: Boolean = false) {
        val selection = replay.selectPrivilege(interactive)
        state.update { it.copy(privilege = selection) }
        val privilege = selection.privilege
        if (privilege == null) {
            state.update { it.copy(status = null, statusError = null) }
            return
        }
        try {
            val status = replay.state(privilege)
            state.update { it.copy(status = status.value, statusError = null) }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            val failure = Outcome.Failed.of(error)
            state.update {
                it.copy(
                    status = null,
                    statusError = failure,
                    outcome = if (failure.restricted) failure else it.outcome,
                    log = (error as? EngineException)?.log ?: it.log,
                )
            }
        }
    }

    fun recheck() = run(Operation.CHECKING) { check(interactive = true) }

    /**
     * Asks for the Shizuku permission because the user chose to grant it. A dialog closed without
     * granting is remembered as declined, as one the application asked for on its own is, so
     * that the next start does not ask again by itself.
     */
    fun grantShizuku() = run(Operation.CHECKING) {
        val status = replay.shizuku.requestPermission()
        replay.settings.update { it.copy(permissionDeclined = status == PrivilegeStatus.PermissionRequired) }
        check()
    }

    /** Ends an operation that the user started: tells its outcome, with its log, and reads the device again. */
    suspend fun finish(outcome: Outcome?, log: List<LogLine>) {
        state.update { it.copy(outcome = outcome ?: it.outcome, log = log) }
        check()
    }

    fun refresh() = run(Operation.REFRESHING) {
        val result = replay.refresh()
        finish(Outcome.Refreshed(result.value), result.log)
    }

    /** Applies the preferences again; restarts as the preferences say. */
    fun repair() = run(Operation.REPAIRING) {
        val restart = state.value.status?.preferences?.restartOnChange ?: Preferences().restartOnChange
        val result = replay.repair(restart)
        finish(Outcome.Repaired(result.value), result.log)
    }

    fun restart() = run(Operation.RESTARTING) {
        val result = replay.restart()
        finish(Outcome.Restarted(result.value.restarted), result.log)
    }

    /** The name the provider gives `uri`, or its last path segment. A provider may be slow, so it is asked off the main thread. */
    suspend fun displayName(uri: Uri): String = withContext(Dispatchers.IO) {
        val resolver = getApplication<Application>().contentResolver
        val name = runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
        }.getOrNull()
        name ?: uri.lastPathSegment.orEmpty()
    }

    fun inspectKeybox(uri: Uri) = run(Operation.INSPECTING) { offer(replay.inspectKeybox(uri, displayName(uri))) }

    fun inspectFingerprint(uri: Uri) = run(Operation.INSPECTING) { offer(replay.inspectFingerprint(uri, displayName(uri))) }

    /**
     * Shows `candidate` for the user to install or dismiss, in place of the one shown before,
     * whose file is discarded: a keybox the user chose holds private keys, which must not stay in
     * the cache once nothing can install them.
     */
    fun offer(candidate: Replay.Candidate?) {
        val previous = state.value.candidate
        state.update { it.copy(candidate = candidate) }
        if (previous != null && previous != candidate) replay.scope.launch { replay.engine.directory.discard(previous.file) }
    }

    /** Installs `candidate`, the file the user confirmed; `Replay.install` discards it whether or not it succeeds. */
    fun install(candidate: Replay.Candidate) = run(Operation.INSTALLING) {
        state.update { it.copy(candidate = null) }
        val result = replay.install(candidate)
        finish(Outcome.Installed(result.value), result.log)
    }

    fun dismissCandidate() = offer(null)

    /** The screen is gone for good: a file the user chose and did not install is discarded with it. */
    override fun onCleared() {
        offer(null)
    }

    fun installModule(component: Component, uri: Uri) = run(Operation.INSTALLING_MODULE) {
        val result = replay.installModule(component, uri)
        finish(Outcome.ModuleInstalled(result.value), result.log)
    }

    fun disableConflicts() = run(Operation.DISABLING_CONFLICTS) {
        val result = replay.disableConflicts()
        finish(Outcome.ConflictsDisabled(result.value), result.log)
    }

    /**
     * Removes an outdated key that the preferences keep; the user confirmed losing what was
     * enrolled with it. Where the device's keystore deletes the key itself, nothing can bring it
     * back, also not uninstalling.
     */
    fun removeKey(key: OutdatedKey) = run(Operation.REMOVING_KEY) {
        val result = replay.removeKey(key)
        finish(Outcome.KeyRemoved(result.value), result.log)
    }

    /**
     * Reads the installed applications and their installers, once, or again with `reload`: an
     * application reinstalled from another source changes whether it may lack a license.
     */
    fun loadApps(reload: Boolean = false) {
        if (loadingApps || (!reload && state.value.apps != null)) return
        loadingApps = true
        viewModelScope.launch {
            try {
                val apps = withContext(Dispatchers.IO) {
                    val manager = getApplication<Application>().packageManager
                    runCatching { manager.getInstalledApplications(0) }.getOrDefault(emptyList()).associate { info ->
                        val label = runCatching { manager.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                        val installer = runCatching { manager.getInstallSourceInfo(info.packageName).installingPackageName }.getOrNull()
                        info.packageName to InstalledApp(info.packageName, label, info.flags and ApplicationInfo.FLAG_SYSTEM != 0, installer)
                    }
                }
                state.update { it.copy(apps = apps) }
            } finally {
                loadingApps = false
            }
        }
    }

    /** Changes the privilege choice and reads the device with it; refused while an operation runs, which would keep the old reading. */
    fun setPrivilegeChoice(choice: PrivilegeChoice) {
        if (state.value.operation != null) return
        replay.settings.update { it.copy(privilege = choice, permissionDeclined = false) }
        recheck()
    }

    /**
     * Restores the device and removes what the engine keeps, then `onDone` shows the system
     * uninstaller. Should the user keep the application after all, it starts over as at its
     * first start.
     */
    fun uninstall(onDone: () -> Unit) = run(Operation.UNINSTALLING) {
        val result = replay.uninstall()
        state.update { it.copy(outcome = Outcome.Uninstalled, log = result.log, status = null) }
        onDone()
        // Read again, which leaves nothing on the device: when the user keeps the application,
        // the screens show the device as it is now.
        check()
    }

    /**
     * Changes the preferences as `transform` says. The screens show the change at once; it goes
     * to the engine as a JSON merge patch (`JSONMergePatch`) that names only what changed, so
     * that it never undoes a change made meanwhile elsewhere (the command line, another version)
     * and keeps what a newer engine added. Changes reach the engine in order, beside the
     * operations; the answer of the last one replaces what the screens show. A change the engine
     * refuses is told, and the device read again.
     */
    fun configure(transform: (Preferences) -> Preferences) {
        val status = state.value.status ?: return
        if (state.value.privilege?.privilege == null || state.value.operation == Operation.UNINSTALLING) return
        val before = status.preferences
        val after = transform(before)
        if (after == before) return
        val json = EngineJson.json
        val patch = JSONMergePatch.diff(json.encodeToJsonElement(Preferences.serializer(), before), json.encodeToJsonElement(Preferences.serializer(), after))
        state.update { it.copy(status = it.status?.copy(preferences = after, protection = null)) }
        unanswered++
        // Not the scope of the view model: a change the user made must reach the engine also when
        // the screen closes right after it. On the main thread, as `unanswered` is counted there.
        replay.scope.launch(Dispatchers.Main) {
            changes.withLock {
                try {
                    val result = replay.mergePreferences(patch)
                    answered(result.value)
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    unanswered = 0
                    val log = (error as? EngineException)?.log.orEmpty()
                    state.update { it.copy(outcome = Outcome.Failed.of(error), log = log) }
                    runCatching { check() }
                }
            }
        }
    }

    /** Changes the settings of the preferences, which take effect at the next apply. */
    fun configureEngine(transform: (EngineSettings) -> EngineSettings) = configure { it.copy(settings = transform(it.settings)) }

    /** Shows what the engine answered to a change, unless a later change is still on its way. */
    private fun answered(report: PreferencesReport) {
        unanswered = (unanswered - 1).coerceAtLeast(0)
        state.update { current ->
            val status = current.status ?: return@update current
            val hook = report.hook ?: status.bootHook
            if (unanswered > 0) {
                current.copy(status = status.copy(bootHook = hook))
            } else {
                current.copy(status = status.copy(preferences = report.preferences, protection = report.protection, pending = report.pending, bootHook = hook))
            }
        }
    }

    /** Sets every preference of `protection`; the user can adjust each one afterwards. */
    fun setProtection(protection: Protection) {
        if (state.value.status == null || state.value.privilege?.privilege == null) return
        unanswered++
        replay.scope.launch(Dispatchers.Main) {
            changes.withLock {
                try {
                    answered(replay.setProtection(protection).value)
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    unanswered = 0
                    state.update { it.copy(outcome = Outcome.Failed.of(error), log = (error as? EngineException)?.log.orEmpty()) }
                    runCatching { check() }
                }
            }
        }
    }

    /** Sets the spoof flag `key` to `value`, or to its recommended value with `null`. */
    fun setSpoof(key: String, value: Boolean?) = configureEngine { settings ->
        val overrides = settings.overrides().let { if (value == null) it - key else it + (key to value) }
        settings.copy(spoofOverrides = overrides.map { (name, enabled) -> EngineSettings.override(name, enabled) })
    }

    fun exclude(packageName: String, excluded: Boolean) = configureEngine {
        it.copy(excludedPackages = if (excluded) (it.excludedPackages + packageName).distinct() else it.excludedPackages - packageName)
    }

    /** Records whether the user confirmed that `packageName` is licensed (`Licensing`). */
    fun setLicensed(packageName: String, licensed: Boolean) = configure {
        it.copy(licensedPackages = if (licensed) (it.licensedPackages + packageName).distinct() else it.licensedPackages - packageName)
    }

    fun resetSources() = configure {
        it.copy(keybox = it.keybox.copy(sources = Preferences.DEFAULT_KEYBOX_SOURCES), fingerprint = it.fingerprint.copy(url = Preferences.DEFAULT_FINGERPRINT_URL))
    }

    /** Replaces the keybox source at `index` with `source`, or adds it at the end when `index` is past the last one. */
    fun saveKeyboxSource(index: Int, source: KeyboxSource) = configure {
        val sources = it.keybox.sources
        it.copy(keybox = it.keybox.copy(sources = if (index in sources.indices) sources.mapIndexed { i, old -> if (i == index) source else old } else sources + source))
    }

    /** Removes the keybox source at `index`. */
    fun removeKeyboxSource(index: Int) = configure { it.copy(keybox = it.keybox.copy(sources = it.keybox.sources.filterIndexed { i, _ -> i != index })) }

    fun dismissOutcome() = state.update { it.copy(outcome = null) }

    fun showLog(shown: Boolean) = state.update { it.copy(logShown = shown) }

    /** Shows `text` as a failure that happened outside an operation. */
    fun fail(text: String) = state.update { it.copy(outcome = Outcome.Failed(text, null)) }

    companion object {
        const val SHIZUKU_BINDER_TIMEOUT_MILLIS = 2_000L

        /** The operations that change nothing on the device. */
        val UNCHANGING = setOf(Operation.PREPARING, Operation.CHECKING, Operation.INSPECTING)
    }
}
