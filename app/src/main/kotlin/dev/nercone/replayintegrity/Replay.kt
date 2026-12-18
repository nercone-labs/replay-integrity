package dev.nercone.replayintegrity

import android.content.Context
import android.net.Uri
import dev.nercone.replayintegrity.boot.RefreshWorker
import dev.nercone.replayintegrity.config.Migration
import dev.nercone.replayintegrity.config.Settings
import dev.nercone.replayintegrity.engine.BootHook
import dev.nercone.replayintegrity.engine.Component
import dev.nercone.replayintegrity.engine.Engine
import dev.nercone.replayintegrity.engine.EngineResult
import dev.nercone.replayintegrity.engine.FingerprintReport
import dev.nercone.replayintegrity.engine.KeyRemovalReport
import dev.nercone.replayintegrity.engine.KeyboxVerdict
import dev.nercone.replayintegrity.engine.Module
import dev.nercone.replayintegrity.engine.OutdatedKey
import dev.nercone.replayintegrity.engine.Preferences
import dev.nercone.replayintegrity.engine.PreferencesReport
import dev.nercone.replayintegrity.engine.Protection
import dev.nercone.replayintegrity.engine.RefreshReport
import dev.nercone.replayintegrity.engine.RepairReport
import dev.nercone.replayintegrity.engine.RestartReport
import dev.nercone.replayintegrity.engine.ScheduledRefresh
import dev.nercone.replayintegrity.engine.StatusReport
import dev.nercone.replayintegrity.engine.UninstallReport
import dev.nercone.replayintegrity.engine.VersionReport
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import dev.nercone.replayintegrity.privilege.PrivilegeException
import dev.nercone.replayintegrity.privilege.PrivilegeSelection
import dev.nercone.replayintegrity.privilege.PrivilegeSelector
import dev.nercone.replayintegrity.privilege.RootPrivilege
import dev.nercone.replayintegrity.privilege.ShizukuPrivilege
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement

/**
 * The application: the engine and the privileges that run it, with the operations the user
 * interface and the workers share. The engine keeps the preferences, downloads what a refresh
 * installs, and records what the operations did; this class only reaches it.
 *
 * Operations are serialized (`operations`), so that a screen and a worker never run the engine at
 * once from this process (the engine serializes its own operations too, also against the package
 * watcher), and once the engine was started they run to their end even when their caller is
 * cancelled: the engine cannot be stopped half-way, and what it reports must still be shown.
 */
class Replay(val context: Context) {
    val engine = Engine(context)
    val settings = Settings(context)
    val migration = Migration(context, settings.preferences)
    val shizuku = ShizukuPrivilege(context)
    val selector = PrivilegeSelector(shizuku, RootPrivilege())
    val operations = Mutex()
    private val migrating = Mutex()

    /** Work of the process that no screen may cancel by closing: discarding files that hold private keys. */
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** A file the user chose, checked by the engine before it is installed. */
    sealed interface Candidate {
        val file: File
        val name: String

        /** The engine's name of the kind of file on its command line. */
        val kind: String

        data class Keybox(override val file: File, override val name: String, val verdict: KeyboxVerdict) : Candidate {
            override val kind: String get() = Engine.KEYBOX
        }

        data class Fingerprint(override val file: File, override val name: String, val report: FingerprintReport) : Candidate {
            override val kind: String get() = Engine.FINGERPRINT
        }
    }

    /**
     * Chooses the privilege. With `interactive`, a missing permission is asked for while the
     * user is here, once: Shizuku keeps no refusal, so a declined permission is remembered and
     * not asked for again until the privilege choice changes. Callers that run without the
     * user, such as the workers, leave `interactive` false, so that no dialog opens.
     */
    suspend fun selectPrivilege(interactive: Boolean = false): PrivilegeSelection {
        val values = settings.values.value
        val selection = selector.select(values.privilege, interactive && !values.permissionDeclined)
        if (selection.declined) settings.update { it.copy(permissionDeclined = true) }
        return selection
    }

    /** Whether the privilege choice may use Shizuku, and a Shizuku binder may arrive. */
    fun awaitsShizuku(): Boolean = settings.values.value.privilege != PrivilegeChoice.ROOT && shizuku.mayStart()

    /**
     * Waits up to `timeoutMillis` for the Shizuku binder when the privilege choice may use it and
     * no privilege is available now: work started in the background (after a boot, an update or
     * on a schedule) may start before Shizuku has started, or before it sent its binder. A
     * privilege that is ready at once (`su`) is used at once.
     */
    suspend fun awaitPrivilege(timeoutMillis: Long = BINDER_TIMEOUT_MILLIS) {
        if (awaitsShizuku() && selectPrivilege().privilege == null) shizuku.awaitBinder(timeoutMillis)
    }

    suspend fun privilege(): Privilege = selectPrivilege().privilege ?: throw PrivilegeException("no privilege can run the engine as root")

    suspend fun version(): EngineResult<VersionReport> = engine.version()

    /**
     * Hands the settings of an earlier version of this application to the engine, if there are
     * any, before anything else reads or changes the preferences: once the engine has preferences,
     * it takes nothing over. The document is deleted once the engine has it.
     */
    suspend fun migrate(privilege: Privilege) = migrating.withLock {
        if (!migration.pending()) return@withLock
        withContext(NonCancellable) {
            val file = withContext(Dispatchers.IO) { migration.prepare() }
            engine.migrate(privilege, file)
            withContext(Dispatchers.IO) {
                // The values read from the document are stored under their own keys before it goes.
                settings.update { it }
                migration.finish()
            }
        }
    }

    /** The state of the device, read with `privilege` that the caller already selected. */
    suspend fun state(privilege: Privilege): EngineResult<StatusReport> {
        migrate(privilege)
        return engine.state(privilege).also { remember(it.value) }
    }

    /**
     * Keeps what the work that runs without the user needs of `status` (`Settings.Values.setUp`),
     * and schedules the periodic work again when its interval or network changed.
     */
    fun remember(status: StatusReport) = remember(status.preferences) { it.copy(setUp = status.setUp, hookInstalled = status.bootHook.installed) }

    /** Keeps what the work that runs without the user needs of `preferences`, with `also` of the rest. */
    fun remember(preferences: Preferences, also: (Settings.Values) -> Settings.Values = { it }) {
        val before = settings.values.value
        val after = also(
            before.copy(
                repairAfterBoot = preferences.repairAfterBoot,
                refreshHours = preferences.refresh.hours,
                refreshUnmetered = preferences.refresh.unmetered,
                notifyFailures = preferences.notifyFailures,
            ),
        )
        if (after == before) return
        settings.update {
            it.copy(
                setUp = after.setUp,
                hookInstalled = after.hookInstalled,
                repairAfterBoot = after.repairAfterBoot,
                refreshHours = after.refreshHours,
                refreshUnmetered = after.refreshUnmetered,
                notifyFailures = after.notifyFailures,
            )
        }
        if (after.refreshHours != before.refreshHours || after.refreshUnmetered != before.refreshUnmetered) RefreshWorker.schedule(context, after, replace = true)
    }

    /**
     * Downloads the keybox and the fingerprint (each unless the user keeps their own), installs
     * them, applies the preferences and installs or removes the boot hook (`replay-integrity refresh`).
     */
    suspend fun refresh(): EngineResult<RefreshReport> = system { engine.refresh(it) }

    /** Refreshes when a scheduled refresh is due; the engine decides from the preferences and the last refresh. */
    suspend fun refreshIfDue(): EngineResult<ScheduledRefresh> = system { engine.refreshIfDue(it) }

    /** Applies the preferences again without downloading anything. */
    suspend fun repair(restart: Boolean): EngineResult<RepairReport> = system { engine.repair(it, restart) }

    /**
     * Repairs after a boot, when the device is set up and the user wants it; `null` when nothing
     * was to be done. It restarts nothing the system has just started, unless it removed a key
     * that the keystore daemon may hold and restarts are allowed (`Engine::repair`).
     */
    suspend fun repairAfterBoot(): EngineResult<RepairReport>? = system { privilege ->
        val status = engine.state(privilege).value.also { remember(it) }
        if (status.setUp && status.preferences.repairAfterBoot) engine.repair(privilege, restart = false) else null
    }

    /** Restarts the keystore daemon and the Play processes because the user asked to. */
    suspend fun restart(): EngineResult<RestartReport> = system { engine.restart(it) }

    /** Removes an outdated key that the preferences keep, because the user chose to lose what was enrolled with it. */
    suspend fun removeKey(key: OutdatedKey): EngineResult<KeyRemovalReport> = system { engine.removeKey(it, key.uid, key.alias) }

    /** Disables the conflicting modules; they stop running at the next boot. */
    suspend fun disableConflicts(): EngineResult<List<Module>> = system { engine.disableConflicts(it) }

    /** Changes the preferences by the JSON merge patch `patch`; only what it names changes. */
    suspend fun mergePreferences(patch: JsonElement): EngineResult<PreferencesReport> =
        system { engine.mergePreferences(it, patch) }.also { remember(it.value.preferences) }

    suspend fun setProtection(protection: Protection): EngineResult<PreferencesReport> = system { engine.setProtection(it, protection) }.also { remember(it.value.preferences) }

    /**
     * After an update: the settings of an earlier version are taken over, and the boot hook gets
     * the engine of this version, where the device is set up or the hook was installed.
     */
    suspend fun updated(): EngineResult<BootHook>? = system { privilege ->
        val status = engine.state(privilege).value.also { remember(it) }
        if (status.setUp || status.bootHook.installed) engine.synchronizeHook(privilege) else null
    }

    /**
     * Leaves the device as it was before this application was used and removes everything the
     * engine keeps outside the application (its store, the boot hook and the package watcher),
     * before the application itself is uninstalled; what the application keeps the system removes
     * with it. The settings of an earlier version are not taken over first: they would only be
     * removed again.
     */
    suspend fun uninstall(): EngineResult<UninstallReport> = system(migrating = false) { privilege ->
        engine.uninstall(privilege).also { settings.update { it.copy(setUp = false, hookInstalled = false) } }
    }

    /**
     * Copies a file the user chose into the engine directory as `name`, refusing files larger
     * than `limit`. It is streamed to the file, so that a large module zip is never held in memory.
     * The file is discarded when the copy fails or is cancelled, also after it was written, when
     * the caller would never receive it.
     */
    suspend fun copy(uri: Uri, name: String, limit: Int): File = discardingOnFailure(engine.directory.file(name)) {
        withContext(Dispatchers.IO) {
            val input = context.contentResolver.openInputStream(uri) ?: throw IOException("the file cannot be opened")
            input.use {
                engine.directory.write(name) { output ->
                    val chunk = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val read = input.read(chunk)
                        if (read < 0) break
                        total += read
                        if (total > limit) throw IOException("the file is larger than ${limit / 1024 / 1024} MiB")
                        output.write(chunk, 0, read)
                    }
                }
            }
        }
    }

    /** Checks a keybox the user chose, without installing it. */
    suspend fun inspectKeybox(uri: Uri, name: String): Candidate.Keybox {
        // A name of its own, so that discarding a dismissed candidate never deletes the next one.
        val file = copy(uri, engine.directory.importName(IMPORTED_KEYBOX), MAX_FILE_BYTES)
        return discardingOnFailure(file) { Candidate.Keybox(file, name, engine.inspectKeybox(privilege(), file).value) }
    }

    /** Checks a fingerprint the user chose, without installing it. */
    suspend fun inspectFingerprint(uri: Uri, name: String): Candidate.Fingerprint {
        val file = copy(uri, engine.directory.importName(IMPORTED_FINGERPRINT), MAX_FILE_BYTES)
        return discardingOnFailure(file) { Candidate.Fingerprint(file, name, engine.inspectFingerprint(privilege(), file).value) }
    }

    /** Runs `block`, and discards `file` when it fails: no candidate then holds it. */
    suspend fun <T> discardingOnFailure(file: File, block: suspend () -> T): T = try {
        block()
    } catch (error: Throwable) {
        engine.directory.discard(file)
        throw error
    }

    /**
     * Installs a checked file and applies the preferences; the file is discarded either way. The
     * engine turns the automatic refresh of the file off, as the next refresh would replace it.
     */
    suspend fun install(candidate: Candidate): EngineResult<RepairReport> = try {
        system { engine.install(it, candidate.kind, candidate.file) }
    } finally {
        engine.directory.discard(candidate.file)
    }

    /** Installs a module zip with the root manager; it takes effect at the next boot. */
    suspend fun installModule(component: Component, uri: Uri): EngineResult<String> {
        val zip = copy(uri, MODULE, MAX_MODULE_BYTES)
        return try {
            system { privilege ->
                val result = engine.installModule(privilege, component, zip)
                EngineResult(result.value.output, result.log)
            }
        } finally {
            engine.directory.discard(zip)
        }
    }

    /**
     * Discards the files that an earlier process left in the engine directory when it ended in
     * the middle of an operation: a keybox the user chose holds private keys, which are kept only
     * where the keystore reads them. Under the lock of the operations; the files this process
     * chose are kept, because a screen may show them. Every other file there is a leftover, also
     * those of versions that downloaded into the directory themselves.
     */
    suspend fun discardLeftovers() = operations.withLock { engine.directory.discardLeftovers(OPERATION_FILES, LEGACY_ENDINGS) }

    /**
     * Runs `block`, an operation on the system, with the privilege, alone and to its end. The
     * settings of an earlier version are taken over first (`migrate`), unless `migrating` is false.
     */
    private suspend fun <T> system(migrating: Boolean = true, block: suspend (Privilege) -> T): T = operations.withLock {
        val privilege = privilege()
        withContext(NonCancellable) {
            if (migrating) migrate(privilege)
            block(privilege)
        }
    }

    companion object {
        const val MODULE = "module.zip"
        const val IMPORTED_KEYBOX = "keybox.xml"
        const val IMPORTED_FINGERPRINT = "fingerprint.prop"

        /**
         * A cap on a keybox or a fingerprint the user chose, kept by this application as it copies
         * the file: the same as the engine's cap on a download (`Downloader::MAX_FILE_BYTES`). The
         * engine reads a file given on its command line without a cap.
         */
        const val MAX_FILE_BYTES = 1024 * 1024
        const val MAX_MODULE_BYTES = 64 * 1024 * 1024

        /**
         * The files of the operations in the engine directory, which no operation outlives, with
         * those of versions that downloaded themselves: the downloads, the status list, the
         * settings and the list of keyboxes they handed to the engine.
         */
        val OPERATION_FILES = listOf(MODULE, "keybox.xml", "fingerprint.prop", "status.json", "settings.json", "keyboxes.json")

        /** How the names of files of earlier versions end: downloaded keyboxes, and files the user chose. */
        val LEGACY_ENDINGS = listOf("-download-keybox.xml", "-imported-keybox.xml", "-imported-fingerprint.prop")

        /** How long work started in the background waits for the Shizuku binder (`awaitPrivilege`). */
        const val BINDER_TIMEOUT_MILLIS = 120_000L
    }
}
