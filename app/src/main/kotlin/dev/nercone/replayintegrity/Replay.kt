package dev.nercone.replayintegrity

import android.content.Context
import android.net.Uri
import dev.nercone.replayintegrity.config.Settings
import dev.nercone.replayintegrity.engine.ApplyReport
import dev.nercone.replayintegrity.engine.BootHook
import dev.nercone.replayintegrity.engine.Component
import dev.nercone.replayintegrity.engine.Engine
import dev.nercone.replayintegrity.engine.EngineException
import dev.nercone.replayintegrity.engine.EngineResult
import dev.nercone.replayintegrity.engine.FingerprintReport
import dev.nercone.replayintegrity.engine.InstallReport
import dev.nercone.replayintegrity.engine.KeyboxCandidate
import dev.nercone.replayintegrity.engine.KeyRemovalReport
import dev.nercone.replayintegrity.engine.KeyboxPolicy
import dev.nercone.replayintegrity.engine.KeyboxVerdict
import dev.nercone.replayintegrity.engine.LogLine
import dev.nercone.replayintegrity.engine.Module
import dev.nercone.replayintegrity.engine.OutdatedKey
import dev.nercone.replayintegrity.engine.StatusReport
import dev.nercone.replayintegrity.net.Downloader
import dev.nercone.replayintegrity.net.Fetched
import dev.nercone.replayintegrity.net.FetchedKeyboxes
import dev.nercone.replayintegrity.net.KeyboxSource
import dev.nercone.replayintegrity.net.StatusListCache
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import dev.nercone.replayintegrity.privilege.PrivilegeException
import dev.nercone.replayintegrity.privilege.PrivilegeSelection
import dev.nercone.replayintegrity.privilege.PrivilegeSelector
import dev.nercone.replayintegrity.privilege.RootPrivilege
import dev.nercone.replayintegrity.privilege.ShizukuPrivilege
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * The application: the engine, the settings, the privileges and the downloader, with the
 * operations the user interface and the workers share. Operations that change the system are
 * serialized (`operations`), so that a manual refresh and a scheduled one never run the engine at
 * once, and so that no operation's files are discarded while it runs.
 *
 * What the operations record in the settings:
 * - `applied` is set by a refresh only (Set up): repairing or installing a file before the user
 *   set the device up applies the configuration, but does not start the work that runs without
 *   the user.
 * - `restartPending` is set before a file is installed, and cleared by every restart, by an
 *   apply that succeeded with a restart, and by any apply that succeeded while restarts are not
 *   allowed (`Settings.Values.pendsRestartAfterApply`, decided by the settings read before the
 *   operation marked its own install): an apply without a restart leaves the keystore daemon on
 *   the files it read before.
 * - Once an operation has started the engine to change the system, it runs to its end
 *   (`NonCancellable`): the engine cannot be stopped, and a caller that left (a screen closed, a
 *   worker stopped) must not leave what the engine did unrecorded. The caller still sees its
 *   cancellation when the operation returns.
 */
class Replay(val context: Context) {
    val engine = Engine(context)
    val settings = Settings(context)
    val shizuku = ShizukuPrivilege(context)
    val selector = PrivilegeSelector(shizuku, RootPrivilege())
    val downloader = Downloader()
    val statusLists = StatusListCache(
        file = { engine.directory.file(STATUS_LIST) },
        download = { downloader.statusList().bytes },
        write = { engine.directory.write(STATUS_LIST, it) },
    )
    val operations = Mutex()

    /** Work of the process that no screen may cancel by closing: discarding files that hold private keys. */
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** What a refresh did: each part, or why it failed, and the engine log of all of it. */
    data class Refreshed(
        val keybox: InstallReport?,
        val fingerprint: InstallReport?,
        val apply: ApplyReport,
        val hook: BootHook?,
        val problems: List<String>,
        val log: List<LogLine>,
    )

    /** What a repair, or the installation of a file the user chose, did. */
    data class Repaired(val apply: ApplyReport, val restarted: Boolean, val log: List<LogLine>)

    /**
     * What offering the keyboxes of every source did (`offerKeyboxes`): the report of the engine,
     * which names the keybox it chose, and the problems to report.
     */
    data class KeyboxOffers(val report: InstallReport?, val problems: List<String>)

    /** A downloaded keybox, and whether its source is read leniently. */
    class OfferedKeybox(val fetched: Fetched, val lenient: Boolean)

    /** A file the user chose, checked by the engine before it is installed. */
    sealed interface Candidate {
        val file: File
        val name: String

        data class Keybox(override val file: File, override val name: String, val verdict: KeyboxVerdict) : Candidate
        data class Fingerprint(override val file: File, override val name: String, val report: FingerprintReport) : Candidate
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

    /** The state of the device, read with `privilege` that the caller already selected. */
    suspend fun status(privilege: Privilege): EngineResult<StatusReport> = engine.status(privilege, statusLists.current())

    /**
     * Downloads the keybox and the fingerprint (each unless the user keeps their own), installs
     * what was fetched, then applies the configuration and installs or removes the boot hook. A
     * download or installation failure is a problem, not an error: the installed files stay
     * and the apply still runs, so a bad network or a bad mirror never leaves the device worse
     * off. The keybox is installed as `keyboxReplacement` says (`offerKeyboxes`).
     */
    suspend fun refresh(): Refreshed = operations.withLock {
        val privilege = privilege()
        val values = settings.values.value
        val problems = mutableListOf<String>()
        val log = mutableListOf<LogLine>()
        val status = statusLists.current()
        // Recorded before anything is installed: a refresh stopped after an install, or an apply
        // that fails after it, leaves the restart to the next run, which is offered the same
        // files and would otherwise see no change.
        if (values.autoKeybox || values.autoFingerprint) settings.update { it.copy(restartPending = true) }
        val keybox = if (values.autoKeybox) {
            val offers = offerKeyboxes(values.orderedKeyboxSources(), { source -> downloader.keyboxes(source) }) { offered ->
                installDownloadedKeyboxes(privilege, offered, values.keyboxPolicy(), status, log)
            }
            problems += offers.problems
            offers.report
        } else {
            null
        }
        val fingerprint = if (values.autoFingerprint) attempt("fingerprint", problems) { installDownloadedFingerprint(privilege, values, log) } else null
        val changed = keybox?.changed == true || fingerprint?.changed == true
        // From the apply on, the refresh runs to its end: the engine cannot be stopped, and what
        // it did must be recorded (`applied`, the restart, the hook) even when the caller left.
        withContext(NonCancellable) {
            val apply = try {
                apply(privilege, values, values.restartsAfterInstall(changed), status, log)
            } catch (error: Exception) {
                // The refresh failed as a whole; it is recorded as such, so that the home screen
                // does not show the previous successful refresh as the last one.
                settings.update { it.copy(lastRefreshAt = System.currentTimeMillis(), lastRefreshProblems = problems + "apply: ${error.message ?: error}") }
                throw error
            }
            settings.update { it.copy(applied = true) }
            val hook = attempt("boot hook", problems) { synchronizeHook(privilege).also { log += it.log }.value }
            settings.update { it.copy(lastRefreshAt = System.currentTimeMillis(), lastRefreshProblems = problems) }
            Refreshed(keybox, fingerprint, apply, hook, problems, log)
        }
    }

    /**
     * Offers the downloaded keyboxes `offered` to the engine together with `policy`; it installs
     * the best. The downloads hold private keys, so they are deleted as soon as the engine has
     * read them, also when writing one of them fails.
     */
    suspend fun installDownloadedKeyboxes(privilege: Privilege, offered: List<OfferedKeybox>, policy: KeyboxPolicy, status: File?, log: MutableList<LogLine>): InstallReport {
        val files = mutableListOf<File>()
        try {
            val candidates = offered.mapIndexed { index, keybox ->
                val file = engine.directory.write(downloadName(index), keybox.fetched.bytes).also { files += it }
                KeyboxCandidate(file.absolutePath, keybox.fetched.source, keybox.lenient)
            }
            return logged(log) { engine.installKeyboxes(privilege, candidates, status, policy) }
        } finally {
            files.forEach { engine.directory.discard(it) }
        }
    }

    /** Downloads the fingerprint of the settings and installs it; the download is deleted once the engine has read it. */
    suspend fun installDownloadedFingerprint(privilege: Privilege, values: Settings.Values, log: MutableList<LogLine>): InstallReport {
        val fetched = downloader.fingerprint(values.fingerprintUrl)
        val file = engine.directory.write(FINGERPRINT, fetched.bytes)
        try {
            return logged(log) { engine.installFingerprint(privilege, file, fetched.source, values.engine()) }
        } finally {
            engine.directory.discard(file)
        }
    }

    /**
     * Applies the configuration of `values`, restarting the keystore daemon and the Play
     * processes when `restart`. A restart that was pending (a file installed by a run whose apply
     * failed) is no longer pending once this one restarted, or when the settings allow no
     * restart at all; an apply without a restart leaves it to the next run that may restart.
     */
    suspend fun apply(privilege: Privilege, values: Settings.Values, restart: Boolean, status: File?, log: MutableList<LogLine>): ApplyReport = withContext(NonCancellable) {
        val report = logged(log) { engine.apply(privilege, values.engine(), restart, status) }
        // Decided by `values`, read before the operation marked its own install as pending: that
        // mark covers only a run that stops before this point, and this apply has restarted for
        // the files it installed when restarts are allowed.
        settings.update { it.copy(restartPending = values.pendsRestartAfterApply(restart)) }
        report
    }

    /** Restarts the keystore daemon and the Play processes; afterwards no restart is pending. Returns whether the daemon ran and was restarted. */
    suspend fun restartDaemon(privilege: Privilege, values: Settings.Values, log: MutableList<LogLine>): Boolean = withContext(NonCancellable) {
        val restarted = logged(log) { engine.restart(privilege, values.engine()) }.restarted
        settings.update { it.copy(restartPending = false) }
        restarted
    }

    /**
     * Re-applies the configuration without downloading anything: rebuild the target list,
     * re-apply the spoof flags and the security patch, and remove the outdated persisted keys
     * that the settings allow (`keyRemoval`): keys that keep an application on an old keybox, or
     * the Play Integrity key on an old security patch. With `restart`, the keystore daemon and
     * the Play processes are restarted; otherwise only when stale keys were removed, which the
     * running daemon may still hold, and the settings allow restarts.
     */
    suspend fun repair(restart: Boolean): Repaired = operations.withLock {
        val privilege = privilege()
        val values = settings.values.value
        val log = mutableListOf<LogLine>()
        val status = statusLists.cached()
        // A key removed by the apply is restarted for even when the caller left meanwhile.
        withContext(NonCancellable) {
            val applied = apply(privilege, values, restart, status, log)
            val late = !restart && values.restartOnChange && applied.staleKeysRemoved > 0
            val restarted = late && restartDaemon(privilege, values, log)
            Repaired(applied, applied.daemonRestarted || restarted, log)
        }
    }

    /** Restarts the keystore daemon and the Play processes because the user asked to. */
    suspend fun restart(): EngineResult<Boolean> = operations.withLock {
        val log = mutableListOf<LogLine>()
        val restarted = restartDaemon(privilege(), settings.values.value, log)
        EngineResult(restarted, log)
    }

    /**
     * Removes an outdated key that the settings keep, because the user chose to lose what was
     * enrolled with it. The keystore daemon is restarted afterwards when the settings allow
     * restarts, as after a repair that removed keys.
     */
    suspend fun removeKey(key: OutdatedKey): EngineResult<KeyRemovalReport> = operations.withLock {
        val privilege = privilege()
        val values = settings.values.value
        val log = mutableListOf<LogLine>()
        val status = statusLists.cached()
        withContext(NonCancellable) {
            val removed = logged(log) { engine.removeKey(privilege, key.uid, key.alias, status) }
            if (values.restartOnChange && removed.removed > 0) restartDaemon(privilege, values, log)
            EngineResult(removed, log)
        }
    }

    /**
     * Installs or removes the boot hook, with or without the package watcher, as the settings
     * say, and records whether it is left installed (`Settings.Values.hookInstalled`).
     */
    suspend fun synchronizeHook(privilege: Privilege): EngineResult<BootHook> = withContext(NonCancellable) {
        val values = settings.values.value
        val result = if (values.bootHook) engine.installHook(privilege, values.watchPackages) else engine.removeHook(privilege)
        settings.update { it.copy(hookInstalled = result.value.installed) }
        result
    }

    /** Installs or removes the boot hook as the settings say, alone (after an update of the application). */
    suspend fun updateHook(): EngineResult<BootHook> = operations.withLock { synchronizeHook(privilege()) }

    suspend fun setBootHook(enabled: Boolean): EngineResult<BootHook> = operations.withLock {
        settings.update { it.copy(bootHook = enabled) }
        synchronizeHook(privilege())
    }

    suspend fun setWatchPackages(enabled: Boolean): EngineResult<BootHook> = operations.withLock {
        settings.update { it.copy(watchPackages = enabled) }
        synchronizeHook(privilege())
    }

    /** Disables the conflicting modules; they stop running at the next boot. */
    suspend fun disableConflicts(): EngineResult<List<Module>> = operations.withLock { engine.disableConflicts(privilege()) }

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
        val file = copy(uri, engine.directory.importName(IMPORTED_KEYBOX), Downloader.MAX_FILE_BYTES)
        return discardingOnFailure(file) { Candidate.Keybox(file, name, engine.inspectKeybox(file, statusLists.current(), lenient = false).value) }
    }

    /** Checks a fingerprint the user chose, without installing it. */
    suspend fun inspectFingerprint(uri: Uri, name: String): Candidate.Fingerprint {
        val file = copy(uri, engine.directory.importName(IMPORTED_FINGERPRINT), Downloader.MAX_FILE_BYTES)
        return discardingOnFailure(file) { Candidate.Fingerprint(file, name, engine.inspectFingerprint(file).value) }
    }

    /** Runs `block`, and discards `file` when it fails: no candidate then holds it. */
    suspend fun <T> discardingOnFailure(file: File, block: suspend () -> T): T = try {
        block()
    } catch (error: Throwable) {
        engine.directory.discard(file)
        throw error
    }

    /**
     * Installs a checked file and applies the configuration; the file is discarded either way.
     * A file the user chose would be replaced by the next refresh, so its automatic refresh is
     * turned off.
     */
    suspend fun install(candidate: Candidate): Repaired = operations.withLock {
        try {
            val privilege = privilege()
            val values = settings.values.value
            val log = mutableListOf<LogLine>()
            val status = statusLists.current()
            val source = "file:${candidate.name}"
            // From the install on, the operation runs to its end, so that a caller that left never
            // leaves the file installed with its automatic refresh still on.
            withContext(NonCancellable) {
                // As in a refresh: a failed apply leaves the restart that activates the file to the next one.
                settings.update { it.copy(restartPending = true) }
                val installed = logged(log) {
                    when (candidate) {
                        is Candidate.Keybox -> engine.installKeybox(privilege, candidate.file, source, status, KeyboxPolicy.Replace, lenient = false)
                        is Candidate.Fingerprint -> engine.installFingerprint(privilege, candidate.file, source, values.engine())
                    }
                }
                // The file is installed, so the next refresh must not replace it with a downloaded
                // one, even if the apply below fails.
                settings.update {
                    when (candidate) {
                        is Candidate.Keybox -> it.copy(autoKeybox = false)
                        is Candidate.Fingerprint -> it.copy(autoFingerprint = false)
                    }
                }
                val applied = apply(privilege, values, values.restartsAfterInstall(installed.changed), status, log)
                Repaired(applied, applied.daemonRestarted, log)
            }
        } finally {
            engine.directory.discard(candidate.file)
        }
    }

    /** Installs a module zip with the root manager; it takes effect at the next boot. */
    suspend fun installModule(component: Component, uri: Uri): EngineResult<String> = operations.withLock {
        val zip = copy(uri, MODULE, MAX_MODULE_BYTES)
        try {
            val result = engine.installModule(privilege(), component, zip)
            EngineResult(result.value.output, result.log)
        } finally {
            engine.directory.discard(zip)
        }
    }

    /**
     * Discards the files that operations, and the files the user chose, left when an earlier
     * process ended in their middle: a keybox holds private keys, which are kept only where the
     * keystore reads them. The cached status list is kept. Under the lock of the operations, so
     * that a running refresh keeps its files; the files this process chose are kept, because a
     * screen may show them.
     */
    suspend fun discardLeftovers() = operations.withLock { engine.directory.discardLeftovers(OPERATION_FILES, LEGACY_IMPORT_ENDINGS + DOWNLOAD_ENDING) }

    companion object {
        const val STATUS_LIST = "status.json"
        const val KEYBOX = "keybox.xml"
        const val FINGERPRINT = "fingerprint.prop"
        const val MODULE = "module.zip"
        const val IMPORTED_KEYBOX = "keybox.xml"
        const val IMPORTED_FINGERPRINT = "fingerprint.prop"
        const val MAX_MODULE_BYTES = 64 * 1024 * 1024

        /**
         * The files of the operations in the engine directory, which no operation outlives. The
         * downloaded keyboxes are told by their ending (`DOWNLOAD_ENDING`); `KEYBOX` is the name
         * versions before them gave the one download.
         */
        val OPERATION_FILES = listOf(KEYBOX, FINGERPRINT, MODULE, Engine.SETTINGS, Engine.CANDIDATES)

        /** How the name of a downloaded keybox ends (`downloadName`). */
        const val DOWNLOAD_ENDING = "-download-keybox.xml"

        /** The name of the downloaded keybox at `index` of a refresh. */
        fun downloadName(index: Int): String = "$index$DOWNLOAD_ENDING"

        /** How the files the user chose were named before they were named after their process. */
        val LEGACY_IMPORT_ENDINGS = listOf("-imported-keybox.xml", "-imported-fingerprint.prop")

        /** How long work started in the background waits for the Shizuku binder (`awaitPrivilege`). */
        const val BINDER_TIMEOUT_MILLIS = 120_000L

        /**
         * Downloads the keyboxes of every source with `download`, in order, and offers all of
         * them at once with `install`: the engine judges each and installs the best, when the
         * policy lets it replace the installed one. A keybox kept out (`Declined`) is not a
         * problem: the installed one is better, or not to be replaced yet, which is the device as
         * it should be. A source, or a keybox of a list, that cannot be downloaded is a problem
         * only when the engine was offered nothing or failed, because then nothing was learned at
         * all; so is having no source.
         */
        suspend fun offerKeyboxes(
            sources: List<KeyboxSource>,
            download: suspend (KeyboxSource) -> FetchedKeyboxes,
            install: suspend (List<OfferedKeybox>) -> InstallReport,
        ): KeyboxOffers {
            if (sources.isEmpty()) return KeyboxOffers(null, listOf("keybox: no keybox source is set"))
            val failures = mutableListOf<String>()
            val offered = mutableListOf<OfferedKeybox>()
            for (source in sources) {
                val fetched = attempt(source.url, failures) { download(source) } ?: continue
                failures += fetched.problems
                fetched.keyboxes.forEach { offered += OfferedKeybox(it, source.lenient) }
            }
            if (offered.isEmpty()) return KeyboxOffers(null, failures.map { "keybox: $it" })
            val report = attempt("engine", failures) { install(offered) } ?: return KeyboxOffers(null, failures.map { "keybox: $it" })
            return KeyboxOffers(report, emptyList())
        }

        /**
         * Runs `block`, turning a failure into a problem named `what`. A cancellation is never a
         * problem: neither a `CancellationException` nor another failure of a caller that was
         * cancelled meanwhile (a download whose connection was closed because of it), so that the
         * caller stops instead of going on with the next step.
         */
        suspend fun <T> attempt(what: String, problems: MutableList<String>, block: suspend () -> T): T? = try {
            block()
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            problems += "$what: ${error.message ?: error.toString()}"
            null
        }

        /** The value of the engine command `block`, with its log added to `log`, also when it fails. */
        suspend fun <T> logged(log: MutableList<LogLine>, block: suspend () -> EngineResult<T>): T = try {
            block().also { log += it.log }.value
        } catch (error: EngineException) {
            log += error.log
            throw error
        }
    }
}
