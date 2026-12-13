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
import dev.nercone.replayintegrity.engine.Declined
import dev.nercone.replayintegrity.engine.InstallReport
import dev.nercone.replayintegrity.engine.KeyRemovalReport
import dev.nercone.replayintegrity.engine.KeyboxPolicy
import dev.nercone.replayintegrity.engine.KeyboxVerdict
import dev.nercone.replayintegrity.engine.LogLine
import dev.nercone.replayintegrity.engine.Module
import dev.nercone.replayintegrity.engine.OutdatedKey
import dev.nercone.replayintegrity.engine.StatusReport
import dev.nercone.replayintegrity.net.Downloader
import dev.nercone.replayintegrity.net.KeyboxSource
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import dev.nercone.replayintegrity.privilege.PrivilegeException
import dev.nercone.replayintegrity.privilege.PrivilegeSelection
import dev.nercone.replayintegrity.privilege.PrivilegeSelector
import dev.nercone.replayintegrity.privilege.RootPrivilege
import dev.nercone.replayintegrity.privilege.ShizukuPrivilege
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/**
 * The application: the engine, the settings, the privileges and the downloader, with the
 * operations the user interface and the workers share. Operations that change the system are
 * serialized, so that a manual refresh and a scheduled one never run the engine at once.
 */
class Replay(val context: Context) {
    val engine = Engine(context)
    val settings = Settings(context)
    val shizuku = ShizukuPrivilege(context)
    val selector = PrivilegeSelector(shizuku, RootPrivilege())
    val downloader = Downloader()
    val operations = Mutex()
    val statusListLock = Mutex()

    /** What a refresh did: each part, or why it failed, and the engine log of all of it. */
    data class Refreshed(
        val keybox: InstallReport?,
        val fingerprint: InstallReport?,
        val apply: ApplyReport,
        val hook: BootHook?,
        val problems: List<String>,
        val log: List<LogLine>,
    )

    /** What a repair did. */
    data class Repaired(val apply: ApplyReport, val restarted: Boolean, val log: List<LogLine>)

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

    suspend fun privilege(): Privilege = selectPrivilege().privilege ?: throw PrivilegeException("no privilege can run the engine as root")

    /**
     * The certificate status list, downloaded at most every `STATUS_LIST_MAX_AGE_MILLIS`. When
     * it cannot be downloaded, a copy up to `STATUS_LIST_STALE_MILLIS` old is used; without
     * one, `null`, and the engine reports that revocation was not checked.
     */
    suspend fun statusList(): File? = statusListLock.withLock {
        val file = withContext(Dispatchers.IO) { File(engine.directory(), STATUS_LIST) }
        // A copy whose mtime lies in the future — the clock stepped back after the download — is
        // fresh, not absent: a negative age would make a minutes-old copy count as none.
        val age = withContext(Dispatchers.IO) { if (file.isFile) (System.currentTimeMillis() - file.lastModified()).coerceAtLeast(0) else Long.MAX_VALUE }
        if (age in 0 until STATUS_LIST_MAX_AGE_MILLIS) return@withLock file
        try {
            // A response that is not a status list (an error page served with success) must not
            // replace a good copy, which is used for an hour.
            val bytes = downloader.statusList().bytes
            if (!isStatusList(bytes)) throw IOException("the downloaded certificate status list is not one")
            engine.write(STATUS_LIST, bytes)
        } catch (_: IOException) {
            file.takeIf { age in 0 until STATUS_LIST_STALE_MILLIS }
        }
    }

    /**
     * The copy of the certificate status list that `statusList` downloaded, without downloading:
     * for the operations documented to download nothing (a repair, removing a key). `null` when
     * there is none up to `STATUS_LIST_STALE_MILLIS` old; the engine then uses the copy it kept.
     */
    suspend fun cachedStatusList(): File? = statusListLock.withLock {
        withContext(Dispatchers.IO) {
            val file = File(engine.directory(), STATUS_LIST)
            // As in `statusList`: a copy whose mtime lies in the future is fresh, not absent.
            val age = if (file.isFile) (System.currentTimeMillis() - file.lastModified()).coerceAtLeast(0) else Long.MAX_VALUE
            file.takeIf { age in 0 until STATUS_LIST_STALE_MILLIS }
        }
    }

    suspend fun status(): EngineResult<StatusReport> = status(privilege())

    /** The state of the device, read with `privilege` that the caller already selected. */
    suspend fun status(privilege: Privilege): EngineResult<StatusReport> = engine.status(privilege, statusList())

    /**
     * Downloads the keybox and the fingerprint (each unless the user keeps their own), installs
     * what was fetched, then applies the configuration and installs or removes the boot hook. A
     * download or installation failure is a problem, not an error: the installed files stay
     * and the apply still runs, so a bad network or a bad mirror never leaves the device worse
     * off. The keybox is installed as `keyboxReplacement` says (`refreshKeybox`).
     */
    suspend fun refresh(): Refreshed = operations.withLock {
        val privilege = privilege()
        val values = settings.values.value
        val problems = mutableListOf<String>()
        val log = mutableListOf<LogLine>()
        val status = statusList()
        // Recorded before anything is installed: a refresh stopped after an install, or an apply
        // that fails after it, leaves the restart to the next run, which is offered the same
        // files and would otherwise see no change.
        if (values.autoKeybox || values.autoFingerprint) settings.update { it.copy(restartPending = true) }
        val keybox = if (values.autoKeybox) refreshKeybox(privilege, values.orderedKeyboxSources(), values.keyboxPolicy(), status, problems, log) else null
        val fingerprint = if (values.autoFingerprint) {
            attempt("fingerprint", problems) {
                val fetched = downloader.fingerprint(values.fingerprintUrl)
                engine.installFingerprint(privilege, engine.write(FINGERPRINT, fetched.bytes), fetched.source, values.engine()).also { log += it.log }.value
            }
        } else {
            null
        }
        // Restarting the keystore ends the Play services and Play Store processes, which is
        // disruptive, so it is done only when there is a reason: an input changed, or this is
        // the first apply. A scheduled run on an unchanged device then re-applies quietly.
        val changed = keybox?.changed == true || fingerprint?.changed == true
        val restart = values.restartOnChange && (changed || values.restartPending || !values.applied)
        val apply = try {
            engine.apply(privilege, values.engine(), restart, status).also { log += it.log }.value
        } catch (error: Exception) {
            // The refresh failed as a whole; it is recorded as such, so that the home screen
            // does not show the previous successful refresh as the last one.
            if (error !is kotlinx.coroutines.CancellationException) {
                settings.update { it.copy(lastRefreshAt = System.currentTimeMillis(), lastRefreshProblems = problems + "apply: ${error.message ?: error}") }
            }
            throw error
        }
        settings.update { it.copy(applied = true, restartPending = false) }
        val hook = attempt("boot hook", problems) { synchronizeHook(privilege).also { log += it.log }.value }
        settings.update { it.copy(lastRefreshAt = System.currentTimeMillis(), lastRefreshProblems = problems) }
        Refreshed(keybox, fingerprint, apply, hook, problems, log)
    }

    /**
     * Offers the keybox of each source, in order, with `policy`, until the engine installs one,
     * finds it is the installed one, or keeps the installed one because it is not to be replaced
     * yet (`Declined.NOT_NEEDED`: no other source needs to be asked). The engine declines a
     * keybox that ranks below the installed one, so a mirror that serves a revoked or broken
     * keybox never replaces a working one, and the next source is tried. A declined keybox is
     * not a problem: the installed one is better, which is the device as it should be (the
     * checklist shows the installed keybox either way). A source that cannot be downloaded or
     * checked is a problem only when no source was installed or declined, because then nothing
     * was learned at all. Returns the report of the source that was installed, or of the last
     * one declined.
     */
    suspend fun refreshKeybox(
        privilege: Privilege,
        sources: List<KeyboxSource>,
        policy: KeyboxPolicy,
        status: File?,
        problems: MutableList<String>,
        log: MutableList<LogLine>,
    ): InstallReport? {
        // Without a source nothing is learned at all, which is a problem, not a clean refresh.
        if (sources.isEmpty()) {
            problems += "keybox: no keybox source is set"
            return null
        }
        val failures = mutableListOf<String>()
        var declined: InstallReport? = null
        for (source in sources) {
            val report = attempt(source.url, failures) {
                val fetched = downloader.keybox(source.url, source.format)
                val file = engine.write(KEYBOX, fetched.bytes)
                val result = try {
                    engine.installKeybox(privilege, file, fetched.source, status, policy, source.lenient)
                } catch (error: EngineException) {
                    log += error.log
                    throw error
                } finally {
                    // It holds private keys, which are kept only where the keystore reads them.
                    discard(file)
                }
                log += result.log
                result.value
            } ?: continue
            if (report.declined == null || report.declined == Declined.NOT_NEEDED) return report
            declined = report
        }
        if (declined == null) problems += failures.map { "keybox: $it" }
        return declined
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
        val applied = engine.apply(privilege, values.engine(), restart, cachedStatusList())
        settings.update { it.copy(applied = true) }
        val late = !restart && values.restartOnChange && applied.value.staleKeysRemoved > 0
        val restarted = if (late) engine.restart(privilege, values.engine()) else null
        Repaired(applied.value, applied.value.daemonRestarted || restarted?.value?.restarted == true, applied.log + restarted?.log.orEmpty())
    }

    suspend fun restart(): EngineResult<Boolean> = operations.withLock {
        val result = engine.restart(privilege(), settings.values.value.engine())
        EngineResult(result.value.restarted, result.log)
    }

    /**
     * Removes an outdated key that the settings keep, because the user chose to lose what was
     * enrolled with it. The keystore daemon is restarted afterwards when the settings allow
     * restarts, as after a repair that removed keys.
     */
    suspend fun removeKey(key: OutdatedKey): EngineResult<KeyRemovalReport> = operations.withLock {
        val privilege = privilege()
        val values = settings.values.value
        val removed = engine.removeKey(privilege, key.uid, key.alias, cachedStatusList())
        val restarted = if (values.restartOnChange && removed.value.removed > 0) engine.restart(privilege, values.engine()) else null
        EngineResult(removed.value, removed.log + restarted?.log.orEmpty())
    }

    /** Installs or removes the boot hook, with or without the package watcher, as the settings say. */
    suspend fun synchronizeHook(privilege: Privilege): EngineResult<BootHook> {
        val values = settings.values.value
        return if (values.bootHook) engine.installHook(privilege, values.watchPackages) else engine.removeHook(privilege)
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
     * Copies a file the user chose into the engine directory, refusing files larger than `limit`.
     * It is streamed to the file, so that a large module zip is never held in memory.
     */
    suspend fun copy(uri: Uri, name: String, limit: Int): File = withContext(Dispatchers.IO) {
        val input = context.contentResolver.openInputStream(uri) ?: throw IOException("the file cannot be opened")
        input.use {
            engine.write(name) { output ->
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

    /** Checks a keybox the user chose, without installing it. */
    suspend fun inspectKeybox(uri: Uri, name: String): Candidate.Keybox {
        // A name of its own, so that discarding a dismissed candidate never deletes the next one.
        val file = copy(uri, "${System.nanoTime()}-$IMPORTED_KEYBOX", MAX_IMPORT_BYTES)
        return discardingOnFailure(file) { Candidate.Keybox(file, name, engine.inspectKeybox(file, statusList(), lenient = false).value) }
    }

    /** Checks a fingerprint the user chose, without installing it. */
    suspend fun inspectFingerprint(uri: Uri, name: String): Candidate.Fingerprint {
        val file = copy(uri, "${System.nanoTime()}-$IMPORTED_FINGERPRINT", MAX_IMPORT_BYTES)
        return discardingOnFailure(file) { Candidate.Fingerprint(file, name, engine.inspectFingerprint(file).value) }
    }

    /**
     * Installs a checked file and applies the configuration. A file the user chose would be
     * replaced by the next refresh, so its automatic refresh is turned off.
     */
    suspend fun install(candidate: Candidate): Repaired = operations.withLock {
        try {
            installChecked(candidate)
        } finally {
            discard(candidate.file)
        }
    }

    /**
     * Deletes a file handed to the engine once it is no longer needed: a keybox holds private
     * keys, which are kept only where the keystore reads them (and in the store, as the previous
     * keybox).
     */
    suspend fun discard(file: File) {
        withContext(NonCancellable + Dispatchers.IO) { file.delete() }
    }

    /** Runs `block`, and discards `file` when it fails: no candidate then holds it. */
    private suspend fun <T> discardingOnFailure(file: File, block: suspend () -> T): T = try {
        block()
    } catch (error: Throwable) {
        discard(file)
        throw error
    }

    /**
     * Discards the files the user chose that a candidate held when the process ended: no
     * candidate outlives the process, so none of them is needed. Called once, before any file is
     * chosen.
     */
    suspend fun discardImports() = withContext(Dispatchers.IO) {
        engine.directory().listFiles { file -> file.name.endsWith("-$IMPORTED_KEYBOX") || file.name.endsWith("-$IMPORTED_FINGERPRINT") }?.forEach { it.delete() }
        Unit
    }

    /**
     * Discards the downloaded keybox and the module zip that an operation left when the process
     * ended in its middle: a keybox holds private keys, which are kept only where the keystore
     * reads them. Under the lock of the operations, so that a running refresh keeps its files.
     */
    suspend fun discardLeftovers() = operations.withLock {
        withContext(NonCancellable + Dispatchers.IO) {
            for (name in listOf(KEYBOX, MODULE)) {
                File(engine.directory(), name).delete()
                File(engine.directory(), "$name.tmp").delete()
            }
        }
    }

    private suspend fun installChecked(candidate: Candidate): Repaired {
        val privilege = privilege()
        val source = "file:${candidate.name}"
        val values = settings.values.value
        val status = statusList()
        // As in a refresh: a failed apply leaves the restart that activates the file to the next one.
        settings.update { it.copy(restartPending = true) }
        val installed = when (candidate) {
            is Candidate.Keybox -> engine.installKeybox(privilege, candidate.file, source, status, KeyboxPolicy.Replace, lenient = false)
            is Candidate.Fingerprint -> engine.installFingerprint(privilege, candidate.file, source, values.engine())
        }
        // The file is installed, so the next refresh must not replace it with a downloaded one,
        // even if the apply below fails. `applied` says the configuration has been applied, so it
        // is set only after the apply, as a refresh and a repair do: a failed apply must not turn
        // off the restart that activates the file.
        settings.update {
            when (candidate) {
                is Candidate.Keybox -> it.copy(autoKeybox = false)
                is Candidate.Fingerprint -> it.copy(autoFingerprint = false)
            }
        }
        // As in a refresh: the first apply restarts even when nothing changed, so that the file
        // takes effect at once.
        val restart = values.restartOnChange && (installed.value.changed || values.restartPending || !values.applied)
        val applied = engine.apply(privilege, values.engine(), restart, status)
        settings.update { it.copy(applied = true, restartPending = false) }
        return Repaired(applied.value, applied.value.daemonRestarted, installed.log + applied.log)
    }

    /** Installs a module zip with the root manager; it takes effect at the next boot. */
    suspend fun installModule(component: Component, uri: Uri): EngineResult<String> = operations.withLock {
        val zip = copy(uri, MODULE, MAX_MODULE_BYTES)
        try {
            val result = engine.installModule(privilege(), component, zip)
            EngineResult(result.value.output, result.log)
        } finally {
            discard(zip)
        }
    }

    /** Runs `block`, turning a failure into a problem named `what`. */
    suspend fun <T> attempt(what: String, problems: MutableList<String>, block: suspend () -> T): T? = try {
        block()
    } catch (error: Exception) {
        if (error is kotlinx.coroutines.CancellationException) throw error
        problems += "$what: ${error.message ?: error.toString()}"
        null
    }

    companion object {
        const val STATUS_LIST = "status.json"
        const val KEYBOX = "keybox.xml"
        const val FINGERPRINT = "fingerprint.prop"
        const val IMPORTED_KEYBOX = "imported-keybox.xml"
        const val IMPORTED_FINGERPRINT = "imported-fingerprint.prop"
        const val MODULE = "module.zip"
        const val MAX_IMPORT_BYTES = 1024 * 1024
        const val MAX_MODULE_BYTES = 64 * 1024 * 1024
        const val STATUS_LIST_MAX_AGE_MILLIS = 60 * 60 * 1000L
        const val STATUS_LIST_STALE_MILLIS = 7 * 24 * 60 * 60 * 1000L

        /** Whether `bytes` have the shape of the certificate status list: a JSON object with an object of `entries`. */
        fun isStatusList(bytes: ByteArray): Boolean = try {
            (Json.parseToJsonElement(bytes.decodeToString()) as? JsonObject)?.get("entries") is JsonObject
        } catch (_: SerializationException) {
            false
        }
    }
}
