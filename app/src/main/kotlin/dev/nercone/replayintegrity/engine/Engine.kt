package dev.nercone.replayintegrity.engine

import android.content.Context
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.ProcessRunner
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer

/**
 * The Rust engine (`replay-integrity`), packaged as `libreplay-integrity.so` in the native library directory.
 * Commands that read or change the system run as root through a `Privilege`; checking a
 * downloaded keybox or fingerprint runs as the application itself.
 *
 * The application downloads the keybox, the fingerprint and the certificate status list with
 * ordinary TLS and passes their paths to the engine; the engine performs no network access.
 */
class Engine(val context: Context) {
    val executable: String = File(context.applicationInfo.nativeLibraryDir, EXECUTABLE).absolutePath
    val json = EngineJson.json

    /** The directory of the files handed to the engine, in the cache, which is never backed up. */
    val directory = EngineDirectory({ File(context.cacheDir, DIRECTORY) })

    /** Runs the engine as the application, for checking files. */
    suspend fun <T> run(arguments: List<String>, serializer: KSerializer<T>, timeoutMillis: Long = TIMEOUT_MILLIS): EngineResult<T> =
        withContext(Dispatchers.IO) { EngineProtocol.read(json, ProcessRunner.result(listOf(executable) + arguments, timeoutMillis), serializer) }

    /** Runs the engine through `privilege`. */
    suspend fun <T> run(privilege: Privilege, arguments: List<String>, serializer: KSerializer<T>, timeoutMillis: Long = TIMEOUT_MILLIS): EngineResult<T> =
        EngineProtocol.read(json, privilege.execute(listOf(executable) + arguments, timeoutMillis), serializer)

    suspend fun version(): EngineResult<VersionReport> = run(listOf("version"), VersionReport.serializer())

    suspend fun status(privilege: Privilege, statusList: File?): EngineResult<StatusReport> =
        run(privilege, listOf("status") + statusArguments(statusList), StatusReport.serializer())

    /**
     * Checks a keybox. `lenient` is set only for the one mirror known to serve broken markup
     * (`KeyboxSource.lenient`); any other keybox is read strictly, so a damaged document is an
     * error rather than something the engine salvages.
     */
    suspend fun inspectKeybox(file: File, statusList: File?, lenient: Boolean): EngineResult<KeyboxVerdict> =
        run(listOf("inspect-keybox", file.absolutePath) + statusArguments(statusList) + lenientArguments(lenient), KeyboxVerdict.serializer())

    suspend fun inspectFingerprint(file: File): EngineResult<FingerprintReport> =
        run(listOf("inspect-fingerprint", file.absolutePath), FingerprintReport.serializer())

    /**
     * Installs a keybox as `policy` says (`KeyboxPolicy` of the engine). When the policy keeps
     * the installed keybox, the engine says why in `InstallReport.declined`.
     */
    suspend fun installKeybox(privilege: Privilege, file: File, source: String?, statusList: File?, policy: KeyboxPolicy, lenient: Boolean): EngineResult<InstallReport> {
        val arguments = listOf("install-keybox", file.absolutePath) + sourceArguments(source) + statusArguments(statusList) + policy.arguments() + lenientArguments(lenient)
        return run(privilege, arguments, InstallReport.serializer())
    }

    /**
     * Offers several keyboxes at once and installs the best of them as `policy` says
     * (`Engine::install_keyboxes`): every one is judged, the best chosen, and only that one meets
     * the installed keybox. `InstallReport.source` names the one chosen.
     */
    suspend fun installKeyboxes(privilege: Privilege, candidates: List<KeyboxCandidate>, statusList: File?, policy: KeyboxPolicy): EngineResult<InstallReport> {
        val list = directory.write(CANDIDATES, json.encodeToString(ListSerializer(KeyboxCandidate.serializer()), candidates).toByteArray())
        try {
            val arguments = listOf("install-keybox", "--candidates", list.absolutePath) + statusArguments(statusList) + policy.arguments()
            return run(privilege, arguments, InstallReport.serializer())
        } finally {
            directory.discard(list)
        }
    }

    suspend fun installFingerprint(privilege: Privilege, file: File, source: String?, settings: EngineSettings): EngineResult<InstallReport> =
        run(privilege, listOf("install-fingerprint", file.absolutePath) + sourceArguments(source) + settingsArguments(settings), InstallReport.serializer())

    /**
     * Applies `settings`. Persisted keys are judged with `statusList`, which the engine keeps
     * for the boot hook; without it, with the copy it kept last.
     */
    suspend fun apply(privilege: Privilege, settings: EngineSettings, restart: Boolean, statusList: File?): EngineResult<ApplyReport> {
        val arguments = listOf("apply") + (if (restart) emptyList() else listOf("--no-restart")) + settingsArguments(settings) + statusArguments(statusList)
        return run(privilege, arguments, ApplyReport.serializer(), LONG_TIMEOUT_MILLIS)
    }

    suspend fun restart(privilege: Privilege, settings: EngineSettings): EngineResult<RestartReport> =
        run(privilege, listOf("restart") + settingsArguments(settings), RestartReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Removes the outdated keys of `uid` under `alias`, whatever the settings keep. */
    suspend fun removeKey(privilege: Privilege, uid: Long, alias: String, statusList: File?): EngineResult<KeyRemovalReport> =
        run(privilege, listOf("remove-key", "--uid", uid.toString(), "--alias", alias) + statusArguments(statusList), KeyRemovalReport.serializer())

    suspend fun installModule(privilege: Privilege, component: Component, zip: File): EngineResult<ModuleOutput> =
        run(privilege, listOf("install-module", component.argument, zip.absolutePath), ModuleOutput.serializer(), LONG_TIMEOUT_MILLIS)

    /**
     * Installs the boot scripts, with a copy of the engine that survives updates of the application.
     * With `watch`, the package watcher is started at every boot, and now when it does not run.
     */
    suspend fun installHook(privilege: Privilege, watch: Boolean): EngineResult<BootHook> =
        run(privilege, listOf("hook", "install", "--package", context.packageName) + (if (watch) emptyList() else listOf("--no-watch")), BootHook.serializer())

    /** Disables the conflicting modules from the next boot; returns them as they are afterwards. */
    suspend fun disableConflicts(privilege: Privilege): EngineResult<List<Module>> =
        run(privilege, listOf("disable-conflicts"), ListSerializer(Module.serializer()))

    suspend fun removeHook(privilege: Privilege): EngineResult<BootHook> = run(privilege, listOf("hook", "remove"), BootHook.serializer())

    fun statusArguments(statusList: File?): List<String> = statusList?.let { listOf("--status", it.absolutePath) } ?: emptyList()

    fun lenientArguments(lenient: Boolean): List<String> = if (lenient) listOf("--lenient") else emptyList()

    fun sourceArguments(source: String?): List<String> = source?.let { listOf("--source", it) } ?: emptyList()

    /** Writes `settings` for the engine and returns `--settings` with its path. */
    suspend fun settingsArguments(settings: EngineSettings): List<String> =
        listOf("--settings", directory.write(SETTINGS, json.encodeToString(EngineSettings.serializer(), settings).toByteArray()).absolutePath)

    companion object {
        const val EXECUTABLE = "libreplay-integrity.so"

        /** The directory of the engine on the device (`Layout::store` of the engine). */
        const val STORE = "/data/adb/replay-integrity"
        const val DIRECTORY = "engine"
        const val SETTINGS = "settings.json"

        /** The list of keyboxes offered together (`installKeyboxes`). */
        const val CANDIDATES = "keyboxes.json"
        const val TIMEOUT_MILLIS = 60_000L

        /** Applying restarts the keystore daemon and ends processes, and installing a module runs the root manager. */
        const val LONG_TIMEOUT_MILLIS = 5 * 60_000L
    }
}

@kotlinx.serialization.Serializable
data class VersionReport(val version: String)

/**
 * One keybox offered with others (`Engine.installKeyboxes`), as the engine's
 * `install-keybox --candidates` reads it: the path of its file, where it came from, and whether it
 * is read leniently.
 */
@kotlinx.serialization.Serializable
data class KeyboxCandidate(val file: String, val source: String? = null, val lenient: Boolean = false)

/** When `installKeybox` replaces the installed keybox (`KeyboxPolicy` of the engine). */
sealed interface KeyboxPolicy {
    fun arguments(): List<String>

    /** Always: the user chose the file. */
    data object Replace : KeyboxPolicy {
        override fun arguments() = listOf("--policy", "replace")
    }

    /** Whenever the offered keybox ranks at least as high as the installed one. */
    data object NoDowngrade : KeyboxPolicy {
        override fun arguments() = listOf("--policy", "no-downgrade")
    }

    /** Only when the installed keybox has no usable EC key `marginHours` from now, and not with a worse one. */
    data class WhenNeeded(val marginHours: Int) : KeyboxPolicy {
        override fun arguments() = listOf("--policy", "when-needed", "--expiry-margin", marginHours.toString())
    }
}
