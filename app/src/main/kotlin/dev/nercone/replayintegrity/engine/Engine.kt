package dev.nercone.replayintegrity.engine

import android.content.Context
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.ProcessRunner
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonElement

/**
 * The Rust engine (`replay-integrity`), packaged as `libreplay-integrity.so` in the native library
 * directory. It keeps the preferences and the state of the refreshes in its store, downloads the
 * keyboxes, the fingerprint and the certificate status list, and does everything this application
 * offers; each method here runs one of its commands (see `replay-integrity --help`), through a
 * `Privilege` when the command reads or changes the store or the system. The application keeps
 * only how it reaches the engine, and a copy of the few preferences its background work needs
 * before it may ask for root (`Settings`); the engine's are the ones that count.
 */
class Engine(val context: Context) {
    val executable: String = File(context.applicationInfo.nativeLibraryDir, EXECUTABLE).absolutePath
    val json = EngineJson.json

    /** The directory of the files the user chose, copied for the engine, in the cache, which is never backed up. */
    val directory = EngineDirectory({ File(context.cacheDir, DIRECTORY) })

    /** Runs the engine as the application, for the commands that need no privilege. */
    suspend fun <T> run(arguments: List<String>, serializer: KSerializer<T>, timeoutMillis: Long = TIMEOUT_MILLIS): EngineResult<T> =
        withContext(Dispatchers.IO) { EngineProtocol.read(json, ProcessRunner.result(listOf(executable) + arguments, timeoutMillis), serializer) }

    /**
     * Runs the engine through `privilege`, with the package of this application. The response is
     * decoded off the main thread too: the state of a device with many keys is a large document.
     */
    suspend fun <T> run(privilege: Privilege, arguments: List<String>, serializer: KSerializer<T>, timeoutMillis: Long = TIMEOUT_MILLIS): EngineResult<T> =
        withContext(Dispatchers.IO) {
            EngineProtocol.read(json, privilege.execute(listOf(executable) + arguments + listOf("--package", context.packageName), timeoutMillis), serializer)
        }

    suspend fun version(): EngineResult<VersionReport> = run(listOf("version"), VersionReport.serializer())

    /** Everything the screens show: the device, the preferences and the last refresh. */
    suspend fun state(privilege: Privilege): EngineResult<StatusReport> = run(privilege, listOf("state"), StatusReport.serializer())

    /**
     * Downloads the keyboxes and the fingerprint (each unless the user keeps their own), installs
     * them, applies the preferences and installs or removes the boot hook. With `ifDue`, only when
     * a scheduled refresh is due and no other operation runs.
     */
    suspend fun refresh(privilege: Privilege): EngineResult<RefreshReport> = run(privilege, listOf("refresh"), RefreshReport.serializer(), LONG_TIMEOUT_MILLIS)

    suspend fun refreshIfDue(privilege: Privilege): EngineResult<ScheduledRefresh> =
        run(privilege, listOf("refresh", "--if-due"), ScheduledRefresh.serializer(), LONG_TIMEOUT_MILLIS)

    /** Applies the preferences again without downloading anything; with `restart`, restarts the keystore daemon and the Play processes. */
    suspend fun repair(privilege: Privilege, restart: Boolean): EngineResult<RepairReport> =
        run(privilege, listOf("repair") + (if (restart) listOf("--restart") else emptyList()), RepairReport.serializer(), LONG_TIMEOUT_MILLIS)

    suspend fun restart(privilege: Privilege): EngineResult<RestartReport> = run(privilege, listOf("restart"), RestartReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Checks a keybox the user chose, without installing it, with the certificate status list the engine keeps. */
    suspend fun inspectKeybox(privilege: Privilege, file: File): EngineResult<KeyboxVerdict> =
        run(privilege, listOf("inspect", "keybox", file.absolutePath), KeyboxVerdict.serializer())

    suspend fun inspectFingerprint(privilege: Privilege, file: File): EngineResult<FingerprintReport> =
        run(privilege, listOf("inspect", "fingerprint", file.absolutePath), FingerprintReport.serializer())

    /** Installs a keybox or a fingerprint the user chose, turns its automatic refresh off, and applies. */
    suspend fun install(privilege: Privilege, kind: String, file: File): EngineResult<RepairReport> =
        run(privilege, listOf("install", kind, file.absolutePath), RepairReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Removes the outdated keys of `uid` under `alias`, whatever the preferences keep, and restarts when they allow restarts. */
    suspend fun removeKey(privilege: Privilege, uid: Long, alias: String): EngineResult<KeyRemovalReport> =
        run(privilege, listOf("keys", "remove", "--uid", uid.toString(), "--alias", alias), KeyRemovalReport.serializer(), LONG_TIMEOUT_MILLIS)

    suspend fun installModule(privilege: Privilege, component: Component, zip: File): EngineResult<ModuleOutput> =
        run(privilege, listOf("module", "install", component.argument, zip.absolutePath), ModuleOutput.serializer(), LONG_TIMEOUT_MILLIS)

    /** Disables the conflicting modules from the next boot; returns them as they are afterwards. */
    suspend fun disableConflicts(privilege: Privilege): EngineResult<List<Module>> =
        run(privilege, listOf("module", "disable-conflicts"), ListSerializer(Module.serializer()), LONG_TIMEOUT_MILLIS)

    /**
     * Changes the preferences by a JSON merge patch (RFC 7396): only the members it names change.
     * Turning the boot hook or the package watcher on or off moves the hook at once.
     */
    suspend fun mergePreferences(privilege: Privilege, patch: JsonElement): EngineResult<PreferencesReport> =
        run(privilege, listOf("preferences", "merge", json.encodeToString(JsonElement.serializer(), patch)), PreferencesReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Sets every preference of `protection`. */
    suspend fun setProtection(privilege: Privilege, protection: Protection): EngineResult<PreferencesReport> =
        run(privilege, listOf("preferences", "protection", protection.argument), PreferencesReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Installs or removes the boot hook as the preferences say, with a copy of this engine. */
    suspend fun synchronizeHook(privilege: Privilege): EngineResult<BootHook> = run(privilege, listOf("hook", "sync"), BootHook.serializer(), LONG_TIMEOUT_MILLIS)

    /** Takes over the settings of a version of the application that kept them itself (`Migration`). */
    suspend fun migrate(privilege: Privilege, file: File): EngineResult<MigrationReport> =
        run(privilege, listOf("migrate", file.absolutePath), MigrationReport.serializer(), LONG_TIMEOUT_MILLIS)

    /** Leaves the device as it was before Replay Integrity was used, and removes the store, the boot hook and the package watcher. */
    suspend fun uninstall(privilege: Privilege): EngineResult<UninstallReport> = run(privilege, listOf("uninstall"), UninstallReport.serializer(), LONG_TIMEOUT_MILLIS)

    companion object {
        const val EXECUTABLE = "libreplay-integrity.so"

        /** The directory of the engine on the device (`Store` of the engine). */
        const val STORE = "/data/adb/replay-integrity"
        const val DIRECTORY = "engine"
        const val KEYBOX = "keybox"
        const val FINGERPRINT = "fingerprint"
        const val TIMEOUT_MILLIS = 60_000L

        /**
         * The commands that wait for the other operations of the engine: those run alone, also
         * against the package watcher, whose scheduled refresh may hold them for minutes. A
         * refresh itself downloads a list of keyboxes and up to eight of its keyboxes, the
         * fingerprint and the status list, each within two minutes (`https::Options`), then
         * applies, which restarts the keystore daemon and ends processes.
         */
        const val LONG_TIMEOUT_MILLIS = 30 * 60_000L
    }
}
