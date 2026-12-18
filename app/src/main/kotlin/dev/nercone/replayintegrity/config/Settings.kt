package dev.nercone.replayintegrity.config

import android.content.Context
import android.os.Looper
import androidx.core.content.edit
import dev.nercone.replayintegrity.engine.EngineSettings
import dev.nercone.replayintegrity.engine.KeyRemovalSettings
import dev.nercone.replayintegrity.engine.KeyboxPolicy
import dev.nercone.replayintegrity.engine.SpoofFlag
import dev.nercone.replayintegrity.engine.TargetMode
import dev.nercone.replayintegrity.engine.TargetScope
import dev.nercone.replayintegrity.net.Downloader
import dev.nercone.replayintegrity.net.KeyboxSource
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

/**
 * The preferences of the application, kept as one immutable value and stored as one JSON
 * document, so that a change is written whole or not at all.
 */
class Settings(context: Context) {
    val preferences = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    /**
     * Whether the stored document could not be read, so the defaults are in use. The document is
     * kept as it is under [VALUES_CORRUPT], and the application tells the user (it notifies once
     * the channel exists).
     */
    var unreadable = false
        private set

    val values = MutableStateFlow(read())

    /** The preferences. Every field has a default, so that a document of an earlier version reads. */
    @Serializable
    data class Values(
        /** Which privilege runs the engine. */
        val privilege: PrivilegeChoice = PrivilegeChoice.AUTOMATIC,
        /**
         * Whether the user declined a permission the application asked for on its own. It is then
         * asked for only when the user chooses to grant it, until the privilege choice changes.
         */
        val permissionDeclined: Boolean = false,
        /** Whether the keybox is downloaded on every refresh, and installed as `keyboxReplacement` says. */
        val autoKeybox: Boolean = true,
        /** When a downloaded keybox replaces the installed one. */
        val keyboxReplacement: KeyboxReplacement = KeyboxReplacement.WHEN_NEEDED,
        /**
         * How many hours before the installed keybox expires it is replaced, with
         * `KeyboxReplacement.WHEN_NEEDED`; longer than the longest refresh interval, so that a
         * refresh comes in time.
         */
        val keyboxExpiryMarginHours: Int = DEFAULT_EXPIRY_MARGIN_HOURS,
        /** Whether the fingerprint is downloaded and replaced on every refresh. */
        val autoFingerprint: Boolean = true,
        /**
         * The keybox sources. The keyboxes of all of them are downloaded and offered together, and
         * the engine installs the best (`Replay.offerKeyboxes`). Each carries its own settings
         * (`KeyboxSource`): the URL, its format and whether its keyboxes are read leniently. A
         * fresh install starts with the default mirror's list and current keybox
         * (`Downloader.DEFAULT_KEYBOX_SOURCES`); the user can edit them, remove them, or add
         * others. A source serves one keybox as XML, base64, gzip or a zip of one file, or a list
         * of keyboxes (`KeyboxIndex`), told apart on its own.
         */
        val keyboxSources: List<KeyboxSource> = Downloader.DEFAULT_KEYBOX_SOURCES,
        /** Where the fingerprint is downloaded from (a `custom.pif.prop`). */
        val fingerprintUrl: String = Downloader.DEFAULT_FINGERPRINT_URL,
        /** Hours between scheduled refreshes; 0 turns them off. */
        val refreshHours: Int = DEFAULT_REFRESH_HOURS,
        /** Whether scheduled refreshes wait for an unmetered network. */
        val refreshUnmetered: Boolean = false,
        /**
         * Whether a change restarts the keystore daemon and ends the Play processes, so that it
         * takes effect at once. Otherwise it takes effect at the next reboot.
         */
        val restartOnChange: Boolean = true,
        /** Whether a restart also ends every background application, so that other targets ask for their keys again. */
        val endBackgroundApplications: Boolean = false,
        /** Whether the root manager runs the engine at every boot, before the framework starts. */
        val bootHook: Boolean = true,
        /**
         * Whether the boot hook also runs the package watcher, which rebuilds the target list as
         * soon as an application is installed or removed, instead of at the next refresh.
         */
        val watchPackages: Boolean = true,
        /**
         * Whether a boot hook that this application installed was left installed by the last
         * change of it. A hook can be installed before the device is set up (from its page of the
         * settings); it must still be installed again after an update, so that it never runs the
         * engine of an earlier version.
         */
        val hookInstalled: Boolean = false,
        /** Whether the application repairs after every boot, once the system has started. */
        val repairAfterBoot: Boolean = true,
        /** Whether a failure of a scheduled or boot run is notified. */
        val notifyFailures: Boolean = true,
        /** Whether the notification permission was asked for on its own, which happens once. */
        val notificationsAsked: Boolean = false,
        /**
         * Whether the user set the device up: a refresh (Set up) applied the configuration at
         * least once. Until then nothing runs without the user (no scheduled refresh, no repair
         * after boot, no hook after an update), and the home screen says the device is not set up.
         */
        val applied: Boolean = false,
        /**
         * Whether an operation that may install a file started and has not applied since: the
         * file may be in place while the keystore daemon still runs with the previous one, so the
         * next apply that may restart does so even when its own inputs did not change.
         */
        val restartPending: Boolean = false,
        /** Packages added to the attestation targets. */
        val extraPackages: List<String> = emptyList(),
        /** Installed packages left out of the attestation targets. */
        val excludedPackages: List<String> = emptyList(),
        /**
         * Packages the user confirmed as licensed although Google Play did not install them (such
         * as with Aurora Store signed in): they are no longer warned of (`Licensing`).
         */
        val licensedPackages: List<String> = emptyList(),
        /**
         * The version of the default keybox sources this document was last migrated to
         * (`KEYBOX_DEFAULTS`). A document without it was written by an earlier version, and its
         * sources, if they are exactly that version's defaults, become the current ones once;
         * after that, sources the user sets to the old defaults stay as they are.
         */
        val keyboxDefaults: Int = KEYBOX_DEFAULTS,
        /** Which installed applications are targets besides the Play stack. */
        val targetScope: TargetScope = TargetScope.ALL_APPLICATIONS,
        /** How TEESimulator-RS handles the keys of every target but the Play stack. */
        val targetMode: TargetMode = TargetMode.AUTO,
        /** How TEESimulator-RS handles the keys of the Play stack; generating them is recommended. */
        val playTargetMode: TargetMode = TargetMode.GENERATE,
        /** Overrides of the spoof flags, by key; a flag without one has its recommended value. */
        val spoofOverrides: Map<String, Boolean> = emptyMap(),
        /** Which outdated persisted keys a repair removes. */
        val keyRemoval: KeyRemovalSettings = KeyRemovalSettings(),
        /** When the last refresh finished, in milliseconds since the Unix epoch. */
        val lastRefreshAt: Long? = null,
        /** The problems of the last refresh; empty when it succeeded. */
        val lastRefreshProblems: List<String> = emptyList(),
    ) {
        /** The keybox sources in the order their keyboxes are offered, without a URL repeated. */
        fun orderedKeyboxSources(): List<KeyboxSource> = keyboxSources.distinctBy { it.url }

        /** When the engine installs a keybox that a refresh downloaded. */
        fun keyboxPolicy(): KeyboxPolicy = when (keyboxReplacement) {
            KeyboxReplacement.WHEN_NEEDED -> KeyboxPolicy.WhenNeeded(keyboxExpiryMarginHours)
            KeyboxReplacement.NO_DOWNGRADE -> KeyboxPolicy.NoDowngrade
        }

        /**
         * The part of the settings that the engine reads. A package that is not a package name
         * and an override of a flag this version does not know are left out: the engine refuses
         * settings that hold either, so one such entry would fail every apply and every boot hook
         * until the user found and removed it. Such an entry comes only from a document of another
         * version (a newer version's flag after a downgrade), and the screens cannot remove an
         * override of a flag they do not show.
         */
        fun engine(): EngineSettings = EngineSettings(
            extraPackages = extraPackages.filter { EngineSettings.isPackageName(it) },
            excludedPackages = excludedPackages.filter { EngineSettings.isPackageName(it) },
            targetScope = targetScope,
            targetMode = targetMode,
            playTargetMode = playTargetMode,
            spoofOverrides = spoofOverrides.filterKeys(SpoofFlag::isKnown).map { (key, value) -> EngineSettings.override(key, value) },
            keyRemoval = keyRemoval,
            endBackgroundApplications = endBackgroundApplications,
        )

        /**
         * Whether the boot hook is installed again after an update of the application: once the
         * device is set up, as the settings say, or when this application installed a hook before
         * (`hookInstalled`). A device never set up whose hook was never installed is left alone.
         */
        val reinstallsHook: Boolean get() = applied || hookInstalled

        /**
         * Whether an apply that follows the installation of a file restarts the keystore daemon
         * and the Play processes: only when the user allows restarts, and then when the file
         * `changed`, when an earlier operation installed a file and stopped before its apply
         * (`restartPending`), or when the configuration was never applied (Set up). A scheduled
         * run on an unchanged device then re-applies quietly.
         */
        fun restartsAfterInstall(changed: Boolean): Boolean = restartOnChange && (changed || restartPending || !applied)

        /**
         * Whether a restart is still pending after an apply that succeeded, which restarted when
         * `restarted`, for the values read before the operation started (before it marked its
         * own install as pending): a restart pending from an earlier operation that this apply
         * did not do stays pending, unless the user does not allow restarts, when no apply would
         * ever do it. The files this operation installed were restarted for by the apply itself
         * (`restartsAfterInstall`).
         */
        fun pendsRestartAfterApply(restarted: Boolean): Boolean = restartPending && restartOnChange && !restarted
    }

    /** When a downloaded keybox replaces the installed one. */
    @Serializable
    enum class KeyboxReplacement {
        /**
         * Only when the installed keybox is missing, revoked, untrusted or about to expire, and
         * not with a worse one: the keys attested with a working keybox stay current.
         */
        WHEN_NEEDED,

        /**
         * Whenever the downloaded keybox is not worse: a mirror's newer keybox replaces a working
         * one before that one can leak, and every change outdates the keys attested with the old one.
         */
        NO_DOWNGRADE,
    }

    fun read(): Values {
        val text = preferences.getString(VALUES, null) ?: return Values()
        return runCatching { decode(text) }.getOrElse {
            // The defaults would undo the user's choices, and the next update would overwrite the
            // document, so it is kept as it is under a key of its own.
            preferences.edit(commit = true) { putString(VALUES_CORRUPT, text) }
            unreadable = true
            Values()
        }
    }

    /**
     * Replaces the settings with `transform` of the current ones, and stores them. The new values
     * are in effect at once. Off the main thread (the workers), the file is written before this
     * returns, so that a process the system ends right after the work keeps what it did. On the
     * main thread, it is written in the background (`apply`): a synchronous write can stall the
     * screen on slow storage, and the system finishes pending writes when an activity stops.
     */
    @Synchronized
    fun update(transform: (Values) -> Values) {
        val next = transform(values.value)
        val onMainThread = Looper.myLooper() == Looper.getMainLooper()
        preferences.edit(commit = !onMainThread) { putString(VALUES, JSON.encodeToString(Values.serializer(), next)) }
        values.value = next
    }

    companion object {
        const val NAME = "settings"
        const val VALUES = "values"

        /** The stored document that could not be read, kept as it is; see [Settings.read]. */
        const val VALUES_CORRUPT = "values.corrupt"
        /** The version of `Downloader.DEFAULT_KEYBOX_SOURCES`: 2 added the mirror's list of keyboxes. */
        const val KEYBOX_DEFAULTS = 2
        const val DEFAULT_REFRESH_HOURS = 6
        val REFRESH_CHOICES = listOf(0, 3, 6, 12, 24)
        const val DEFAULT_EXPIRY_MARGIN_HOURS = 48
        /** Every choice is longer than the longest refresh interval (24 hours), so that a refresh comes in time. */
        val EXPIRY_MARGIN_CHOICES = listOf(48, 72, 168)
        val JSON = Json { ignoreUnknownKeys = true; encodeDefaults = true; coerceInputValues = true }

        /**
         * Decodes a stored document. A document written before `playTargetMode` existed gave the
         * Play stack `targetMode`; a mode other than automatic was the user's choice, so the Play
         * stack keeps it, as the engine's `Settings::parse` does. Keybox sources of a document of
         * an earlier version (without `keyboxDefaults`) that are exactly that version's defaults
         * become the current defaults.
         */
        fun decode(text: String): Values {
            var values = JSON.decodeFromString(Values.serializer(), text)
            val stored = JSON.parseToJsonElement(text).jsonObject
            if ("playTargetMode" !in stored && values.targetMode != TargetMode.AUTO) values = values.copy(playTargetMode = values.targetMode)
            if ("keyboxSources" !in stored) values = values.copy(keyboxSources = keyboxSourcesOf(stored))
            // The default sources of an earlier version, never changed by the user, are the
            // defaults of this one: the user chose none of them, so the list joins them. Only
            // once, so that a user who removes the list later keeps it removed.
            if ("keyboxDefaults" !in stored && values.keyboxSources == Downloader.LEGACY_DEFAULT_KEYBOX_SOURCES) {
                values = values.copy(keyboxSources = Downloader.DEFAULT_KEYBOX_SOURCES)
            }
            return values
        }

        /**
         * The keybox sources of a document written before they were one list of settings, when a
         * single `keyboxUrl` and a list of `extraKeyboxUrls` held only the URLs. Each becomes a
         * source read strictly, except the default mirror, which kept its leniency implicitly and
         * keeps it here, so an update changes no behavior. A document with neither field, written
         * before any keybox source existed, falls back to the default seed.
         */
        private fun keyboxSourcesOf(stored: JsonObject): List<KeyboxSource> {
            val urls = buildList {
                (stored["keyboxUrl"] as? JsonPrimitive)?.contentOrNull?.let { add(it) }
                (stored["extraKeyboxUrls"] as? JsonArray)?.forEach { (it as? JsonPrimitive)?.contentOrNull?.let(::add) }
            }
            if (urls.isEmpty()) return Downloader.DEFAULT_KEYBOX_SOURCES
            return urls.distinct().map { KeyboxSource(it, lenient = it == Downloader.DEFAULT_KEYBOX_URL) }
        }
    }
}
