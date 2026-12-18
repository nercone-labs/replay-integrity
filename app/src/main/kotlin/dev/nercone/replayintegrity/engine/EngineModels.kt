package dev.nercone.replayintegrity.engine

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull

// The data exchanged with the engine. Every type mirrors a type of the `replay-integrity` crate and its
// JSON form; see crates/replay-integrity/src. Unknown fields are ignored, so that a field the engine
// adds later does not break an older reader.

object EngineJson {
    val json = Json { ignoreUnknownKeys = true; explicitNulls = false; encodeDefaults = true; coerceInputValues = true }
}

@Serializable
enum class RootManager {
    @SerialName("magisk") MAGISK,
    @SerialName("kernelSU") KERNEL_SU,
    @SerialName("aPatch") APATCH,
}

@Serializable
enum class Component {
    @SerialName("keystore") KEYSTORE,
    @SerialName("integrity") INTEGRITY,
    ;

    /** The engine's name of the component on its command line. */
    val argument: String get() = if (this == KEYSTORE) "keystore" else "integrity"
}

@Serializable
enum class Flavor {
    @SerialName("supported") SUPPORTED,
    @SerialName("other") OTHER,
}

@Serializable
enum class TargetMode {
    @SerialName("auto") AUTO,
    @SerialName("generate") GENERATE,
    @SerialName("patch") PATCH,
}

/** Which installed applications are targets besides the Play stack (`TargetScope` of the engine). */
@Serializable
enum class TargetScope {
    @SerialName("play") PLAY,
    @SerialName("playAndWallets") PLAY_AND_WALLETS,
    @SerialName("allApplications") ALL_APPLICATIONS,
}

/** When an outdated key of an old keybox is removed by a repair (`KeyRemoval` of the engine). */
@Serializable
enum class KeyRemoval {
    @SerialName("never") NEVER,
    @SerialName("whenUnusable") WHEN_UNUSABLE,
    @SerialName("whenReplaced") WHEN_REPLACED,
}

/** Which outdated keys a repair removes, by kind of key (`KeyRemovalSettings` of the engine). */
@Serializable
data class KeyRemovalSettings(
    /** The key of the Play Integrity API, which holds nothing of the user's. */
    val integrity: KeyRemoval = KeyRemoval.WHEN_REPLACED,
    /** The other keys of the Play stack: tap-and-pay cards, passkeys. */
    val play: KeyRemoval = KeyRemoval.NEVER,
    /** The keys of every other application: a bank's or a wallet's enrolment. */
    val applications: KeyRemoval = KeyRemoval.NEVER,
    /** Whether the integrity key is removed when it attests another security patch. */
    val integrityPatch: Boolean = true,
)

/** What a persisted key is for (`KeyCategory` of the engine). */
@Serializable
enum class KeyCategory {
    @SerialName("integrity") INTEGRITY,
    @SerialName("play") PLAY,
    @SerialName("application") APPLICATION,
}

/**
 * Why a persisted key is outdated: `kind` is `oldKeybox` (with `unusable` when the old chain is
 * known to fail) or `oldPatch`.
 */
@Serializable
data class OutdatedReason(val kind: String, val unusable: Boolean = false) {
    companion object {
        const val OLD_KEYBOX = "oldKeybox"
        const val OLD_PATCH = "oldPatch"
    }
}

/** A persisted key attested with what is no longer configured (`OutdatedKey` of the engine). */
@Serializable
data class OutdatedKey(
    val uid: Long,
    val alias: String,
    val category: KeyCategory = KeyCategory.APPLICATION,
    val packages: List<String> = emptyList(),
    val reasons: List<OutdatedReason> = emptyList(),
    /** Whether the next repair removes it; a kept key can be removed by the user. */
    val removedByRepair: Boolean = false,
)

/** Why the engine kept the installed keybox instead of the offered one (`Declined` of the engine). */
@Serializable
enum class Declined {
    /** The installed keybox ranks higher. */
    @SerialName("worse") WORSE,

    /** The installed keybox stays usable beyond the expiry margin. */
    @SerialName("notNeeded") NOT_NEEDED,
}

@Serializable
data class Module(
    val id: String,
    val name: String? = null,
    val version: String? = null,
    val versionCode: Long? = null,
    val author: String? = null,
    val installed: Boolean = false,
    val disabled: Boolean = false,
    val removing: Boolean = false,
    val updatePending: Boolean = false,
) {
    /** Whether the module runs after the next boot. */
    val active: Boolean get() = !disabled && !removing
}

@Serializable
data class ComponentState(val component: Component, val module: Module? = null, val flavor: Flavor? = null) {
    /** Whether the supported module is installed and active, possibly waiting for a reboot. */
    val ready: Boolean get() = flavor == Flavor.SUPPORTED && module?.active == true
}

@Serializable
data class Zygisk(val magiskBuiltin: Boolean? = null, val modules: List<String> = emptyList()) {
    val available: Boolean get() = magiskBuiltin == true || modules.isNotEmpty()
}

/**
 * A problem of a key or a fingerprint. The engine tags each with `kind`; a chain problem has
 * `kind` "chain" and the specific reason in `detail` (brokenLink, untrustedRoot, expired,
 * revoked, ...). Other fields depend on the kind and are kept as they are.
 */
@Serializable(with = Problem.Serializer::class)
data class Problem(val fields: JsonObject) {
    val kind: String get() = (fields["kind"] as? JsonPrimitive)?.content.orEmpty()
    val detail: String? get() = (fields["detail"] as? JsonPrimitive)?.content

    /** The most specific name: the detail of a chain problem, or the kind. */
    val name: String get() = detail ?: kind

    fun text(key: String): String? = (fields[key] as? JsonPrimitive)?.content

    fun number(key: String): Long? = (fields[key] as? JsonPrimitive)?.longOrNull

    object Serializer : kotlinx.serialization.KSerializer<Problem> {
        override val descriptor = JsonObject.serializer().descriptor
        override fun serialize(encoder: kotlinx.serialization.encoding.Encoder, value: Problem) = JsonObject.serializer().serialize(encoder, value.fields)
        override fun deserialize(decoder: kotlinx.serialization.encoding.Decoder) = Problem(JsonObject.serializer().deserialize(decoder))
    }

    companion object {
        const val KIND_CHAIN = "chain"
        const val KIND_MISMATCH = "keyMismatch"
        const val DETAIL_REVOKED = "revoked"
        const val DETAIL_EXPIRED = "expired"
    }
}

/**
 * The provisioning information extension of a chain (`ProvisioningInformation` of the attestation
 * crate): what the remote provisioning server knew of the device when it certified the key.
 * `manufacturer` and `approval` are read from keys the documentation does not list.
 */
@Serializable
data class ProvisioningInformation(
    val certificatesIssued: Long? = null,
    val manufacturer: String? = null,
    val attestedEntity: String? = null,
    val approval: String? = null,
    val lostDevice: Boolean? = null,
    /** The system security patch level at provisioning, as `YYYYMMDD`. */
    val systemPatchLevel: Long? = null,
    val verifiedBootState: String? = null,
) {
    /** The patch level as `YYYY-MM-DD`, or `null` when it is not stated. */
    val patchDate: String? get() = systemPatchLevel?.toString()?.takeIf { it.length == 8 }?.let { "${it.take(4)}-${it.substring(4, 6)}-${it.takeLast(2)}" }

    companion object {
        /** The value of `approval` of approved devices (`ProvisioningInformation::APPROVED`). */
        const val APPROVED = "APPROVED"
    }
}

@Serializable
data class KeyVerdict(
    val algorithm: String,
    val serial: String = "",
    val root: String? = null,
    val expires: Long? = null,
    /** When the key was certified, in seconds since the Unix epoch. */
    val issued: Long? = null,
    /** The provisioning information of the chain; `null` when no certificate carries it. */
    val provisioning: ProvisioningInformation? = null,
    /** Whether the chain holds a factory key, which never carries provisioning information. */
    val factory: Boolean = false,
    val problems: List<Problem> = emptyList(),
) {
    val usable: Boolean get() = problems.isEmpty()
}

/**
 * The verdict of a keybox. `defect` says why the file is not a well-formed keybox, when the
 * engine recovered its keys from broken markup: a keystore daemon reads no key from such a file.
 */
@Serializable
data class KeyboxVerdict(val keys: List<KeyVerdict> = emptyList(), val revocationChecked: Boolean = false, val defect: String? = null) {
    val usableKeys: Int get() = keys.count { it.usable }

    /** Whether a usable key of `algorithm` (ECDSA or RSA) is present. */
    fun hasUsable(algorithm: String): Boolean = keys.any { it.algorithm.equals(algorithm, ignoreCase = true) && it.usable }

    /**
     * Whether the keybox can reach STRONG: a usable EC key, in a file the daemon can read. Play
     * Integrity attests with EC; TEESimulator-RS signs RSA requests with the EC key when there
     * is no RSA key, so an RSA key is not needed (`KeyboxVerdict::is_strong_capable`).
     */
    val strongCapable: Boolean get() = defect == null && hasUsable(ECDSA)

    /**
     * Whether the keybox reaches STRONG once installed: a usable EC key. An offered keybox with
     * a `defect` is written again as a well-formed one when it is installed, so its markup does
     * not count, as in the engine's `KeyboxVerdict::rank`.
     */
    val strongCapableOnceInstalled: Boolean get() = hasUsable(ECDSA)

    /** Whether any key is revoked: the keybox leaked and Google listed it. */
    val revoked: Boolean get() = keys.any { key -> key.problems.any { it.detail == Problem.DETAIL_REVOKED } }

    /** The soonest a usable key stops being valid. */
    val expires: Long? get() = keys.filter { it.usable }.mapNotNull { it.expires }.minOrNull()

    /**
     * Whether the keybox reaches STRONG with no usable EC key carrying the provisioning
     * information extension: a remotely provisioned certificate always carries it, so its
     * absence is out of the ordinary (the engine ranks such a keybox lower).
     */
    val lacksProvisioning: Boolean get() = strongCapable &&
        keys.none { it.usable && it.algorithm.equals(ECDSA, ignoreCase = true) && (it.provisioning != null || it.factory) }

    companion object {
        /** The names of `KeyAlgorithm::name` of the keybox crate. */
        const val ECDSA = "ecdsa"
        const val RSA = "rsa"
    }
}

@Serializable
data class FingerprintReport(
    val fingerprint: String? = null,
    val manufacturer: String? = null,
    val model: String? = null,
    val device: String? = null,
    val securityPatch: String? = null,
    val expires: Long? = null,
    val spoof: List<List<String>> = emptyList(),
    val problems: List<Problem> = emptyList(),
) {
    val ok: Boolean get() = problems.isEmpty()

    /** The spoof flags of the file, by key, as booleans ("1" or "true"). */
    fun spoofFlags(): Map<String, Boolean> = spoof.mapNotNull { pair ->
        val key = pair.getOrNull(0) ?: return@mapNotNull null
        val value = pair.getOrNull(1)?.trim() ?: return@mapNotNull null
        key to (value == "1" || value.equals("true", ignoreCase = true))
    }.toMap()
}

@Serializable
data class InstalledFile(val sha256: String, val source: String? = null, val installedAt: Long)

@Serializable
data class Target(@SerialName("package") val packageName: String, val mode: TargetMode = TargetMode.AUTO)

@Serializable
data class TargetList(val targets: List<Target> = emptyList())

@Serializable
data class DaemonState(val daemons: List<Long> = emptyList(), val supervisors: List<Long> = emptyList()) {
    val running: Boolean get() = daemons.isNotEmpty()
}

/**
 * The boot scripts, mirroring the Rust `BootHook`: `watches` says whether the service script that
 * starts the package watcher is installed, and `watcher` is the process ID of the running watcher.
 */
@Serializable
data class BootHook(
    val managers: List<RootManager> = emptyList(),
    val scripts: List<String> = emptyList(),
    val watches: Boolean = false,
    /** Whether the cleanup script, which restores the device after the application is uninstalled without the hook, is installed. */
    val cleanup: Boolean = false,
    val watcher: Long? = null,
) {
    val installed: Boolean get() = scripts.isNotEmpty()
}

/**
 * The settings the engine reads from `--settings`, mirroring the Rust `Settings`. A spoof
 * override is a two-element array `[key, value]`, as serde writes a Rust tuple.
 */
@Serializable
data class EngineSettings(
    val extraPackages: List<String> = emptyList(),
    val excludedPackages: List<String> = emptyList(),
    val targetScope: TargetScope = TargetScope.ALL_APPLICATIONS,
    val targetMode: TargetMode = TargetMode.AUTO,
    /** The mode of the Play stack, which the engine defaults to generating its keys. */
    val playTargetMode: TargetMode = TargetMode.GENERATE,
    val spoofOverrides: List<List<JsonElement>> = emptyList(),
    val keyRemoval: KeyRemovalSettings = KeyRemovalSettings(),
    val endBackgroundApplications: Boolean = false,
) {
    /** The overrides by key; a malformed entry is left out. */
    fun overrides(): Map<String, Boolean> = spoofOverrides.mapNotNull { pair ->
        val key = (pair.getOrNull(0) as? JsonPrimitive)?.content ?: return@mapNotNull null
        val value = (pair.getOrNull(1) as? JsonPrimitive)?.booleanOrNull ?: return@mapNotNull null
        key to value
    }.toMap()

    companion object {
        fun override(key: String, value: Boolean): List<JsonElement> = listOf(JsonPrimitive(key), JsonPrimitive(value))

        /**
         * A package name as the engine accepts it (`Target::is_package_name`): two or more
         * segments, each an ASCII letter followed by ASCII letters, digits or underscores. The
         * engine refuses settings that name anything else, because they are written line by line
         * into `target.txt`.
         */
        val PACKAGE_NAME = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")

        fun isPackageName(name: String): Boolean = PACKAGE_NAME.matches(name)
    }
}

/**
 * The container a keybox source serves its keybox in (`KeyboxFormat` of the engine). `AUTO` tells
 * it from the download; `INDEX` is a list of keyboxes with the mirror's judgement of each.
 */
@Serializable
enum class KeyboxFormat {
    @SerialName("auto") AUTO,
    @SerialName("xml") XML,
    @SerialName("base64") BASE64,
    @SerialName("gzip") GZIP,
    @SerialName("zip") ZIP,
    @SerialName("index") INDEX,
}

/** Where keyboxes are downloaded from, with how they are read (`KeyboxSource` of the engine). */
@Serializable
data class KeyboxSource(val url: String, val lenient: Boolean = false, val format: KeyboxFormat = KeyboxFormat.AUTO)

/** When a downloaded keybox replaces the installed one (`KeyboxReplacement` of the engine). */
@Serializable
enum class KeyboxReplacement {
    /** Only when the installed keybox is missing, revoked, untrusted or about to expire, and not with a worse one. */
    @SerialName("whenNeeded") WHEN_NEEDED,

    /** Whenever the downloaded keybox is not worse. */
    @SerialName("noDowngrade") NO_DOWNGRADE,
}

@Serializable
data class KeyboxPreferences(
    val automatic: Boolean = true,
    val replacement: KeyboxReplacement = KeyboxReplacement.WHEN_NEEDED,
    val expiryMarginHours: Int = Preferences.DEFAULT_EXPIRY_MARGIN_HOURS,
    val sources: List<KeyboxSource> = Preferences.DEFAULT_KEYBOX_SOURCES,
) {
    /** The sources in the order their keyboxes are offered, without a URL repeated. */
    fun orderedSources(): List<KeyboxSource> = sources.distinctBy { it.url }
}

@Serializable
data class FingerprintPreferences(val automatic: Boolean = true, val url: String = Preferences.DEFAULT_FINGERPRINT_URL)

@Serializable
data class RefreshPreferences(val hours: Int = Preferences.DEFAULT_REFRESH_HOURS, val unmetered: Boolean = false)

/**
 * What the user chose, which the engine keeps (`Preferences` of the engine). The application
 * reads them from `StatusReport.preferences` and changes them through the engine
 * (`Engine.mergePreferences`), which refuses preferences it would not accept.
 */
@Serializable
data class Preferences(
    val version: Int = 1,
    val settings: EngineSettings = EngineSettings(),
    val keybox: KeyboxPreferences = KeyboxPreferences(),
    val fingerprint: FingerprintPreferences = FingerprintPreferences(),
    val refresh: RefreshPreferences = RefreshPreferences(),
    /** Whether a change restarts the keystore daemon and ends the Play processes, so that it takes effect at once. */
    val restartOnChange: Boolean = true,
    /** Whether the root manager runs the engine at every boot, before the framework starts. */
    val bootHook: Boolean = true,
    /** Whether the boot hook also runs the package watcher. */
    val watchPackages: Boolean = true,
    /** Whether the application repairs after every boot, once the system has started. */
    val repairAfterBoot: Boolean = true,
    /** Whether a failure of a scheduled or boot run is notified. */
    val notifyFailures: Boolean = true,
    /** Packages the user confirmed as licensed although Google Play did not install them. */
    val licensedPackages: List<String> = emptyList(),
) {
    companion object {
        const val DEFAULT_KEYBOX_URL = "https://evoker.qzz.io/key"
        const val DEFAULT_KEYBOX_INDEX_URL = "https://evoker.qzz.io/keys.json"
        const val DEFAULT_FINGERPRINT_URL = "https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices/bluejay.pif.prop"

        /** The sources a fresh installation starts with (`KeyboxPreferences::default_sources` of the engine). */
        val DEFAULT_KEYBOX_SOURCES = listOf(
            KeyboxSource(DEFAULT_KEYBOX_INDEX_URL, lenient = true, format = KeyboxFormat.INDEX),
            KeyboxSource(DEFAULT_KEYBOX_URL, lenient = true),
        )
        const val DEFAULT_REFRESH_HOURS = 6
        val REFRESH_CHOICES = listOf(0, 3, 6, 12, 24)
        const val DEFAULT_EXPIRY_MARGIN_HOURS = 48

        /** Every choice is longer than the longest refresh interval (24 hours), so that a refresh comes in time. */
        val EXPIRY_MARGIN_CHOICES = listOf(48, 72, 168)

        /** Whether `url` is an absolute `https` URL with a host; the engine checks it again and refuses anything else. */
        fun isHTTPS(url: String): Boolean = runCatching { java.net.URI(url) }.getOrNull()?.let { it.scheme.equals("https", ignoreCase = true) && !it.host.isNullOrEmpty() } == true
    }
}

/**
 * A set of choices for every preference that trades the safety of the user's data against how
 * surely and how quickly STRONG is reached (`Protection` of the engine). Choosing one sets them
 * all (`Engine.setProtection`); the preferences then match none once the user changes one.
 */
@Serializable
enum class Protection {
    @SerialName("safety") SAFETY,
    @SerialName("balanced") BALANCED,
    @SerialName("integrity") INTEGRITY,
    ;

    /** The engine's name of the protection on its command line. */
    val argument: String get() = name.lowercase()

    companion object {
        /** The protection of the default preferences. */
        val DEFAULT = BALANCED
    }
}

/** When a refresh finished, in seconds since the Unix epoch, and its problems; none when it succeeded. */
@Serializable
data class RefreshRecord(val at: Long, val problems: List<String> = emptyList())

@Serializable
data class StatusReport(
    val engineVersion: String? = null,
    val firstApiLevel: Int? = null,
    val rootManagers: List<RootManager> = emptyList(),
    val zygisk: Zygisk? = null,
    val components: List<ComponentState> = emptyList(),
    val conflicts: List<Module> = emptyList(),
    val keybox: KeyboxVerdict? = null,
    val keyboxInstalled: InstalledFile? = null,
    val fingerprint: FingerprintReport? = null,
    val fingerprintInstalled: InstalledFile? = null,
    val integrity: FingerprintReport? = null,
    val spoof: List<List<JsonElement>> = emptyList(),
    val securityPatch: String? = null,
    val targets: TargetList? = null,
    val persistedKeys: Int = 0,
    /** The outdated persisted keys, judged by the saved settings. */
    val outdatedKeys: List<OutdatedKey> = emptyList(),
    val daemon: DaemonState = DaemonState(),
    val bootHook: BootHook = BootHook(),
    val appliedAt: Long? = null,
    val bootedAt: Long? = null,
    /** The settings `apply` saved last, which the boot hook applies. */
    val settings: EngineSettings = EngineSettings(),
    val missingCapabilities: List<String> = emptyList(),
    val strongReady: Boolean = false,
    /** What the user chose; its settings take effect at the next apply. */
    val preferences: Preferences = Preferences(),
    /** The protection the preferences match, or `null` when the user adjusted them. */
    val protection: Protection? = null,
    /** Whether the settings of `preferences` differ from those applied last (never before the device is set up). */
    val pending: Boolean = false,
    /**
     * Whether the user set the device up: a refresh (Set up) applied the configuration at least
     * once. Until then nothing runs without the user.
     */
    val setUp: Boolean = false,
    /** Whether a file was installed and the keystore daemon not restarted since. */
    val restartPending: Boolean = false,
    val lastRefresh: RefreshRecord? = null,
    /** When the next scheduled refresh is due, in seconds since the Unix epoch; `null` when none is scheduled. */
    val refreshDueAt: Long? = null,
) {
    fun component(component: Component): ComponentState? = components.find { it.component == component }

    /** The outdated keys the next repair removes. */
    val staleKeys: List<OutdatedKey> get() = outdatedKeys.filter { it.removedByRepair }

    /** The outdated keys the saved settings keep, which the user can remove. */
    val keptKeys: List<OutdatedKey> get() = outdatedKeys.filter { !it.removedByRepair }

    /** The spoof flags `apply` writes, by key. */
    fun appliedSpoof(): Map<String, Boolean> = spoof.mapNotNull { pair ->
        val key = (pair.getOrNull(0) as? JsonPrimitive)?.content ?: return@mapNotNull null
        val value = (pair.getOrNull(1) as? JsonPrimitive)?.booleanOrNull ?: return@mapNotNull null
        key to value
    }.toMap()

    /**
     * The flags of the live `custom.pif.prop` that differ from those `apply` writes: a script of
     * the module rewrote the file since the last apply.
     */
    fun driftedSpoof(): List<String> {
        val live = integrity?.spoofFlags() ?: return emptyList()
        return appliedSpoof().filter { (key, value) -> live[key] != null && live[key] != value }.keys.toList()
    }

    /** The one root manager, or `null` when none or several are installed. */
    val rootManager: RootManager? get() = rootManagers.singleOrNull()
}

@Serializable
data class ApplyReport(
    val targets: Int = 0,
    val targetsRebuilt: Boolean = false,
    val securityPatch: String? = null,
    val spoof: List<List<JsonElement>> = emptyList(),
    val staleKeysRemoved: Int = 0,
    /** Stale keys kept because the keystore could not delete them yet; the next repair tries again. */
    val staleKeysKept: Int = 0,
    /** Outdated keys that the settings keep. */
    val outdatedKeysKept: Int = 0,
    /** Whether the installed keybox was not well-formed and was written again. */
    val keyboxRepaired: Boolean = false,
    val daemonRestarted: Boolean = false,
)

@Serializable
data class InstallReport(
    val sha256: String,
    val changed: Boolean = false,
    val verdict: KeyboxVerdict? = null,
    /** Where the keybox of `verdict` came from: of several offered together, the one chosen. */
    val source: String? = null,
    /** The keys of the offered keybox that were not written, because others are usable. */
    val droppedKeys: Int = 0,
    /** Why the offered file was not installed, when the policy kept the installed keybox. */
    val declined: Declined? = null,
    val fingerprint: FingerprintReport? = null,
)

@Serializable
data class RestartReport(val restarted: Boolean = false)

/** What `remove-key` did: the keys removed, and those kept because the keystore could not delete them. */
@Serializable
data class KeyRemovalReport(val removed: Int = 0, val kept: Int = 0)

@Serializable
data class ModuleOutput(val output: String = "")

/**
 * The spoof flags of PlayIntegrityFork that the engine writes, in its order (`SpoofFlag::ALL` of
 * the engine). The engine refuses settings that override any other key.
 */
object SpoofFlag {
    val ALL = listOf("spoofBuild", "spoofProps", "spoofProvider", "spoofSignature", "spoofVendingFinger", "spoofVendingSdk")

    fun isKnown(key: String): Boolean = key in ALL
}

@Serializable
data class VersionReport(val version: String)

/** What a refresh did: each part, or why it failed (`RefreshReport` of the engine). */
@Serializable
data class RefreshReport(
    val keybox: InstallReport? = null,
    val fingerprint: InstallReport? = null,
    val apply: ApplyReport = ApplyReport(),
    val hook: BootHook? = null,
    val problems: List<String> = emptyList(),
)

/** What `refresh --if-due` did (`ScheduledRefresh` of the engine), told by `outcome`. */
@Serializable
data class ScheduledRefresh(val outcome: String, val report: RefreshReport? = null, val dueAt: Long? = null) {
    companion object {
        const val REFRESHED = "refreshed"
        const val NOT_DUE = "notDue"
        const val BUSY = "busy"
    }
}

/** What a repair, or the installation of a file the user chose, did (`RepairReport` of the engine). */
@Serializable
data class RepairReport(val install: InstallReport? = null, val apply: ApplyReport = ApplyReport(), val restarted: Boolean = false)

/** The preferences after a change, with what follows from them, and the boot hook when the change moved it. */
@Serializable
data class PreferencesReport(val preferences: Preferences = Preferences(), val protection: Protection? = null, val pending: Boolean = false, val hook: BootHook? = null)

@Serializable
data class MigrationReport(val migrated: Boolean = false, val leftOut: List<String> = emptyList())

@Serializable
data class UninstallReport(val restarted: Boolean = false)
