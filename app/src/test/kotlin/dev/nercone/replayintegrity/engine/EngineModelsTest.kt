package dev.nercone.replayintegrity.engine

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The JSON the engine prints follows serde's rules for the Rust types of crates/replay:
 * `rename_all = "camelCase"` fields and variants, tuples as arrays, `Option::None` as `null`,
 * internally tagged problems (`kind`, and `detail` for chain problems). These tests hold the
 * models of the application to that contract, independently of what the engine prints today.
 */
class EngineModelsTest {
    val json = EngineJson.json

    val status = """
        {"engineVersion":"0.1.0","firstApiLevel":31,"rootManagers":["magisk"],
         "zygisk":{"magiskBuiltin":true,"modules":[]},
         "components":[
           {"component":"keystore","module":{"id":"tricky_store","name":"TEESimulator-RS","version":"v3.1","versionCode":31,"author":"Enginex0","installed":true,"disabled":false,"removing":false,"updatePending":false},"flavor":"supported"},
           {"component":"integrity","module":null,"flavor":null}],
         "conflicts":[],
         "keybox":{"keys":[
            {"algorithm":"ecdsa","serial":"01","root":"CN=root","expires":2000000000,"problems":[]},
            {"algorithm":"rsa","serial":"02","root":null,"expires":null,"problems":[{"kind":"chain","detail":"revoked","index":1,"serial":"02","status":"REVOKED","reason":"KEY_COMPROMISE"}]}],
          "revocationChecked":true},
         "keyboxInstalled":{"sha256":"ab","source":"https://example.com/key","installedAt":1700000000},
         "fingerprint":{"fingerprint":"google/p/p:16/A/1:user/release-keys","manufacturer":"Google","model":"Pixel","device":"p","securityPatch":"2026-11-05","expires":null,"spoof":[],"problems":[]},
         "fingerprintInstalled":null,
         "integrity":{"fingerprint":null,"manufacturer":null,"model":null,"device":null,"securityPatch":null,"expires":null,"spoof":[["spoofProvider","1"],["spoofBuild","1"]],"problems":[{"kind":"missing","key":"MODEL"}]},
         "spoof":[["spoofBuild",true],["spoofProvider",false]],
         "securityPatch":"system=2026-11-05",
         "targets":{"targets":[{"package":"com.google.android.gms","mode":"auto"},{"package":"com.example","mode":"generate"}]},
         "persistedKeys":3,
         "outdatedKeys":[
           {"uid":10140,"alias":"integrity.api.key.alias","category":"integrity","packages":["com.android.vending"],"reasons":[{"kind":"oldKeybox","unusable":false},{"kind":"oldPatch"}],"removedByRepair":true},
           {"uid":10150,"alias":"tapandpay","category":"play","packages":["com.google.android.gms"],"reasons":[{"kind":"oldKeybox","unusable":true}],"removedByRepair":false}],
         "daemon":{"daemons":[1234],"supervisors":[1200]},
         "bootHook":{"managers":["magisk"],"scripts":["/data/adb/post-fs-data.d/replay-integrity.sh"]},
         "appliedAt":1700000100,"bootedAt":null,
         "settings":{"extraPackages":["com.extra"],"excludedPackages":[],"targetScope":"playAndWallets","targetMode":"auto","spoofOverrides":[["spoofProvider",true]],
           "keyRemoval":{"integrity":"whenReplaced","play":"whenUnusable","applications":"never","integrityPatch":false},"endBackgroundApplications":true},
         "missingCapabilities":[],"strongReady":false,"aFieldOfALaterEngine":1}
    """.trimIndent()

    @Test
    fun aStatusReportDecodes() {
        val report = json.decodeFromString(StatusReport.serializer(), status)
        assertEquals(31, report.firstApiLevel)
        assertEquals(RootManager.MAGISK, report.rootManager)
        assertTrue(report.component(Component.KEYSTORE)!!.ready)
        assertFalse(report.component(Component.INTEGRITY)!!.ready)
        assertTrue(report.zygisk!!.available)
        val keybox = report.keybox!!
        assertEquals(1, keybox.usableKeys)
        assertTrue("a chain problem names its reason in detail", keybox.revoked)
        assertTrue("a usable EC key reaches STRONG even though the RSA key is revoked", keybox.strongCapable)
        assertNull(keybox.defect)
        assertEquals(2_000_000_000L, keybox.expires)
        assertTrue(keybox.hasUsable(KeyboxVerdict.ECDSA))
        assertEquals("revoked", keybox.keys[1].problems[0].name)
        assertEquals("missing", report.integrity!!.problems[0].name)
        assertEquals(listOf(Target("com.google.android.gms"), Target("com.example", TargetMode.GENERATE)), report.targets!!.targets)
        val integrity = OutdatedKey(
            10140, "integrity.api.key.alias", KeyCategory.INTEGRITY, listOf("com.android.vending"),
            listOf(OutdatedReason(OutdatedReason.OLD_KEYBOX), OutdatedReason(OutdatedReason.OLD_PATCH)), removedByRepair = true,
        )
        assertEquals(listOf(integrity), report.staleKeys)
        val kept = report.keptKeys.single()
        assertEquals(KeyCategory.PLAY, kept.category)
        assertEquals(listOf(OutdatedReason(OutdatedReason.OLD_KEYBOX, unusable = true)), kept.reasons)
        assertEquals(TargetScope.PLAY_AND_WALLETS, report.settings.targetScope)
        assertEquals(KeyRemovalSettings(KeyRemoval.WHEN_REPLACED, KeyRemoval.WHEN_UNUSABLE, KeyRemoval.NEVER, integrityPatch = false), report.settings.keyRemoval)
        assertTrue(report.settings.endBackgroundApplications)
        assertTrue(report.daemon.running)
        assertTrue(report.bootHook.installed)
        assertNull(report.bootedAt)
    }

    @Test
    fun spoofFlagsThatAScriptRewroteAreFound() {
        val report = json.decodeFromString(StatusReport.serializer(), status)
        assertEquals(mapOf("spoofBuild" to true, "spoofProvider" to false), report.appliedSpoof())
        assertEquals(mapOf("spoofProvider" to true, "spoofBuild" to true), report.integrity!!.spoofFlags())
        assertEquals(listOf("spoofProvider"), report.driftedSpoof())
    }

    @Test
    fun aKeyboxWithAUsableECKeyCanReachStrong() {
        // `KeyAlgorithm::name` of the keybox crate writes the names in lowercase.
        assertTrue(KeyboxVerdict(listOf(KeyVerdict("ecdsa"), KeyVerdict("rsa")), revocationChecked = true).strongCapable)
        assertTrue("an RSA key is not needed", KeyboxVerdict(listOf(KeyVerdict("ecdsa"))).strongCapable)
        assertFalse("an RSA key alone is not enough", KeyboxVerdict(listOf(KeyVerdict("rsa"))).strongCapable)
        assertFalse(KeyboxVerdict().strongCapable)
    }

    @Test
    fun aKeyboxTheDaemonCannotReadCannotReachStrong() {
        val verdict = json.decodeFromString(
            KeyboxVerdict.serializer(),
            """{"keys":[{"algorithm":"ecdsa","serial":"01","root":"CN=root","expires":null,"problems":[]}],"revocationChecked":true,"defect":"invalid XML: attribute value not closed"}""",
        )
        assertEquals("invalid XML: attribute value not closed", verdict.defect)
        assertFalse(verdict.strongCapable)
        assertTrue("installing writes it again as a well-formed keybox", verdict.strongCapableOnceInstalled)
    }

    @Test
    fun anInstallReportSaysWhyAKeyboxWasDeclined() {
        val report = json.decodeFromString(
            InstallReport.serializer(),
            """{"sha256":"ab","changed":false,"verdict":null,"droppedKeys":1,"declined":"worse","fingerprint":null}""",
        )
        assertEquals(Declined.WORSE, report.declined)
        assertEquals(Declined.NOT_NEEDED, json.decodeFromString(InstallReport.serializer(), """{"sha256":"ab","declined":"notNeeded"}""").declined)
        assertEquals(1, report.droppedKeys)
        assertFalse(report.changed)
        assertNull(json.decodeFromString(InstallReport.serializer(), """{"sha256":"ab","changed":true,"declined":null}""").declined)
    }

    @Test
    fun severalRootManagersHaveNoSingleOne() {
        val report = StatusReport(rootManagers = listOf(RootManager.MAGISK, RootManager.KERNEL_SU))
        assertNull(report.rootManager)
    }

    @Test
    fun settingsEncodeAsTheEngineReadsThem() {
        val settings = EngineSettings(
            extraPackages = listOf("com.extra"),
            targetMode = TargetMode.PATCH,
            spoofOverrides = listOf(EngineSettings.override("spoofProvider", true)),
        )
        val encoded = json.parseToJsonElement(json.encodeToString(EngineSettings.serializer(), settings)).jsonObject
        assertEquals(JsonPrimitive("patch"), encoded["targetMode"])
        assertEquals("the Play stack generates by default", JsonPrimitive("generate"), encoded["playTargetMode"])
        // A Rust tuple is a two-element array.
        assertEquals(JsonArray(listOf(JsonArray(listOf(JsonPrimitive("spoofProvider"), JsonPrimitive(true))))), encoded["spoofOverrides"])
        assertEquals(JsonArray(listOf(JsonPrimitive("com.extra"))), encoded["extraPackages"])
        // The defaults of the engine's `Settings`, with serde's names.
        assertEquals(JsonPrimitive("allApplications"), encoded["targetScope"])
        assertEquals(JsonPrimitive(false), encoded["endBackgroundApplications"])
        val removal = encoded["keyRemoval"]!!.jsonObject
        assertEquals(JsonPrimitive("whenReplaced"), removal["integrity"])
        assertEquals(JsonPrimitive("never"), removal["play"])
        assertEquals(JsonPrimitive("never"), removal["applications"])
        assertEquals(JsonPrimitive(true), removal["integrityPatch"])
    }

    @Test
    fun anApplyReportAndAnErrorDecode() {
        val response = json.decodeFromString(
            EngineResponse.serializer(),
            """{"ok":true,"result":{"targets":12,"targetsRebuilt":false,"securityPatch":null,"spoof":[["spoofBuild",true]],"staleKeysRemoved":2,"outdatedKeysKept":3,"daemonRestarted":true},"log":[{"time":1,"level":"warning","message":"m"}]}""",
        )
        val report = json.decodeFromJsonElement(ApplyReport.serializer(), response.result!!)
        assertEquals(12, report.targets)
        assertEquals(2, report.staleKeysRemoved)
        assertEquals(3, report.outdatedKeysKept)
        assertEquals(LogLevel.WARNING, response.log.single().level)
        val failure = json.decodeFromString(EngineResponse.serializer(), """{"ok":false,"error":{"kind":"restricted","message":"no caps"},"log":[]}""")
        assertEquals(EngineException.RESTRICTED, failure.error!!.kind)
    }

    @Test
    fun fingerprintFlagsAcceptBothForms() {
        val report = FingerprintReport(spoof = listOf(listOf("spoofBuild", "1"), listOf("spoofProps", "true"), listOf("spoofProvider", "0"), listOf("broken")))
        assertEquals(mapOf("spoofBuild" to true, "spoofProps" to true, "spoofProvider" to false), report.spoofFlags())
    }

    @Test
    fun bootHookReportsTheWatcher() {
        // `watcher` is an `Option<u32>`: a process ID, or null when no watcher runs.
        val running = json.decodeFromString(BootHook.serializer(), """{"managers":["kernelSU"],"scripts":["/data/adb/post-mount.d/replay-integrity.sh","/data/adb/service.d/replay-integrity.sh"],"watches":true,"watcher":4321}""")
        assertTrue(running.installed)
        assertTrue(running.watches)
        assertEquals(4321L, running.watcher)
        val stopped = json.decodeFromString(BootHook.serializer(), """{"managers":["magisk"],"scripts":[],"watches":false,"watcher":null}""")
        assertFalse(stopped.installed)
        assertNull(stopped.watcher)
        // An engine of an earlier version prints neither field.
        assertNull(json.decodeFromString(BootHook.serializer(), """{"managers":[],"scripts":[]}""").watcher)
    }

    @Test
    fun disabledConflictsAreModules() {
        val response = json.decodeFromString(
            EngineResponse.serializer(),
            """{"ok":true,"result":[{"id":"TrickyStore","name":"Tricky Store","version":"v1","versionCode":1,"author":null,"installed":true,"disabled":true,"removing":false,"updatePending":false}],"log":[{"time":1,"level":"info","message":"disabled"}]}""",
        )
        val modules = json.decodeFromJsonElement(kotlinx.serialization.builtins.ListSerializer(Module.serializer()), response.result!!)
        assertEquals("TrickyStore", modules.single().id)
        assertFalse(modules.single().active)
    }

    @Test
    fun aKeyboxLacksProvisioningOnlyWhenNoUsableRemotelyProvisionedOrFactoryEcKeyHasIt() {
        val information = ProvisioningInformation(approval = ProvisioningInformation.APPROVED)
        fun keybox(vararg keys: KeyVerdict) = KeyboxVerdict(keys.toList(), revocationChecked = true)
        val ec = KeyVerdict(KeyboxVerdict.ECDSA)
        assertTrue(keybox(ec).lacksProvisioning)
        assertFalse(keybox(ec.copy(provisioning = information)).lacksProvisioning)
        assertFalse("a factory key never carries it", keybox(ec.copy(factory = true)).lacksProvisioning)
        assertTrue("an RSA key's does not count", keybox(ec, KeyVerdict(KeyboxVerdict.RSA, provisioning = information)).lacksProvisioning)
        assertFalse("a keybox that cannot reach STRONG is warned of otherwise", keybox(ec.copy(problems = listOf(Problem(kotlinx.serialization.json.buildJsonObject { put("kind", JsonPrimitive("keyMismatch")) })))).lacksProvisioning)
    }

    /** The default preferences, as `replay-integrity preferences show` prints them on a fresh store. */
    val enginePreferences = """{"bootHook":true,"fingerprint":{"automatic":true,"url":"https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices/bluejay.pif.prop"},"keybox":{"automatic":true,"expiryMarginHours":48,"replacement":"whenNeeded","sources":[{"format":"index","lenient":true,"url":"https://evoker.qzz.io/keys.json"},{"format":"auto","lenient":true,"url":"https://evoker.qzz.io/key"}]},"licensedPackages":[],"notifyFailures":true,"refresh":{"hours":6,"unmetered":false},"repairAfterBoot":true,"restartOnChange":true,"settings":{"endBackgroundApplications":false,"excludedPackages":[],"extraPackages":[],"keyRemoval":{"applications":"never","integrity":"whenReplaced","integrityPatch":true,"play":"never"},"playTargetMode":"generate","spoofOverrides":[],"targetMode":"auto","targetScope":"allApplications"},"version":1,"watchPackages":true}"""

    @Test
    fun theDefaultPreferencesAreTheEngines() {
        // Equal both ways, so that a change of one preference patches that one alone.
        assertEquals(Preferences(), json.decodeFromString(Preferences.serializer(), enginePreferences))
        assertEquals(json.parseToJsonElement(enginePreferences), json.encodeToJsonElement(Preferences.serializer(), Preferences()))
    }

    @Test
    fun aChangeOfOnePreferencePatchesItAlone() {
        val before = Preferences()
        val after = before.copy(keybox = before.keybox.copy(automatic = false), settings = before.settings.copy(extraPackages = listOf("a.b")))
        val patch = JSONMergePatch.diff(json.encodeToJsonElement(Preferences.serializer(), before), json.encodeToJsonElement(Preferences.serializer(), after))
        assertEquals(json.parseToJsonElement("""{"keybox":{"automatic":false},"settings":{"extraPackages":["a.b"]}}"""), patch)
    }

    @Test
    fun theReportsOfTheNewCommandsDecode() {
        val scheduled = json.decodeFromString(ScheduledRefresh.serializer(), """{"outcome":"notDue","dueAt":1700000000}""")
        assertEquals(ScheduledRefresh.NOT_DUE, scheduled.outcome)
        assertEquals(1700000000L, scheduled.dueAt)
        val refreshed = json.decodeFromString(ScheduledRefresh.serializer(), """{"outcome":"refreshed","report":{"apply":{"targets":3},"problems":["keybox: offline"]}}""")
        assertEquals(listOf("keybox: offline"), refreshed.report?.problems)
        val report = json.decodeFromString(PreferencesReport.serializer(), """{"preferences":$enginePreferences,"protection":"balanced","pending":true,"hook":null}""")
        assertEquals(Protection.BALANCED, report.protection)
        assertEquals(true, report.pending)
        val status = json.decodeFromString(StatusReport.serializer(), """{"setUp":true,"lastRefresh":{"at":5,"problems":[]},"refreshDueAt":10,"protection":null}""")
        assertEquals(true, status.setUp)
        assertEquals(RefreshRecord(5), status.lastRefresh)
        assertEquals(10L, status.refreshDueAt)
    }
}
