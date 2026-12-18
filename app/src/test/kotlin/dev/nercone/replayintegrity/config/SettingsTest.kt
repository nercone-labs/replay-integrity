package dev.nercone.replayintegrity.config

import dev.nercone.replayintegrity.engine.KeyRemoval
import dev.nercone.replayintegrity.engine.KeyRemovalSettings
import dev.nercone.replayintegrity.engine.KeyboxPolicy
import dev.nercone.replayintegrity.engine.TargetMode
import dev.nercone.replayintegrity.engine.TargetScope
import dev.nercone.replayintegrity.net.Downloader
import dev.nercone.replayintegrity.net.KeyboxFormat
import dev.nercone.replayintegrity.net.KeyboxSource
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The stored settings must survive updates of the application in both directions. */
class SettingsTest {
    val json = Settings.JSON

    @Test
    fun valuesRoundTrip() {
        val values = Settings.Values(
            privilege = PrivilegeChoice.ROOT,
            autoKeybox = false,
            refreshHours = 12,
            extraPackages = listOf("com.example"),
            targetMode = TargetMode.GENERATE,
            spoofOverrides = mapOf("spoofProvider" to true),
            lastRefreshProblems = listOf("keybox: offline"),
        )
        assertEquals(values, json.decodeFromString(Settings.Values.serializer(), json.encodeToString(Settings.Values.serializer(), values)))
    }

    @Test
    fun anEarlierDocumentReadsWithDefaults() {
        val values = json.decodeFromString(Settings.Values.serializer(), """{"privilege":"SHIZUKU","applied":true}""")
        assertEquals(PrivilegeChoice.SHIZUKU, values.privilege)
        assertTrue(values.applied)
        assertEquals(Settings.Values().copy(privilege = PrivilegeChoice.SHIZUKU, applied = true), values)
    }

    @Test
    fun aLaterDocumentReadsWithoutItsNewFields() {
        val values = json.decodeFromString(Settings.Values.serializer(), """{"refreshHours":3,"aSettingOfALaterVersion":{"x":1},"targetMode":"aModeOfALaterVersion"}""")
        assertEquals(3, values.refreshHours)
        assertEquals("an unknown value falls back to the default", TargetMode.AUTO, values.targetMode)
    }

    @Test
    fun aDocumentWithTheOldKeyboxUrlFieldsMigratesToSources() {
        // A document written before sources carried their own settings held only URLs. Each
        // migrates to a source; the default mirror keeps the leniency it had implicitly, and any
        // other URL migrates strict, so an update changes no behavior.
        val values = Settings.decode("""{"keyboxUrl":"${Downloader.DEFAULT_KEYBOX_URL}","extraKeyboxUrls":["https://other.example/key"]}""")
        assertEquals(
            listOf(KeyboxSource(Downloader.DEFAULT_KEYBOX_URL, lenient = true), KeyboxSource("https://other.example/key", lenient = false)),
            values.keyboxSources,
        )
        // A user's own primary URL migrates strict.
        assertEquals(listOf(KeyboxSource("https://mirror.example/key", lenient = false)), Settings.decode("""{"keyboxUrl":"https://mirror.example/key"}""").keyboxSources)
        // A document from before any keybox source existed falls back to the default seed.
        assertEquals(Downloader.DEFAULT_KEYBOX_SOURCES, Settings.decode("""{"refreshHours":3}""").keyboxSources)
        assertEquals("the Play stack generates its keys by default", TargetMode.GENERATE, values.playTargetMode)
    }

    @Test
    fun theOldDefaultSourcesGainTheMirrorsList() {
        // Sources left as the old default, in a document of an earlier version (without
        // `keyboxDefaults`), become the new one, which adds the mirror's list.
        val old = """{"keyboxSources":[{"url":"${Downloader.DEFAULT_KEYBOX_URL}","lenient":true}]}"""
        assertEquals(Downloader.LEGACY_DEFAULT_KEYBOX_SOURCES, json.decodeFromString(Settings.Values.serializer(), old).keyboxSources)
        val migrated = Settings.decode(old)
        assertEquals(Downloader.DEFAULT_KEYBOX_SOURCES, migrated.keyboxSources)
        // Once: a user who then removes the list keeps it removed.
        val removed = migrated.copy(keyboxSources = Downloader.LEGACY_DEFAULT_KEYBOX_SOURCES)
        assertEquals(Downloader.LEGACY_DEFAULT_KEYBOX_SOURCES, Settings.decode(json.encodeToString(Settings.Values.serializer(), removed)).keyboxSources)
        // Sources the user changed stay as they are, also when they include the old default.
        val own = listOf(KeyboxSource(Downloader.DEFAULT_KEYBOX_URL, lenient = true), KeyboxSource("https://mirror.example/key"))
        assertEquals(own, Settings.decode(json.encodeToString(Settings.Values.serializer(), Settings.Values(keyboxSources = own))).keyboxSources)
        val strict = listOf(KeyboxSource(Downloader.DEFAULT_KEYBOX_URL, lenient = false))
        assertEquals(strict, Settings.decode(json.encodeToString(Settings.Values.serializer(), Settings.Values(keyboxSources = strict))).keyboxSources)
    }

    @Test
    fun licensedPackagesRoundTripAndDefaultToNone() {
        assertEquals(emptyList<String>(), Settings.Values().licensedPackages)
        assertEquals(emptyList<String>(), Settings.decode("""{"refreshHours":3}""").licensedPackages)
        val values = Settings.Values(licensedPackages = listOf("com.game"))
        assertEquals(values, Settings.decode(json.encodeToString(Settings.Values.serializer(), values)))
    }

    @Test
    fun aModeChosenForEveryTargetBeforeKeepsApplyingToThePlayStack() {
        assertEquals(TargetMode.PATCH, Settings.decode("""{"targetMode":"patch"}""").playTargetMode)
        assertEquals(TargetMode.GENERATE, Settings.decode("""{"targetMode":"auto"}""").playTargetMode)
        assertEquals("a stored Play mode wins", TargetMode.AUTO, Settings.decode("""{"targetMode":"patch","playTargetMode":"auto"}""").playTargetMode)
    }

    @Test
    fun keyboxSourcesAreTriedInOrderWithoutRepeats() {
        val values = Settings.Values(keyboxSources = listOf(
            KeyboxSource("https://a.example/key", lenient = true),
            KeyboxSource("https://b.example/key"),
            KeyboxSource("https://a.example/key"),
            KeyboxSource("https://c.example/key"),
        ))
        assertEquals(
            listOf(KeyboxSource("https://a.example/key", lenient = true), KeyboxSource("https://b.example/key"), KeyboxSource("https://c.example/key")),
            values.orderedKeyboxSources(),
        )
    }

    @Test
    fun leniencyIsAPerSourceSettingThatRoundTrips() {
        // Leniency is each source's own setting, honored on any source — not derived from the URL.
        val values = Settings.Values(keyboxSources = listOf(
            KeyboxSource("https://custom.example/key", lenient = true, format = KeyboxFormat.BASE64),
            KeyboxSource(Downloader.DEFAULT_KEYBOX_URL, lenient = false),
        ))
        assertEquals(values, json.decodeFromString(Settings.Values.serializer(), json.encodeToString(Settings.Values.serializer(), values)))
        assertTrue("a user source can be lenient", values.keyboxSources[0].lenient)
        assertEquals("and can declare a format", KeyboxFormat.BASE64, values.keyboxSources[0].format)
        assertTrue("the default mirror's URL is not special-cased", !values.keyboxSources[1].lenient)
        // A fresh install seeds the default mirror's list and its single keybox, both lenient.
        assertEquals(
            listOf(
                KeyboxSource(Downloader.DEFAULT_KEYBOX_INDEX_URL, lenient = true, format = KeyboxFormat.INDEX),
                KeyboxSource(Downloader.DEFAULT_KEYBOX_URL, lenient = true, format = KeyboxFormat.AUTO),
            ),
            Settings.Values().keyboxSources,
        )
        // The old URL fields migrate to sources whose format is detected on its own.
        assertEquals(KeyboxFormat.AUTO, Settings.decode("""{"keyboxUrl":"https://mirror.example/key"}""").keyboxSources[0].format)
    }

    @Test
    fun theEngineReceivesOnlyItsSettings() {
        val engine = Settings.Values(excludedPackages = listOf("com.game"), spoofOverrides = mapOf("spoofBuild" to false)).engine()
        assertEquals(listOf("com.game"), engine.excludedPackages)
        assertEquals(mapOf("spoofBuild" to false), engine.overrides())
        assertEquals(TargetMode.GENERATE, engine.playTargetMode)
        assertEquals(TargetMode.AUTO, Settings.Values(playTargetMode = TargetMode.AUTO).engine().playTargetMode)
    }

    @Test
    fun aDocumentOfAnEarlierVersionReadsAsTheBalancedProtection() {
        // A user who never changed these settings keeps the safe defaults after the update.
        val values = Settings.decode("""{"privilege":"ROOT","applied":true,"restartOnChange":true}""")
        assertEquals(Protection.BALANCED, Protection.of(values))
        assertEquals(Protection.DEFAULT, Protection.of(Settings.Values()))
    }

    @Test
    fun theDefaultsKeepEveryKeyThatMayHoldWhatTheUserEnrolled() {
        val values = Settings.Values()
        assertEquals(KeyRemoval.WHEN_REPLACED, values.keyRemoval.integrity)
        assertEquals(KeyRemoval.NEVER, values.keyRemoval.play)
        assertEquals(KeyRemoval.NEVER, values.keyRemoval.applications)
        assertEquals(Settings.KeyboxReplacement.WHEN_NEEDED, values.keyboxReplacement)
        assertEquals(KeyboxPolicy.WhenNeeded(Settings.DEFAULT_EXPIRY_MARGIN_HOURS), values.keyboxPolicy())
        assertEquals(KeyboxPolicy.NoDowngrade, values.copy(keyboxReplacement = Settings.KeyboxReplacement.NO_DOWNGRADE).keyboxPolicy())
    }

    @Test
    fun aProtectionSetsItsSettingsAndKeepsTheOthers() {
        val values = Settings.Values(refreshHours = 12, extraPackages = listOf("com.example"))
        for (protection in Protection.entries) {
            val chosen = protection.applyTo(values)
            assertEquals(protection, Protection.of(chosen))
            assertEquals(12, chosen.refreshHours)
            assertEquals(listOf("com.example"), chosen.extraPackages)
        }
        val integrity = Protection.INTEGRITY.applyTo(values)
        assertEquals(KeyRemovalSettings(KeyRemoval.WHEN_REPLACED, KeyRemoval.WHEN_REPLACED, KeyRemoval.WHEN_REPLACED, integrityPatch = true), integrity.keyRemoval)
        assertEquals(TargetScope.PLAY_AND_WALLETS, Protection.SAFETY.applyTo(values).targetScope)
    }

    @Test
    fun anAdjustedSettingMatchesNoProtection() {
        val adjusted = Protection.BALANCED.applyTo(Settings.Values()).let { it.copy(keyRemoval = it.keyRemoval.copy(play = KeyRemoval.WHEN_UNUSABLE)) }
        assertNull(Protection.of(adjusted))
    }

    @Test
    fun theEngineReceivesTheSafetySettings() {
        val values = Settings.Values(targetScope = TargetScope.PLAY, endBackgroundApplications = true, keyRemoval = KeyRemovalSettings(applications = KeyRemoval.WHEN_UNUSABLE))
        val engine = values.engine()
        assertEquals(TargetScope.PLAY, engine.targetScope)
        assertTrue(engine.endBackgroundApplications)
        assertEquals(KeyRemoval.WHEN_UNUSABLE, engine.keyRemoval.applications)
    }

    @Test
    fun theEngineNeverReceivesWhatItRefuses() {
        // The engine refuses settings that name a package that is not a package name or override
        // a flag it does not know; a document of another version may hold either.
        val values = Settings.Values(
            extraPackages = listOf("com.example.bank", "not a package", "single"),
            excludedPackages = listOf("com.game", "../etc"),
            spoofOverrides = mapOf("spoofProvider" to true, "spoofOfALaterVersion" to false),
        )
        val engine = values.engine()
        assertEquals(listOf("com.example.bank"), engine.extraPackages)
        assertEquals(listOf("com.game"), engine.excludedPackages)
        assertEquals(mapOf("spoofProvider" to true), engine.overrides())
    }

    @Test
    fun packageNamesAreThoseTheEngineAccepts() {
        for (name in listOf("com.example", "a.b", "com.google.android.gms", "Com.Example_1.a2")) assertTrue(name, dev.nercone.replayintegrity.engine.EngineSettings.isPackageName(name))
        for (name in listOf("", "com", "com.", ".com", "1com.example", "com.1example", "com.exa-mple", "com..example", "com.example\nevil.app", "com.example ")) {
            assertTrue(name, !dev.nercone.replayintegrity.engine.EngineSettings.isPackageName(name))
        }
    }

    @Test
    fun anInstallRestartsOnlyWhenRestartsAreAllowed() {
        val setUp = Settings.Values(applied = true)
        assertTrue("a changed file", setUp.restartsAfterInstall(changed = true))
        assertTrue("an earlier install that was not applied", setUp.copy(restartPending = true).restartsAfterInstall(changed = false))
        assertTrue("the first set up", Settings.Values(applied = false).restartsAfterInstall(changed = false))
        assertTrue("an unchanged device re-applies quietly", !setUp.restartsAfterInstall(changed = false))
        for (values in listOf(setUp, setUp.copy(restartPending = true), Settings.Values(applied = false))) {
            assertTrue("restarts not allowed", !values.copy(restartOnChange = false).restartsAfterInstall(changed = true))
        }
    }

    @Test
    fun aRestartStaysPendingUntilAnApplyRestarts() {
        val pending = Settings.Values(applied = true, restartPending = true)
        assertTrue("an apply without a restart", pending.pendsRestartAfterApply(restarted = false))
        assertTrue("an apply that restarted", !pending.pendsRestartAfterApply(restarted = true))
        assertTrue("restarts not allowed", !pending.copy(restartOnChange = false).pendsRestartAfterApply(restarted = false))
        assertTrue("nothing pending", !pending.copy(restartPending = false).pendsRestartAfterApply(restarted = false))
    }

    @Test
    fun theHookIsReinstalledAfterAnUpdateOnlyWhereItWasSetUpOrInstalled() {
        assertTrue("set up", Settings.Values(applied = true).reinstallsHook)
        assertTrue("installed before, e.g. by a repair before Set up", Settings.Values(hookInstalled = true).reinstallsHook)
        assertTrue("never set up nor installed", !Settings.Values().reinstallsHook)
    }

    @Test
    fun whetherTheHookWasInstalledIsStoredButReinstallsHookIsNot() {
        val text = json.encodeToString(Settings.Values.serializer(), Settings.Values(hookInstalled = true))
        assertTrue(text, text.contains("\"hookInstalled\":true"))
        assertTrue(text, !text.contains("reinstallsHook"))
        assertTrue(json.decodeFromString(Settings.Values.serializer(), text).hookInstalled)
    }
}
