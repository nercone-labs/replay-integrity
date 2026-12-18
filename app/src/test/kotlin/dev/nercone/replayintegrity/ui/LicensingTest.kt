package dev.nercone.replayintegrity.ui

import dev.nercone.replayintegrity.engine.Target
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The licensing gate: an application that Google Play did not install may lack a license and get
 * DEVICE only, so it is warned of until the user confirms it.
 */
class LicensingTest {
    val play = InstalledApp("com.bank", "Bank", system = false, installer = Licensing.PLAY_STORE)
    val aurora = InstalledApp("com.game", "Game", system = false, installer = "com.aurora.store")
    val sideloaded = InstalledApp("com.tool", "Tool", system = false, installer = null)
    val system = InstalledApp("com.vendor.wallet", "Wallet", system = true, installer = null)
    val gms = InstalledApp("com.google.android.gms", "Google Play services", system = false, installer = null)

    @Test
    fun onlyAnApplicationGooglePlayInstalledIsTakenAsLicensed() {
        assertFalse(Licensing.mayBeUnlicensed(play, emptyList()))
        assertTrue(Licensing.mayBeUnlicensed(aurora, emptyList()))
        assertTrue(Licensing.mayBeUnlicensed(sideloaded, emptyList()))
    }

    @Test
    fun anApplicationTheUserConfirmedIsNotWarnedOf() {
        assertFalse(Licensing.mayBeUnlicensed(aurora, listOf(aurora.packageName)))
        assertTrue("a confirmation is for its own application", Licensing.mayBeUnlicensed(sideloaded, listOf(aurora.packageName)))
    }

    @Test
    fun systemApplicationsAndThePlayStackAreLeftOut() {
        assertFalse(Licensing.mayBeUnlicensed(system, emptyList()))
        assertFalse(Licensing.mayBeUnlicensed(gms, emptyList()))
    }

    @Test
    fun theUnlicensedTargetsAreTheInstalledOnesInTheOrderOfTheTargets() {
        val apps = listOf(play, aurora, sideloaded, system).associateBy { it.packageName }
        val targets = listOf("com.tool", "com.missing", "com.bank", "com.game", "com.vendor.wallet").map { Target(it) }
        assertEquals(listOf(sideloaded, aurora), Licensing.unlicensed(targets, apps, emptyList()))
        assertEquals(listOf(sideloaded), Licensing.unlicensed(targets, apps, listOf("com.game")))
        assertNull("unknown while the applications are not loaded", Licensing.unlicensed(targets, null, emptyList()))
    }
}
