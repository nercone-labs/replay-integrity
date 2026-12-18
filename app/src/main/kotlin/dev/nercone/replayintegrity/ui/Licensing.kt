package dev.nercone.replayintegrity.ui

import dev.nercone.replayintegrity.engine.Target

/**
 * Whether the applications that are targets may lack a license, which Play Integrity now requires
 * for BASIC and STRONG (the licensing gate): an application installed from a source that is not
 * licensed, such as the anonymous session of Aurora Store or an APK, gets DEVICE only, which looks
 * as if the attestation were not working.
 *
 * Android tells only which application installed a package (`PackageManager.getInstallSourceInfo`),
 * not with which account, so the installer stands in for the license: an application installed by
 * Google Play is taken as licensed, and one installed by anything else may not be. The user
 * confirms an application that is licensed anyway, such as one Aurora Store installed while
 * signed in with the user's Google account, and it is no longer warned of. A system application
 * came with the device and is left out, as is the Play stack, which is not an application a user
 * installs.
 */
object Licensing {
    /** The package of Google Play, the installer of a licensed application. */
    const val PLAY_STORE = "com.android.vending"

    /** Whether `app` may lack a license: installed by another installer than Google Play, and not confirmed by the user. */
    fun mayBeUnlicensed(app: InstalledApp, confirmed: Collection<String>): Boolean =
        !app.system && app.packageName !in TargetsScreen.ALWAYS && app.installer != PLAY_STORE && app.packageName !in confirmed

    /**
     * The installed applications of `targets` that may lack a license (`mayBeUnlicensed`), in the
     * order of the targets; `null` while the installed applications are not loaded.
     */
    fun unlicensed(targets: List<Target>, apps: Map<String, InstalledApp>?, confirmed: Collection<String>): List<InstalledApp>? =
        apps?.let { installed -> targets.mapNotNull { installed[it.packageName] }.filter { mayBeUnlicensed(it, confirmed) } }
}
