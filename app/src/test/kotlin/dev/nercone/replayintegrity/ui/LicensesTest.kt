package dev.nercone.replayintegrity.ui

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The APK must carry the licenses of the software the engine includes, for the version it
 * includes: the Apache License 2.0 of BoringSSL and of boring, and the MIT License of boring-sys.
 */
class LicensesTest {
    private val licenses = File("src/main/assets/${SettingsScreen.LICENSES}").readText()

    @Test
    fun theLicensesOfBoringSSLAndItsBindingsAreIncluded() {
        assertTrue(licenses.contains("Apache License\n                           Version 2.0, January 2004"))
        assertTrue(licenses.contains("BoringSSL"))
        assertTrue(licenses.contains("Licensed under the Apache License, Version 2.0"))
        assertTrue(licenses.contains("Permission is hereby granted, free of charge"))
    }

    @Test
    fun theLicensesNameTheVersionOfBoringSysTheEngineIsBuiltWith() {
        val lock = File("../Cargo.lock").readText()
        val version = Regex("name = \"boring-sys\"\\nversion = \"([^\"]+)\"").find(lock)?.groupValues?.get(1)
        assertTrue("boring-sys is in Cargo.lock", version != null)
        assertTrue("LICENSES.txt names boring-sys $version; update it from the crate's sources", licenses.contains("(boring-sys $version)"))
    }
}
