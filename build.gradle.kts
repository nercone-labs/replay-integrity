// The Android Gradle Plugin asks for kotlin-gradle-plugin 2.2.10 and the Kotlin plugins for this
// version, which wins. Naming it first keeps Gradle from fetching the metadata of the older one,
// which has a known vulnerability (GHSA-r937-wjx7-w2jp) and would otherwise be recorded in
// gradle/verification-metadata.xml. The versions that replace vulnerable ones are in
// settings.gradle.kts.
buildscript {
    dependencies {
        constraints {
            classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:${libs.versions.kotlin.get()}")
        }
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}
