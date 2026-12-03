pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "ReplayIntegrity"
include(":app")

// Versions chosen instead of those that the Android Gradle Plugin 9.5.3, the latest stable
// release, asks for, which have known vulnerabilities. They apply on the build scripts'
// classpaths, where the plugins run, and in every configuration of every project, which
// includes those the plugin's tools run from (`androidLintTool`, used by lint and every release
// build). A version is only raised, never lowered, so an entry does nothing once the plugin asks
// for that version or a later one, and can then be removed. Each is the latest release of its
// major version.
val fixedVersions = mapOf(
    // GHSA-qp49-qgx5-5m26. The Bouncy Castle modules must share one version.
    "org.bouncycastle:bcprov-jdk18on" to "1.87",
    "org.bouncycastle:bcpkix-jdk18on" to "1.87",
    "org.bouncycastle:bcutil-jdk18on" to "1.87",
    // GHSA-xxph-c9ww-hj94 (and, for 31.1, GHSA-5mg8-w23w-74h3 and GHSA-7g45-4rm6-3mm3). Guava
    // has a -jre and an -android flavour; -android is kept where it is asked for.
    "com.google.guava:guava" to "33.8.0-jre",
    // GHSA-2363-cqg2-863c.
    "org.jdom:jdom2" to "2.0.6.1",
    // GHSA-j288-q9x7-2f5v.
    "org.apache.commons:commons-lang3" to "3.22.0",
    // GHSA-7r82-7xv7-xcpj.
    "org.apache.httpcomponents:httpclient" to "4.5.14",
    // GHSA-3677-xxcr-wjqv.
    "org.bitbucket.b_c:jose4j" to "0.9.7",
)

// Whether version a is older than b, by their numbers; "-jre" and the like are not compared.
fun isOlder(a: String, b: String): Boolean {
    fun numbers(version: String) = version.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
    val x = numbers(a)
    val y = numbers(b)
    for (i in 0 until maxOf(x.size, y.size)) {
        val difference = x.getOrElse(i) { 0 } - y.getOrElse(i) { 0 }
        if (difference != 0) return difference < 0
    }
    return false
}

val raiseVersions = Action<DependencyResolveDetails> {
    val fixed = fixedVersions["${requested.group}:${requested.name}"] ?: return@Action
    val version = requested.version ?: return@Action
    if (isOlder(version, fixed)) {
        useVersion(if (version.endsWith("-android")) fixed.replace("-jre", "-android") else fixed)
        because("$version has known vulnerabilities (settings.gradle.kts)")
    }
}

gradle.beforeProject {
    buildscript.configurations.configureEach { resolutionStrategy.eachDependency(raiseVersions) }
    configurations.configureEach { resolutionStrategy.eachDependency(raiseVersions) }
}
