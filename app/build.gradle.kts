import java.io.ByteArrayOutputStream
import org.gradle.internal.os.OperatingSystem

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

/**
 * Builds the Rust engine (the `replay-integrity` executable) for one Android ABI with Cargo, linking
 * with the LLVM toolchain of the NDK. The executable is packaged as `libreplay-integrity.so` so that
 * the package installer extracts it into the native library directory, the one place from
 * which an application may execute its own files.
 *
 * C and C++ code of dependencies (BoringSSL) is compiled with the clang of the NDK too, for the
 * minimum API level, and bindgen is given the same versioned target, which NDK 30 requires. The
 * C++ runtime that BoringSSL needs is linked statically: the engine runs as an executable outside
 * the application, where no `libc++_shared.so` is on the library path, and Android offers no libc++
 * to applications. The NDK's `libc++.a` of the API level is a linker script that names the static
 * runtime and its ABI library (`-lc++_static -lc++abi`), and the NDK's clang searches its directory
 * already; it is named exactly (`+verbatim`) and left to the linker (`-bundle`), as Rust cannot
 * bundle a linker script into a library.
 */
abstract class CargoBuild : DefaultTask() {
    @get:Input abstract val cargo: Property<String>
    @get:Input abstract val abi: Property<String>
    @get:Input abstract val target: Property<String>
    /** The prefix of the NDK's clang for the target, with the API level (`aarch64-linux-android33`). */
    @get:Input abstract val clangTarget: Property<String>
    /** The directory of the NDK's LLVM tools (`toolchains/llvm/prebuilt/<host>/bin`). */
    @get:Input abstract val toolchain: Property<String>
    @get:Input abstract val ndk: Property<String>
    @get:Internal abstract val workspace: DirectoryProperty
    @get:InputFiles abstract val sources: ConfigurableFileCollection
    @get:OutputDirectory abstract val outputDirectory: DirectoryProperty

    @get:Inject abstract val execOperations: ExecOperations

    /**
     * Fails unless `executable` needs only libraries that Android offers every process: the engine
     * runs outside the application, where the libraries an APK carries are not on the library path,
     * so that a dependency on one (such as `libc++_shared.so`) would only show on a device, where
     * the engine could not start at all.
     */
    fun requireSystemLibrariesOnly(executable: File, readelf: File) {
        val output = ByteArrayOutputStream()
        execOperations.exec {
            commandLine(readelf.absolutePath, "--dynamic", executable.absolutePath)
            standardOutput = output
        }
        val needed = Regex("""\(NEEDED\)\s+Shared library: \[([^\]]+)]""").findAll(output.toString()).map { it.groupValues[1] }.toList()
        val foreign = needed - SYSTEM_LIBRARIES
        check(foreign.isEmpty()) { "${executable.name} needs libraries that Android does not offer: ${foreign.joinToString()}" }
    }

    companion object {
        /** The libraries of the NDK's stable system API that the engine may need. */
        val SYSTEM_LIBRARIES = setOf("libc.so", "libdl.so", "libm.so", "liblog.so")
    }

    @TaskAction
    fun build() {
        val triple = target.get()
        val windows = OperatingSystem.current().isWindows
        val tools = File(toolchain.get())
        val clang = tools.resolve(clangTarget.get() + "-clang" + if (windows) ".cmd" else "").absolutePath
        val clangxx = tools.resolve(clangTarget.get() + "-clang++" + if (windows) ".cmd" else "").absolutePath
        val archiver = tools.resolve("llvm-ar" + if (windows) ".exe" else "").absolutePath
        val underscored = triple.replace('-', '_')
        execOperations.exec {
            workingDir = workspace.get().asFile
            environment("CARGO_TARGET_" + underscored.uppercase() + "_LINKER", clang)
            environment("CC_$underscored", clang)
            environment("CXX_$underscored", clangxx)
            environment("AR_$underscored", archiver)
            environment("ANDROID_NDK_HOME", ndk.get())
            environment("BINDGEN_EXTRA_CLANG_ARGS_$underscored", "--target=" + clangTarget.get())
            environment("BORING_BSSL_RUST_CPPLIB_$underscored", "static:-bundle,+verbatim=libc++.a")
            commandLine(cargo.get(), "build", "--release", "--locked", "-p", "replay-integrity", "--target", triple)
        }
        val executable = workspace.get().file("target/$triple/release/replay-integrity").asFile
        requireSystemLibrariesOnly(executable, tools.resolve("llvm-readelf" + if (windows) ".exe" else ""))
        // Emptied first, so that an engine of another name (an earlier one) is never packaged too.
        val directory = outputDirectory.get().dir(abi.get()).asFile
        directory.deleteRecursively()
        directory.mkdirs()
        executable.copyTo(directory.resolve("libreplay-integrity.so"), overwrite = true)
    }
}

android {
    namespace = "dev.nercone.replayintegrity"
    compileSdk = 37
    compileSdkMinor = 1
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.nercone.replayintegrity"
        minSdk = 33
        targetSdk = 37
        versionCode = 30100
        versionName = "3.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        compose = true
        aidl = true
    }

    packaging {
        jniLibs {
            // The engine must exist as a file to be executed.
            useLegacyPackaging = true
        }
    }
}

val allAbis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86_64" to "x86_64-linux-android",
)
// Every ABI is built unless `-Pengine.abis=arm64-v8a,x86_64` names some, for a local build on a
// machine without every Rust target. A name that is not an ABI above is an error, not ignored.
val abis = providers.gradleProperty("engine.abis").orNull?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.let { names ->
    names.forEach { require(it in allAbis) { "engine.abis: unknown ABI $it; known: ${allAbis.keys.joinToString()}" } }
    allAbis.filterKeys { it in names }
} ?: allAbis
val clangPrefix = mapOf(
    "aarch64-linux-android" to "aarch64-linux-android",
    "armv7-linux-androideabi" to "armv7a-linux-androideabi",
    "x86_64-linux-android" to "x86_64-linux-android",
)
val hostTag = when {
    OperatingSystem.current().isMacOsX -> "darwin-x86_64"
    OperatingSystem.current().isWindows -> "windows-x86_64"
    else -> "linux-x86_64"
}
val workspaceDirectory = rootProject.layout.projectDirectory
val minimumSdk = 33
// Cargo from the CARGO variable, the rustup default location, or the PATH, in that order.
val cargoExecutable = providers.environmentVariable("CARGO").orElse(
    providers.systemProperty("user.home").map { home ->
        val candidate = File(home, ".cargo/bin/cargo" + if (OperatingSystem.current().isWindows) ".exe" else "")
        if (candidate.canExecute()) candidate.absolutePath else "cargo"
    },
)

val cargoTasks = abis.map { (abi, triple) ->
    tasks.register<CargoBuild>("cargoBuild-$abi") {
        cargo.set(cargoExecutable)
        this.abi.set(abi)
        target.set(triple)
        clangTarget.set("${clangPrefix.getValue(triple)}$minimumSdk")
        toolchain.set(androidComponents.sdkComponents.ndkDirectory.map { it.dir("toolchains/llvm/prebuilt/$hostTag/bin").asFile.absolutePath })
        ndk.set(androidComponents.sdkComponents.ndkDirectory.map { it.asFile.absolutePath })
        workspace.set(workspaceDirectory)
        sources.from(workspaceDirectory.dir("crates"), workspaceDirectory.file("Cargo.toml"), workspaceDirectory.file("Cargo.lock"))
        outputDirectory.set(layout.buildDirectory.dir("rust/$abi"))
    }
}

androidComponents {
    onVariants { variant ->
        cargoTasks.forEach { task -> variant.sources.jniLibs?.addGeneratedSourceDirectory(task, CargoBuild::outputDirectory) }
    }
}

dependencies {
    implementation(libs.androidx.core)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.work)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)
    testImplementation(libs.junit)
}
