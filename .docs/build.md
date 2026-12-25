# Build, dependencies and releases

## Building

The application's Gradle build builds the engine with Cargo for every Android ABI (`arm64-v8a`,
`armeabi-v7a`, `x86_64`), one task per ABI (`CargoBuild` in `app/build.gradle.kts`,
`cargoBuild-<abi>`): `cargo build --release --locked -p replay-integrity --target <triple>`, linked
with the LLVM toolchain of the NDK (`<triple>33-clang`, the minimum SDK of the application). Cargo is
taken from the `CARGO` variable, then `~/.cargo/bin`, then the `PATH`.

The engine links BoringSSL (through the `boring` crate, see "Dependencies"), whose build script
(`boring-sys`) compiles BoringSSL from source with CMake and generates its Rust bindings with
bindgen. A build therefore needs, beside Rust and the NDK:

- **CMake** on the `PATH`. `boring-sys` passes the NDK's `build/cmake/android.toolchain.cmake` (found
  through `ANDROID_NDK_HOME`) and the ABI to CMake;
- **libclang**, which bindgen loads at run time (its `runtime` feature); bindgen looks for it in the
  usual places of an LLVM installation, or in the directory `LIBCLANG_PATH` names.

`CargoBuild` sets the variables the build scripts read for the target: `CC_<triple>` and
`CXX_<triple>` (the NDK's `<triple>33-clang` and `clang++`, so that BoringSSL is compiled for the
minimum API level), `AR_<triple>` (`llvm-ar`), `ANDROID_NDK_HOME`,
`BINDGEN_EXTRA_CLANG_ARGS_<triple>=--target=<triple>33` (NDK 30 requires the versioned target), and
`BORING_BSSL_RUST_CPPLIB_<triple>`, which links the C++ runtime BoringSSL needs statically (the NDK's
`libc++.a`, a linker script naming `c++_static` and `c++abi`, named exactly and not bundled): the
engine runs as an executable outside the application, where no `libc++_shared.so` is on the library
path. After the build, `CargoBuild` reads the executable's dynamic section with `llvm-readelf` and
fails when it needs a library other than `libc.so`, `libdl.so`, `libm.so` and `liblog.so`, so that
such a dependency shows in the build, not on a device where the engine could not start at all.

The executable is packaged as `libreplay-integrity.so` in the native libraries of its ABI, so that
the package installer extracts it into the native library directory, the one place from which an
application may execute its own files. It must exist there as a file, so the libraries are packaged
the legacy way (`jniLibs.useLegacyPackaging`, `android:extractNativeLibs="true"`). The output
directory of each ABI is emptied before the copy, so that an engine of an earlier name
(`libreplay.so`, see [architecture.md](architecture.md)) is never packaged beside it.

A local build on a machine without every Rust target can name some ABIs with
`-Pengine.abis=arm64-v8a,x86_64`; a name that is not a known ABI is an error, not ignored. The
property has the same name in TypeFace Droplet, so that the build files differ only in the names of
the application.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
./gradlew :app:testDebugUnitTest :app:assembleDebug -Pengine.abis=arm64-v8a
```

Tests that need Linux (inotify, `flock`) run only there; the engine is developed on macOS but never
runs there, and CI runs them on Linux.

The release profile of the engine optimizes for size (`opt-level = "s"`, LTO, one codegen unit,
`panic = "abort"`, stripped): it is one small executable run once per command. The application is
built with `compileSdk` 37.1 (`compileSdkMinor`), `targetSdk` 37 and `minSdk` 33, with the NDK named in
`ndkVersion`, the one CI installs.

## Dependencies

### Rust

The workspace declares `edition = "2024"` and `rust-version = "1.89"`: `log.rs`, shared with
TypeFace Droplet, uses `File::lock`, stable since 1.89, and both workspaces declare the same version
so that `crates/android/Cargo.toml` is the same file in both (see [shared-code.md](shared-code.md)).
CI builds with the stable toolchain and also checks that the workspace builds with the declared
version (the shared workflow's MSRV check), as in TypeFace Droplet.

The dependencies are few and declared once in `[workspace.dependencies]`: `serde` and `serde_json`
(the output and the files of the store), `quick-xml` (the keybox), `base64` (PEM and keyboxes served
in base64), `sha2` (the SHA-256 of installed files and of the journal), `clap` (the command line,
without its default features, see [engine.md](engine.md)), `rustix` (`flock`, `setsid`, signals,
capabilities), `miniz_oxide` (inflating gzip and ZIP, through `crates/archive`) and `boring`
(BoringSSL, through `crates/https`). The parsers of DER, CBOR, X.509, attestation, keyboxes and
property files, the gzip and ZIP readers (`archive`) and the HTTPS client (`https`) are crates of the
workspace.

The engine downloads (see [architecture.md](architecture.md), "The engine downloads, with
BoringSSL"), so it links BoringSSL through Cloudflare's `boring` crate, for TLS only: the HTTPS client
is the workspace's own, and signatures are still not verified on the device (see
[keyboxes.md](keyboxes.md)). SHA-256 stays with `sha2`, which identifies files and protects nothing.
rustls and OpenSSL were set aside (see architecture.md). BoringSSL costs the build CMake, libclang and
a C++ compiler; `boring` is built without its default features.

The crates are built into the application and never published, so they say `publish = false`;
cargo-deny then needs no license of their own and lets the path dependencies between them leave out
the version. `deny.toml` fails on every RustSec advisory, on a license other than MIT, Apache-2.0,
Unicode-3.0, BSD-3-Clause and ISC (the last two came with `boring-sys`'s build dependencies, bindgen
and libloading; both are permissive and need only their notice kept), on a wildcard requirement, and on any source other than crates.io; two versions of one
crate only warn, because they cost build time, not safety.

### Gradle

Every Gradle dependency is verified (`gradle/verification-metadata.xml`, SHA-256). The file is
generated by Gradle (`--write-verification-metadata sha256` with the tasks of the CI and of a local
build: `:app:testDebugUnitTest :app:assembleRelease :app:assembleDebug :app:lintDebug`), after its
components were emptied, so that versions no longer used leave it, and with an empty Gradle home
(`-g <empty directory>`): Gradle records only what it downloads, and BOMs and parent POMs that an
earlier build left in the cache went missing, which failed the CI, whose cache is empty. Gradle
records the artifacts of the machine it runs on only: `aapt2` comes in one jar per system, and the
jar for Linux, where the CI builds, is added by hand from Google's Maven repository. Both
applications share the file.

- **Compose** comes from the BOM 2026.12.00 (Compose 1.13), which needs `compileSdk` 37.1, set with
  `compileSdkMinor` in `app/build.gradle.kts`.
- **Material 3 is 1.5.0**, named outside the BOM: its Expressive components (`ButtonGroup`,
  `LoadingIndicator`, `SegmentedListItem`, ...) are newer than the BOM's, and 1.5.0 is their first
  stable release.
- **No `navigation-compose` and no adaptive library**: every dependency must be verified, and the
  screens do not need them (see [application.md](application.md)).
- **Vulnerable versions asked for by the Android Gradle Plugin are raised.** AGP 9.5.3 asks for
  versions of Bouncy Castle, Guava, jdom2, Commons Lang, HttpClient and jose4j with known
  vulnerabilities, which OSV-Scanner reports from the verification metadata. `settings.gradle.kts`
  raises each to the latest release of its major version, on the build scripts' classpaths (where the
  plugins run) and in every configuration of every project (lint runs from `androidLintTool`, and
  every release build runs lint), with the advisory beside each entry. A version is only raised,
  never lowered, so an entry does nothing once the plugin asks for that version or a later one, and
  can then go. Constraints were set aside because they cannot reach the configurations the plugin
  creates for its own tools.
- **The Kotlin Gradle plugin's version is named first** (`build.gradle.kts`), so that Gradle does not
  fetch, and the metadata does not record, the older one the Android plugin asks for, which has a
  known vulnerability.
- **The Kotlin compiler runs inside the Gradle process** (`kotlin.compiler.execution.strategy=in-process`
  in `gradle.properties`), so that no Kotlin daemon writes files outside the project.

### Licenses

The engine includes BoringSSL (Apache License 2.0) through the crates `boring` (Apache License 2.0)
and `boring-sys` (MIT License), linked statically. Both licenses ask a binary to carry them, so
`app/src/main/assets/LICENSES.txt` holds their texts as the crates ship them
(`deps/boringssl/LICENSE`, `LICENSE` of boring, `LICENSE-MIT` of boring-sys), and **About →
Licenses** shows it. BoringSSL has no NOTICE file. Its test code under the Go license is not
built into the engine, but its license file carries it, so the text is kept whole. The other Rust
dependencies (MIT or Apache License 2.0) are not listed there, although their licenses ask the
same: a known gap.

- **When boring-sys is updated**, write `LICENSES.txt` again from the new crate's sources and the
  version in its first lines: `LicensesTest` fails while the version there is not the one in
  `Cargo.lock`.
- **A file, not text generated at build time**: the build would depend on where Cargo keeps the
  crate sources, and the text a release carries would not be in the repository to review.
- The static C++ runtime (libc++, Apache License 2.0 with LLVM exception) asks for no notice in
  a binary.

## Continuous integration

The workflows call the shared workflows of
[nercone-dev/workflows](https://github.com/nercone-dev/workflows), like those of the other
applications of nercone-labs. `test.yml` runs on every push to `main`, every pull request, by hand,
and from `release.yml`:

- **Build** compiles the workspace with its tests, and the Android application, on Linux. In a run of
  `release.yml` that workflow's Build does it instead.
- **Test** works on what the Build made. It runs `cargo fmt`, `cargo clippy` with warnings denied and `cargo test` over the workspace;
  the Android build and unit tests (`:app:testDebugUnitTest :app:assembleRelease`); cargo-deny as
  `deny.toml` sets it; OSV-Scanner over the repository, which reads `Cargo.lock` and
  `gradle/verification-metadata.xml`; and CodeQL for the workflows and Rust (`test-codeql`), with the
  tests left out, which GitHub's default setup cannot do.

Gradle runs through the shared action `actions/gradle`, which runs it again (up to three times) when
it failed only because a dependency repository could not be reached; why, and what was set aside, is
in nercone-dev/workflows' `.docs/design.md`.

## Releases

`release.yml` runs for a tag `v*` that is pushed or a GitHub release that is published:

1. **Build** decides whether this run releases: for a run that another run handles (the push of a tag
   whose release is published) and for a prerelease it builds nothing, and the tests and the release
   are skipped; a tag that is not `vMAJOR.MINOR.PATCH` is refused. Otherwise it writes the version
   into `Cargo.toml` and `app/build.gradle.kts` (`versionName`, and `versionCode` as
   `MAJOR * 10000 + MINOR * 100 + PATCH`, so MINOR and PATCH stay below 100) and builds from that,
   the release APK included.
2. **Test** runs `test.yml` on that Build.
3. **Release** signs the APK with `apksigner`, commits the version to the default branch and moves the
   tag onto that commit, and attaches the APK with `SHA256SUMS` to the release.

The signing key comes from the secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD` and
`ANDROID_KEY_PASSWORD` and the repository variable `ANDROID_KEY_ALIAS`. Without the keystore the
release fails rather than publish an unsigned APK (the shared workflow's `android-unsigned` is left
off).
