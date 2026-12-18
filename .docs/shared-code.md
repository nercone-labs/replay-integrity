# Code shared with TypeFace Droplet

Replay Integrity and [TypeFace Droplet](https://github.com/nercone-labs/typeface-droplet) are built
the same way: a Kotlin application that runs a Rust engine as root. Parts of them were written
once and copied. The copies had drifted apart, each with fixes the other lacked, so for every part
the better version was taken, and both repositories now hold the same code.

## The parts

- **`crates/android`**, the whole crate, byte for byte. It holds every Android interface either
  engine uses: system properties, the font service (`FontService`), the package manager and
  `/data/system/packages.list` (`PackageList`), the activity manager, processes, their capabilities
  and control groups, the keystore (`DeviceKeystore`), watches of files (`FileWatch`) and system
  commands (`SystemCommand`). Each engine uses only some of them; the linker leaves the rest out,
  and one crate for both is simpler to keep equal than two that differ by a few modules.
- **`crates/archive`**, the whole crate, byte for byte: reading gzip members and ZIP archives with
  `miniz_oxide`, with a cap on what they produce. Both engines use it;
  Replay Integrity unwraps keyboxes that mirrors serve compressed (`Container`, see
  [engine.md](engine.md), "Downloads").
- **`src/log.rs`** of each engine crate, byte for byte.
- **The `privilege` package** of the application: `Privilege`, `PrivilegeSelector`,
  `RootPrivilege`, `ShizukuPrivilege`, `CommandService`, `ProcessRunner` and
  `ICommandService.aidl`.
- **`engine/EngineProtocol.kt`**: how the application reads what its engine prints (the
  response, its log, `EngineException`, `EngineResult`). The JSON settings stay each
  application's (`EngineJson`): Replay Integrity coerces unknown values to their defaults, because
  it only reads what its engine reports and changes the preferences by patches that name only what
  changed (see [application.md](application.md), "Changing the preferences"), so a value it does not
  know is never written back; TypeFace Droplet must not, because it would rewrite a configuration of
  a newer version with the values it does not know replaced.
- **`ui/Widgets.kt`** (the parts every screen is made of, the status card `Hero`, its buttons
  `Actions`, the name and icon `Identity`), **`ui/Frame.kt`** (the top bar, the navigation, the
  dialog of a restricted root and the sheet of the engine log, generic over each application's
  `Frame.Destination`) and **`ui/Privileges.kt`** (the words of a privilege, the guide to get one,
  the page of the settings that chooses it). Parts that belong to one application stay out.
- The shared labels at the top of `ui/Labels` (`rootManager`, `rootManagers`), the shape of the
  application (`Navigator`, `Route`, `ScreenData` with its `pending`) and of the notice of changes
  not applied yet (`Notices.Pending`).
- The build files outside the application's own steps: `build.gradle.kts`, `gradle.properties`,
  `gradle/libs.versions.toml`, `gradle/verification-metadata.xml`, `rustfmt.toml`, and
  `app/proguard-rules.pro` apart from its package names. Both workspaces declare
  `rust-version = "1.89"` (`log.rs` uses `File::lock`), so `crates/android/Cargo.toml` is the same
  file in both.

Each shared Kotlin file differs only in its `package` line and the package names of its imports.
A change to one of these parts is made in both repositories, in the same words, and checked with:

```sh
diff -r crates/android ../typeface-droplet/crates/android
diff -r crates/archive ../typeface-droplet/crates/archive
diff crates/replay-integrity/src/log.rs ../typeface-droplet/crates/typeface-droplet/src/log.rs
# Kotlin: compare after replacing the package names
diff <(sed s/replayintegrity/X/g app/src/main/kotlin/dev/nercone/replayintegrity/ui/Frame.kt) \
     <(sed s/typefacedroplet/X/g ../typeface-droplet/app/src/main/kotlin/dev/nercone/typefacedroplet/ui/Frame.kt)
```

Sharing them through a third repository (a Git submodule, or a Cargo Git dependency and a
published Gradle library) was set aside. Each repository builds on its own from one checkout,
with every Gradle dependency verified; a submodule makes every checkout and the CI depend on a
second repository, and a published library must be published and verified on every change.

## The privilege

The application selects how to run its engine as root (`PrivilegeSelector`): Sui, or Shizuku
started as root, first, then `su`; or one of them only, as the user chooses.

- **Permissions are asked while the user is there.** At launch the application waits up to two
  seconds for the Shizuku binder (it arrives only once the application is in the foreground), then
  selects with `interactive = true`, which asks for the Shizuku permission before falling back to
  `su` (whose first use opens the root manager's prompt; KernelSU and APatch need the application
  to be allowed in their manager first). A refusal is remembered (`permissionDeclined`), because
  Shizuku keeps none, and asked again only when the user taps **Grant** or changes the choice.
  Workers never ask.
- **A Shizuku started through ADB runs as the shell user**, which cannot act as root; it is told
  apart and explained.
- **Shizuku can stop between two calls**: `status` turns a `RuntimeException` into "not running",
  and a failure of `bindUserService` resumes the waiting call with an error.
- **Listeners are removed by the waiter, never from their own callback** (`awaitBinder`,
  `requestPermission`). A sticky listener added on the main thread while the binder is ready is
  called before it is added, and stayed registered; removing a listener inside its callback can
  throw `ConcurrentModificationException` while Shizuku walks the list.
- **A failed call releases only its own connection.** `unbindUserService` releases every
  connection of the same arguments (`clearConnections`), so a call that failed on an old service
  released the new connection another call had just made. The failed connection is released only
  while it is still the current one, on the main thread, where Shizuku walks its connections.
- **A reply without an exit code is an error**, not success (`Bundle.getInt` gives 0 for a missing
  key).
- **One privilege probe per reading** of the system: selecting the privilege and reading the status
  ran `su -c id -u` (or a Shizuku query) twice.

### Running a process

`ProcessRunner` runs the engine (or `su`) and reads its output:

- The output is read up to 16 MiB, so a broken engine or a wrapper that streams gigabytes cannot
  exhaust the heap; a cut document fails to parse where it is read.
- After the timeout the process is killed. A child of it (the guard or the watcher started by the
  engine) may keep the output open; the output is read for at most `DRAIN_MILLIS` more and then
  closed. Closing wakes the blocked reader on Android (`FileInputStream` owns the descriptor and
  `IoBridge.closeAndSignalBlockedThreads`), so no reader thread or pipe is left behind; before, one
  stayed per call for as long as the child lived. A process that does not answer `SIGKILL` (stuck
  in uninterruptible sleep) is waited for at most 5 seconds.
- A process that cannot be started (a missing or non-executable file) makes `run` throw, which
  `RootPrivilege` tells as "su is not available". `ProcessRunner.result` reports it instead as a
  result with `START_FAILURE_EXIT_CODE` and the error in stderr, as `CommandService` reports any
  exception of a run through Shizuku. The application's own runs of the engine (`Engine.run`
  without a privilege) use it, so the failure reaches the screens as an engine error ("could not
  be started") rather than an exception the callers do not expect.
- Keeping the output read before a timeout was set aside: the engine prints only its final line.
- The calls block and cannot be cancelled, so a cancelled caller still waits for the engine, up
  to its timeout.
- Through Shizuku, `CommandService` returns the output in one `Bundle`, which a binder transaction
  limits to about 1 MB. Normal engine output is far smaller; streaming it through a
  `ParcelFileDescriptor` would change the AIDL and needs testing on a device.

### Reading the engine

`EngineProtocol` takes the last line that decodes as a finished response. When none does, the
exit decides the kind: a process that could not start is `output` ("could not be started"), one
that ran past its timeout is `timeout`, whatever it printed before; otherwise it is an invalid
result. When the engine printed nothing, the message says what `su` printed.

## The engine side

- **`SystemCommand`** runs system programs (`cmd`, `pm`, `keystore_cli_v2`, the root managers'
  installers) without a shell: the program and its arguments are `OsStr`, so a file name reaches a
  program as the file system names it, and error messages show the lossy form. Its one primitive is
  `SystemCommand::output_within(Command, Duration)`: the caller builds the command (user, group,
  environment) and chooses the timeout; `output` and `output_as` use `SystemCommand::TIMEOUT`.
  Adding a timeout to every variant was set aside as a multiplication of them. The output is
  written to files without a name (`O_TMPFILE`) where the kernel and file system allow it, and
  otherwise to files of mode 0600 with names not known in advance, unlinked at once: a root
  process's temporary directory is often `/data/local/tmp`, owned by the shell user, who could
  read or replace the output of root's commands. A command killed at its timeout is waited for at
  most `KILL_WAIT`. `output_as` sets the user and group; the standard library clears the
  supplementary groups with `setgroups(0)`, which fails silently without `CAP_SETGID`, in which
  case changing the group fails too and so does the command.
- **`DeviceKeystore`** deletes a key through `keystore_cli_v2` as the application that owns it.
  The client reads the alias with `GetSwitchValueASCII`, which gives an empty string for an alias
  that is not ASCII, so `delete` refuses an alias that `DeviceKeystore::can_name` does not accept
  (empty or not ASCII) before the client runs: it would otherwise name another key.
- **`ControlGroup`** moves a root process out of an application's cgroup (see engine.md).
- **`ProcessInfo::kill`** signals only an ID that is positive and fits an `i32`: a larger one cast
  became a negative one, which `kill` takes for a process group, and `u32::MAX` became -1, every
  process.
- **The log** (`Log`) keeps the lines of a command for its response and appends them to a file,
  which is moved to `<file>.old` (by appending `.old`, `Log::old_path`) when it is over
  `Log::MAX_FILE_SIZE`. The move is tried before every line under `flock` of the file, only while
  the path still names the file that was measured, and a failure is warned about once: two
  processes that saw the log over its size at once could both move it, and a long-running process
  that failed once never rotated again.
