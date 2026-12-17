package dev.nercone.replayintegrity.privilege

import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/** Runs a process and collects its output. Used in the application and in the privileged service alike. */
object ProcessRunner {
    /** The exit code reported when the process did not finish in time and was killed. */
    const val TIMEOUT_EXIT_CODE = -1

    /** The exit code reported when the process could not be started; the error is in stderr. */
    const val START_FAILURE_EXIT_CODE = -2

    /**
     * How long the output is still read after the process ended, for both outputs together. A
     * child of the process (the engine started by `su`) may keep the output open after the
     * process itself ended or was killed, and the caller must not wait for it without end. An
     * output still open then is reported as empty, and closed, so that its reader and its
     * descriptor do not stay with the application for as long as the child runs.
     */
    const val DRAIN_MILLIS = 5_000L

    /**
     * How long the ended-but-not-reaped process is waited for after it was killed. `SIGKILL`
     * takes effect at once for a running process, but one stuck in uninterruptible sleep (a
     * kernel I/O wait) does not answer to it until the kernel lets it, and waiting for that
     * without end would hang the caller for good. Such a process is left to end on its own; the
     * output still open is reported as empty, as above.
     */
    const val KILL_WAIT_MILLIS = 5_000L

    /**
     * How many bytes are read from each output at most. The output of the engine is one JSON
     * document, and even a verbose log is a few hundred kilobytes, so this is never reached by a
     * sound run; a process that streams gigabytes (a broken engine, a wrapper that dumps a file
     * to the standard output) must not exhaust the heap of the application. Output past the
     * bound is cut, and the cut document then fails to parse where it is read, reporting that
     * something went wrong rather than ending the application.
     */
    const val MAX_OUTPUT_BYTES = 16 * 1024 * 1024

    /**
     * Runs `command` as `run` does, and reports a process that cannot be started (a missing or
     * non-executable file) as a result with `START_FAILURE_EXIT_CODE` and the error in stderr,
     * as the privileged service reports it, instead of throwing.
     */
    fun result(command: List<String>, timeoutMillis: Long): CommandResult = try {
        run(command, timeoutMillis)
    } catch (error: IOException) {
        CommandResult(START_FAILURE_EXIT_CODE, "", error.toString())
    }

    fun run(command: List<String>, timeoutMillis: Long): CommandResult {
        val process = ProcessBuilder(command).start()
        process.outputStream.close()
        val stdout = AtomicReference("")
        val stderr = AtomicReference("")
        // The readers are daemons, so that one still blocked by such a child does not keep the
        // process of the application alive; a failed read leaves the output empty.
        val readers = listOf(
            thread(name = "stdout", isDaemon = true) { stdout.set(runCatching { readCapped(process.inputStream) }.getOrDefault("")) },
            thread(name = "stderr", isDaemon = true) { stderr.set(runCatching { readCapped(process.errorStream) }.getOrDefault("")) },
        )
        val finished = process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)
        if (!finished) {
            process.destroyForcibly()
            process.waitFor(KILL_WAIT_MILLIS, TimeUnit.MILLISECONDS)
        }
        val deadline = System.nanoTime() + DRAIN_MILLIS * 1_000_000
        readers.forEach { it.join(maxOf(1L, (deadline - System.nanoTime()) / 1_000_000)) }
        val result = CommandResult(if (finished) process.exitValue() else TIMEOUT_EXIT_CODE, stdout.get(), stderr.get())
        if (readers.any { it.isAlive }) {
            // Closing the output ends a read that waits for it on Android (`IoBridge` signals
            // the blocked thread), so the reader ends instead of waiting for the child.
            runCatching { process.inputStream.close() }
            runCatching { process.errorStream.close() }
        }
        return result
    }

    /** Reads `input` until its end or `MAX_OUTPUT_BYTES`, as `readText` does but bounded. */
    private fun readCapped(input: java.io.InputStream): String {
        val collected = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        var total = 0
        while (total < MAX_OUTPUT_BYTES) {
            val read = input.read(chunk, 0, minOf(chunk.size, MAX_OUTPUT_BYTES - total))
            if (read == -1) break
            collected.write(chunk, 0, read)
            total += read
        }
        return collected.toString(Charsets.UTF_8)
    }
}
