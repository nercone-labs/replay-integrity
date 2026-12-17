package dev.nercone.replayintegrity.engine

import dev.nercone.replayintegrity.privilege.CommandResult
import dev.nercone.replayintegrity.privilege.ProcessRunner
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The protocol between the application and its engine: every command prints one JSON object
 * (`EngineResponse`) as its last line, with the log of the command; whatever else happens (no
 * response, an invalid one, an engine that could not start or was killed at its timeout) is an
 * `EngineException` with its kind, never a crash of the application.
 */
class EngineProtocolTest {
    val json = Json { ignoreUnknownKeys = true }

    fun read(exitCode: Int, stdout: String, stderr: String = ""): EngineResult<Int> =
        EngineProtocol.read(json, CommandResult(exitCode, stdout, stderr), Int.serializer())

    fun failure(exitCode: Int, stdout: String, stderr: String = ""): EngineException =
        assertThrows(EngineException::class.java) { read(exitCode, stdout, stderr) }

    @Test
    fun theLastResponseLineIsTheResultWithItsLog() {
        val result = read(0, "noise\n{\"ok\":true,\"result\":7,\"log\":[{\"time\":1,\"level\":\"info\",\"message\":\"done\"}]}\n")
        assertEquals(7, result.value)
        assertEquals(listOf(LogLine(1, LogLevel.INFO, "done")), result.log)
    }

    @Test
    fun aFailedCommandGivesTheKindAndLogOfTheEngine() {
        val error = failure(1, "{\"ok\":false,\"error\":{\"kind\":\"restricted\",\"message\":\"no CAP_SYS_ADMIN\"},\"log\":[{\"time\":2,\"level\":\"error\",\"message\":\"x\"}]}")
        assertEquals(EngineException.RESTRICTED, error.kind)
        assertEquals("no CAP_SYS_ADMIN", error.message)
        assertEquals(listOf(LogLine(2, LogLevel.ERROR, "x")), error.log)
    }

    @Test
    fun aFailureWithoutAnErrorIsUnknown() {
        assertEquals(EngineException.UNKNOWN, failure(1, "{\"ok\":false}").kind)
    }

    @Test
    fun noResponseIsAnOutputErrorThatQuotesWhatWasPrinted() {
        val error = failure(1, "", "Permission denied")
        assertEquals(EngineException.OUTPUT, error.kind)
        assertTrue(error.message, error.message!!.contains("Permission denied"))
    }

    @Test
    fun anInvalidResponseOrResultIsAnOutputError() {
        assertEquals(EngineException.OUTPUT, failure(0, "{\"ok\":tr").kind)
        assertEquals(EngineException.OUTPUT, failure(0, "{\"ok\":true,\"result\":\"seven\"}").kind)
        assertEquals(EngineException.OUTPUT, failure(0, "{\"ok\":true}").kind)
    }

    @Test
    fun anEngineThatCouldNotStartSaysWhy() {
        val error = failure(ProcessRunner.START_FAILURE_EXIT_CODE, "", "java.io.IOException: error=2")
        assertEquals(EngineException.OUTPUT, error.kind)
        assertTrue(error.message, error.message!!.contains("could not be started"))
    }

    @Test
    fun anEngineKilledAtItsTimeoutIsATimeoutWhateverItPrintedBefore() {
        assertEquals(EngineException.TIMEOUT, failure(ProcessRunner.TIMEOUT_EXIT_CODE, "").kind)
        // A response cut by the kill, or other text, is not a response the engine finished.
        assertEquals(EngineException.TIMEOUT, failure(ProcessRunner.TIMEOUT_EXIT_CODE, "{\"ok\":true,\"res").kind)
        assertEquals(EngineException.TIMEOUT, failure(ProcessRunner.TIMEOUT_EXIT_CODE, "starting\n").kind)
    }

    @Test
    fun aResponseFinishedBeforeTheTimeoutIsTaken() {
        assertEquals(3, read(ProcessRunner.TIMEOUT_EXIT_CODE, "{\"ok\":true,\"result\":3}\n").value)
    }
}
