package dev.nercone.replayintegrity.ui

import dev.nercone.replayintegrity.engine.DaemonState
import dev.nercone.replayintegrity.engine.EngineException
import dev.nercone.replayintegrity.engine.FingerprintReport
import dev.nercone.replayintegrity.engine.KeyboxVerdict
import dev.nercone.replayintegrity.config.Settings
import dev.nercone.replayintegrity.engine.StatusReport
import dev.nercone.replayintegrity.privilege.CommandResult
import dev.nercone.replayintegrity.privilege.Privilege
import dev.nercone.replayintegrity.privilege.PrivilegeSelection
import dev.nercone.replayintegrity.privilege.PrivilegeStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The verdict of the home screen must tell every state the device can be in, and never take a
 * failure for a reading that is still in progress; the pending notice must follow what the
 * engine says.
 */
class ConditionTest {
    object Root : Privilege {
        override val kind = Privilege.Kind.ROOT
        override suspend fun status(): PrivilegeStatus = PrivilegeStatus.Available(0)
        override suspend fun execute(command: List<String>, timeoutMillis: Long): CommandResult = throw UnsupportedOperationException()
    }

    val available = PrivilegeSelection(Root, listOf(Privilege.Kind.ROOT to PrivilegeStatus.Available(0)))
    val missing = PrivilegeSelection(null, listOf(Privilege.Kind.ROOT to PrivilegeStatus.Unavailable(PrivilegeStatus.Reason.DENIED)))
    fun condition(state: UiState) = HomeScreen.condition(state)

    @Test
    fun beforeTheFirstCheckTheAppIsPreparing() {
        assertEquals(HomeScreen.Condition.PREPARING, condition(UiState(ready = false)))
    }

    @Test
    fun withoutAPrivilegeRootIsNeeded() {
        assertEquals(HomeScreen.Condition.NO_PRIVILEGE, condition(UiState(ready = true, privilege = missing)))
    }

    @Test
    fun aStatusThatFailedIsNotStillBeingChecked() {
        val state = UiState(ready = true, privilege = available, statusError = Outcome.Failed("the engine printed no result", EngineException.OUTPUT))
        assertEquals(HomeScreen.Condition.UNREADABLE, condition(state))
    }

    @Test
    fun aStatusRefusedForRestrictedRootIsRestricted() {
        val state = UiState(ready = true, privilege = available, statusError = Outcome.Failed("missing capabilities", EngineException.RESTRICTED))
        assertEquals(HomeScreen.Condition.RESTRICTED, condition(state))
    }

    @Test
    fun aStatusNotReadYetIsBeingChecked() {
        assertEquals(HomeScreen.Condition.CHECKING, condition(UiState(ready = true, privilege = available)))
    }

    /** A status with every piece in place and nothing the checklist warns about. */
    val complete = StatusReport(
        strongReady = true,
        keybox = KeyboxVerdict(revocationChecked = true),
        integrity = FingerprintReport(),
        daemon = DaemonState(daemons = listOf(1L)),
        setUp = true,
    )

    @Test
    fun theStatusDecidesBetweenReadyAttentionAndNotSetUp() {
        val ready = UiState(ready = true, privilege = available, status = complete)
        val notReady = UiState(ready = true, privilege = available, status = complete.copy(strongReady = false))
        val restricted = UiState(ready = true, privilege = available, status = complete.copy(missingCapabilities = listOf("CAP_KILL")))
        assertEquals(HomeScreen.Condition.READY, condition(ready))
        assertEquals(HomeScreen.Condition.ATTENTION, condition(notReady))
        assertEquals(HomeScreen.Condition.NOT_SET_UP, condition(notReady.copy(status = notReady.status?.copy(setUp = false))))
        assertEquals(HomeScreen.Condition.RESTRICTED, condition(restricted))
    }

    @Test
    fun aDeviceNeverSetUpIsNotReadyWhateverIsInPlace() {
        // Nothing keeps the pieces valid until the application has applied its configuration.
        val ready = UiState(ready = true, privilege = available, status = complete.copy(setUp = false))
        assertEquals(HomeScreen.Condition.NOT_SET_UP, condition(ready))
    }

    @Test
    fun everyWarningOfTheChecklistTurnsReadyIntoCaution() {
        val warnings = listOf(
            complete.copy(keybox = KeyboxVerdict(revocationChecked = false)),
            complete.copy(integrity = null),
            complete.copy(daemon = DaemonState()),
        )
        for (status in warnings) {
            assertEquals(status.toString(), HomeScreen.Condition.CAUTION, condition(UiState(ready = true, privilege = available, status = status)))
        }
        assertEquals(Widgets.Mood.NEUTRAL, HomeScreen.mood(HomeScreen.Condition.CAUTION))
        assertEquals(Widgets.Mood.GOOD, HomeScreen.mood(HomeScreen.Condition.READY))
    }

    @Test
    fun changesArePendingAsTheEngineSays() {
        assertTrue(ScreenData(UiState(status = StatusReport(pending = true)), Settings.Values()).pending)
        assertFalse(ScreenData(UiState(status = StatusReport(pending = false)), Settings.Values()).pending)
        // Without a reading of the device, nothing is pending.
        assertFalse(ScreenData(UiState(), Settings.Values()).pending)
    }

    @Test
    fun thePreferencesAreEditableOnlyWithAReadingAndAPrivilege() {
        assertTrue(ScreenData(UiState(privilege = available, status = StatusReport()), Settings.Values()).editable)
        assertFalse(ScreenData(UiState(privilege = available), Settings.Values()).editable)
        assertFalse(ScreenData(UiState(privilege = missing, status = StatusReport()), Settings.Values()).editable)
    }
}
