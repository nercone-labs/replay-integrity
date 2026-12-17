package dev.nercone.replayintegrity

import dev.nercone.replayintegrity.engine.Declined
import dev.nercone.replayintegrity.engine.InstallReport
import dev.nercone.replayintegrity.net.KeyboxSource
import java.io.IOException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The keybox sources of a refresh (design notes, "Keyboxes as mirrors serve them", "Several
 * sources"): tried in order until the engine installs one, finds it installed, or keeps the
 * installed one because it is not to be replaced yet; a declined keybox is never a problem, and a
 * source that fails is one only when no source was installed or declined.
 */
class KeyboxOffersTest {
    val a = KeyboxSource("https://a.example/key")
    val b = KeyboxSource("https://b.example/key")
    val c = KeyboxSource("https://c.example/key")

    fun installed(changed: Boolean = true) = InstallReport(sha256 = "00", changed = changed)
    fun declined(why: Declined) = InstallReport(sha256 = "00", declined = why)

    /** Offers `sources`, answering each with `answers`, and returns the result with the sources asked. */
    fun offer(sources: List<KeyboxSource>, answers: Map<KeyboxSource, () -> InstallReport>): Pair<Replay.KeyboxOffers, List<KeyboxSource>> = runBlocking {
        val asked = mutableListOf<KeyboxSource>()
        val offers = Replay.offerKeyboxes(sources) { source -> asked += source; answers.getValue(source)() }
        offers to asked
    }

    @Test
    fun withoutASourceNothingIsLearnedWhichIsAProblem() {
        val (offers, _) = offer(emptyList(), emptyMap())
        assertNull(offers.report)
        assertEquals(1, offers.problems.size)
    }

    @Test
    fun theFirstSourceInstalledEndsTheRefresh() {
        val report = installed()
        val (offers, asked) = offer(listOf(a, b), mapOf(a to { report }, b to { installed() }))
        assertEquals(report, offers.report)
        assertEquals(listOf(a), asked)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun aKeyboxNotNeededEndsTheRefreshWithoutAProblem() {
        val report = declined(Declined.NOT_NEEDED)
        val (offers, asked) = offer(listOf(a, b), mapOf(a to { report }, b to { installed() }))
        assertEquals(report, offers.report)
        assertEquals(listOf(a), asked)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun aWorseKeyboxIsDeclinedAndTheNextSourceAsked() {
        val report = installed()
        val (offers, asked) = offer(listOf(a, b), mapOf(a to { declined(Declined.WORSE) }, b to { report }))
        assertEquals(report, offers.report)
        assertEquals(listOf(a, b), asked)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun failuresAreNoProblemOnceASourceWasDeclined() {
        val worse = declined(Declined.WORSE)
        val (offers, asked) = offer(listOf(a, b, c), mapOf(a to { throw IOException("offline") }, b to { worse }, c to { throw IOException("HTTP 500") }))
        assertEquals(worse, offers.report)
        assertEquals(listOf(a, b, c), asked)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun failuresAreProblemsWhenNothingWasLearned() {
        val (offers, _) = offer(listOf(a, b), mapOf(a to { throw IOException("offline") }, b to { throw IOException("HTTP 500") }))
        assertNull(offers.report)
        assertEquals(2, offers.problems.size)
        assertTrue(offers.problems[0].contains(a.url) && offers.problems[0].contains("offline"))
        assertTrue(offers.problems[1].contains(b.url) && offers.problems[1].contains("HTTP 500"))
    }

    @Test
    fun aFailureOfACancelledCallerIsNoProblemButTheCancellation() = runBlocking {
        val problems = mutableListOf<String>()
        val job = launch {
            Replay.attempt("keybox", problems) {
                // A download whose connection was closed because its caller was cancelled.
                currentCoroutineContext().cancel()
                throw IOException("Socket closed")
            }
            problems += "went on"
        }
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(emptyList<String>(), problems)
    }
}
