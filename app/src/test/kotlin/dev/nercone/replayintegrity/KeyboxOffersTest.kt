package dev.nercone.replayintegrity

import dev.nercone.replayintegrity.engine.Declined
import dev.nercone.replayintegrity.engine.InstallReport
import dev.nercone.replayintegrity.net.Fetched
import dev.nercone.replayintegrity.net.FetchedKeyboxes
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
 * The keybox sources of a refresh (design notes, "When a downloaded keybox replaces the installed
 * one"): the keyboxes of every source are downloaded and offered to the engine together, which
 * installs the best; a keybox kept out is never a problem, and a source that fails is one only
 * when the engine was offered nothing or failed.
 */
class KeyboxOffersTest {
    val a = KeyboxSource("https://a.example/key")
    val b = KeyboxSource("https://b.example/keys.json", lenient = true)
    val c = KeyboxSource("https://c.example/key")

    fun keyboxes(vararg urls: String, problems: List<String> = emptyList()) = FetchedKeyboxes(urls.map { Fetched(it.toByteArray(), it) }, problems)

    /** Offers `sources`, downloading each with `downloads`, installing with `install`; returns the result and what the engine was offered. */
    fun offer(
        sources: List<KeyboxSource>,
        downloads: Map<KeyboxSource, () -> FetchedKeyboxes>,
        install: () -> InstallReport = { InstallReport(sha256 = "00", changed = true) },
    ): Pair<Replay.KeyboxOffers, List<Replay.OfferedKeybox>> = runBlocking {
        val offered = mutableListOf<Replay.OfferedKeybox>()
        val offers = Replay.offerKeyboxes(sources, { source -> downloads.getValue(source)() }) { keyboxes -> offered += keyboxes; install() }
        offers to offered
    }

    @Test
    fun withoutASourceNothingIsLearnedWhichIsAProblem() {
        val (offers, offered) = offer(emptyList(), emptyMap())
        assertNull(offers.report)
        assertEquals(1, offers.problems.size)
        assertTrue(offered.isEmpty())
    }

    @Test
    fun theKeyboxesOfEverySourceAreOfferedTogetherInOrder() {
        val (offers, offered) = offer(listOf(a, b, c), mapOf(a to { keyboxes(a.url) }, b to { keyboxes("https://b.example/1.xml", "https://b.example/2.xml") }, c to { keyboxes(c.url) }))
        assertEquals(listOf(a.url, "https://b.example/1.xml", "https://b.example/2.xml", c.url), offered.map { it.fetched.source })
        // Each keybox is read as leniently as its source says.
        assertEquals(listOf(false, true, true, false), offered.map { it.lenient })
        assertTrue(offers.report!!.changed)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun aKeyboxKeptOutIsNoProblem() {
        for (why in Declined.entries) {
            val report = InstallReport(sha256 = "00", declined = why)
            val (offers, _) = offer(listOf(a), mapOf(a to { keyboxes(a.url) }), install = { report })
            assertEquals(report, offers.report)
            assertTrue(offers.problems.isEmpty())
        }
    }

    @Test
    fun failuresAreNoProblemOnceTheEngineWasOfferedSomething() {
        val (offers, offered) = offer(
            listOf(a, b, c),
            mapOf(a to { throw IOException("offline") }, b to { keyboxes("https://b.example/1.xml", problems = listOf("https://b.example/2.xml: HTTP 404")) }, c to { throw IOException("HTTP 500") }),
        )
        assertEquals(1, offered.size)
        assertTrue(offers.problems.isEmpty())
    }

    @Test
    fun failuresAreProblemsWhenNothingWasOffered() {
        val (offers, offered) = offer(listOf(a, c), mapOf(a to { throw IOException("offline") }, c to { throw IOException("HTTP 500") }))
        assertNull(offers.report)
        assertTrue(offered.isEmpty())
        assertEquals(2, offers.problems.size)
        assertTrue(offers.problems[0].contains(a.url) && offers.problems[0].contains("offline"))
        assertTrue(offers.problems[1].contains(c.url) && offers.problems[1].contains("HTTP 500"))
    }

    @Test
    fun aFailureOfTheEngineIsAProblemWithTheFailedDownloads() {
        val (offers, _) = offer(listOf(a, c), mapOf(a to { keyboxes(a.url) }, c to { throw IOException("HTTP 500") }), install = { throw IOException("rejected") })
        assertNull(offers.report)
        assertEquals(2, offers.problems.size)
        assertTrue(offers.problems.all { it.startsWith("keybox: ") })
        assertTrue(offers.problems.any { it.contains("rejected") })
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
