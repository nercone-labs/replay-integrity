package dev.nercone.replayintegrity.net

import java.io.File
import java.io.IOException
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The cached certificate status list (design notes, "Downloads"): downloaded at most once an
 * hour, a copy up to a week old used when it cannot be downloaded, a copy written in the future
 * counted as fresh, and a download that is not a status list never replacing a good copy.
 */
class StatusListCacheTest {
    val list = """{"entries":{"2c8cdddfd5e03bfc":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}""".toByteArray()
    val other = """{"entries":{}}""".toByteArray()
    val hour = 60 * 60 * 1000L
    val now = 1_800_000_000_000L

    /** A cache over a file of a new directory, at the time `now`, that counts its downloads. */
    class Fixture(val download: () -> ByteArray, val now: Long) {
        val file: File = File(Files.createTempDirectory("status").toFile(), "status.json")
        var downloads = 0
        val cache = StatusListCache(
            file = { file },
            download = { downloads++; download() },
            write = { bytes -> file.writeBytes(bytes) },
            now = { now },
        )

        fun copy(bytes: ByteArray, age: Long) {
            file.writeBytes(bytes)
            file.setLastModified(now - age)
        }
    }

    @Test
    fun theShapeOfTheListIsAccepted() {
        assertTrue(StatusListCache.isStatusList(list))
        assertTrue(StatusListCache.isStatusList(other))
    }

    @Test
    fun anythingElseIsRefused() {
        for (text in listOf("", "<html>error</html>", "[]", "{}", """{"entries":[]}""", """{"entries":null}""", """{"entries":{""")) {
            assertFalse(text, StatusListCache.isStatusList(text.toByteArray()))
        }
    }

    @Test
    fun aCopyYoungerThanAnHourIsUsedWithoutDownloading() = runBlocking {
        val fixture = Fixture({ other }, now)
        fixture.copy(list, hour - 1)
        assertEquals(fixture.file, fixture.cache.current())
        assertEquals(0, fixture.downloads)
        assertTrue(list.contentEquals(fixture.file.readBytes()))
    }

    @Test
    fun anOlderCopyIsDownloadedAgain() = runBlocking {
        val fixture = Fixture({ other }, now)
        fixture.copy(list, hour)
        assertEquals(fixture.file, fixture.cache.current())
        assertEquals(1, fixture.downloads)
        assertTrue(other.contentEquals(fixture.file.readBytes()))
    }

    @Test
    fun withoutACopyTheListIsDownloaded() = runBlocking {
        val fixture = Fixture({ list }, now)
        assertEquals(fixture.file, fixture.cache.current())
        assertTrue(list.contentEquals(fixture.file.readBytes()))
    }

    @Test
    fun aCopyWrittenInTheFutureIsFresh() = runBlocking {
        val fixture = Fixture({ other }, now)
        fixture.copy(list, -hour)
        assertEquals(fixture.file, fixture.cache.current())
        assertEquals(0, fixture.downloads)
        assertEquals(fixture.file, fixture.cache.cached())
    }

    @Test
    fun aDownloadThatIsNotAListKeepsTheCopy() = runBlocking {
        val fixture = Fixture({ "<html>error</html>".toByteArray() }, now)
        fixture.copy(list, 2 * hour)
        assertEquals(fixture.file, fixture.cache.current())
        assertTrue(list.contentEquals(fixture.file.readBytes()))
    }

    @Test
    fun aFailedDownloadUsesACopyUpToAWeekOld() = runBlocking {
        val week = 7 * 24 * hour
        val fixture = Fixture({ throw IOException("offline") }, now)
        fixture.copy(list, week - 1)
        assertEquals(fixture.file, fixture.cache.current())
        fixture.copy(list, week)
        assertNull(fixture.cache.current())
    }

    @Test
    fun aFailedDownloadWithoutACopyGivesNoList() = runBlocking {
        val fixture = Fixture({ throw IOException("offline") }, now)
        assertNull(fixture.cache.current())
    }

    @Test
    fun theCachedCopyIsReadWithoutDownloading() = runBlocking {
        val fixture = Fixture({ other }, now)
        assertNull(fixture.cache.cached())
        fixture.copy(list, 3 * 24 * hour)
        assertEquals(fixture.file, fixture.cache.cached())
        fixture.copy(list, 7 * 24 * hour)
        assertNull(fixture.cache.cached())
        assertEquals(0, fixture.downloads)
    }
}
