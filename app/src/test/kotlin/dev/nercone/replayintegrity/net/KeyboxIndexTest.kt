package dev.nercone.replayintegrity.net

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A list of keyboxes in the form of `https://evoker.qzz.io/keys.json` (`KeyboxIndex`). */
class KeyboxIndexTest {
    val list = "https://mirror.example/keys.json"
    val now = KeyboxIndex.epochMillis("2026-12-18T00:00:00+00:00")!!

    fun index(vararg entries: String): KeyboxIndex = KeyboxIndex.parse("[${entries.joinToString(",")}]".toByteArray())

    @Test
    fun theFieldsOfTheMirrorAreRead() {
        val entry = index(
            """{"file":"keys/a.xml","status":"strong","crl_revoked":false,"chain_ok":true,"key_match":true,"expires_at":"2026-12-26T00:28:28+00:00",
               "updated_at":"2026-12-16T16:28:32.792579+00:00","green":3,"red":0,"serials":["1"],"root":{"kind":"rkp"},"dots":"x"}""",
        ).entries.single()
        assertEquals("keys/a.xml", entry.file)
        assertEquals(3, entry.green)
        assertEquals(KeyboxIndex.epochMillis("2026-12-26T00:28:28Z"), KeyboxIndex.epochMillis(entry.expiresAt))
        assertFalse(entry.knownBad(now))
    }

    @Test
    fun keyboxesTheMirrorKnowsToBeBadAreNotDownloaded() {
        val bad = listOf(
            """{"file":"revoked.xml","status":"revoked","green":3}""",
            """{"file":"expired.xml","status":"Expired","green":3}""",
            """{"file":"crl.xml","crl_revoked":true,"green":3}""",
            """{"file":"chain.xml","chain_ok":false,"green":3}""",
            """{"file":"mismatch.xml","key_match":false,"green":3}""",
            """{"file":"past.xml","expires_at":"2026-12-17T23:59:59+00:00","green":3}""",
            """{"file":"failed.xml","green":0,"red":3}""",
        )
        val index = index(*(bad + """{"file":"good.xml"}""").toTypedArray())
        assertEquals(listOf("https://mirror.example/good.xml"), index.candidates(list, now))
    }

    @Test
    fun candidatesAreTheBestGradedThenTheNewest() {
        val index = index(
            """{"file":"keys/old.xml","green":3,"red":0,"updated_at":"2026-12-10T00:00:00+00:00"}""",
            """{"file":"keys/soft.xml","green":2,"red":1,"updated_at":"2026-12-17T00:00:00+00:00"}""",
            """{"file":"keys/new.xml","green":3,"red":0,"updated_at":"2026-12-16T00:00:00+00:00"}""",
            """{"file":"keys/undated.xml","green":3,"red":0}""",
            """{"file":"keys/redder.xml","green":3,"red":1,"updated_at":"2026-12-17T00:00:00+00:00"}""",
        )
        assertEquals(
            listOf("keys/new.xml", "keys/old.xml", "keys/undated.xml", "keys/redder.xml", "keys/soft.xml").map { "https://mirror.example/$it" },
            index.candidates(list, now),
        )
        assertEquals(2, index.candidates(list, now, limit = 2).size)
    }

    @Test
    fun fileUrlsAreResolvedAgainstTheListAndMustBeHttps() {
        val index = index(
            """{"file":"https://other.example/a.xml"}""",
            """{"file":"/root.xml"}""",
            """{"file":"http://insecure.example/b.xml"}""",
            """{"file":"keys/a.xml"}""",
            """{"file":"keys/a.xml"}""",
        )
        assertEquals(
            listOf("https://other.example/a.xml", "https://mirror.example/root.xml", "https://mirror.example/keys/a.xml"),
            index.candidates(list, now),
        )
    }

    @Test
    fun aListIsToldFromAKeybox() {
        assertTrue(KeyboxIndex.looksLikeIndex("\uFEFF\n  [{\"file\":\"a.xml\"}]".toByteArray()))
        assertFalse(KeyboxIndex.looksLikeIndex("<?xml version=\"1.0\"?>".toByteArray()))
        assertFalse(KeyboxIndex.looksLikeIndex("PD94bWwg".toByteArray()))
        assertFalse(KeyboxIndex.looksLikeIndex(ByteArray(0)))
    }

    @Test
    fun aListThatIsNotAJsonArrayIsAnIOException() {
        assertThrows(IOException::class.java) { KeyboxIndex.parse("{}".toByteArray()) }
        assertThrows(IOException::class.java) { KeyboxIndex.parse("not json".toByteArray()) }
    }

    @Test
    fun anElementThatIsNotAnEntryIsLeftOutAndTheOthersAreKept() {
        val index = index(
            """{"status":"strong"}""",
            """{"file":3}""",
            """{"file":"bad.xml","green":"three"}""",
            "42",
            """{"file":"good.xml"}""",
        )
        assertEquals(listOf("good.xml"), index.entries.map { it.file })
    }

    @Test
    fun aTimeThatIsNotIso8601IsIgnored() {
        assertEquals(null, KeyboxIndex.epochMillis("yesterday"))
        assertEquals(null, KeyboxIndex.epochMillis(null))
        assertFalse(index("""{"file":"a.xml","expires_at":"soon"}""").entries.single().knownBad(now))
    }

    @Test
    fun aListIsNotOneKeybox() {
        assertThrows(IOException::class.java) { Downloader.decodeKeybox("[]".toByteArray(), KeyboxFormat.INDEX) }
    }
}
