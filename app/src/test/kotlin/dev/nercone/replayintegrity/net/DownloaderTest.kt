package dev.nercone.replayintegrity.net

import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DownloaderTest {
    @Test
    fun onlyHttpsUrlsWithAHostAreAccepted() {
        assertTrue(Downloader.isAcceptable("https://example.com/key"))
        assertTrue(Downloader.isAcceptable(Downloader.DEFAULT_KEYBOX_URL))
        assertTrue(Downloader.isAcceptable(Downloader.DEFAULT_FINGERPRINT_URL))
        assertFalse(Downloader.isAcceptable("http://example.com/key"))
        assertFalse(Downloader.isAcceptable("file:///sdcard/keybox.xml"))
        assertFalse(Downloader.isAcceptable("https://"))
        assertFalse(Downloader.isAcceptable("not a url"))
        assertFalse(Downloader.isAcceptable(""))
    }

    @Test
    fun xmlIsToldFromBase64() {
        assertTrue(Downloader.looksLikeXML("<?xml version=\"1.0\"?><AndroidAttestation/>".toByteArray()))
        assertTrue(Downloader.looksLikeXML("﻿\n  <AndroidAttestation/>".toByteArray()))
        assertFalse(Downloader.looksLikeXML("PD94bWwgdmVyc2lvbj0iMS4wIj8+".toByteArray()))
        assertFalse(Downloader.looksLikeXML(ByteArray(0)))
    }

    private val keybox = "<?xml version=\"1.0\"?><AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes></AndroidAttestation>".toByteArray()

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(bytes) } }.toByteArray()

    private fun zip(vararg entries: Pair<String, ByteArray>): ByteArray =
        ByteArrayOutputStream().also { out ->
            ZipOutputStream(out).use { zip ->
                for ((name, bytes) in entries) {
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(bytes)
                    zip.closeEntry()
                }
            }
        }.toByteArray()

    @Test
    fun plainXmlIsReturnedUnchanged() {
        assertArrayEquals(keybox, Downloader.decodeKeybox(keybox))
    }

    @Test
    fun base64OfAKeyboxIsDecoded() {
        assertArrayEquals(keybox, Downloader.decodeKeybox(Base64.getEncoder().encode(keybox)))
        // URL-safe base64 is accepted too.
        assertArrayEquals(keybox, Downloader.decodeKeybox(Base64.getUrlEncoder().encode(keybox)))
    }

    @Test
    fun gzipAndZipAndNestedContainersAreUnwrapped() {
        assertArrayEquals(keybox, Downloader.decodeKeybox(gzip(keybox)))
        assertArrayEquals(keybox, Downloader.decodeKeybox(zip("keybox.xml" to keybox)))
        // base64 of a gzip of the keybox: every layer is unwrapped in turn.
        assertArrayEquals(keybox, Downloader.decodeKeybox(Base64.getEncoder().encode(gzip(keybox))))
    }

    @Test
    fun aZipMustHoldExactlyOneFile() {
        assertThrows(java.io.IOException::class.java) {
            Downloader.decodeKeybox(zip("a.xml" to keybox, "b.xml" to keybox))
        }
    }

    @Test
    fun contentThatIsNotAKeyboxIsRejected() {
        // An HTML error page a mirror might serve: it is not XML and not a container.
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox("not a keybox".toByteArray()) }
    }

    @Test
    fun aDeclaredFormatStripsThatOuterContainerThenDetectsTheRest() {
        // The declared format names the outer container; a further container inside is still
        // detected on its own, so base64 of a gzip is read when the source is set to base64.
        assertArrayEquals(keybox, Downloader.decodeKeybox(keybox, KeyboxFormat.XML))
        assertArrayEquals(keybox, Downloader.decodeKeybox(Base64.getEncoder().encode(keybox), KeyboxFormat.BASE64))
        assertArrayEquals(keybox, Downloader.decodeKeybox(gzip(keybox), KeyboxFormat.GZIP))
        assertArrayEquals(keybox, Downloader.decodeKeybox(zip("keybox.xml" to keybox), KeyboxFormat.ZIP))
        assertArrayEquals(keybox, Downloader.decodeKeybox(Base64.getEncoder().encode(gzip(keybox)), KeyboxFormat.BASE64))
    }

    @Test
    fun aDownloadThatIsNotTheDeclaredFormatIsRejected() {
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(keybox, KeyboxFormat.BASE64) }
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(gzip(keybox), KeyboxFormat.XML) }
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(Base64.getEncoder().encode(keybox), KeyboxFormat.ZIP) }
    }

    @Test
    fun plainTextIsNotMistakenForBase64() {
        // Text with spaces and punctuation is outside the base64 alphabet, so it is not decoded.
        assertEquals(null, Downloader.decodeBase64("this is not base64!".toByteArray()))
        // XML is handled before base64, so a keybox is never run through the base64 decoder.
        assertEquals(null, Downloader.decodeBase64(keybox))
    }

    @Test
    fun anUncachedURLKeepsItsTargetAndDiffersForEachNonce() {
        val first = Downloader.uncachedURL(Downloader.STATUS_LIST_URL, 1)
        val second = Downloader.uncachedURL(Downloader.STATUS_LIST_URL, 2)
        assertNotEquals(first, second)
        assertTrue(first.startsWith(Downloader.STATUS_LIST_URL + "?"))
        assertTrue(Downloader.isAcceptable(first))
        assertEquals(java.net.URL(Downloader.STATUS_LIST_URL).host, java.net.URL(first).host)
        assertEquals(java.net.URL(Downloader.STATUS_LIST_URL).path, java.net.URL(first).path)
        assertTrue(Downloader.uncachedURL("https://example.com/a?b=c", 1).startsWith("https://example.com/a?b=c&"))
    }

    /** A connection that answers `code` with `headers` and `body`, without a network. */
    class Answer(url: String, val code: Int, val headers: Map<String, String> = emptyMap(), val body: ByteArray = ByteArray(0)) : java.net.HttpURLConnection(java.net.URL(url)) {
        override fun connect() {}
        override fun disconnect() {}
        override fun usingProxy(): Boolean = false
        override fun getResponseCode(): Int = code
        override fun getHeaderField(name: String): String? = headers[name]
        override fun getInputStream(): java.io.InputStream = java.io.ByteArrayInputStream(body)
    }

    val downloader = Downloader()

    @Test
    fun aRedirectIsFollowedOnlyToHttps() {
        val relative = downloader.request(Answer("https://a.example/key", 302, mapOf("Location" to "/other")), "https://a.example/key", 1024)
        assertEquals("https://a.example/other", (relative as Downloader.Response.Redirect).location)
        val absolute = downloader.request(Answer("https://a.example/key", 301, mapOf("Location" to "https://b.example/key")), "https://a.example/key", 1024)
        assertEquals("https://b.example/key", (absolute as Downloader.Response.Redirect).location)
        assertThrows(java.io.IOException::class.java) {
            downloader.request(Answer("https://a.example/key", 302, mapOf("Location" to "http://a.example/key")), "https://a.example/key", 1024)
        }
        assertThrows(java.io.IOException::class.java) { downloader.request(Answer("https://a.example/key", 302), "https://a.example/key", 1024) }
    }

    @Test
    fun onlyASuccessfulAnswerWithABodyIsABody() {
        val body = downloader.request(Answer("https://a.example/key", 200, body = keybox), "https://a.example/key", 1024)
        assertArrayEquals(keybox, (body as Downloader.Response.Body).bytes)
        for (code in listOf(204, 404, 500)) {
            assertThrows(code.toString(), java.io.IOException::class.java) { downloader.request(Answer("https://a.example/key", code, body = keybox), "https://a.example/key", 1024) }
        }
        assertThrows(java.io.IOException::class.java) { downloader.request(Answer("https://a.example/key", 200), "https://a.example/key", 1024) }
    }

    @Test
    fun aBodyLargerThanItsLimitIsRefused() {
        assertThrows(java.io.IOException::class.java) { downloader.request(Answer("https://a.example/key", 200, body = ByteArray(1025)), "https://a.example/key", 1024) }
        assertEquals(1024, (downloader.request(Answer("https://a.example/key", 200, body = ByteArray(1024)), "https://a.example/key", 1024) as Downloader.Response.Body).bytes.size)
    }

    @Test
    fun aFetchOfAnythingButHttpsIsRefusedBeforeAnyRequest() {
        for (url in listOf("http://example.com/key", "file:///sdcard/keybox.xml", "")) {
            assertThrows(url, java.io.IOException::class.java) { kotlinx.coroutines.runBlocking { downloader.fetch(url, 1024) } }
        }
    }

    @Test
    fun aContainerThatExpandsBeyondTheLimitIsRefused() {
        // A gzip of a megabyte and more of zeros compresses to a few kilobytes; unwrapped, it
        // must not be held in memory beyond the limit.
        val bomb = gzip(ByteArray(Downloader.MAX_FILE_BYTES + 1))
        assertTrue(bomb.size < 16 * 1024)
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(bomb) }
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(zip("keybox.xml" to ByteArray(Downloader.MAX_FILE_BYTES + 1))) }
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(keybox, limit = keybox.size - 1) }
        assertArrayEquals(keybox, Downloader.decodeKeybox(gzip(keybox), limit = keybox.size))
    }

    @Test
    fun aDamagedContainerIsRefused() {
        val damaged = gzip(keybox).let { it.copyOf(it.size / 2) }
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(damaged) }
    }

    @Test
    fun containersNestedTooDeeplyAreRefused() {
        var nested = keybox
        repeat(Downloader.MAX_UNWRAP_DEPTH) { nested = gzip(nested) }
        assertArrayEquals(keybox, Downloader.decodeKeybox(nested))
        assertThrows(java.io.IOException::class.java) { Downloader.decodeKeybox(gzip(nested)) }
    }
}
