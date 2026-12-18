package dev.nercone.replayintegrity.net

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.ZipException
import java.util.zip.ZipInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable

/** A file fetched from the network, with where it came from. */
class Fetched(val bytes: ByteArray, val source: String)

/**
 * The keyboxes one source offered (`Downloader.keyboxes`): each downloaded keybox, and why the
 * others of a list could not be downloaded.
 */
class FetchedKeyboxes(val keyboxes: List<Fetched>, val problems: List<String>)

/**
 * A keybox source the user can add, edit and remove: where to download the keybox from, and its
 * per-source settings.
 *
 * `lenient` turns on the recovery of a keybox from broken XML markup (`--lenient` of the engine).
 * It is a setting of each source, off by default, so a source is read strictly unless the user —
 * or the default seed, for the one mirror known to need it — turns it on. A strict source whose
 * keybox is damaged is declined and the next source tried, rather than silently salvaged.
 *
 * `format` is the container the source serves the keybox in. With `AUTO` (the default) it is
 * detected on its own, which handles every source that serves one of the known containers or a
 * list of keyboxes (`KeyboxFormat.INDEX`); a specific format declares the outer container, for a
 * source whose download `AUTO` cannot make sense of on its own. `lenient` applies to every keybox
 * of a list.
 */
@Serializable
data class KeyboxSource(val url: String, val lenient: Boolean = false, val format: KeyboxFormat = KeyboxFormat.AUTO)

/**
 * The container a keybox source serves the keybox in. `AUTO` detects it from the download; the
 * others declare the outer container, after which any further container inside is still detected
 * on its own (base64 of a gzip, say, is served with `BASE64`). A download that is not the declared
 * format is a failure.
 *
 * `INDEX` is not a container but a list of keyboxes with the mirror's judgement of each
 * (`KeyboxIndex`); the keyboxes worth trying are downloaded from it, each detected as `AUTO`.
 */
@Serializable
enum class KeyboxFormat {
    AUTO,
    XML,
    BASE64,
    GZIP,
    ZIP,
    INDEX,
}

/**
 * Downloads the inputs the engine checks and installs: the attestation keybox, a Pixel
 * fingerprint and Google's certificate status list. The application has ordinary TLS, so no
 * special networking is needed here; the engine does the parsing and the trust decisions.
 *
 * Only HTTPS is accepted, also for redirects. Every download ends within `totalTimeoutMillis`,
 * redirects included, and is cancelled with its caller. A body is read up to a limit that fits
 * what is downloaded: a keybox or a fingerprint is a few kilobytes (`MAX_FILE_BYTES`), the
 * status list is larger (`MAX_STATUS_LIST_BYTES`).
 *
 * The default keybox mirror and fingerprint source are those the AlwaysStrong module uses; the
 * user may choose others in the settings.
 */
class Downloader(
    val connectTimeoutMillis: Int = CONNECT_TIMEOUT_MILLIS,
    val readTimeoutMillis: Int = READ_TIMEOUT_MILLIS,
    val totalTimeoutMillis: Long = TOTAL_TIMEOUT_MILLIS,
    val maxRedirects: Int = MAX_REDIRECTS,
) {
    /**
     * The keybox at `url`, unwrapped to the keybox XML (`decodeKeybox`). Unwrapping a container
     * is not the same as tolerating a broken keybox: the keybox inside is still read strictly
     * unless its source is `KeyboxSource.lenient`.
     */
    suspend fun keybox(source: KeyboxSource): Fetched = Fetched(decodeKeybox(fetch(source.url, MAX_FILE_BYTES), source.format), source.url)

    /**
     * Every keybox `source` offers: its keybox (`keybox`), or, for a list (`KeyboxFormat.INDEX`,
     * or `AUTO` and a JSON array), the keyboxes worth trying of it (`KeyboxIndex.candidates`),
     * each downloaded and unwrapped. A keybox of a list that cannot be downloaded is a problem
     * of the result, not a failure, so that the others are still offered. The list itself, or the
     * one keybox of a source that is not a list, failing is a failure.
     */
    suspend fun keyboxes(source: KeyboxSource, nowMillis: Long = System.currentTimeMillis()): FetchedKeyboxes {
        // A source on `AUTO` may serve a list, so it may be as large as one; what is not a list
        // must still fit the cap of a keybox.
        val mayBeIndex = source.format == KeyboxFormat.INDEX || source.format == KeyboxFormat.AUTO
        val bytes = fetch(source.url, if (mayBeIndex) MAX_INDEX_BYTES else MAX_FILE_BYTES)
        val index = source.format == KeyboxFormat.INDEX || (source.format == KeyboxFormat.AUTO && KeyboxIndex.looksLikeIndex(bytes))
        if (!index) {
            if (bytes.size > MAX_FILE_BYTES) throw IOException("the keybox is larger than $MAX_FILE_BYTES bytes")
            return FetchedKeyboxes(listOf(Fetched(decodeKeybox(bytes, source.format), source.url)), emptyList())
        }
        val urls = KeyboxIndex.parse(bytes).candidates(source.url, nowMillis)
        if (urls.isEmpty()) throw IOException("the keybox list offers no keybox that may work")
        val keyboxes = mutableListOf<Fetched>()
        val problems = mutableListOf<String>()
        for (url in urls) {
            try {
                keyboxes += Fetched(decodeKeybox(fetch(url, MAX_FILE_BYTES)), url)
            } catch (error: IOException) {
                // A failure because the caller was cancelled is the cancellation, not a problem.
                currentCoroutineContext().ensureActive()
                problems += "$url: ${error.message ?: error}"
            }
        }
        return FetchedKeyboxes(keyboxes, problems)
    }

    suspend fun fingerprint(url: String): Fetched = Fetched(fetch(url, MAX_FILE_BYTES), url)

    /**
     * The certificate status list, fetched past the caches in front of it (`uncachedURL`).
     * Google's edge caches keep a copy for up to a day (`Cache-Control: max-age=86400`) and
     * ignore `Cache-Control: no-cache` from the client, and different edges hold different
     * copies, so a plain request may return a list from before the latest revocations. A
     * revoked keybox then looks usable and is kept for up to a day after it stopped working.
     */
    suspend fun statusList(): Fetched = Fetched(fetch(uncachedURL(STATUS_LIST_URL, System.currentTimeMillis()), MAX_STATUS_LIST_BYTES), STATUS_LIST_URL)

    /**
     * Downloads `url` into memory, at most `limit` bytes, following up to `maxRedirects`
     * redirects, all within `totalTimeoutMillis`. A read blocked on a socket answers neither to
     * the timeout of the coroutine nor to its cancellation, and a server that sends a byte now and
     * then never reaches the timeout of a single read; so a watchdog closes the connection when
     * the time is up or the caller is cancelled, which ends the read with an error. A caller that
     * was cancelled gets the cancellation, never the error of the closed connection, so that it
     * cannot take its own cancellation for a failed download and go on.
     */
    suspend fun fetch(url: String, limit: Int): ByteArray = withContext(Dispatchers.IO) {
        if (!isAcceptable(url)) throw IOException("$url is not an HTTPS URL")
        val deadline = System.nanoTime() + totalTimeoutMillis * 1_000_000
        var current = url
        repeat(maxRedirects + 1) {
            // Checked before every request: a disconnect before the connection is made does
            // nothing, so a redirect followed after the deadline, or after the caller was
            // cancelled, would run with the timeouts of a single read only.
            ensureActive()
            if (System.nanoTime() - deadline >= 0) throw IOException("$url did not finish within ${totalTimeoutMillis / 1000} seconds")
            val connection = open(current)
            val response = coroutineScope {
                val watchdog = launch {
                    try {
                        delay((deadline - System.nanoTime()) / 1_000_000)
                    } finally {
                        connection.disconnect()
                    }
                }
                try {
                    request(connection, current, limit)
                } catch (error: IOException) {
                    ensureActive()
                    if (System.nanoTime() - deadline >= 0) throw IOException("$url did not finish within ${totalTimeoutMillis / 1000} seconds", error)
                    throw error
                } finally {
                    watchdog.cancel()
                    connection.disconnect()
                }
            }
            when (response) {
                is Response.Body -> return@withContext response.bytes
                is Response.Redirect -> current = response.location
            }
        }
        throw IOException("too many redirects from $url")
    }

    /** A connection to `url` with the timeouts of this downloader, which does not follow redirects on its own. */
    fun open(url: String): HttpURLConnection = (URL(url).openConnection() as HttpURLConnection).apply {
        connectTimeout = connectTimeoutMillis
        readTimeout = readTimeoutMillis
        instanceFollowRedirects = false
        useCaches = false
        setRequestProperty("User-Agent", USER_AGENT)
        setRequestProperty("Accept", "*/*")
    }

    /** What one request answered: a body, or a redirect to follow. */
    sealed interface Response {
        class Body(val bytes: ByteArray) : Response

        class Redirect(val location: String) : Response
    }

    /** Sends the request of `connection` to `current` and reads its answer, a body of at most `limit` bytes. */
    fun request(connection: HttpURLConnection, current: String, limit: Int): Response {
        val code = connection.responseCode
        if (code in 300..399) {
            val location = connection.getHeaderField("Location") ?: throw IOException("a redirect without a location from $current")
            val next = URL(URL(current), location).toString()
            // Never follow a redirect that drops from HTTPS to HTTP: a network attacker could
            // otherwise strip the transport security of these fetches.
            if (!isAcceptable(next)) throw IOException("$current redirected to a URL that is not HTTPS")
            return Response.Redirect(next)
        }
        if (code != HttpURLConnection.HTTP_OK) throw IOException("$current returned HTTP $code")
        val bytes = connection.inputStream.use { readLimited(it, limit) }
        if (bytes.isEmpty()) throw IOException("$current returned no data")
        return Response.Body(bytes)
    }

    companion object {
        /** Whether `url` can be downloaded from: an absolute HTTPS URL with a host. */
        fun isAcceptable(url: String): Boolean = runCatching { URL(url) }.getOrNull()?.let { it.protocol == "https" && !it.host.isNullOrEmpty() } == true

        /**
         * `url` with a query that no earlier request used, so that no cache holds a response
         * for it (a cache stores a response under its full URL, query included: RFC 9111,
         * section 2) and the origin is asked. `nonce` makes it unique; the time of the request
         * is enough, because the list is downloaded at most once in a while.
         */
        fun uncachedURL(url: String, nonce: Long): String = url + (if ('?' in url) "&" else "?") + "nocache=" + nonce

        /** Reads `input` to its end, failing when it holds more than `limit` bytes. */
        fun readLimited(input: InputStream, limit: Int): ByteArray {
            val buffer = ByteArrayOutputStream()
            val chunk = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val read = input.read(chunk)
                if (read < 0) break
                total += read
                if (total > limit) throw IOException("the data is larger than $limit bytes")
                buffer.write(chunk, 0, read)
            }
            return buffer.toByteArray()
        }

        /** Whether `bytes` start, after white space and a byte order mark, with `<`. */
        fun looksLikeXML(bytes: ByteArray): Boolean {
            val text = bytes.copyOf(minOf(bytes.size, 64)).toString(Charsets.UTF_8).trimStart('\uFEFF', ' ', '\t', '\r', '\n')
            return text.startsWith("<")
        }

        /**
         * The keybox XML inside `bytes`, unwrapping the containers mirrors serve it in: plain
         * XML, base64, gzip, and a zip of a single file, in any nesting. With `KeyboxFormat.AUTO`
         * each layer is told apart with certainty — by its magic bytes (gzip, zip) or its exact
         * alphabet (base64) — so no guess is involved and a container is never mistaken for a
         * keybox or the reverse; a declared `format` instead names the outer container and the
         * rest is detected on its own. The keybox itself is not parsed here; that is the engine's,
         * after which it is read strictly unless the source is `KeyboxSource.lenient`.
         *
         * It is an error when the download is not the declared format, when, after unwrapping
         * every container it recognizes, the result is not XML (an HTML error page, say), or when
         * a layer holds more than `limit` bytes, so that a crafted container cannot exhaust the
         * memory of the application.
         */
        fun decodeKeybox(bytes: ByteArray, format: KeyboxFormat = KeyboxFormat.AUTO, limit: Int = MAX_FILE_BYTES): ByteArray = when (format) {
            KeyboxFormat.AUTO -> unwrap(bytes, MAX_UNWRAP_DEPTH, limit)
            // A declared format is the outer container: strip exactly it, then detect any further
            // container inside on its own. A download that is not the declared format is a failure.
            KeyboxFormat.XML -> if (looksLikeXML(bytes)) bytes else throw IOException("the keybox source did not serve XML")
            KeyboxFormat.BASE64 -> unwrap(decodeBase64(bytes) ?: throw IOException("the keybox source did not serve base64"), MAX_UNWRAP_DEPTH - 1, limit)
            KeyboxFormat.GZIP -> unwrap(decodeGzip(bytes, limit) ?: throw IOException("the keybox source did not serve gzip"), MAX_UNWRAP_DEPTH - 1, limit)
            KeyboxFormat.ZIP -> unwrap(unzipSingle(bytes, limit) ?: throw IOException("the keybox source did not serve a zip"), MAX_UNWRAP_DEPTH - 1, limit)
            // A list holds no keybox itself: its keyboxes are downloaded one by one (`keyboxes`).
            KeyboxFormat.INDEX -> throw IOException("the keybox source serves a list of keyboxes, not one keybox")
        }

        /** `bytes` with every container it recognizes removed, at most `depth` of them, until it is XML. */
        fun unwrap(bytes: ByteArray, depth: Int, limit: Int): ByteArray {
            if (bytes.size > limit) throw IOException("the keybox is larger than $limit bytes")
            if (looksLikeXML(bytes)) return bytes
            if (depth <= 0) throw IOException("the keybox source nests its containers too deeply")
            val inner = decodeGzip(bytes, limit) ?: unzipSingle(bytes, limit) ?: decodeBase64(bytes) ?: throw IOException("the keybox source returned no keybox")
            return unwrap(inner, depth - 1, limit)
        }

        /** Whether `bytes` begin with `magic`. */
        fun startsWith(bytes: ByteArray, vararg magic: Int): Boolean =
            bytes.size >= magic.size && magic.indices.all { bytes[it].toInt() and 0xFF == magic[it] }

        /** The gzip member in `bytes`, at most `limit` bytes, or `null` when it is not gzip (magic `1f 8b`). */
        fun decodeGzip(bytes: ByteArray, limit: Int): ByteArray? {
            if (!startsWith(bytes, 0x1F, 0x8B)) return null
            return try {
                GZIPInputStream(ByteArrayInputStream(bytes)).use { readLimited(it, limit) }
            } catch (error: ZipException) {
                throw IOException("the keybox source served a damaged gzip stream", error)
            } catch (error: java.io.EOFException) {
                throw IOException("the keybox source served a damaged gzip stream", error)
            }
        }

        /**
         * The single file in a zip (magic `PK\x03\x04`), at most `limit` bytes, or `null` when
         * `bytes` are not a zip. A zip is accepted only when it holds exactly one file, so there
         * is no guessing which entry is the keybox.
         */
        fun unzipSingle(bytes: ByteArray, limit: Int): ByteArray? {
            if (!startsWith(bytes, 0x50, 0x4B, 0x03, 0x04)) return null
            return try {
                ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                    var content: ByteArray? = null
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        if (entry.isDirectory) continue
                        if (content != null) throw IOException("the keybox source served a zip of more than one file")
                        content = readLimited(zip, limit)
                    }
                    content ?: throw IOException("the keybox source served an empty zip")
                }
            } catch (error: ZipException) {
                throw IOException("the keybox source served a damaged zip", error)
            }
        }

        /**
         * `bytes` base64-decoded, or `null` when they are not base64. The whole body, ignoring
         * surrounding white space, must be the base64 alphabet (standard or URL-safe), so plain
         * text — which holds spaces, `<`, or other bytes outside it — is never taken for base64.
         */
        fun decodeBase64(bytes: ByteArray): ByteArray? {
            val text = bytes.toString(Charsets.US_ASCII).trim()
            if (text.isEmpty() || !text.all { it in BASE64_ALPHABET }) return null
            val compact = text.filterNot { it == '\r' || it == '\n' }
            val decoder = if ('-' in compact || '_' in compact) Base64.getUrlDecoder() else Base64.getMimeDecoder()
            val decoded = try {
                decoder.decode(compact)
            } catch (_: IllegalArgumentException) {
                return null
            }
            return decoded.takeIf { it.isNotEmpty() }
        }

        /** The characters a base64 body may hold, besides the line breaks stripped before decoding. */
        const val BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=\r\n"

        /** A cap on how deeply containers may nest, so a crafted file cannot loop the unwrapping. */
        const val MAX_UNWRAP_DEPTH = 5

        /** The keybox mirror AlwaysStrong uses; served over HTTPS as base64 of the keybox XML. */
        const val DEFAULT_KEYBOX_URL = "https://evoker.qzz.io/key"

        /**
         * The list of every keybox the same mirror published, with its judgement of each
         * (`KeyboxIndex`). A better keybox than the one of `DEFAULT_KEYBOX_URL` is sometimes there.
         */
        const val DEFAULT_KEYBOX_INDEX_URL = "https://evoker.qzz.io/keys.json"

        /**
         * The keybox sources a fresh install starts with: the list and the current keybox of the
         * default mirror, both with `lenient` on, because the mirror serves broken markup. The
         * keyboxes of every source are offered together and the engine installs the best, so the
         * order does not decide. Each is an ordinary source after that: the user can edit it,
         * turn its leniency off, remove it, or add others with their own settings. Nothing here
         * is special-cased by URL.
         */
        val DEFAULT_KEYBOX_SOURCES = listOf(
            KeyboxSource(DEFAULT_KEYBOX_INDEX_URL, lenient = true, format = KeyboxFormat.INDEX),
            KeyboxSource(DEFAULT_KEYBOX_URL, lenient = true),
        )

        /**
         * The default sources of the versions before the list was added. Settings that still hold
         * exactly these were never changed by the user, and are given the current defaults.
         */
        val LEGACY_DEFAULT_KEYBOX_SOURCES = listOf(KeyboxSource(DEFAULT_KEYBOX_URL, lenient = true))

        /**
         * A STRONG-capable Pixel fingerprint: the Pixel 6a (`bluejay`) canary build from the
         * public canary repository. Only devices that launched on Android 12 still earn STRONG,
         * because Google cross-checks the claimed first-API level against the real launch OS.
         */
        const val DEFAULT_FINGERPRINT_URL = "https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices/bluejay.pif.prop"

        /** Google's certificate revocation status list. */
        const val STATUS_LIST_URL = "https://android.googleapis.com/attestation/status"

        const val CONNECT_TIMEOUT_MILLIS = 20_000
        const val READ_TIMEOUT_MILLIS = 30_000

        /** How many redirects a download follows. */
        const val MAX_REDIRECTS = 5

        /** How long a download may take at most, redirects included. */
        const val TOTAL_TIMEOUT_MILLIS = 120_000L

        /**
         * A cap on a keybox or a fingerprint, downloaded or chosen by the user, and on each layer
         * of the containers of a keybox. Both are a few kilobytes; the cap only keeps a crafted
         * download (a gzip that expands a thousandfold, nested several times) from holding
         * hundreds of megabytes in memory at once.
         */
        const val MAX_FILE_BYTES = 1024 * 1024

        /** A cap on a list of keyboxes (`KeyboxFormat.INDEX`), which grows by an entry with every keybox a mirror publishes. */
        const val MAX_INDEX_BYTES = 8 * 1024 * 1024

        /** A cap on the certificate status list, which grows with every revocation Google lists. */
        const val MAX_STATUS_LIST_BYTES = 16 * 1024 * 1024
        const val USER_AGENT = "ReplayIntegrity"
    }
}
