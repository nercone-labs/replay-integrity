package dev.nercone.replayintegrity.net

import java.io.IOException
import java.net.URL
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray

/**
 * A list of keyboxes that a mirror publishes with what it knows of each (`KeyboxFormat.INDEX`),
 * in the form of `https://evoker.qzz.io/keys.json`: a JSON array of objects, each with `file`,
 * the keybox's URL relative to the list, and optionally the mirror's judgement of it.
 *
 * The judgement only chooses which keyboxes are worth downloading (`candidates`): those the
 * mirror knows to be revoked, expired, broken or mismatched are skipped, and the rest are taken
 * best graded and newest first. Nothing here decides what is installed. The engine judges every
 * downloaded keybox itself, against Google's status list, and installs the best; a mirror that
 * judges wrongly can only make the engine see fewer keyboxes, never install a bad one.
 */
class KeyboxIndex(val entries: List<Entry>) {
    /**
     * One keybox of the list. Every field but `file` is the mirror's and may be missing; a field
     * this application does not know is ignored.
     *
     * - `status`: the mirror's grade, such as `strong`, `revoked` or `expired`.
     * - `crl_revoked`: whether Google's status list lists the keybox.
     * - `chain_ok`, `key_match`: whether the chain links and the private key matches it.
     * - `expires_at`, `updated_at`: ISO 8601 times with an offset, when the keybox stops being
     *   valid and when the mirror published it.
     * - `green`, `red`: the maintainer's approval, as the green and red dots of its channel post
     *   (three green: passes STRONG; red alone: it failed).
     */
    @Serializable
    data class Entry(
        val file: String,
        val status: String? = null,
        @SerialName("crl_revoked") val crlRevoked: Boolean? = null,
        @SerialName("chain_ok") val chainOk: Boolean? = null,
        @SerialName("key_match") val keyMatch: Boolean? = null,
        @SerialName("expires_at") val expiresAt: String? = null,
        @SerialName("updated_at") val updatedAt: String? = null,
        val green: Int = 0,
        val red: Int = 0,
    ) {
        /** Whether the mirror says the keybox cannot work at `nowMillis`. */
        fun knownBad(nowMillis: Long): Boolean =
            status?.lowercase() in BAD_STATUSES || crlRevoked == true || chainOk == false || keyMatch == false || (green == 0 && red > 0) ||
                epochMillis(expiresAt)?.let { it <= nowMillis } == true
    }

    /**
     * The URLs of the keyboxes worth downloading, at most `limit`, resolved against `indexURL`:
     * those not known to be bad (`Entry.knownBad`), the most green dots first, then the fewest
     * red, then the newest. An entry whose URL is not HTTPS is left out.
     */
    fun candidates(indexURL: String, nowMillis: Long, limit: Int = MAX_CANDIDATES): List<String> = entries
        .filterNot { it.knownBad(nowMillis) }
        .sortedWith(compareByDescending<Entry> { it.green }.thenBy { it.red }.thenByDescending { epochMillis(it.updatedAt) ?: Long.MIN_VALUE })
        .mapNotNull { entry -> runCatching { URL(URL(indexURL), entry.file).toString() }.getOrNull()?.takeIf(Downloader::isAcceptable) }
        .distinct()
        .take(limit)

    companion object {
        /** How many keyboxes of one list a refresh downloads at most. */
        const val MAX_CANDIDATES = 8

        /** The grades of `Entry.status` that mean the keybox cannot work. */
        val BAD_STATUSES = setOf("revoked", "expired", "banned", "untrusted")

        val JSON = Json { ignoreUnknownKeys = true; coerceInputValues = true }

        /**
         * Parses a list. One that is not a JSON array is an `IOException`, as any download that
         * cannot be used; an element that is not an entry (no `file`, a field of another type) is
         * left out, so that one odd entry does not take the others with it.
         */
        fun parse(bytes: ByteArray): KeyboxIndex {
            val array = try {
                JSON.parseToJsonElement(bytes.toString(Charsets.UTF_8)) as? JsonArray
            } catch (error: SerializationException) {
                throw IOException("the keybox list is not valid JSON: ${error.message}", error)
            } ?: throw IOException("the keybox list is not a JSON array")
            return KeyboxIndex(array.mapNotNull { element ->
                try {
                    JSON.decodeFromJsonElement(Entry.serializer(), element)
                } catch (_: SerializationException) {
                    null
                } catch (_: IllegalArgumentException) {
                    null
                }
            })
        }

        /** Whether `bytes` start, after white space and a byte order mark, with `[`: a JSON array. */
        fun looksLikeIndex(bytes: ByteArray): Boolean {
            val text = bytes.copyOf(minOf(bytes.size, 64)).toString(Charsets.UTF_8).trimStart('\uFEFF', ' ', '\t', '\r', '\n')
            return text.startsWith("[")
        }

        /** `time`, an ISO 8601 time with an offset, in milliseconds since the Unix epoch; `null` when it is missing or not such a time. */
        fun epochMillis(time: String?): Long? = time?.let {
            try {
                OffsetDateTime.parse(it).toInstant().toEpochMilli()
            } catch (_: DateTimeParseException) {
                null
            }
        }
    }
}
