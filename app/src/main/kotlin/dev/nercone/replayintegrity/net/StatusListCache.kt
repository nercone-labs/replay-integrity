package dev.nercone.replayintegrity.net

import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/**
 * A copy of Google's certificate status list in `file`, downloaded with `download` at most every
 * `maxAgeMillis`. When it cannot be downloaded, a copy up to `staleMillis` old is used; without
 * one, there is no list, and the engine reports that revocation was not checked (or judges with
 * the copy it keeps for the boot hook).
 *
 * The age of a copy is how long ago its file was written. A copy whose time lies in the future —
 * the clock stepped back after the download — is fresh, not absent: a negative age would make a
 * minutes-old copy count as none. A download replaces the copy only when it has the shape of a
 * status list (`isStatusList`), so that an error page served with success never replaces a good
 * copy. The copy is replaced whole (`write`), so a reader never sees half of it.
 */
class StatusListCache(
    val file: () -> File,
    val download: suspend () -> ByteArray,
    val write: suspend (ByteArray) -> Unit,
    val maxAgeMillis: Long = MAX_AGE_MILLIS,
    val staleMillis: Long = STALE_MILLIS,
    val now: () -> Long = System::currentTimeMillis,
) {
    val lock = Mutex()

    /** The list, downloaded first when the copy is older than `maxAgeMillis`. */
    suspend fun current(): File? = lock.withLock {
        val (copy, age) = withContext(Dispatchers.IO) { file().let { it to age(it) } }
        if (age < maxAgeMillis) return@withLock copy
        try {
            val bytes = download()
            if (!isStatusList(bytes)) throw IOException("the downloaded certificate status list is not one")
            write(bytes)
            copy
        } catch (_: IOException) {
            copy.takeIf { age < staleMillis }
        }
    }

    /** The copy, without downloading: `null` when there is none up to `staleMillis` old. */
    suspend fun cached(): File? = lock.withLock {
        withContext(Dispatchers.IO) { file().takeIf { age(it) < staleMillis } }
    }

    /** How long ago `copy` was written, never negative; `Long.MAX_VALUE` when there is none. */
    fun age(copy: File): Long = if (copy.isFile) (now() - copy.lastModified()).coerceAtLeast(0) else Long.MAX_VALUE

    companion object {
        const val MAX_AGE_MILLIS = 60 * 60 * 1000L
        const val STALE_MILLIS = 7 * 24 * 60 * 60 * 1000L

        /** Whether `bytes` have the shape of the certificate status list: a JSON object with an object of `entries`. */
        fun isStatusList(bytes: ByteArray): Boolean = try {
            (Json.parseToJsonElement(bytes.decodeToString()) as? JsonObject)?.get("entries") is JsonObject
        } catch (_: SerializationException) {
            false
        }
    }
}
