package dev.nercone.replayintegrity.engine

import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * The directory of the files an application hands to its engine: downloads, files the user
 * chose, and the settings of a command. Its files are transient: each is written whole or not at
 * all (`write`) and deleted once the engine has read it (`discard`), except a file a caller keeps
 * on purpose (a cache). A keybox holds private keys, which must be kept only where the keystore
 * reads them, so a file that an operation left when its process ended is deleted when the next
 * process starts (`discardLeftovers`).
 *
 * Files the user chose are named after the process (`session`), so that a process can tell its
 * own, which a screen may still show, from those of a process that ended.
 *
 * `location` is the directory, which is created when missing: the system may clear the cache at
 * any time. Every call that touches the disk runs off the main thread, or is documented to touch
 * it. Two writes of one name must not run at once: their temporary file is the same.
 */
class EngineDirectory(val location: () -> File, val session: String = UUID.randomUUID().toString()) {
    val imports = AtomicLong()

    /** The directory, created when missing. It touches the disk. */
    fun root(): File = location().apply { mkdirs() }

    /** The file `name` of the directory. It touches the disk, to create the directory. */
    fun file(name: String): File = File(root(), name)

    /** Writes `bytes` to the file `name`, replacing it whole. */
    suspend fun write(name: String, bytes: ByteArray): File = write(name) { it.write(bytes) }

    /**
     * Writes the file `name` with `fill`, which streams into it, so that a large file is never
     * held in memory whole. The file appears whole or not at all: it is written under a temporary
     * name first, which is removed when `fill` fails.
     */
    suspend fun write(name: String, fill: (OutputStream) -> Unit): File = withContext(Dispatchers.IO) {
        val file = file(name)
        val temporary = File(file.parentFile, name + TEMPORARY_SUFFIX)
        try {
            temporary.outputStream().use(fill)
            if (!temporary.renameTo(file)) throw IOException("cannot write $file")
        } finally {
            temporary.delete()
        }
        file
    }

    /** A new name for a file the user chose, of `kind` (its name without the prefix), unique in this process. */
    fun importName(kind: String): String = "$IMPORT_PREFIX$session-${imports.incrementAndGet()}-$kind"

    /**
     * Whether the file `name` is one that no operation of this process uses: one of `transient`
     * (the files of operations, which run one at a time) or a file whose name ends with one of
     * `endings` (names an earlier version used), either possibly with the temporary suffix, or a
     * file the user chose in another process.
     */
    fun isLeftover(name: String, transient: Collection<String>, endings: Collection<String> = emptyList()): Boolean {
        val written = name.removeSuffix(TEMPORARY_SUFFIX)
        if (written in transient || endings.any { written.endsWith(it) }) return true
        return name.startsWith(IMPORT_PREFIX) && !name.startsWith("$IMPORT_PREFIX$session-")
    }

    /** Deletes `file`, also when the caller was cancelled: a file left behind may hold private keys. */
    suspend fun discard(file: File) {
        withContext(NonCancellable + Dispatchers.IO) { file.delete() }
    }

    /** Deletes every file that `isLeftover` names. The caller makes sure that no operation runs. */
    suspend fun discardLeftovers(transient: Collection<String>, endings: Collection<String> = emptyList()) {
        withContext(NonCancellable + Dispatchers.IO) {
            root().listFiles()?.filter { it.isFile && isLeftover(it.name, transient, endings) }?.forEach { it.delete() }
        }
    }

    companion object {
        const val IMPORT_PREFIX = "import-"
        const val TEMPORARY_SUFFIX = ".tmp"
    }
}
