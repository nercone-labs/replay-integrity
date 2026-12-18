package dev.nercone.replayintegrity.config

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import java.io.File

/**
 * The settings of a version of this application that kept them itself, as one JSON document in
 * its preferences (`values`). The engine takes them over once (`replay-integrity migrate`): the
 * preferences, whether the device was set up, a pending restart, whether the hook was installed
 * and the last refresh. The document is written for it to a file (`prepare`) and deleted with it
 * afterwards (`finish`).
 *
 * Until `finish` deletes it, every start finds the migration pending again, so that a migration
 * that did not happen (no privilege, an engine that failed) is tried again; one that happened is
 * not repeated, as the engine then has preferences and takes nothing over. A document that version
 * could not read itself (`values.corrupt`) is left as it was: the engine could not read it either.
 */
class Migration(val context: Context, val preferences: SharedPreferences) {
    val file: File = File(context.filesDir, FILE)

    /** Whether a document of that version is left. */
    fun pending(): Boolean = preferences.contains(LEGACY)

    /** Writes the document where the engine reads it, and returns the file. */
    fun prepare(): File {
        val text = preferences.getString(LEGACY, null) ?: "{}"
        DurableFile.write(file, text)
        return file
    }

    /** Deletes what the engine has taken over. */
    fun finish() {
        file.delete()
        preferences.edit(commit = true) { remove(LEGACY) }
    }

    companion object {
        /** The key of the document of that version. */
        const val LEGACY = "values"
        const val FILE = "legacy-settings.json"
    }
}
