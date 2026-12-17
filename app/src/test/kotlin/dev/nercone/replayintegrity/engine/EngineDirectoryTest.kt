package dev.nercone.replayintegrity.engine

import java.io.File
import java.io.IOException
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The directory of the files handed to the engine (design notes, "Background work": keyboxes do
 * not stay in the cache): a file appears whole or not at all, and every file an operation or a
 * file chooser of an ended process left is found, while the files of this process are not.
 */
class EngineDirectoryTest {
    val root: File = Files.createTempDirectory("engine").toFile()

    fun directory(session: String = "this") = EngineDirectory({ root }, session)

    @Test
    fun aWrittenFileReplacesTheOldOneWhole() = runBlocking {
        val directory = directory()
        directory.write("keybox.xml", "old".toByteArray())
        val file = directory.write("keybox.xml", "new".toByteArray())
        assertEquals("new", file.readText())
        assertEquals(listOf("keybox.xml"), root.list()!!.toList())
    }

    @Test
    fun aFailedWriteLeavesNeitherAFileNorItsTemporaryCopy() = runBlocking {
        val directory = directory()
        assertThrows(IOException::class.java) {
            runBlocking {
                directory.write("keybox.xml") { output ->
                    output.write("partial".toByteArray())
                    throw IOException("the source ended")
                }
            }
        }
        assertEquals(emptyList<String>(), root.list()!!.toList())
    }

    @Test
    fun theDirectoryIsCreatedWhenTheSystemClearedIt() = runBlocking {
        val directory = directory()
        root.deleteRecursively()
        directory.write("settings.json", "{}".toByteArray())
        assertTrue(File(root, "settings.json").isFile)
    }

    @Test
    fun importsHaveNamesOfTheirOwn() {
        val directory = directory()
        val first = directory.importName("keybox.xml")
        val second = directory.importName("keybox.xml")
        assertNotEquals(first, second)
        assertTrue(first.endsWith("keybox.xml"))
        assertNotEquals(first, directory("another").importName("keybox.xml"))
    }

    @Test
    fun leftoversAreTheFilesNoOperationOfThisProcessUses() {
        val transient = listOf("keybox.xml", "module.zip")
        val endings = listOf("-imported-keybox.xml")
        val directory = directory()
        val earlier = directory("earlier")
        assertTrue(directory.isLeftover("keybox.xml", transient))
        assertTrue("a temporary copy", directory.isLeftover("keybox.xml" + EngineDirectory.TEMPORARY_SUFFIX, transient))
        assertTrue("a file chosen in an ended process", directory.isLeftover(earlier.importName("keybox.xml"), transient))
        assertTrue("its temporary copy", directory.isLeftover(earlier.importName("keybox.xml") + EngineDirectory.TEMPORARY_SUFFIX, transient))
        assertTrue("a name of an earlier version", directory.isLeftover("123-imported-keybox.xml", transient, endings))
        assertTrue("and its temporary copy", directory.isLeftover("123-imported-keybox.xml.tmp", transient, endings))
        assertFalse("a file chosen in this process", directory.isLeftover(directory.importName("keybox.xml"), transient))
        assertFalse("a cache", directory.isLeftover("status.json", transient, endings))
    }

    @Test
    fun discardingLeftoversKeepsTheCacheAndTheImportsOfThisProcess() = runBlocking {
        val directory = directory()
        val earlier = directory("earlier")
        val kept = listOf("status.json", directory.importName("keybox.xml"))
        val discarded = listOf("keybox.xml", "keybox.xml.tmp", "settings.json", earlier.importName("keybox.xml"), "1-imported-keybox.xml")
        (kept + discarded).forEach { File(root, it).writeText("x") }
        directory.discardLeftovers(listOf("keybox.xml", "settings.json"), listOf("-imported-keybox.xml"))
        assertEquals(kept.toSet(), root.list()!!.toSet())
    }

    @Test
    fun aDiscardedFileIsGone() = runBlocking {
        val directory = directory()
        val file = directory.write("keybox.xml", "secret".toByteArray())
        directory.discard(file)
        assertFalse(file.exists())
    }
}
