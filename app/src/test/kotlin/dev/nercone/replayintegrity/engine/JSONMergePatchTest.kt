package dev.nercone.replayintegrity.engine

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Test

/** JSON merge patches as RFC 7396 defines them. */
class JSONMergePatchTest {
    fun json(text: String): JsonElement = Json.parseToJsonElement(text)

    /** The examples of RFC 7396, appendix A: target, patch, result. */
    val examples = listOf(
        Triple("""{"a":"b"}""", """{"a":"c"}""", """{"a":"c"}"""),
        Triple("""{"a":"b"}""", """{"b":"c"}""", """{"a":"b","b":"c"}"""),
        Triple("""{"a":"b"}""", """{"a":null}""", """{}"""),
        Triple("""{"a":"b","b":"c"}""", """{"a":null}""", """{"b":"c"}"""),
        Triple("""{"a":["b"]}""", """{"a":"c"}""", """{"a":"c"}"""),
        Triple("""{"a":"c"}""", """{"a":["b"]}""", """{"a":["b"]}"""),
        Triple("""{"a":{"b":"c"}}""", """{"a":{"b":"d","c":null}}""", """{"a":{"b":"d"}}"""),
        Triple("""{"a":[{"b":"c"}]}""", """{"a":[1]}""", """{"a":[1]}"""),
        Triple("""["a","b"]""", """["c","d"]""", """["c","d"]"""),
        Triple("""{"a":"b"}""", """["c"]""", """["c"]"""),
        Triple("""{"a":"foo"}""", """null""", """null"""),
        Triple("""{"a":"foo"}""", """"bar"""", """"bar""""),
        Triple("""{"e":null}""", """{"a":1}""", """{"e":null,"a":1}"""),
        Triple("""[1,2]""", """{"a":"b","c":null}""", """{"a":"b"}"""),
        Triple("""{}""", """{"a":{"bb":{"ccc":null}}}""", """{"a":{"bb":{}}}"""),
    )

    @Test
    fun theExamplesOfTheRFCApply() {
        for ((target, patch, result) in examples) {
            assertEquals("$target + $patch", json(result), JSONMergePatch.apply(json(target), json(patch)))
        }
    }

    @Test
    fun aDiffMakesTheSourceIntoTheTarget() {
        val pairs = listOf(
            """{"a":"b","c":{"d":1,"e":[1,2]}}""" to """{"a":"b","c":{"d":2,"e":[2]},"f":true}""",
            """{"a":{"b":{"c":1}}}""" to """{"a":{}}""",
            """{"a":1}""" to """[1]""",
            """[1]""" to """{"a":1}""",
        )
        for ((source, target) in pairs) {
            val patch = JSONMergePatch.diff(json(source), json(target))
            assertEquals("$source → $target", json(target), JSONMergePatch.apply(json(source), patch))
        }
    }

    @Test
    fun aDiffNamesOnlyWhatChanged() {
        val patch = JSONMergePatch.diff(json("""{"a":1,"b":{"c":2,"d":3},"e":[1]}"""), json("""{"a":1,"b":{"c":2,"d":4},"e":[1]}"""))
        assertEquals(json("""{"b":{"d":4}}"""), patch)
        assertEquals(JsonObject(emptyMap()), JSONMergePatch.diff(json("""{"a":[1,2]}"""), json("""{"a":[1,2]}""")))
    }
}
