package dev.nercone.replayintegrity.engine

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject

/**
 * JSON merge patches (RFC 7396): a document that names only the members to change, with `null`
 * for a member to remove. Arrays and every other value are replaced whole. A patch cannot set a
 * member to `null`, so a document whose members may be `null` cannot be changed by one; documents
 * whose absent members read as their defaults can.
 */
object JSONMergePatch {
    /**
     * The patch that makes `source` into `target`: `apply(source, diff(source, target))` is
     * `target`, unless `target` holds a member that is `null`. Members both have alike are left
     * out, so that a patch of a small change stays small.
     */
    fun diff(source: JsonElement, target: JsonElement): JsonElement {
        if (source !is JsonObject || target !is JsonObject) return target
        val members = LinkedHashMap<String, JsonElement>()
        for (name in source.keys) if (name !in target) members[name] = JsonNull
        for ((name, value) in target) {
            val before = source[name]
            when {
                before == null -> members[name] = value
                before != value -> members[name] = diff(before, value)
            }
        }
        return JsonObject(members)
    }

    /** `target` with `patch` applied (RFC 7396, section 2). */
    fun apply(target: JsonElement, patch: JsonElement): JsonElement {
        if (patch !is JsonObject) return patch
        val members = LinkedHashMap((target as? JsonObject).orEmpty())
        for ((name, value) in patch) {
            if (value is JsonNull) members.remove(name) else members[name] = apply(members[name] ?: JsonNull, value)
        }
        return JsonObject(members)
    }
}
