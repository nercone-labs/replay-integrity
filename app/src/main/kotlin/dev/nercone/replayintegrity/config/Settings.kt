package dev.nercone.replayintegrity.config

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import dev.nercone.replayintegrity.engine.Preferences
import dev.nercone.replayintegrity.privilege.PrivilegeChoice
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject

/**
 * Preferences of the application itself: how it reaches the engine and what it asked the user.
 * Everything else (the preferences of the refreshes, the targets, the boot hook) the engine keeps
 * in its store. There is one instance per process (`Replay.settings`), so that no part works on a
 * copy that misses the writes of another.
 */
class Settings(context: Context) {
    val preferences: SharedPreferences = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)
    private val state = MutableStateFlow(read())
    val values: StateFlow<Values> = state

    /** The preferences, as one immutable value. */
    data class Values(
        val privilege: PrivilegeChoice = PrivilegeChoice.AUTOMATIC,
        /**
         * Whether the user declined a permission the application asked for on its own. It is then
         * asked for only when the user chooses to grant it, until the privilege choice changes.
         */
        val permissionDeclined: Boolean = false,
        /** Whether the notification permission was asked for, which happens once. */
        val notificationsAsked: Boolean = false,
        /**
         * What the work that runs without the user needs to know before it can reach the engine,
         * as the application read it last from the engine (`Replay.remember`): whether there is
         * anything to do at all, so that a device that was never set up is never asked for root
         * at a boot or an update; how often the periodic work runs and on which networks; and
         * whether failures are notified. The engine decides what is done; these only decide
         * whether to ask it.
         */
        val setUp: Boolean = false,
        val hookInstalled: Boolean = false,
        val repairAfterBoot: Boolean = true,
        val refreshHours: Int = Preferences.DEFAULT_REFRESH_HOURS,
        val refreshUnmetered: Boolean = false,
        val notifyFailures: Boolean = true,
    ) {
        /** Whether the boot hook is installed again after an update: once the device is set up, or when the hook was installed. */
        val reinstallsHook: Boolean get() = setUp || hookInstalled
    }

    /**
     * The stored values. Until the first update, an earlier version's document (`Migration.LEGACY`)
     * gives them, so that the privilege the user chose holds from the first start after the update.
     */
    fun read(): Values {
        val legacy = preferences.getString(Migration.LEGACY, null)?.let { text -> runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull() }
        fun legacyText(key: String): String? = (legacy?.get(key) as? JsonPrimitive)?.contentOrNull
        fun legacyFlag(key: String, default: Boolean = false): Boolean = (legacy?.get(key) as? JsonPrimitive)?.booleanOrNull ?: default
        val privilege = preferences.getString(PRIVILEGE, null) ?: legacyText(PRIVILEGE)
        return Values(
            privilege = privilege?.let { runCatching { PrivilegeChoice.valueOf(it) }.getOrNull() } ?: PrivilegeChoice.AUTOMATIC,
            permissionDeclined = if (preferences.contains(PERMISSION_DECLINED)) preferences.getBoolean(PERMISSION_DECLINED, false) else legacyFlag(PERMISSION_DECLINED),
            notificationsAsked = if (preferences.contains(NOTIFICATIONS_ASKED)) preferences.getBoolean(NOTIFICATIONS_ASKED, false) else legacyFlag(NOTIFICATIONS_ASKED),
            setUp = if (preferences.contains(SET_UP)) preferences.getBoolean(SET_UP, false) else legacyFlag(LEGACY_APPLIED),
            hookInstalled = if (preferences.contains(HOOK_INSTALLED)) preferences.getBoolean(HOOK_INSTALLED, false) else legacyFlag(HOOK_INSTALLED),
            repairAfterBoot = if (preferences.contains(REPAIR_AFTER_BOOT)) preferences.getBoolean(REPAIR_AFTER_BOOT, true) else legacyFlag(REPAIR_AFTER_BOOT, default = true),
            refreshHours = if (preferences.contains(REFRESH_HOURS)) preferences.getInt(REFRESH_HOURS, Preferences.DEFAULT_REFRESH_HOURS)
            else (legacy?.get(REFRESH_HOURS) as? JsonPrimitive)?.intOrNull ?: Preferences.DEFAULT_REFRESH_HOURS,
            refreshUnmetered = if (preferences.contains(REFRESH_UNMETERED)) preferences.getBoolean(REFRESH_UNMETERED, false) else legacyFlag(REFRESH_UNMETERED),
            notifyFailures = if (preferences.contains(NOTIFY_FAILURES)) preferences.getBoolean(NOTIFY_FAILURES, true) else legacyFlag(NOTIFY_FAILURES, default = true),
        )
    }

    /**
     * Replaces the values with `transform` of the current ones. Updates come from the main thread
     * and from workers, so they are serialized: two concurrent updates must not both start from
     * the same values and lose one of the changes.
     */
    @Synchronized
    fun update(transform: (Values) -> Values) {
        val next = transform(state.value)
        preferences.edit {
            putString(PRIVILEGE, next.privilege.name)
            putBoolean(PERMISSION_DECLINED, next.permissionDeclined)
            putBoolean(NOTIFICATIONS_ASKED, next.notificationsAsked)
            putBoolean(SET_UP, next.setUp)
            putBoolean(HOOK_INSTALLED, next.hookInstalled)
            putBoolean(REPAIR_AFTER_BOOT, next.repairAfterBoot)
            putInt(REFRESH_HOURS, next.refreshHours)
            putBoolean(REFRESH_UNMETERED, next.refreshUnmetered)
            putBoolean(NOTIFY_FAILURES, next.notifyFailures)
        }
        state.value = next
    }

    companion object {
        const val NAME = "settings"
        const val PRIVILEGE = "privilege"
        const val PERMISSION_DECLINED = "permissionDeclined"
        const val NOTIFICATIONS_ASKED = "notificationsAsked"
        const val SET_UP = "setUp"
        const val HOOK_INSTALLED = "hookInstalled"
        const val REPAIR_AFTER_BOOT = "repairAfterBoot"

        /** The name `setUp` had in the document of an earlier version. */
        const val LEGACY_APPLIED = "applied"
        const val REFRESH_HOURS = "refreshHours"
        const val REFRESH_UNMETERED = "refreshUnmetered"
        const val NOTIFY_FAILURES = "notifyFailures"
    }
}
