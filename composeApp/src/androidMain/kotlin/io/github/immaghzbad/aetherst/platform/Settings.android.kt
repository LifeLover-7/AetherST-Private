package io.github.immaghzbad.aetherst.platform

import android.content.Context
import androidx.core.content.edit

class AndroidSettings(context: Context) : Settings {
    private val prefs = context.getSharedPreferences("aether_settings", Context.MODE_PRIVATE)

    override fun getString(key: String, defaultValue: String): String = try {
        prefs.getString(key, defaultValue) ?: defaultValue
    } catch (_: ClassCastException) {
        when (val raw = prefs.all[key]) {
            is String -> raw
            is Boolean, is Number -> raw.toString()
            is Set<*> -> raw.joinToString(",")
            else -> defaultValue
        }
    }

    override fun putString(key: String, value: String) {
        prefs.edit { putString(key, value) }
    }

    override fun getBoolean(key: String, defaultValue: Boolean): Boolean = try {
        prefs.getBoolean(key, defaultValue)
    } catch (_: ClassCastException) {
        when (val raw = prefs.all[key]) {
            is Boolean -> raw
            is String -> when (raw.trim().lowercase()) {
                "true", "1" -> true
                "false", "0" -> false
                else -> defaultValue
            }
            is Number -> raw.toInt() != 0
            else -> defaultValue
        }
    }

    override fun putBoolean(key: String, value: Boolean) {
        prefs.edit { putBoolean(key, value) }
    }

    override fun getInt(key: String, defaultValue: Int): Int = try {
        prefs.getInt(key, defaultValue)
    } catch (_: ClassCastException) {
        when (val raw = prefs.all[key]) {
            is Number -> raw.toInt()
            is String -> raw.trim().toIntOrNull() ?: defaultValue
            is Boolean -> if (raw) 1 else 0
            else -> defaultValue
        }
    }

    override fun putInt(key: String, value: Int) {
        prefs.edit { putInt(key, value) }
    }

    override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = try {
        prefs.getStringSet(key, defaultValue) ?: defaultValue
    } catch (_: ClassCastException) {
        when (val raw = prefs.all[key]) {
            is Set<*> -> raw.filterIsInstance<String>().toSet()
            is String -> raw.split(",").filter { it.isNotEmpty() }.toSet()
            else -> defaultValue
        }
    }

    override fun putStringSet(key: String, value: Set<String>) {
        prefs.edit {
            putStringSet(
                key,
                value
            )
        }
    }
}

actual fun getSettings(context: PlatformContext): Settings = AndroidSettings(context.context)
