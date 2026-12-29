package io.github.mrlundaa.lanscan.data

import android.content.Context
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.ThemeMode
import org.json.JSONObject

class AppPreferences(context: Context) {
    private val prefs = context.getSharedPreferences("lanscan_prefs", Context.MODE_PRIVATE)

    var themeMode: ThemeMode
        get() = ThemeMode.fromKey(prefs.getString("theme_mode", ThemeMode.SYSTEM.key))
        set(value) = prefs.edit().putString("theme_mode", value.key).apply()

    var palettePreset: ColorPalettePreset
        get() = ColorPalettePreset.fromKey(prefs.getString("palette_preset", ColorPalettePreset.VIBRANT.key))
        set(value) = prefs.edit().putString("palette_preset", value.key).apply()

    var subtleRowTint: Boolean
        get() = prefs.getBoolean("subtle_row_tint", true)
        set(value) = prefs.edit().putBoolean("subtle_row_tint", value).apply()

    fun getAnnotation(key: String): Pair<String, String> {
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        return try {
            val obj = JSONObject(raw).optJSONObject(key) ?: return "" to ""
            obj.optString("label", "") to obj.optString("notes", "")
        } catch (_: Exception) {
            "" to ""
        }
    }

    fun saveAnnotation(key: String, label: String, notes: String) {
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        if (label.isBlank() && notes.isBlank()) {
            root.remove(key)
        } else {
            root.put(key, JSONObject().put("label", label.trim()).put("notes", notes.trim()))
        }
        prefs.edit().putString("annotations_json", root.toString()).apply()
    }
}
