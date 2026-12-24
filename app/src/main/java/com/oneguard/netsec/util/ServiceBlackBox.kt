package com.oneguard.netsec.util

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Local-only ring buffer ("black box") recording VPN & dual-link lifecycle events so non-crash
 * failures (like OEM FGS rejections or cellular wake-up timeouts) can be diagnosed cleanly.
 * Zero network telemetry — data stays on device unless the user manually shares it.
 */
object ServiceBlackBox {
    private const val PREFS = "oneguard_blackbox"
    private const val KEY_LINES = "events"
    private const val MAX_LINES = 40
    private val lock = Any()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun log(context: Context, event: String) {
        try {
            val stamp = synchronized(timeFmt) { timeFmt.format(Date()) }
            val line = "$stamp $event"
            synchronized(lock) {
                val p = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                val existing = p.getString(KEY_LINES, "").orEmpty()
                val lines = if (existing.isBlank()) mutableListOf() else existing.lines().toMutableList()
                lines.add(line)
                while (lines.size > MAX_LINES) lines.removeAt(0)
                p.edit().putString(KEY_LINES, lines.joinToString("\n")).apply()
            }
        } catch (_: Throwable) {}
    }

    fun dump(context: Context): String {
        return try {
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_LINES, "").orEmpty()
        } catch (_: Throwable) {
            ""
        }
    }

    fun clear(context: Context) {
        try {
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().clear().apply()
        } catch (_: Throwable) {}
    }
}
