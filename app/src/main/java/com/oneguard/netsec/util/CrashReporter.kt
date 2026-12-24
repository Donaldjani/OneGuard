package com.oneguard.netsec.util

import android.content.Context
import android.util.Log

/**
 * Persists the most recent uncaught exception locally (zero network sharing) so users on
 * real ColorOS devices can inspect or share the exact stack trace if a crash ever happens.
 */
object CrashReporter {
    private const val PREFS = "oneguard_crash"
    private const val KEY_REPORT = "last_crash_report"
    private const val KEY_TIME = "last_crash_time"

    fun install(context: Context) {
        val appCtx = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val trace = Log.getStackTraceString(throwable)
                val blackBox = ServiceBlackBox.dump(appCtx).lines().takeLast(12).joinToString("\n")
                val summary = buildString {
                    appendLine("Device: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (SDK ${android.os.Build.VERSION.SDK_INT})")
                    appendLine("Thread: ${thread.name}")
                    appendLine("Exception: ${throwable.javaClass.name}: ${throwable.message}")
                    if (blackBox.isNotBlank()) {
                        appendLine("--- Recent Service Events ---")
                        appendLine(blackBox)
                    }
                    appendLine("--- Stack Trace ---")
                    appendLine(trace.take(3000))
                }
                appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putString(KEY_REPORT, summary)
                    .putLong(KEY_TIME, System.currentTimeMillis())
                    .commit()
            } catch (_: Throwable) {}
            previous?.uncaughtException(thread, throwable)
        }
    }

    fun getLastCrash(context: Context): Pair<Long, String>? {
        val p = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val report = p.getString(KEY_REPORT, null)?.takeIf { it.isNotBlank() } ?: return null
        val ts = p.getLong(KEY_TIME, 0L)
        return ts to report
    }

    fun clear(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().clear().apply()
    }
}
