package com.oneguard.netsec.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

class ScanHistoryStore(
    private val prefs: GuardPreferences,
    private val maxItems: Int = 30
) {
    private val _items = MutableStateFlow<List<ScanHistoryEntry>>(loadFromPrefs())
    val items: StateFlow<List<ScanHistoryEntry>> = _items.asStateFlow()

    fun addWifiSnapshot(report: WifiAuditReport) {
        if (!report.connected) return
        val entry = ScanHistoryEntry(
            id = System.currentTimeMillis(),
            timestampMs = report.timestampMs,
            kind = "WIFI",
            target = report.ssid,
            summary = "${report.securityType} · ${report.band}" +
                (if (report.evilTwinDetected) " · Evil Twin!" else "") +
                (if (report.dnsHijackSuspected) " · DNS Alert!" else ""),
            scoreOrCount = report.safetyScore,
            flagged = report.evilTwinDetected || report.dnsHijackSuspected || report.safetyScore < 60
        )
        prepend(entry)
    }

    fun addLanSnapshot(subnet: String, devices: List<LanDevice>) {
        val unknown = devices.count { it.isNewUnknown && !it.isTrusted }
        val entry = ScanHistoryEntry(
            id = System.currentTimeMillis(),
            timestampMs = System.currentTimeMillis(),
            kind = "LAN",
            target = subnet,
            summary = "${devices.size} device(s)" + if (unknown > 0) " · $unknown unknown" else " · All known",
            scoreOrCount = devices.size,
            flagged = unknown > 0
        )
        prepend(entry)
    }

    fun clear() {
        _items.value = emptyList()
        prefs.setScanHistoryJson("[]")
    }

    private fun prepend(entry: ScanHistoryEntry) {
        val updated = (listOf(entry) + _items.value).take(maxItems)
        _items.value = updated
        persist(updated)
    }

    private fun persist(list: List<ScanHistoryEntry>) {
        val arr = JSONArray()
        list.forEach { e ->
            arr.put(
                JSONObject()
                    .put("id", e.id)
                    .put("ts", e.timestampMs)
                    .put("kind", e.kind)
                    .put("target", e.target)
                    .put("summary", e.summary)
                    .put("val", e.scoreOrCount)
                    .put("flagged", e.flagged)
            )
        }
        prefs.setScanHistoryJson(arr.toString())
    }

    private fun loadFromPrefs(): List<ScanHistoryEntry> {
        return try {
            val arr = JSONArray(prefs.getScanHistoryJson())
            val out = mutableListOf<ScanHistoryEntry>()
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    ScanHistoryEntry(
                        id = o.optLong("id"),
                        timestampMs = o.optLong("ts"),
                        kind = o.optString("kind", "WIFI"),
                        target = o.optString("target"),
                        summary = o.optString("summary"),
                        scoreOrCount = o.optInt("val"),
                        flagged = o.optBoolean("flagged")
                    )
                )
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }
}
