package com.oneguard.netsec.security

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellSignalStrengthLte
import android.telephony.CellSignalStrengthNr
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.oneguard.netsec.data.RiskLevel

data class CellularSignalSnapshot(
    val carrierName: String = "Unknown",
    val networkTypeLabel: String = "Unknown",
    val signalDbm: Int? = null,
    val levelBars: Int = 0, // 0..4
    val qualityLabel: String = "Unknown",
    val qualityLevel: RiskLevel = RiskLevel.INFO,
    val bandOrChannel: String = "—",
    val rsrqOrSinr: String = "—",
    val locationGranted: Boolean = false,
    val onCellularData: Boolean = false,
    val note: String = ""
)

/**
 * Reads real cellular radio signal metrics from TelephonyManager.
 *
 * Honesty note: Android / ColorOS and Qualcomm modem firmware strictly prohibit apps from
 * directly raising or lowering physical RF transmit power. Instead, this module provides real
 * signal telemetry plus actionable ColorOS shortcuts (Preferred 5G/4G/3G mode, Airplane mode
 * tower refresh, and Wi-Fi Calling).
 */
class CellularMonitor(private val context: Context) {

    @SuppressLint("MissingPermission")
    fun readSnapshot(): CellularSignalSnapshot {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return CellularSignalSnapshot(note = "Cellular radio unavailable on this device.")
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeCaps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val onCellular = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true

        val carrier = tm.networkOperatorName?.takeIf { it.isNotBlank() }
            ?: tm.simOperatorName?.takeIf { it.isNotBlank() }
            ?: "No SIM / Carrier"

        val hasLoc = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        var dbm: Int? = null
        var bars = 0
        var netLabel = "Cellular"
        var bandInfo = "—"
        var detailInfo = "—"

        // Read SignalStrength (does not always require location on modern Android)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val ss = tm.signalStrength
                if (ss != null) {
                    bars = ss.level.coerceIn(0, 4)
                    val nr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        ss.cellSignalStrengths.filterIsInstance<CellSignalStrengthNr>().firstOrNull()
                    } else null
                    val lte = ss.cellSignalStrengths.filterIsInstance<CellSignalStrengthLte>().firstOrNull()

                    when {
                        nr != null && nr.dbm != Int.MAX_VALUE && nr.dbm < 0 -> {
                            dbm = nr.dbm
                            netLabel = "5G NR"
                            val sinr = if (nr.ssSinr != Int.MAX_VALUE) "SINR ${nr.ssSinr} dB" else ""
                            val rsrq = if (nr.ssRsrq != Int.MAX_VALUE) "RSRQ ${nr.ssRsrq} dB" else ""
                            detailInfo = listOf(rsrq, sinr).filter { it.isNotBlank() }.joinToString(" · ").ifBlank { "—" }
                        }
                        lte != null && lte.dbm != Int.MAX_VALUE && lte.dbm < 0 -> {
                            dbm = lte.dbm
                            netLabel = "4G LTE"
                            val rsrq = if (lte.rsrq != Int.MAX_VALUE) "RSRQ ${lte.rsrq} dB" else ""
                            val snr = if (lte.rssnr != Int.MAX_VALUE) "SINR ${lte.rssnr} dB" else ""
                            detailInfo = listOf(rsrq, snr).filter { it.isNotBlank() }.joinToString(" · ").ifBlank { "—" }
                        }
                        else -> {
                            val any = ss.cellSignalStrengths.firstOrNull { it.dbm < 0 && it.dbm > -160 }
                            if (any != null) dbm = any.dbm
                        }
                    }
                }
            }
        } catch (_: Exception) {}

        // Enrich with CellInfo (EARFCN / NR-ARFCN / PCI) when Location permission is granted
        if (hasLoc) {
            try {
                val infos = tm.allCellInfo.orEmpty()
                val reg = infos.firstOrNull { it.isRegistered } ?: infos.firstOrNull()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && reg is CellInfoNr) {
                    val id = reg.cellIdentity as? android.telephony.CellIdentityNr
                    if (id != null && id.nrarfcn != Int.MAX_VALUE) {
                        bandInfo = "NR-ARFCN ${id.nrarfcn}" + (if (id.pci != Int.MAX_VALUE) " · PCI ${id.pci}" else "")
                    }
                    netLabel = "5G NR"
                } else if (reg is CellInfoLte) {
                    val id = reg.cellIdentity
                    if (id.earfcn != Int.MAX_VALUE) {
                        bandInfo = "EARFCN ${id.earfcn}" + (if (id.pci != Int.MAX_VALUE) " · PCI ${id.pci}" else "")
                    }
                    if (netLabel == "Cellular") netLabel = "4G LTE"
                }
            } catch (_: Exception) {}
        }

        val (quality, level) = when {
            dbm == null -> "Unavailable" to RiskLevel.INFO
            dbm >= -85 -> "Excellent" to RiskLevel.SAFE
            dbm >= -98 -> "Good" to RiskLevel.SAFE
            dbm >= -108 -> "Fair" to RiskLevel.WARNING
            dbm >= -118 -> "Weak" to RiskLevel.WARNING
            else -> "Very Weak" to RiskLevel.CRITICAL
        }

        val note = when {
            dbm != null && dbm < -108 && netLabel == "5G NR" ->
                "Weak 5G signal detected. Switching Preferred Network Type to 4G LTE in ColorOS often improves stability & battery."
            dbm != null && dbm < -112 ->
                "Very weak indoor reception. Try Wi-Fi Calling or toggle Airplane Mode briefly to re-attach to a stronger tower."
            !hasLoc ->
                "Grant Location permission to also inspect tower EARFCN / NR-ARFCN & PCI."
            else ->
                "Android locks RF transmit power in modem firmware — use the controls below to optimize band, tower lock, or Wi-Fi Calling."
        }

        return CellularSignalSnapshot(
            carrierName = carrier,
            networkTypeLabel = netLabel,
            signalDbm = dbm,
            levelBars = bars,
            qualityLabel = quality,
            qualityLevel = level,
            bandOrChannel = bandInfo,
            rsrqOrSinr = detailInfo,
            locationGranted = hasLoc,
            onCellularData = onCellular,
            note = note
        )
    }
}
