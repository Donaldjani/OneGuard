package com.oneguard.netsec.security

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.telephony.CellIdentityLte
import android.telephony.CellIdentityNr
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.CellSignalStrengthLte
import android.telephony.CellSignalStrengthNr
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.oneguard.netsec.data.RiskLevel

data class SimSlotInfo(
    val subscriptionId: Int,
    val slotIndex: Int,
    val displayName: String,
    val carrierName: String
)

data class VisibleCellTower(
    val tech: String,
    val dbm: Int,
    val levelBars: Int,
    val channelLabel: String,
    val pciOrCid: String,
    val registered: Boolean,
    val qualityLevel: RiskLevel
)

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
    val availableSims: List<SimSlotInfo> = emptyList(),
    val selectedSubscriptionId: Int? = null,
    val visibleTowers: List<VisibleCellTower> = emptyList(),
    val note: String = ""
)

/**
 * Dual-SIM cellular signal telemetry & visible tower inspector for OnePlus 11 (ColorOS).
 *
 * Honesty note: Android / ColorOS locks physical RF amplifier TX power in Qualcomm modem firmware,
 * so apps cannot artificially boost raw radio power. However, users CAN switch SIM slot, manually
 * choose a carrier/preferred network mode (5G/4G/3G), reset a weak tower lock via Airplane Mode,
 * or enable Wi-Fi Calling when indoor reception is weak.
 */
class CellularMonitor(private val context: Context) {

    @SuppressLint("MissingPermission")
    fun readSnapshot(preferredSubId: Int? = null): CellularSignalSnapshot {
        val baseTm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return CellularSignalSnapshot(note = "Cellular radio unavailable on this device.")
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeCaps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val onCellular = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true

        val hasLoc = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        // Detect Dual-SIM slots safely (graceful fallback if READ_PHONE_STATE is not granted)
        val sims = readSimSlots()
        val chosenSub = sims.firstOrNull { it.subscriptionId == preferredSubId }
            ?: sims.firstOrNull()

        val tm = if (chosenSub != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                baseTm.createForSubscriptionId(chosenSub.subscriptionId)
            } catch (_: Exception) {
                baseTm
            }
        } else {
            baseTm
        }

        val carrier = chosenSub?.carrierName?.takeIf { it.isNotBlank() }
            ?: tm.networkOperatorName?.takeIf { it.isNotBlank() }
            ?: tm.simOperatorName?.takeIf { it.isNotBlank() }
            ?: "No SIM / Carrier"

        var dbm: Int? = null
        var bars = 0
        var netLabel = "Cellular"
        var bandInfo = "—"
        var detailInfo = "—"
        val towers = mutableListOf<VisibleCellTower>()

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

        if (hasLoc) {
            try {
                val infos = tm.allCellInfo.orEmpty()
                infos.forEach { info ->
                    val parsed = parseTower(info)
                    if (parsed != null) towers.add(parsed)
                }
                val reg = towers.firstOrNull { it.registered } ?: towers.firstOrNull()
                if (reg != null) {
                    if (bandInfo == "—") bandInfo = "${reg.channelLabel} ${reg.pciOrCid}".trim()
                    if (netLabel == "Cellular") netLabel = reg.tech
                    if (dbm == null && reg.dbm < 0) dbm = reg.dbm
                }
            } catch (_: Exception) {}
        }

        val sortedTowers = towers
            .sortedWith(compareByDescending<VisibleCellTower> { it.registered }.thenByDescending { it.dbm })
            .take(8)

        val (quality, level) = dbmQuality(dbm)

        val note = when {
            !hasLoc ->
                "Grant Location on Wi-Fi tab to view all visible 5G/4G towers, PCI, and EARFCN/NR-ARFCN."
            dbm != null && dbm < -108 && netLabel == "5G NR" ->
                "Weak 5G detected. Tap \"Network Mode\" to switch to 4G LTE for steadier speed & battery."
            dbm != null && dbm < -112 ->
                "Very weak signal. Tap \"Reset Modem\" (Airplane Mode) to re-attach to a stronger tower or enable Wi-Fi Calling."
            else ->
                "Use the buttons below to choose carrier, 5G/4G/3G mode, reset modem, or enable Wi-Fi Calling. (RF TX power is hardware-locked by ColorOS/Qualcomm.)"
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
            availableSims = sims,
            selectedSubscriptionId = chosenSub?.subscriptionId,
            visibleTowers = sortedTowers,
            note = note
        )
    }

    @SuppressLint("MissingPermission")
    private fun readSimSlots(): List<SimSlotInfo> {
        return try {
            val sm = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as? SubscriptionManager
                ?: return emptyList()
            val list = sm.activeSubscriptionInfoList.orEmpty()
            list.sortedBy { it.simSlotIndex }.map { info ->
                SimSlotInfo(
                    subscriptionId = info.subscriptionId,
                    slotIndex = info.simSlotIndex,
                    displayName = "SIM ${info.simSlotIndex + 1}",
                    carrierName = info.carrierName?.toString().orEmpty()
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseTower(info: android.telephony.CellInfo): VisibleCellTower? {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && info is CellInfoNr -> {
                val ss = info.cellSignalStrength as? CellSignalStrengthNr ?: return null
                val id = info.cellIdentity as? CellIdentityNr ?: return null
                val dbm = ss.dbm.takeIf { it != Int.MAX_VALUE && it < 0 } ?: return null
                val arfcn = if (id.nrarfcn != Int.MAX_VALUE) "NR-ARFCN ${id.nrarfcn}" else "5G NR"
                val pci = if (id.pci != Int.MAX_VALUE) "· PCI ${id.pci}" else ""
                VisibleCellTower("5G NR", dbm, ss.level.coerceIn(0, 4), arfcn, pci, info.isRegistered, dbmQuality(dbm).second)
            }
            info is CellInfoLte -> {
                val ss = info.cellSignalStrength
                val id: CellIdentityLte = info.cellIdentity
                val dbm = ss.dbm.takeIf { it != Int.MAX_VALUE && it < 0 } ?: return null
                val earfcn = if (id.earfcn != Int.MAX_VALUE) "EARFCN ${id.earfcn}" else "LTE"
                val pci = if (id.pci != Int.MAX_VALUE) "· PCI ${id.pci}" else ""
                VisibleCellTower("4G LTE", dbm, ss.level.coerceIn(0, 4), earfcn, pci, info.isRegistered, dbmQuality(dbm).second)
            }
            info is CellInfoWcdma -> {
                val ss = info.cellSignalStrength
                val dbm = ss.dbm.takeIf { it != Int.MAX_VALUE && it < 0 } ?: return null
                val psc = if (info.cellIdentity.psc != Int.MAX_VALUE) "· PSC ${info.cellIdentity.psc}" else ""
                VisibleCellTower("3G", dbm, ss.level.coerceIn(0, 4), "WCDMA", psc, info.isRegistered, dbmQuality(dbm).second)
            }
            info is CellInfoGsm -> {
                val ss = info.cellSignalStrength
                val dbm = ss.dbm.takeIf { it != Int.MAX_VALUE && it < 0 } ?: return null
                VisibleCellTower("2G", dbm, ss.level.coerceIn(0, 4), "GSM", "", info.isRegistered, dbmQuality(dbm).second)
            }
            else -> null
        }
    }

    private fun dbmQuality(dbm: Int?): Pair<String, RiskLevel> = when {
        dbm == null -> "Unavailable" to RiskLevel.INFO
        dbm >= -85 -> "Excellent" to RiskLevel.SAFE
        dbm >= -98 -> "Good" to RiskLevel.SAFE
        dbm >= -108 -> "Fair" to RiskLevel.WARNING
        dbm >= -118 -> "Weak" to RiskLevel.WARNING
        else -> "Very Weak" to RiskLevel.CRITICAL
    }
}
