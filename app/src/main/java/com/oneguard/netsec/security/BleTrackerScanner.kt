package com.oneguard.netsec.security

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import com.oneguard.netsec.data.BleTrackerItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.util.UUID

/**
 * Passive Bluetooth LE tracker heuristic scanner identifying AirTag/FindMy, SmartTag, Tile, and Google FMD beacons.
 */
class BleTrackerScanner(private val context: Context) {

    private val seenCounts = HashMap<String, Int>()

    fun hasScanPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_SCAN) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun scanOnce(durationMs: Long = 5000L): Result<List<BleTrackerItem>> =
        withContext(Dispatchers.IO) {
            if (!hasScanPermission()) {
                return@withContext Result.failure(SecurityException("Bluetooth scan permission not granted."))
            }
            val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            val adapter = bm?.adapter
            if (adapter == null || !adapter.isEnabled) {
                return@withContext Result.failure(IllegalStateException("Bluetooth is turned off."))
            }
            val scanner = adapter.bluetoothLeScanner
                ?: return@withContext Result.failure(IllegalStateException("BLE scanner unavailable."))

            val found = LinkedHashMap<String, BleTrackerItem>()
            val cb = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    val addr = result.device?.address ?: return
                    val rec = result.scanRecord
                    val mfg = rec?.manufacturerSpecificData
                    val uuids = rec?.serviceUuids.orEmpty()

                    val vendorHint = when {
                        mfg?.get(0x004C) != null -> "Apple FindMy / AirTag?"
                        mfg?.get(0x0075) != null -> "Samsung Device / SmartTag?"
                        uuids.any { it == TILE_UUID } -> "Tile Tracker"
                        uuids.any { it == GOOGLE_FMD_UUID } -> "Google Find My Device"
                        else -> return // focus on known tracker beacon signatures
                    }

                    val count = synchronized(seenCounts) {
                        val c = (seenCounts[addr] ?: 0) + 1
                        seenCounts[addr] = c
                        c
                    }
                    val item = BleTrackerItem(
                        address = addr,
                        name = rec?.deviceName?.takeIf { it.isNotBlank() } ?: "BLE Beacon",
                        vendorHint = vendorHint,
                        rssi = result.rssi,
                        seenCount = count,
                        lastSeenMs = System.currentTimeMillis(),
                        isSuspicious = count >= 3
                    )
                    synchronized(found) { found[addr] = item }
                }
            }

            try {
                scanner.startScan(cb)
                delay(durationMs)
                scanner.stopScan(cb)
                val list = synchronized(found) {
                    found.values.sortedWith(
                        compareByDescending<BleTrackerItem> { it.isSuspicious }
                            .thenByDescending { it.seenCount }
                            .thenByDescending { it.rssi }
                    )
                }
                Result.success(list)
            } catch (e: Exception) {
                try { scanner.stopScan(cb) } catch (_: Exception) {}
                Result.failure(e)
            }
        }

    companion object {
        private val TILE_UUID = ParcelUuid(UUID.fromString("0000FEED-0000-1000-8000-00805F9B34FB"))
        private val GOOGLE_FMD_UUID = ParcelUuid(UUID.fromString("0000FE2C-0000-1000-8000-00805F9B34FB"))
    }
}
