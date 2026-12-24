package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.OpenPortResult
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.ScanHistoryEntry
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun LanScannerScreen(
    subnetLabel: String,
    devices: List<LanDevice>,
    scanning: Boolean,
    progress: Float,
    portScanningIp: String?,
    customPortResult: LanDevice?,
    history: List<ScanHistoryEntry>,
    onScanLan: () -> Unit,
    onScanPorts: (String, Boolean) -> Unit,
    onSaveDeviceMeta: (String, String, Boolean) -> Unit
) {
    var editingDevice by remember { mutableStateOf<LanDevice?>(null) }
    var customIpInput by remember { mutableStateOf("") }
    val lanHistory = remember(history) { history.filter { it.kind == "LAN" }.take(5) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "LAN & Port Scanner",
                        color = GuardColors.TextPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = subnetLabel,
                        color = GuardColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Button(
                    onClick = onScanLan,
                    enabled = !scanning,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = GuardColors.Safe,
                        contentColor = GuardColors.Background
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                ) {
                    if (scanning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            color = GuardColors.Background,
                            strokeWidth = 2.dp
                        )
                    } else {
                        Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(16.dp))
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(if (scanning) "Scanning" else "Scan LAN", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }

        if (scanning) {
            item {
                GlassCard {
                    Text(
                        text = "Sweeping subnet via ICMP, TCP probes & UPnP SSDP… ${(progress * 100).toInt()}%",
                        color = GuardColors.Info,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(
                        progress = { progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = GuardColors.Safe,
                        trackColor = GuardColors.Border
                    )
                }
            }
        }

        // Custom Host Port Scanner
        item {
            GlassCard {
                Text(
                    text = "Direct Port Scanner",
                    color = GuardColors.TextPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = customIpInput,
                        onValueChange = { customIpInput = it },
                        placeholder = { Text("e.g. 192.168.1.1", fontSize = 12.sp, color = GuardColors.TextMuted) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = GuardColors.Info,
                            unfocusedBorderColor = GuardColors.Border,
                            focusedTextColor = GuardColors.TextPrimary,
                            unfocusedTextColor = GuardColors.TextPrimary
                        )
                    )
                    Button(
                        onClick = {
                            if (customIpInput.isNotBlank()) {
                                onScanPorts(customIpInput.trim(), true)
                            }
                        },
                        enabled = portScanningIp == null && customIpInput.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = GuardColors.Info,
                            contentColor = GuardColors.Background
                        )
                    ) {
                        Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Scan", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (customPortResult != null) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "${customPortResult.ip} — ${customPortResult.openPorts.size} open port(s)",
                        color = GuardColors.TextPrimary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(6.dp))
                    if (customPortResult.openPorts.isEmpty()) {
                        Text("No common risky TCP ports responded.", color = GuardColors.Safe, fontSize = 12.sp)
                    } else {
                        customPortResult.openPorts.forEach { port ->
                            PortResultRow(port)
                        }
                    }
                }
            }
        }

        // Discovered devices
        val unknownCount = devices.count { it.isNewUnknown && !it.isTrusted }
        item {
            SectionHeader(
                title = "Discovered Devices (${devices.size})",
                subtitle = if (unknownCount > 0) {
                    "$unknownCount newly seen device(s) flagged — verify & trust known ones"
                } else {
                    "Tap \"Scan Ports\" on any device to inspect exposed services"
                }
            )
        }

        if (devices.isEmpty() && !scanning) {
            item {
                GlassCard {
                    Text(
                        text = "No scan run yet. Tap \"Scan LAN\" above to discover routers, phones, smart TVs, printers, and IoT devices on your Wi-Fi.",
                        color = GuardColors.TextSecondary,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }

        items(devices, key = { it.ip }) { device ->
            LanDeviceCard(
                device = device,
                scanningPorts = portScanningIp == device.ip,
                onScanPorts = { onScanPorts(device.ip, false) },
                onEdit = { editingDevice = device }
            )
        }

        if (lanHistory.isNotEmpty()) {
            item { SectionHeader(title = "Saved LAN Scan History") }
            items(lanHistory, key = { it.id }) { h ->
                GlassCard(borderColor = if (h.flagged) GuardColors.Warning.copy(alpha = 0.5f) else GuardColors.Border) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(h.target, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("${NetUtils.formatDateTime(h.timestampMs)} · ${h.summary}", color = GuardColors.TextMuted, fontSize = 11.sp)
                        }
                        RiskBadge("${h.scoreOrCount} dev", if (h.flagged) RiskLevel.WARNING else RiskLevel.SAFE)
                    }
                }
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }

    editingDevice?.let { dev ->
        var label by remember(dev.ip) { mutableStateOf(dev.customLabel) }
        var trusted by remember(dev.ip) { mutableStateOf(dev.isTrusted) }
        AlertDialog(
            onDismissRequest = { editingDevice = null },
            containerColor = GuardColors.Surface,
            title = {
                Text("Device ${dev.ip}", color = GuardColors.TextPrimary, fontWeight = FontWeight.Bold)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = label,
                        onValueChange = { label = it },
                        label = { Text("Custom Name (e.g. Living Room TV)") },
                        singleLine = true,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = GuardColors.Safe,
                            unfocusedBorderColor = GuardColors.Border,
                            focusedTextColor = GuardColors.TextPrimary,
                            unfocusedTextColor = GuardColors.TextPrimary
                        )
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Mark as Trusted", color = GuardColors.TextPrimary, fontSize = 14.sp)
                        Switch(
                            checked = trusted,
                            onCheckedChange = { trusted = it },
                            colors = SwitchDefaults.colors(checkedThumbColor = GuardColors.Background, checkedTrackColor = GuardColors.Safe)
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onSaveDeviceMeta(dev.ip, label.trim(), trusted)
                        editingDevice = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                ) {
                    Text("Save", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { editingDevice = null }) {
                    Text("Cancel", color = GuardColors.TextSecondary)
                }
            }
        )
    }
}

@Composable
private fun LanDeviceCard(
    device: LanDevice,
    scanningPorts: Boolean,
    onScanPorts: () -> Unit,
    onEdit: () -> Unit
) {
    val icon = when {
        device.isGateway -> Icons.Rounded.Router
        device.isSelf -> Icons.Rounded.Smartphone
        else -> Icons.Rounded.Devices
    }
    val displayName = device.customLabel.ifBlank {
        device.hostname.ifBlank { device.deviceHint }
    }

    GlassCard(
        borderColor = when {
            device.isNewUnknown && !device.isTrusted -> GuardColors.Warning.copy(alpha = 0.65f)
            device.isGateway || device.isSelf -> GuardColors.Safe.copy(alpha = 0.4f)
            else -> GuardColors.Border
        }
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(if (device.isNewUnknown) GuardColors.WarningBg else GuardColors.InfoBg),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (device.isNewUnknown) GuardColors.Warning else GuardColors.Info,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = displayName,
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(Modifier.width(6.dp))
                    when {
                        device.isGateway -> RiskBadge("GATEWAY", RiskLevel.SAFE)
                        device.isSelf -> RiskBadge("YOU", RiskLevel.INFO)
                        device.isNewUnknown && !device.isTrusted -> RiskBadge("UNKNOWN", RiskLevel.WARNING)
                        device.isTrusted -> RiskBadge("TRUSTED", RiskLevel.SAFE)
                    }
                }
                Text(
                    text = "${device.ip} · ${device.deviceHint}" +
                        if (device.latencyMs >= 0 && !device.isSelf) " · ${device.latencyMs}ms" else "",
                    color = GuardColors.TextSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(onClick = onEdit, modifier = Modifier.size(32.dp)) {
                Icon(
                    imageVector = if (device.isTrusted) Icons.Rounded.VerifiedUser else Icons.Rounded.Edit,
                    contentDescription = "Edit device",
                    tint = if (device.isTrusted) GuardColors.Safe else GuardColors.TextMuted,
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = if (device.openPorts.isEmpty()) "Ports not scanned or none open"
                else "${device.openPorts.size} open port(s) found",
                color = if (device.openPorts.any { it.risk == RiskLevel.CRITICAL }) GuardColors.Critical else GuardColors.TextMuted,
                fontSize = 11.sp
            )
            OutlinedButton(
                onClick = onScanPorts,
                enabled = !scanningPorts,
                shape = RoundedCornerShape(9.dp),
                border = BorderStroke(1.dp, GuardColors.BorderBright),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
            ) {
                if (scanningPorts) {
                    CircularProgressIndicator(modifier = Modifier.size(12.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                    Spacer(Modifier.width(6.dp))
                }
                Text(
                    text = if (scanningPorts) "Scanning…" else "Scan Ports",
                    color = GuardColors.Info,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        if (device.openPorts.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            HorizontalDivider(color = GuardColors.Border)
            Spacer(Modifier.height(6.dp))
            device.openPorts.forEach { port ->
                PortResultRow(port)
            }
        }
    }
}

@Composable
private fun PortResultRow(port: OpenPortResult) {
    Column(modifier = Modifier.padding(vertical = 3.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${port.port}/TCP · ${port.service}" + if (port.banner.isNotBlank()) " (${port.banner.take(24)})" else "",
                color = riskColor(port.risk),
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(6.dp))
            RiskBadge(port.risk.name, port.risk)
        }
        Text(
            text = port.advice,
            color = GuardColors.TextMuted,
            fontSize = 10.sp
        )
    }
}
