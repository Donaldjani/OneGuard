package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.TlsInspectionReport
import com.oneguard.netsec.data.TracerouteReport
import com.oneguard.netsec.data.WhoisReport
import com.oneguard.netsec.security.MultiStreamDownloadReport
import com.oneguard.netsec.security.MultiStreamSpeedReport
import com.oneguard.netsec.security.ProxyProtocol
import com.oneguard.netsec.security.ResidentialProxyTestReport
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.LatencySparkline
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun DiagnosticsScreen(
    tlsReport: TlsInspectionReport?,
    tlsLoading: Boolean,
    pingReport: PingReport?,
    pingRunning: Boolean,
    tracerouteReport: TracerouteReport?,
    tracerouteRunning: Boolean,
    dnsCompareReport: DnsCompareReport?,
    dnsCompareLoading: Boolean,
    multiSpeedReport: MultiStreamSpeedReport?,
    downloadReport: MultiStreamDownloadReport?,
    proxyReport: ResidentialProxyTestReport?,
    proxyTesting: Boolean,
    publicIpReport: PublicIpReport?,
    headerReport: HeaderAuditReport?,
    whoisReport: WhoisReport?,
    ipHeaderLoading: Boolean,
    linkHealth: LinkHealthSnapshot = LinkHealthSnapshot(),
    dualLinkEnabled: Boolean = true,
    onToggleDualLink: (Boolean) -> Unit = {},
    onInspectTls: (String, Int) -> Unit,
    onRunPing: (String) -> Unit,
    onRunTraceroute: (String) -> Unit,
    onCompareDns: (String) -> Unit,
    onRunMultiSpeed: (Int) -> Unit,
    onDownloadMultiStream: (String, Int, Int) -> Unit,
    onTestProxy: (ProxyProtocol, String, Int, String, String) -> Unit,
    onCheckCurrentExit: () -> Unit,
    onCheckPublicIp: () -> Unit,
    onAuditHeaders: (String) -> Unit,
    onLookupWhois: (String) -> Unit
) {
    val tabLabels = listOf("Speed / DL", "Residential", "TLS", "Ping", "Trace", "DNS", "IP / WHOIS")
    var tab by remember { mutableIntStateOf(0) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background)
            .padding(horizontal = 16.dp)
            .padding(top = 16.dp)
    ) {
        Text("Tools & Speed", color = GuardColors.TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
        Text("Multi-stream downloads, residential exit check & net diagnostics", color = GuardColors.TextSecondary, fontSize = 12.sp)
        Spacer(Modifier.height(10.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            tabLabels.forEachIndexed { idx, label ->
                FilterChip(
                    selected = tab == idx,
                    onClick = { tab = idx },
                    label = { Text(label, fontSize = 11.sp, fontWeight = if (tab == idx) FontWeight.Bold else FontWeight.Medium) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = GuardColors.SafeBg,
                        selectedLabelColor = GuardColors.Safe,
                        labelColor = GuardColors.TextSecondary
                    )
                )
            }
        }
        Spacer(Modifier.height(8.dp))

        when (tab) {
            0 -> MultiStreamSpeedAndDownloadTab(
                speedReport = multiSpeedReport,
                dlReport = downloadReport,
                linkHealth = linkHealth,
                dualLinkEnabled = dualLinkEnabled,
                onToggleDualLink = onToggleDualLink,
                onRunSpeed = onRunMultiSpeed,
                onDownload = onDownloadMultiStream
            )
            1 -> ResidentialExitTab(proxyReport, proxyTesting, onTestProxy, onCheckCurrentExit)
            2 -> TlsInspectorTab(tlsReport, tlsLoading, onInspectTls)
            3 -> PingTab(pingReport, pingRunning, onRunPing)
            4 -> TracerouteTab(tracerouteReport, tracerouteRunning, onRunTraceroute)
            5 -> DnsCompareTab(dnsCompareReport, dnsCompareLoading, onCompareDns)
            6 -> IpHeadersWhoisTab(publicIpReport, headerReport, whoisReport, ipHeaderLoading, onCheckPublicIp, onAuditHeaders, onLookupWhois)
        }
    }
}

@Composable
private fun MultiStreamSpeedAndDownloadTab(
    speedReport: MultiStreamSpeedReport?,
    dlReport: MultiStreamDownloadReport?,
    linkHealth: LinkHealthSnapshot,
    dualLinkEnabled: Boolean,
    onToggleDualLink: (Boolean) -> Unit,
    onRunSpeed: (Int) -> Unit,
    onDownload: (String, Int, Int) -> Unit
) {
    var streamCount by remember { mutableIntStateOf(4) }
    var throttleMbps by remember { mutableIntStateOf(0) } // 0 = Unlimited
    var urlInput by remember { mutableStateOf("") }

    val linkBadgeLabel = when {
        linkHealth.dualLinkReady && dualLinkEnabled -> "Wi-Fi + 5G/4G BONDED"
        linkHealth.dualLinkReady -> "DUAL-LINK STANDBY"
        linkHealth.wifiAvailable -> "Wi-Fi only"
        linkHealth.cellularAvailable -> "5G/4G only"
        else -> "Offline"
    }
    val linkBadgeLevel = when {
        linkHealth.dualLinkReady && dualLinkEnabled -> RiskLevel.SAFE
        linkHealth.wifiAvailable || linkHealth.cellularAvailable -> RiskLevel.INFO
        else -> RiskLevel.CRITICAL
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard(
                borderColor = if (linkHealth.dualLinkReady && dualLinkEnabled) GuardColors.Safe.copy(alpha = 0.55f) else GuardColors.Border
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Dual-Link Network Bonding", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = if (linkHealth.dualLinkReady && dualLinkEnabled) "Wi-Fi + active 5G/4G SIM streams run concurrently"
                            else if (dualLinkEnabled) "Waiting for both Wi-Fi & Cellular to be up"
                            else "Paused — streams use default route only",
                            color = GuardColors.TextSecondary,
                            fontSize = 10.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    RiskBadge(linkBadgeLabel, linkBadgeLevel)
                }
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Combine Wi-Fi + Cellular", color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Switch(
                        checked = dualLinkEnabled,
                        onCheckedChange = onToggleDualLink,
                        colors = SwitchDefaults.colors(checkedThumbColor = GuardColors.Background, checkedTrackColor = GuardColors.Safe)
                    )
                }
                Text(
                    text = buildString {
                        if (linkHealth.wifiAvailable) {
                            append("Wi-Fi: ${linkHealth.wifiInterface.ifBlank { "up" }} (~${linkHealth.wifiDownMbps} Mbps est.)")
                        } else append("Wi-Fi: off")
                        append("  ·  ")
                        if (linkHealth.cellularAvailable) {
                            append("5G/4G: ${linkHealth.cellularInterface.ifBlank { "up" }} (~${linkHealth.cellularDownMbps} Mbps est.)")
                        } else append("5G/4G: sleeping/off")
                    },
                    color = GuardColors.Info,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Medium
                )
                if (linkHealth.cellularNote.isNotBlank() && !linkHealth.dualLinkReady) {
                    Spacer(Modifier.height(2.dp))
                    Text(linkHealth.cellularNote, color = GuardColors.Warning, fontSize = 9.sp)
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "Hardware note: DSDS phones (OnePlus 11) keep 1 active data SIM + Wi-Fi simultaneously (not both SIMs at once). System-wide bonding across other apps requires an external server (see Pro Suite → OpenMPTCProuter).",
                    color = GuardColors.TextMuted,
                    fontSize = 9.sp,
                    lineHeight = 13.sp
                )
            }
        }

        item {
            GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.45f)) {
                Text("High-Throughput Multi-Stream Speed Test", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text("Saturates Wi-Fi 6 + active 5G NR / 4G bandwidth using concurrent HTTPS streams.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Streams:", color = GuardColors.TextSecondary, fontSize = 12.sp)
                    listOf(1, 2, 4, 6, 8).forEach { n ->
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (streamCount == n) GuardColors.SafeBg else GuardColors.SurfaceElevated)
                                .clickable { streamCount = n }
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Text("${n}x", color = if (streamCount == n) GuardColors.Safe else GuardColors.TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onRunSpeed(streamCount) },
                    enabled = speedReport?.running != true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                ) {
                    if (speedReport?.running == true) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        Spacer(Modifier.width(8.dp))
                        Text("Testing ${speedReport.streamCount} parallel streams…", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    } else {
                        Text("Run ${streamCount}-Stream Speed Test", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                }

                if (speedReport != null) {
                    Spacer(Modifier.height(10.dp))
                    LinearProgressIndicator(
                        progress = { speedReport.progress },
                        modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                        color = if (speedReport.error.isNotBlank()) GuardColors.Critical else GuardColors.Safe,
                        trackColor = GuardColors.Border
                    )
                    Spacer(Modifier.height(8.dp))
                    val latText = if (speedReport.latencyMs >= 0.0) "${"%.0f".format(speedReport.latencyMs)} ms" else "—"
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Bottom) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("${"%.1f".format(speedReport.aggregateMbps)} Mbps", color = if (speedReport.error.isNotBlank()) GuardColors.Critical else GuardColors.Safe, fontSize = 26.sp, fontWeight = FontWeight.ExtraBold)
                                if (speedReport.dualLinkBonded) {
                                    RiskBadge("DUAL-LINK", RiskLevel.SAFE)
                                }
                            }
                            Text("Peak: ${"%.1f".format(speedReport.peakMbps)} Mbps · Latency: $latText · ${speedReport.serverLabel}", color = GuardColors.TextSecondary, fontSize = 11.sp)
                            if (speedReport.wifiMbps > 0.0 || speedReport.cellularMbps > 0.0) {
                                Text(
                                    text = "Wi-Fi: ${"%.1f".format(speedReport.wifiMbps)} Mbps  ·  5G/4G: ${"%.1f".format(speedReport.cellularMbps)} Mbps",
                                    color = GuardColors.Info,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            if (speedReport.bondingNote.isNotBlank()) {
                                Text(
                                    text = speedReport.bondingNote,
                                    color = if (speedReport.dualLinkBonded) GuardColors.Safe else GuardColors.TextMuted,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        Text("${"%.1f".format(speedReport.totalBytes / 1_048_576.0)} MB", color = GuardColors.Info, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    if (speedReport.error.isNotBlank()) {
                        Spacer(Modifier.height(4.dp))
                        Text(speedReport.error, color = GuardColors.Critical, fontSize = 11.sp)
                    }
                    if (speedReport.streams.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        HorizontalDivider(color = GuardColors.Border)
                        Spacer(Modifier.height(6.dp))
                        speedReport.streams.forEach { st ->
                            val frac = if (st.totalBytes > 0) (st.downloadedBytes.toFloat() / st.totalBytes).coerceIn(0f, 1f) else 0f
                            val ifaceColor = when (st.interfaceLabel) {
                                "Wi-Fi" -> GuardColors.Safe
                                "5G/4G" -> GuardColors.Info
                                else -> GuardColors.TextMuted
                            }
                            Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text("S${st.streamIndex}", color = GuardColors.TextMuted, fontSize = 10.sp, modifier = Modifier.width(20.dp))
                                Text(st.interfaceLabel, color = ifaceColor, fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.width(42.dp))
                                LinearProgressIndicator(
                                    progress = { frac },
                                    modifier = Modifier.weight(1f).height(5.dp).clip(RoundedCornerShape(3.dp)),
                                    color = ifaceColor,
                                    trackColor = GuardColors.Border
                                )
                                Text("${"%.1f".format(st.mbps)} Mbps", color = GuardColors.TextSecondary, fontSize = 10.sp, modifier = Modifier.width(64.dp).padding(start = 6.dp))
                            }
                        }
                    }
                }
            }
        }

        // Parallel File Downloader
        item {
            GlassCard {
                Text("Multi-Stream Range File Downloader", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text("Splits Range-capable files across $streamCount parallel HTTPS connections.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    placeholder = { Text("https://example.com/file.zip", fontSize = 12.sp, color = GuardColors.TextMuted) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = GuardColors.Info,
                        unfocusedBorderColor = GuardColors.Border,
                        focusedTextColor = GuardColors.TextPrimary,
                        unfocusedTextColor = GuardColors.TextPrimary
                    )
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Speed Cap:", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    listOf(0 to "Max", 50 to "50M", 25 to "25M", 10 to "10M", 5 to "5M", 2 to "2M", 1 to "1M").forEach { (cap, label) ->
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (throttleMbps == cap) GuardColors.InfoBg else GuardColors.SurfaceElevated)
                                .clickable { throttleMbps = cap }
                                .padding(horizontal = 9.dp, vertical = 5.dp)
                        ) {
                            Text(
                                text = label,
                                color = if (throttleMbps == cap) GuardColors.Info else GuardColors.TextSecondary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Uses parallel Range chunks + 64KB buffers to maximize available bandwidth (carrier/server caps cannot be bypassed outside the device).",
                    color = GuardColors.TextMuted,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { if (urlInput.isNotBlank()) onDownload(urlInput, streamCount, throttleMbps) },
                    enabled = dlReport?.running != true && urlInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                ) {
                    val capTxt = if (throttleMbps > 0) " · cap ${throttleMbps} Mbps" else " · Max speed"
                    Text(if (dlReport?.running == true) "Downloading (${dlReport.streamCount} streams)…" else "Download ($streamCount streams$capTxt)", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
                if (dlReport != null) {
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(
                        progress = { dlReport.progress },
                        modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                        color = GuardColors.Info,
                        trackColor = GuardColors.Border
                    )
                    Spacer(Modifier.height(6.dp))
                    KeyValueRow("Throughput", "${"%.1f".format(dlReport.aggregateMbps)} Mbps (${dlReport.streamCount} stream(s))" + if (dlReport.dualLinkBonded) " · Dual-Link" else "")
                    if (dlReport.wifiMbps > 0.0 || dlReport.cellularMbps > 0.0) {
                        KeyValueRow("By Radio", "Wi-Fi: ${"%.1f".format(dlReport.wifiMbps)} Mbps · 5G/4G: ${"%.1f".format(dlReport.cellularMbps)} Mbps", GuardColors.Info)
                    }
                    if (dlReport.bondingNote.isNotBlank()) {
                        Text(dlReport.bondingNote, color = if (dlReport.dualLinkBonded) GuardColors.Safe else GuardColors.TextMuted, fontSize = 10.sp)
                    }
                    KeyValueRow("Downloaded", "${"%.2f".format(dlReport.downloadedBytes / 1_048_576.0)} MB" + if (dlReport.totalBytes > 0) " / ${"%.2f".format(dlReport.totalBytes / 1_048_576.0)} MB" else "")
                    if (dlReport.streams.size > 1) {
                        Spacer(Modifier.height(4.dp))
                        dlReport.streams.forEach { st ->
                            val frac = if (st.totalBytes > 0) (st.downloadedBytes.toFloat() / st.totalBytes).coerceIn(0f, 1f) else 0f
                            val ifaceColor = when (st.interfaceLabel) {
                                "Wi-Fi" -> GuardColors.Safe
                                "5G/4G" -> GuardColors.Info
                                else -> GuardColors.TextMuted
                            }
                            Row(modifier = Modifier.fillMaxWidth().padding(vertical = 1.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text("S${st.streamIndex}", color = GuardColors.TextMuted, fontSize = 10.sp, modifier = Modifier.width(20.dp))
                                Text(st.interfaceLabel, color = ifaceColor, fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.width(42.dp))
                                LinearProgressIndicator(
                                    progress = { frac },
                                    modifier = Modifier.weight(1f).height(4.dp).clip(RoundedCornerShape(2.dp)),
                                    color = ifaceColor,
                                    trackColor = GuardColors.Border
                                )
                                Text("${"%.1f".format(st.mbps)} Mbps", color = GuardColors.TextSecondary, fontSize = 10.sp, modifier = Modifier.width(64.dp).padding(start = 6.dp))
                            }
                        }
                    }
                    if (dlReport.success && dlReport.savedPath.isNotBlank()) {
                        Text("Saved: ${dlReport.savedPath}", color = GuardColors.Safe, fontSize = 10.sp)
                    }
                    if (dlReport.error.isNotBlank()) {
                        Text(dlReport.error, color = GuardColors.Critical, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun ResidentialExitTab(
    report: ResidentialProxyTestReport?,
    testing: Boolean,
    onTestProxy: (ProxyProtocol, String, Int, String, String) -> Unit,
    onCheckCurrentExit: () -> Unit
) {
    var proto by remember { mutableStateOf(ProxyProtocol.SOCKS5) }
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("1080") }
    var user by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard(borderColor = GuardColors.Warning.copy(alpha = 0.45f), containerColor = GuardColors.WarningBg.copy(alpha = 0.28f)) {
                Text("About Residential VPN Exit Nodes", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text(
                    "OneGuard never bundles hidden or untrusted free proxies. A true residential VPN requires routing through your own home exit server (e.g. Raspberry Pi / router running SOCKS5, HTTP, or WireGuard) or your own residential proxy provider credentials.",
                    color = GuardColors.TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }

        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Check Current Exit IP Type", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Detects if your current IP looks Residential or Datacenter.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                    OutlinedButton(onClick = onCheckCurrentExit, enabled = !testing, shape = RoundedCornerShape(10.dp), border = BorderStroke(1.dp, GuardColors.Safe)) {
                        Text("Check", color = GuardColors.Safe, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        item {
            GlassCard {
                Text("Test Self-Hosted / Custom Residential Proxy", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ProxyProtocol.entries.forEach { p ->
                        FilterChip(
                            selected = proto == p,
                            onClick = { proto = p },
                            label = { Text(p.label, fontSize = 11.sp) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = GuardColors.InfoBg, selectedLabelColor = GuardColors.Info)
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text("Proxy Host / IP", fontSize = 11.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1.7f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter { ch -> ch.isDigit() } },
                        label = { Text("Port", fontSize = 11.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(0.8f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = user,
                        onValueChange = { user = it },
                        label = { Text("Username (optional)", fontSize = 11.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    OutlinedTextField(
                        value = pass,
                        onValueChange = { pass = it },
                        label = { Text("Password", fontSize = 11.sp) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onTestProxy(proto, host, port.toIntOrNull() ?: 0, user, pass) },
                    enabled = !testing && host.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                ) {
                    if (testing) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                    else Text("Verify Residential Exit Proxy", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }

        if (report != null && report.tested) {
            item {
                GlassCard(borderColor = if (report.success && report.isLikelyResidential) GuardColors.Safe else if (report.success) GuardColors.Warning else GuardColors.Critical) {
                    if (!report.success) {
                        Text("Proxy Test Failed", color = GuardColors.Critical, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(report.error, color = GuardColors.TextSecondary, fontSize = 12.sp)
                    } else {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(report.exitIp, color = GuardColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold)
                            RiskBadge(if (report.isLikelyResidential) "RESIDENTIAL" else "DATACENTER", if (report.isLikelyResidential) RiskLevel.SAFE else RiskLevel.WARNING)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(report.summary, color = GuardColors.TextSecondary, fontSize = 12.sp)
                        Spacer(Modifier.height(6.dp))
                        KeyValueRow("ISP", report.isp.ifBlank { "—" })
                        KeyValueRow("Location", listOf(report.city, report.country).filter { it.isNotBlank() }.joinToString(", ").ifBlank { "—" })
                        KeyValueRow("Latency", "${report.latencyMs} ms")
                    }
                }
            }
        }
    }
}

@Composable
private fun TlsInspectorTab(report: TlsInspectionReport?, loading: Boolean, onInspect: (String, Int) -> Unit) {
    var host by remember { mutableStateOf("cloudflare.com") }
    LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            GlassCard {
                Text("Inspect SSL / TLS Certificate", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = host, onValueChange = { host = it }, placeholder = { Text("hostname.com", fontSize = 12.sp, color = GuardColors.TextMuted) },
                        singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    Button(onClick = { onInspect(host, 443) }, enabled = !loading && host.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        if (loading) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Inspect", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
        if (report != null) {
            if (!report.success) {
                item { GlassCard(borderColor = GuardColors.Critical) { Text("TLS Inspection Failed", color = GuardColors.Critical, fontSize = 13.sp, fontWeight = FontWeight.Bold); Text(report.error, color = GuardColors.TextSecondary, fontSize = 12.sp) } }
            } else {
                item {
                    val gradeColor = when (report.grade) { "A+", "A" -> GuardColors.Safe; "B", "C" -> GuardColors.Warning; else -> GuardColors.Critical }
                    GlassCard(borderColor = gradeColor.copy(alpha = 0.5f)) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("${report.host}:${report.port}", color = GuardColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                                Text("${report.protocol} · ${report.cipherSuite}", color = GuardColors.TextSecondary, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                            Spacer(Modifier.width(10.dp))
                            Box(modifier = Modifier.size(50.dp).clip(RoundedCornerShape(12.dp)).background(gradeColor.copy(alpha = 0.16f)), contentAlignment = Alignment.Center) {
                                Text(report.grade, color = gradeColor, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        KeyValueRow("Chain Trusted", if (report.chainTrusted) "Yes" else "NO", if (report.chainTrusted) GuardColors.Safe else GuardColors.Critical)
                        KeyValueRow("Hostname Verified", if (report.hostnameVerified) "Yes" else "NO", if (report.hostnameVerified) GuardColors.Safe else GuardColors.Critical)
                    }
                }
                items(report.warnings) { w -> FindingRow(w) }
                items(report.certificates) { cert ->
                    GlassCard {
                        Text("Certificate", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        KeyValueRow("Subject", cert.subject)
                        KeyValueRow("Issuer", cert.issuer)
                        KeyValueRow("Expires", "${NetUtils.formatDateTime(cert.validTo)} (${cert.daysRemaining}d)", if (cert.daysRemaining < 0) GuardColors.Critical else if (cert.daysRemaining <= 14) GuardColors.Warning else GuardColors.Safe)
                        KeyValueRow("Public Key", cert.keyInfo)
                        KeyValueRow("Signature", cert.signatureAlgorithm)
                        if (cert.sans.isNotEmpty()) Text("SANs: ${cert.sans.joinToString(", ")}", color = GuardColors.TextMuted, fontSize = 10.sp)
                        Text("SHA-256: ${cert.sha256Fingerprint}", color = GuardColors.TextMuted, fontSize = 9.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun PingTab(report: PingReport?, running: Boolean, onRunPing: (String) -> Unit) {
    var host by remember { mutableStateOf("1.1.1.1") }
    LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            GlassCard {
                Text("Ping / Latency & Jitter", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = host, onValueChange = { host = it }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Safe, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                    Button(onClick = { onRunPing(host) }, enabled = !running && host.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) {
                        if (running) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Ping", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("1.1.1.1", "9.9.9.9", "8.8.8.8", "google.com").forEach { preset ->
                        AssistChip(onClick = { host = preset; onRunPing(preset) }, label = { Text(preset, fontSize = 11.sp, color = GuardColors.TextSecondary) })
                    }
                }
            }
        }
        item {
            GlassCard {
                LatencySparkline(samples = report?.samples.orEmpty())
                if (report != null) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    KeyValueRow("Loss", "${"%.0f".format(report.lossPercent)}% (${report.received}/${report.transmitted})", if (report.lossPercent > 0) GuardColors.Warning else GuardColors.Safe)
                    KeyValueRow("Min / Avg / Max", "${"%.1f".format(report.minMs)} / ${"%.1f".format(report.avgMs)} / ${"%.1f".format(report.maxMs)} ms")
                    KeyValueRow("Jitter", "${"%.1f".format(report.jitterMs)} ms", if (report.jitterMs > 25) GuardColors.Warning else GuardColors.Safe)
                }
            }
        }
        if (report != null && report.samples.isNotEmpty()) {
            items(report.samples) { s ->
                GlassCard {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Seq #${s.seq} · ${s.method}", color = GuardColors.TextSecondary, fontSize = 12.sp)
                        Text(if (s.success) "${"%.1f".format(s.rttMs)} ms" else "Timeout", color = if (s.success) GuardColors.Safe else GuardColors.Critical, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
private fun TracerouteTab(report: TracerouteReport?, running: Boolean, onRunTrace: (String) -> Unit) {
    var host by remember { mutableStateOf("1.1.1.1") }
    LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            GlassCard {
                Text("Non-Root Traceroute (TTL Ping)", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text("Traces hop-by-hop routing path up to 14 hops.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = host, onValueChange = { host = it }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                    Button(onClick = { onRunTrace(host) }, enabled = !running && host.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        if (running) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Trace", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
        if (report != null) {
            if (report.error.isNotBlank()) {
                item { GlassCard(borderColor = GuardColors.Critical) { Text(report.error, color = GuardColors.Critical, fontSize = 12.sp) } }
            }
            items(report.hops) { h ->
                GlassCard(borderColor = if (h.reachedTarget) GuardColors.Safe.copy(alpha = 0.55f) else GuardColors.Border) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Hop ${h.hop}  ·  ${h.ip}", color = if (h.ip == "*") GuardColors.TextMuted else GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = if (h.rttMs != null) "${"%.1f".format(h.rttMs)} ms" else "* * *",
                            color = if (h.reachedTarget) GuardColors.Safe else if (h.rttMs != null) GuardColors.Info else GuardColors.TextMuted,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DnsCompareTab(report: DnsCompareReport?, loading: Boolean, onCompare: (String) -> Unit) {
    var domain by remember { mutableStateOf("example.com") }
    LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            GlassCard {
                Text("Multi-Resolver DNS Compare", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text("Compares System DNS vs encrypted Cloudflare & Quad9 DoH.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = domain, onValueChange = { domain = it }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                    Button(onClick = { onCompare(domain) }, enabled = !loading && domain.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        if (loading) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Compare", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
        if (report != null) {
            item {
                GlassCard(borderColor = if (report.consistent) GuardColors.Safe.copy(alpha = 0.5f) else GuardColors.Critical.copy(alpha = 0.6f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RiskBadge(if (report.consistent) "CONSISTENT" else "MISMATCH", if (report.consistent) RiskLevel.SAFE else RiskLevel.CRITICAL)
                        Spacer(Modifier.width(8.dp))
                        Text(report.domain, color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(report.summary, color = GuardColors.TextSecondary, fontSize = 12.sp)
                }
            }
            items(report.entries) { entry ->
                GlassCard {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${entry.resolverName} (${entry.method})", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("${entry.latencyMs} ms", color = GuardColors.Info, fontSize = 12.sp)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(if (entry.answers.isNotEmpty()) entry.answers.joinToString("\n") else entry.error.ifBlank { "No A records" }, color = if (entry.answers.isNotEmpty()) GuardColors.Safe else GuardColors.Critical, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun IpHeadersWhoisTab(
    ipReport: PublicIpReport?,
    headerReport: HeaderAuditReport?,
    whoisReport: WhoisReport?,
    loading: Boolean,
    onCheckIp: () -> Unit,
    onAuditHeaders: (String) -> Unit,
    onLookupWhois: (String) -> Unit
) {
    var urlInput by remember { mutableStateOf("https://cloudflare.com") }
    var whoisInput by remember { mutableStateOf("oneplus.com") }

    LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Public IP & DNS Leak Check", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Exit IP, ISP/ASN & DNS encryption status.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                    Button(onClick = onCheckIp, enabled = !loading, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) {
                        Text("Check", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (ipReport != null) {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    if (ipReport.success) {
                        KeyValueRow("Public IP", ipReport.ip, GuardColors.Info)
                        if (ipReport.city.isNotBlank() || ipReport.country.isNotBlank()) KeyValueRow("Location", listOf(ipReport.city, ipReport.region, ipReport.country).filter { it.isNotBlank() }.joinToString(", "))
                        if (ipReport.isp.isNotBlank()) KeyValueRow("ISP / ASN", "${ipReport.isp} ${ipReport.asn}".trim())
                    } else Text(ipReport.error, color = GuardColors.Critical, fontSize = 12.sp)
                    KeyValueRow("Private DNS", ipReport.privateDnsMode)
                    KeyValueRow("Active DNS", ipReport.systemDns.joinToString(", ").ifEmpty { "None" })
                    Text(ipReport.leakSummary, color = riskColor(ipReport.leakLevel), fontSize = 11.sp)
                }
            }
        }

        item {
            GlassCard {
                Text("WHOIS / RDAP Domain Lookup", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = whoisInput, onValueChange = { whoisInput = it }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                    Button(onClick = { onLookupWhois(whoisInput) }, enabled = !loading && whoisInput.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        Text("Lookup", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (whoisReport != null) {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    if (!whoisReport.success) {
                        Text(whoisReport.error, color = GuardColors.Critical, fontSize = 12.sp)
                    } else {
                        KeyValueRow("Registrar", whoisReport.registrar)
                        if (whoisReport.created.isNotBlank()) KeyValueRow("Created", whoisReport.created)
                        if (whoisReport.updated.isNotBlank()) KeyValueRow("Updated", whoisReport.updated)
                        if (whoisReport.expires.isNotBlank()) KeyValueRow("Expires", whoisReport.expires)
                        if (whoisReport.nameservers.isNotEmpty()) Text("NS: ${whoisReport.nameservers.joinToString(", ")}", color = GuardColors.TextMuted, fontSize = 10.sp)
                    }
                }
            }
        }

        item {
            GlassCard {
                Text("HTTP Security Header Audit", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = urlInput, onValueChange = { urlInput = it }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                    Button(onClick = { onAuditHeaders(urlInput) }, enabled = !loading && urlInput.isNotBlank(), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        Text("Audit", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (headerReport != null) {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    if (headerReport.error.isNotBlank()) Text(headerReport.error, color = GuardColors.Critical, fontSize = 12.sp)
                    else {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("HTTP ${headerReport.statusCode}", color = GuardColors.TextSecondary, fontSize = 12.sp)
                            RiskBadge("SCORE ${headerReport.score}/100", if (headerReport.score >= 70) RiskLevel.SAFE else if (headerReport.score >= 45) RiskLevel.WARNING else RiskLevel.CRITICAL)
                        }
                        Spacer(Modifier.height(6.dp))
                        headerReport.items.forEach { item ->
                            Column(modifier = Modifier.padding(vertical = 3.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(item.header, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                    RiskBadge(if (item.value != null) "SET" else "MISSING", item.status)
                                }
                                Text(item.note, color = GuardColors.TextMuted, fontSize = 10.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}
