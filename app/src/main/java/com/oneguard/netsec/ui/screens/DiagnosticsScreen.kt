package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.TlsInspectionReport
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.LatencySparkline
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.SegmentedTabs
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun DiagnosticsScreen(
    tlsReport: TlsInspectionReport?,
    tlsLoading: Boolean,
    pingReport: PingReport?,
    pingRunning: Boolean,
    dnsCompareReport: DnsCompareReport?,
    dnsCompareLoading: Boolean,
    publicIpReport: PublicIpReport?,
    headerReport: HeaderAuditReport?,
    ipHeaderLoading: Boolean,
    onInspectTls: (String, Int) -> Unit,
    onRunPing: (String) -> Unit,
    onCompareDns: (String) -> Unit,
    onCheckPublicIp: () -> Unit,
    onAuditHeaders: (String) -> Unit
) {
    var tab by remember { mutableIntStateOf(0) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background)
            .padding(horizontal = 16.dp)
            .padding(top = 16.dp)
    ) {
        Text(
            text = "Diagnostics",
            color = GuardColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.ExtraBold
        )
        Text(
            text = "TLS inspector, ping/jitter, DNS compare & leak check",
            color = GuardColors.TextSecondary,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(12.dp))
        SegmentedTabs(
            tabs = listOf("TLS", "Ping", "DNS", "IP / Headers"),
            selectedIndex = tab,
            onSelect = { tab = it }
        )
        Spacer(Modifier.height(10.dp))

        when (tab) {
            0 -> TlsInspectorTab(tlsReport, tlsLoading, onInspectTls)
            1 -> PingTab(pingReport, pingRunning, onRunPing)
            2 -> DnsCompareTab(dnsCompareReport, dnsCompareLoading, onCompareDns)
            3 -> IpAndHeadersTab(publicIpReport, headerReport, ipHeaderLoading, onCheckPublicIp, onAuditHeaders)
        }
    }
}

@Composable
private fun TlsInspectorTab(
    report: TlsInspectionReport?,
    loading: Boolean,
    onInspect: (String, Int) -> Unit
) {
    var host by remember { mutableStateOf("cloudflare.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard {
                Text("Inspect SSL / TLS Certificate", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        placeholder = { Text("hostname.com", fontSize = 12.sp, color = GuardColors.TextMuted) },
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
                        onClick = { onInspect(host, 443) },
                        enabled = !loading && host.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                    ) {
                        if (loading) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Inspect", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        if (report != null) {
            if (!report.success) {
                item {
                    GlassCard(borderColor = GuardColors.Critical) {
                        Text("TLS Inspection Failed", color = GuardColors.Critical, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(report.error, color = GuardColors.TextSecondary, fontSize = 12.sp)
                    }
                }
            } else {
                item {
                    val gradeColor = when (report.grade) {
                        "A+", "A" -> GuardColors.Safe
                        "B", "C" -> GuardColors.Warning
                        else -> GuardColors.Critical
                    }
                    GlassCard(borderColor = gradeColor.copy(alpha = 0.5f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "${report.host}:${report.port}",
                                    color = GuardColors.TextPrimary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "${report.protocol} · ${report.cipherSuite}",
                                    color = GuardColors.TextSecondary,
                                    fontSize = 11.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Box(
                                modifier = Modifier
                                    .size(50.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(gradeColor.copy(alpha = 0.16f)),
                                contentAlignment = Alignment.Center
                            ) {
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
                        KeyValueRow(
                            "Expires",
                            "${NetUtils.formatDateTime(cert.validTo)} (${cert.daysRemaining}d)",
                            valueColor = when {
                                cert.daysRemaining < 0 -> GuardColors.Critical
                                cert.daysRemaining <= 14 -> GuardColors.Warning
                                else -> GuardColors.Safe
                            }
                        )
                        KeyValueRow("Public Key", cert.keyInfo)
                        KeyValueRow("Signature", cert.signatureAlgorithm)
                        if (cert.sans.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Text("SANs: ${cert.sans.joinToString(", ")}", color = GuardColors.TextMuted, fontSize = 10.sp)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text("SHA-256: ${cert.sha256Fingerprint}", color = GuardColors.TextMuted, fontSize = 9.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun PingTab(
    report: PingReport?,
    running: Boolean,
    onRunPing: (String) -> Unit
) {
    var host by remember { mutableStateOf("1.1.1.1") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard {
                Text("Ping / Latency & Jitter", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = GuardColors.Safe,
                            unfocusedBorderColor = GuardColors.Border,
                            focusedTextColor = GuardColors.TextPrimary,
                            unfocusedTextColor = GuardColors.TextPrimary
                        )
                    )
                    Button(
                        onClick = { onRunPing(host) },
                        enabled = !running && host.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                    ) {
                        if (running) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Ping", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("1.1.1.1", "9.9.9.9", "8.8.8.8", "google.com").forEach { preset ->
                        AssistChip(
                            onClick = { host = preset; onRunPing(preset) },
                            label = { Text(preset, fontSize = 11.sp, color = GuardColors.TextSecondary) }
                        )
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
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("Seq #${s.seq} · ${s.method}", color = GuardColors.TextSecondary, fontSize = 12.sp)
                        Text(
                            text = if (s.success) "${"%.1f".format(s.rttMs)} ms" else "Timeout",
                            color = if (s.success) GuardColors.Safe else GuardColors.Critical,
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
private fun DnsCompareTab(
    report: DnsCompareReport?,
    loading: Boolean,
    onCompare: (String) -> Unit
) {
    var domain by remember { mutableStateOf("example.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard {
                Text("Multi-Resolver DNS Compare", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text("Compares System DNS vs encrypted Cloudflare & Quad9 DoH to detect ISP tampering.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = domain,
                        onValueChange = { domain = it },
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
                        onClick = { onCompare(domain) },
                        enabled = !loading && domain.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                    ) {
                        if (loading) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Compare", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        if (report != null) {
            item {
                GlassCard(
                    borderColor = if (report.consistent) GuardColors.Safe.copy(alpha = 0.5f) else GuardColors.Critical.copy(alpha = 0.6f)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RiskBadge(
                            if (report.consistent) "CONSISTENT" else "MISMATCH",
                            if (report.consistent) RiskLevel.SAFE else RiskLevel.CRITICAL
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(report.domain, color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(report.summary, color = GuardColors.TextSecondary, fontSize = 12.sp)
                }
            }

            items(report.entries) { entry ->
                GlassCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("${entry.resolverName} (${entry.method})", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("${entry.latencyMs} ms", color = GuardColors.Info, fontSize = 12.sp)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (entry.answers.isNotEmpty()) entry.answers.joinToString("\n") else entry.error.ifBlank { "No A records" },
                        color = if (entry.answers.isNotEmpty()) GuardColors.Safe else GuardColors.Critical,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun IpAndHeadersTab(
    ipReport: PublicIpReport?,
    headerReport: HeaderAuditReport?,
    loading: Boolean,
    onCheckIp: () -> Unit,
    onAuditHeaders: (String) -> Unit
) {
    var urlInput by remember { mutableStateOf("https://cloudflare.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            GlassCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Public IP & DNS Leak Check", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Checks exit IP, ISP/ASN & DNS encryption posture.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                    Button(
                        onClick = onCheckIp,
                        enabled = !loading,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                    ) {
                        Text("Check", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (ipReport != null) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    if (ipReport.success) {
                        KeyValueRow("Public IP", ipReport.ip, GuardColors.Info)
                        if (ipReport.city.isNotBlank() || ipReport.country.isNotBlank()) {
                            KeyValueRow("Location", listOf(ipReport.city, ipReport.region, ipReport.country).filter { it.isNotBlank() }.joinToString(", "))
                        }
                        if (ipReport.isp.isNotBlank()) {
                            KeyValueRow("ISP / ASN", "${ipReport.isp} ${ipReport.asn}".trim())
                        }
                    } else {
                        Text(ipReport.error, color = GuardColors.Critical, fontSize = 12.sp)
                    }
                    KeyValueRow("Private DNS", ipReport.privateDnsMode)
                    KeyValueRow("Active DNS", ipReport.systemDns.joinToString(", ").ifEmpty { "None" })
                    Spacer(Modifier.height(4.dp))
                    Text(ipReport.leakSummary, color = riskColor(ipReport.leakLevel), fontSize = 11.sp)
                }
            }
        }

        item {
            GlassCard {
                Text("HTTP Security Header Audit", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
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
                        onClick = { onAuditHeaders(urlInput) },
                        enabled = !loading && urlInput.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                    ) {
                        Text("Audit", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (headerReport != null) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    if (headerReport.error.isNotBlank()) {
                        Text(headerReport.error, color = GuardColors.Critical, fontSize = 12.sp)
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("HTTP ${headerReport.statusCode}", color = GuardColors.TextSecondary, fontSize = 12.sp)
                            RiskBadge("SCORE ${headerReport.score}/100", if (headerReport.score >= 70) RiskLevel.SAFE else if (headerReport.score >= 45) RiskLevel.WARNING else RiskLevel.CRITICAL)
                        }
                        Spacer(Modifier.height(6.dp))
                        headerReport.items.forEach { item ->
                            Column(modifier = Modifier.padding(vertical = 3.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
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
