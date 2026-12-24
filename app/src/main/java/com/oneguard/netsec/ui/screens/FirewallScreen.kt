package com.oneguard.netsec.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.BlockCategory
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.InstalledAppInfo
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.TrafficLogEntry
import com.oneguard.netsec.data.TrafficType
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.SegmentedTabs
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun FirewallScreen(
    config: GuardConfigUiState,
    vpnStatus: VpnRuntimeStatus,
    apps: List<InstalledAppInfo>,
    appsLoading: Boolean,
    logs: List<TrafficLogEntry>,
    updatingBlocklist: Boolean,
    blocklistMessage: String?,
    onToggleAppBlocked: (String, Boolean) -> Unit,
    onSwitchModeAndStart: (VpnMode) -> Unit,
    onSelectResolver: (DnsResolver) -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleCategory: (BlockCategory) -> Unit,
    onAddBlockDomain: (String) -> Unit,
    onRemoveBlockDomain: (String) -> Unit,
    onAddAllowDomain: (String) -> Unit,
    onRemoveAllowDomain: (String) -> Unit,
    onUpdateCommunityList: () -> Unit,
    onClearLogs: () -> Unit,
    onShareCsv: () -> Unit
) {
    var tabIndex by remember { mutableIntStateOf(0) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background)
            .padding(horizontal = 16.dp)
            .padding(top = 16.dp)
    ) {
        Text(
            text = "Firewall & Monitor",
            color = GuardColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.ExtraBold
        )
        Text(
            text = "Per-app rules, DNS/tracker blocker & live traffic log",
            color = GuardColors.TextSecondary,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(12.dp))
        SegmentedTabs(
            tabs = listOf("Apps", "DNS Shield", "Live Log"),
            selectedIndex = tabIndex,
            onSelect = { tabIndex = it }
        )
        Spacer(Modifier.height(10.dp))

        when (tabIndex) {
            0 -> AppsFirewallTab(
                config = config,
                vpnStatus = vpnStatus,
                apps = apps,
                loading = appsLoading,
                onToggleAppBlocked = onToggleAppBlocked,
                onActivateFirewallMode = { onSwitchModeAndStart(VpnMode.APP_FIREWALL) }
            )
            1 -> DnsBlockerTab(
                config = config,
                vpnStatus = vpnStatus,
                updating = updatingBlocklist,
                message = blocklistMessage,
                onActivateDnsMode = { onSwitchModeAndStart(VpnMode.DNS_SHIELD) },
                onSelectResolver = onSelectResolver,
                onToggleDoh = onToggleDoh,
                onToggleCategory = onToggleCategory,
                onAddBlockDomain = onAddBlockDomain,
                onRemoveBlockDomain = onRemoveBlockDomain,
                onAddAllowDomain = onAddAllowDomain,
                onRemoveAllowDomain = onRemoveAllowDomain,
                onUpdateCommunityList = onUpdateCommunityList
            )
            2 -> TrafficLogTab(
                logs = logs,
                onBlockDomain = onAddBlockDomain,
                onAllowDomain = onAddAllowDomain,
                onClearLogs = onClearLogs,
                onShareCsv = onShareCsv
            )
        }
    }
}

@Composable
private fun AppsFirewallTab(
    config: GuardConfigUiState,
    vpnStatus: VpnRuntimeStatus,
    apps: List<InstalledAppInfo>,
    loading: Boolean,
    onToggleAppBlocked: (String, Boolean) -> Unit,
    onActivateFirewallMode: () -> Unit
) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableIntStateOf(0) } // 0=User, 1=Blocked, 2=All, 3=System

    val filtered = remember(apps, search, filter) {
        apps.filter { app ->
            val matchesFilter = when (filter) {
                0 -> !app.isSystem
                1 -> app.blocked
                2 -> true
                else -> app.isSystem
            }
            val matchesSearch = search.isBlank() ||
                app.appName.contains(search, true) ||
                app.packageName.contains(search, true)
            matchesFilter && matchesSearch
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        if (!(vpnStatus.running && vpnStatus.mode == VpnMode.APP_FIREWALL)) {
            item {
                GlassCard(
                    borderColor = GuardColors.Warning.copy(alpha = 0.5f),
                    containerColor = GuardColors.WarningBg.copy(alpha = 0.35f)
                ) {
                    Text(
                        text = if (vpnStatus.running) "Currently running DNS Shield mode" else "Shield VPN is stopped",
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Toggle the apps you want blocked below, then switch to App Firewall mode to drop all their traffic.",
                        color = GuardColors.TextSecondary,
                        fontSize = 11.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onActivateFirewallMode,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = GuardColors.Warning,
                            contentColor = GuardColors.Background
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                    ) {
                        Text(
                            "Activate App Firewall (${config.blockedPackages.size} blocked)",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        item {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text("Search apps or packages…", fontSize = 12.sp, color = GuardColors.TextMuted) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = GuardColors.Safe,
                    unfocusedBorderColor = GuardColors.Border,
                    focusedTextColor = GuardColors.TextPrimary,
                    unfocusedTextColor = GuardColors.TextPrimary
                )
            )
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("User", "Blocked (${config.blockedPackages.size})", "All", "System").forEachIndexed { idx, label ->
                    FilterChip(
                        selected = filter == idx,
                        onClick = { filter = idx },
                        label = { Text(label, fontSize = 11.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = GuardColors.SafeBg,
                            selectedLabelColor = GuardColors.Safe,
                            labelColor = GuardColors.TextSecondary
                        )
                    )
                }
            }
        }

        if (loading) {
            item {
                Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = GuardColors.Safe)
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                AppRow(app = app, onToggle = { blocked -> onToggleAppBlocked(app.packageName, blocked) })
            }
        }
    }
}

@Composable
private fun AppRow(app: InstalledAppInfo, onToggle: (Boolean) -> Unit) {
    val bmp = remember(app.packageName) { drawableToBitmap(app.icon) }
    GlassCard(
        borderColor = if (app.blocked) GuardColors.Critical.copy(alpha = 0.55f) else GuardColors.Border
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (bmp != null) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = null,
                    modifier = Modifier.size(36.dp).clip(RoundedCornerShape(8.dp))
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.Android,
                    contentDescription = null,
                    tint = GuardColors.TextMuted,
                    modifier = Modifier.size(34.dp)
                )
            }
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = app.appName,
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (app.isSystem) {
                        Spacer(Modifier.width(6.dp))
                        RiskBadge("SYS", RiskLevel.INFO)
                    }
                }
                Text(
                    text = app.packageName,
                    color = GuardColors.TextMuted,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            Switch(
                checked = app.blocked,
                onCheckedChange = onToggle,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = GuardColors.TextPrimary,
                    checkedTrackColor = GuardColors.Critical,
                    uncheckedThumbColor = GuardColors.Safe,
                    uncheckedTrackColor = GuardColors.SafeBg
                )
            )
        }
    }
}

@Composable
private fun DnsBlockerTab(
    config: GuardConfigUiState,
    vpnStatus: VpnRuntimeStatus,
    updating: Boolean,
    message: String?,
    onActivateDnsMode: () -> Unit,
    onSelectResolver: (DnsResolver) -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleCategory: (BlockCategory) -> Unit,
    onAddBlockDomain: (String) -> Unit,
    onRemoveBlockDomain: (String) -> Unit,
    onAddAllowDomain: (String) -> Unit,
    onRemoveAllowDomain: (String) -> Unit,
    onUpdateCommunityList: () -> Unit
) {
    var domainInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        if (!(vpnStatus.running && vpnStatus.mode == VpnMode.DNS_SHIELD)) {
            item {
                GlassCard(
                    borderColor = GuardColors.Info.copy(alpha = 0.45f),
                    containerColor = GuardColors.InfoBg.copy(alpha = 0.35f)
                ) {
                    Text(
                        text = "Activate DNS Shield to enforce filtering",
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Encrypts DNS via DoH and blocks threats/trackers for all apps without slowing down video or games.",
                        color = GuardColors.TextSecondary,
                        fontSize = 11.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onActivateDnsMode,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = GuardColors.Safe,
                            contentColor = GuardColors.Background
                        )
                    ) {
                        Text("Enable DNS Shield", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // DoH toggle + resolver picker
        item {
            GlassCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Encrypted DNS-over-HTTPS (DoH)",
                            color = GuardColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Prevents ISP snooping & DNS hijacking via TLS",
                            color = GuardColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                    Switch(
                        checked = config.dohEnabled,
                        onCheckedChange = onToggleDoh,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = GuardColors.Background,
                            checkedTrackColor = GuardColors.Safe
                        )
                    )
                }
            }
        }

        item {
            SectionHeader(title = "Upstream DNS Resolver")
        }
        items(DnsResolver.entries) { resolver ->
            val selected = config.resolver == resolver
            GlassCard(
                borderColor = if (selected) GuardColors.Safe else GuardColors.Border,
                containerColor = if (selected) GuardColors.SafeBg.copy(alpha = 0.45f) else GuardColors.Surface,
                onClick = { onSelectResolver(resolver) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = resolver.displayName,
                            color = GuardColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "${resolver.ip} · ${resolver.tag}",
                            color = GuardColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                    if (selected) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = GuardColors.Safe)
                    }
                }
            }
        }

        // Category toggles
        item {
            SectionHeader(
                title = "Blocklist Categories",
                subtitle = "${config.builtinDomainCount} built-in + ${config.communityDomainCount} community domains"
            )
        }
        items(BlockCategory.entries) { cat ->
            val enabled = cat in config.blockCategories
            GlassCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(cat.label, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text(cat.description, color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = enabled,
                        onCheckedChange = { onToggleCategory(cat) },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = GuardColors.Background,
                            checkedTrackColor = GuardColors.Safe
                        )
                    )
                }
            }
        }

        // Community list update
        item {
            GlassCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Community Hosts Feed", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = if (config.communityDomainCount > 0) {
                                "${config.communityDomainCount} domains cached · Updated ${NetUtils.formatDateTime(config.communityUpdatedAt)}"
                            } else {
                                "Optional sync from StevenBlack unified hosts list"
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 11.sp
                        )
                        if (!message.isNullOrBlank()) {
                            Text(message, color = GuardColors.Info, fontSize = 11.sp)
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = onUpdateCommunityList,
                        enabled = !updating,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Info)
                    ) {
                        if (updating) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(4.dp))
                        Text(if (updating) "Sync…" else "Sync", color = GuardColors.Info, fontSize = 12.sp)
                    }
                }
            }
        }

        // Custom domain rules
        item {
            GlassCard {
                Text("Custom Domain Rules", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text("Matches exact domain and all subdomains.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    placeholder = { Text("e.g. ads.example.com", fontSize = 12.sp, color = GuardColors.TextMuted) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = GuardColors.Safe,
                        unfocusedBorderColor = GuardColors.Border,
                        focusedTextColor = GuardColors.TextPrimary,
                        unfocusedTextColor = GuardColors.TextPrimary
                    )
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                onAddBlockDomain(domainInput)
                                domainInput = ""
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Block", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    Button(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                onAddAllowDomain(domainInput)
                                domainInput = ""
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Allow", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }

                if (config.customBlockDomains.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text("Blocked (${config.customBlockDomains.size})", color = GuardColors.Critical, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    config.customBlockDomains.sorted().forEach { dom ->
                        RuleChipRow(dom, isBlock = true, onRemove = { onRemoveBlockDomain(dom) })
                    }
                }
                if (config.customAllowDomains.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text("Allowed (${config.customAllowDomains.size})", color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    config.customAllowDomains.sorted().forEach { dom ->
                        RuleChipRow(dom, isBlock = false, onRemove = { onRemoveAllowDomain(dom) })
                    }
                }
            }
        }
    }
}

@Composable
private fun RuleChipRow(domain: String, isBlock: Boolean, onRemove: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = domain,
            color = if (isBlock) GuardColors.Critical else GuardColors.Safe,
            fontSize = 12.sp,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        IconButton(onClick = onRemove, modifier = Modifier.size(26.dp)) {
            Icon(Icons.Rounded.Close, contentDescription = "Remove rule", tint = GuardColors.TextMuted, modifier = Modifier.size(16.dp))
        }
    }
}

@Composable
private fun TrafficLogTab(
    logs: List<TrafficLogEntry>,
    onBlockDomain: (String) -> Unit,
    onAllowDomain: (String) -> Unit,
    onClearLogs: () -> Unit,
    onShareCsv: () -> Unit
) {
    var filter by remember { mutableIntStateOf(0) } // 0=All, 1=Blocked, 2=Allowed, 3=DNS, 4=Firewall
    var query by remember { mutableStateOf("") }

    val filtered = remember(logs, filter, query) {
        logs.filter { e ->
            val okFilter = when (filter) {
                1 -> e.blocked
                2 -> !e.blocked
                3 -> e.type == TrafficType.DNS
                4 -> e.type == TrafficType.FIREWALL
                else -> true
            }
            val okQuery = query.isBlank() || e.target.contains(query, true) || e.reason.contains(query, true)
            okFilter && okQuery
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Filter domain or IP…", fontSize = 12.sp, color = GuardColors.TextMuted) },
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
            IconButton(onClick = onShareCsv) {
                Icon(Icons.Rounded.Share, contentDescription = "Export CSV", tint = GuardColors.Info)
            }
            IconButton(onClick = onClearLogs) {
                Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear logs", tint = GuardColors.TextSecondary)
            }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("All", "Blocked", "Allowed", "DNS", "Firewall").forEachIndexed { idx, label ->
                FilterChip(
                    selected = filter == idx,
                    onClick = { filter = idx },
                    label = { Text(label, fontSize = 11.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = GuardColors.InfoBg,
                        selectedLabelColor = GuardColors.Info,
                        labelColor = GuardColors.TextSecondary
                    )
                )
            }
        }
        Spacer(Modifier.height(6.dp))

        if (filtered.isEmpty()) {
            GlassCard {
                Text(
                    text = "No matching traffic events yet. Enable OneGuard Shield to monitor live DNS queries and blocked firewall packets.",
                    color = GuardColors.TextSecondary,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(bottom = 16.dp)
            ) {
                items(filtered, key = { it.id }) { entry ->
                    GlassCard(
                        borderColor = if (entry.blocked) GuardColors.Critical.copy(alpha = 0.35f) else GuardColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = entry.target,
                                color = GuardColors.TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(6.dp))
                            RiskBadge(
                                label = if (entry.blocked) "BLOCKED" else entry.queryTypeOrProto,
                                level = if (entry.blocked) RiskLevel.CRITICAL else RiskLevel.SAFE
                            )
                        }
                        Spacer(Modifier.height(2.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            val latencyPart = if (entry.latencyMs > 0) " · ${entry.latencyMs}ms" else ""
                            val detailPart = if (entry.detail.isNotBlank()) " · ${entry.detail}" else ""
                            Text(
                                text = "${NetUtils.formatTime(entry.timestampMs)} · ${entry.reason}$latencyPart$detailPart",
                                color = GuardColors.TextMuted,
                                fontSize = 10.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            if (entry.type == TrafficType.DNS) {
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = if (entry.blocked) "Allow" else "Block",
                                    color = if (entry.blocked) GuardColors.Safe else GuardColors.Critical,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.clickable {
                                        if (entry.blocked) onAllowDomain(entry.target) else onBlockDomain(entry.target)
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun drawableToBitmap(drawable: Drawable?): Bitmap? {
    if (drawable == null) return null
    if (drawable is BitmapDrawable && drawable.bitmap != null) return drawable.bitmap
    val w = drawable.intrinsicWidth.coerceIn(1, 96)
    val h = drawable.intrinsicHeight.coerceIn(1, 96)
    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bmp)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bmp
}
