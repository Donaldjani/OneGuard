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
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Upload
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.TextButton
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
import com.oneguard.netsec.data.BlockDecision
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
    onToggleAppBypassed: (String, Boolean) -> Unit = { _, _ -> },
    onSwitchModeAndStart: (VpnMode) -> Unit,
    onSelectResolver: (DnsResolver) -> Unit,
    onSelectAllResolvers: () -> Unit = {},
    onResetResolvers: () -> Unit = {},
    onToggleDoh: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleAggressiveAdBlock: (Boolean) -> Unit,
    onToggleBlockSvcb: (Boolean) -> Unit,
    onToggleCategory: (BlockCategory) -> Unit,
    onAddBlockDomain: (String) -> Unit,
    onRemoveBlockDomain: (String) -> Unit,
    onAddAllowDomain: (String) -> Unit,
    onRemoveAllowDomain: (String) -> Unit,
    onTestDomain: (String) -> BlockDecision,
    onUpdateCommunityList: () -> Unit,
    onExportBackupJson: () -> Unit,
    onImportBackupJson: (String) -> Result<String>,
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
        Text("Firewall & AdBlock", color = GuardColors.TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
        Text("Autonomous multi-feed AdBlock, App Firewall & live log", color = GuardColors.TextSecondary, fontSize = 12.sp)
        Spacer(Modifier.height(12.dp))
        SegmentedTabs(
            tabs = listOf("Apps", "AdBlock / DNS", "Live Log"),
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
                onToggleAppBypassed = onToggleAppBypassed,
                onActivateFirewallMode = { onSwitchModeAndStart(VpnMode.APP_FIREWALL) },
                onActivateDnsMode = { onSwitchModeAndStart(VpnMode.DNS_SHIELD) }
            )
            1 -> DnsBlockerTab(
                config = config,
                vpnStatus = vpnStatus,
                updating = updatingBlocklist,
                message = blocklistMessage,
                onActivateDnsMode = { onSwitchModeAndStart(VpnMode.DNS_SHIELD) },
                onSelectResolver = onSelectResolver,
                onSelectAllResolvers = onSelectAllResolvers,
                onResetResolvers = onResetResolvers,
                onToggleDoh = onToggleDoh,
                onToggleAutoUpdate = onToggleAutoUpdate,
                onToggleAggressive = onToggleAggressiveAdBlock,
                onToggleBlockSvcb = onToggleBlockSvcb,
                onToggleCategory = onToggleCategory,
                onAddBlockDomain = onAddBlockDomain,
                onRemoveBlockDomain = onRemoveBlockDomain,
                onAddAllowDomain = onAddAllowDomain,
                onRemoveAllowDomain = onRemoveAllowDomain,
                onTestDomain = onTestDomain,
                onUpdateCommunityList = onUpdateCommunityList,
                onExportBackupJson = onExportBackupJson,
                onImportBackupJson = onImportBackupJson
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
    onToggleAppBypassed: (String, Boolean) -> Unit,
    onActivateFirewallMode: () -> Unit,
    onActivateDnsMode: () -> Unit
) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableIntStateOf(0) }
    var allowMode by remember { mutableStateOf(false) }

    val selectedCount = if (allowMode) config.bypassedPackages.size else config.blockedPackages.size

    val filtered = remember(apps, search, filter, allowMode, config.bypassedPackages) {
        val base = apps.filter { app ->
            val isSelected = if (allowMode) app.packageName in config.bypassedPackages else app.blocked
            val matchesFilter = when (filter) {
                0 -> !app.isSystem
                1 -> isSelected
                2 -> true
                else -> app.isSystem
            }
            val matchesSearch = search.isBlank() ||
                app.appName.contains(search, true) ||
                app.packageName.contains(search, true)
            matchesFilter && matchesSearch
        }
        if (allowMode) {
            base.sortedWith(
                compareByDescending<InstalledAppInfo> { it.packageName in config.bypassedPackages }
                    .thenBy { it.isSystem }
                    .thenBy { it.appName.lowercase() }
            )
        } else {
            base
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val blockActive = !allowMode
                val allowActive = allowMode
                GlassCard(
                    modifier = Modifier.weight(1f),
                    borderColor = if (blockActive) GuardColors.Critical else GuardColors.Border,
                    containerColor = if (blockActive) GuardColors.CriticalBg.copy(alpha = 0.55f) else GuardColors.Surface,
                    onClick = { allowMode = false }
                ) {
                    Text(
                        text = "Block Apps (${config.blockedPackages.size})",
                        color = if (blockActive) GuardColors.Critical else GuardColors.TextSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text("App Firewall", color = GuardColors.TextMuted, fontSize = 10.sp)
                }
                GlassCard(
                    modifier = Modifier.weight(1f),
                    borderColor = if (allowActive) GuardColors.Safe else GuardColors.Border,
                    containerColor = if (allowActive) GuardColors.SafeBg.copy(alpha = 0.55f) else GuardColors.Surface,
                    onClick = { allowMode = true }
                ) {
                    Text(
                        text = "Allowed Apps (${config.bypassedPackages.size})",
                        color = if (allowActive) GuardColors.Safe else GuardColors.TextSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text("Bypass DNS Shield", color = GuardColors.TextMuted, fontSize = 10.sp)
                }
            }
        }

        if (allowMode) {
            item {
                val shieldActive = vpnStatus.running && vpnStatus.mode == VpnMode.DNS_SHIELD
                GlassCard(
                    borderColor = GuardColors.Safe.copy(alpha = 0.45f),
                    containerColor = GuardColors.SafeBg.copy(alpha = 0.32f)
                ) {
                    Text(
                        text = if (shieldActive) "DNS Shield Bypass List Active" else "Select Allowed / Bypass Apps",
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Selected apps bypass OneGuard DNS Shield and connect directly (useful for UPI, banking, or trusted apps). Changes apply automatically when DNS Shield is running.",
                        color = GuardColors.TextSecondary,
                        fontSize = 11.sp
                    )
                    if (!shieldActive) {
                        Spacer(Modifier.height(8.dp))
                        Button(
                            onClick = onActivateDnsMode,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Text("Enable DNS Shield", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        } else if (!(vpnStatus.running && vpnStatus.mode == VpnMode.APP_FIREWALL)) {
            item {
                GlassCard(
                    borderColor = GuardColors.Warning.copy(alpha = 0.5f),
                    containerColor = GuardColors.WarningBg.copy(alpha = 0.35f)
                ) {
                    Text(
                        text = if (vpnStatus.running) "Currently in DNS Shield mode" else "Shield VPN is stopped",
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text("Toggle apps below, then activate App Firewall mode to drop all their traffic.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onActivateFirewallMode,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Warning, contentColor = GuardColors.Background),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                    ) {
                        Text("Activate App Firewall (${config.blockedPackages.size} blocked)", fontSize = 12.sp, fontWeight = FontWeight.Bold)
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
            Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val selectedLabel = if (allowMode) "Allowed ($selectedCount)" else "Blocked ($selectedCount)"
                listOf("User", selectedLabel, "All", "System").forEachIndexed { idx, label ->
                    FilterChip(
                        selected = filter == idx,
                        onClick = { filter = idx },
                        label = { Text(label, fontSize = 11.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = if (allowMode) GuardColors.SafeBg else GuardColors.CriticalBg,
                            selectedLabelColor = if (allowMode) GuardColors.Safe else GuardColors.Critical,
                            labelColor = GuardColors.TextSecondary
                        )
                    )
                }
            }
        }

        if (loading) {
            item { Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator(color = GuardColors.Safe) } }
        } else if (filtered.isEmpty()) {
            item {
                GlassCard {
                    Text(
                        text = if (filter == 1 && allowMode) "No apps allowed/bypassed yet. Toggle apps under User or All."
                        else if (filter == 1) "No apps blocked yet. Toggle apps under User or All."
                        else "No matching apps found.",
                        color = GuardColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val isBypassed = app.packageName in config.bypassedPackages
                AppRow(
                    app = app,
                    allowMode = allowMode,
                    isBypassed = isBypassed,
                    onToggle = { checked ->
                        if (allowMode) onToggleAppBypassed(app.packageName, checked)
                        else onToggleAppBlocked(app.packageName, checked)
                    }
                )
            }
        }
    }
}

@Composable
private fun AppRow(
    app: InstalledAppInfo,
    allowMode: Boolean,
    isBypassed: Boolean,
    onToggle: (Boolean) -> Unit
) {
    val bmp = remember(app.packageName) { drawableToBitmap(app.icon) }
    val checked = if (allowMode) isBypassed else app.blocked
    val borderColor = when {
        allowMode && isBypassed -> GuardColors.Safe.copy(alpha = 0.65f)
        !allowMode && app.blocked -> GuardColors.Critical.copy(alpha = 0.55f)
        else -> GuardColors.Border
    }
    GlassCard(borderColor = borderColor) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (bmp != null) {
                Image(bitmap = bmp.asImageBitmap(), contentDescription = null, modifier = Modifier.size(36.dp).clip(RoundedCornerShape(8.dp)))
            } else {
                Icon(Icons.Rounded.Android, contentDescription = null, tint = GuardColors.TextMuted, modifier = Modifier.size(34.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(app.appName, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    if (app.isSystem) RiskBadge("SYS", RiskLevel.INFO)
                    if (isBypassed) RiskBadge("ALLOWED", RiskLevel.SAFE)
                    else if (app.blocked) RiskBadge("BLOCKED", RiskLevel.CRITICAL)
                }
                Text(app.packageName, color = GuardColors.TextMuted, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            Switch(
                checked = checked,
                onCheckedChange = onToggle,
                colors = if (allowMode) {
                    SwitchDefaults.colors(
                        checkedThumbColor = GuardColors.Background,
                        checkedTrackColor = GuardColors.Safe,
                        uncheckedThumbColor = GuardColors.TextSecondary,
                        uncheckedTrackColor = GuardColors.SurfaceElevated
                    )
                } else {
                    SwitchDefaults.colors(
                        checkedThumbColor = GuardColors.TextPrimary,
                        checkedTrackColor = GuardColors.Critical,
                        uncheckedThumbColor = GuardColors.Safe,
                        uncheckedTrackColor = GuardColors.SafeBg
                    )
                }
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
    onSelectAllResolvers: () -> Unit,
    onResetResolvers: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleAggressive: (Boolean) -> Unit,
    onToggleBlockSvcb: (Boolean) -> Unit,
    onToggleCategory: (BlockCategory) -> Unit,
    onAddBlockDomain: (String) -> Unit,
    onRemoveBlockDomain: (String) -> Unit,
    onAddAllowDomain: (String) -> Unit,
    onRemoveAllowDomain: (String) -> Unit,
    onTestDomain: (String) -> BlockDecision,
    onUpdateCommunityList: () -> Unit,
    onExportBackupJson: () -> Unit,
    onImportBackupJson: (String) -> Result<String>
) {
    var domainInput by remember { mutableStateOf("") }
    var testInput by remember { mutableStateOf("") }
    var testResult by remember { mutableStateOf<BlockDecision?>(null) }
    var showImportDialog by remember { mutableStateOf(false) }
    var importStatus by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        if (!(vpnStatus.running && vpnStatus.mode == VpnMode.DNS_SHIELD)) {
            item {
                GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.45f), containerColor = GuardColors.InfoBg.copy(alpha = 0.35f)) {
                    Text("Activate DNS Shield to enforce AdBlock", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Text("Intercepts IPv4 + IPv6 DNS, encrypts via DoH, and sinkholes ads/trackers across every app.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onActivateDnsMode,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                    ) {
                        Text("Enable DNS Shield", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Autonomous AdBlock Controls
        item {
            GlassCard(borderColor = GuardColors.Safe.copy(alpha = 0.4f)) {
                Text("Autonomous AdBlock Engine", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text("Merges AdAway + StevenBlack + HaGeZi Multi-Light with safe UPI/banking allowlist.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                ToggleLine("Encrypted DNS-over-HTTPS (DoH)", "Defeats ISP snooping & DNS hijacking", config.dohEnabled, onToggleDoh)
                ToggleLine("Aggressive Heuristic Blocking", "Blocks rotating ad/pixel/analytics subdomains", config.aggressiveAdBlock, onToggleAggressive)
                ToggleLine("HTTPS/SVCB Anti-Bypass", "Prevents browsers from dodging DNS rules", config.blockHttpsSvcbBypass, onToggleBlockSvcb)
                ToggleLine("Auto-Sync Feeds Every 24h", "Silently refreshes blocklists when stale", config.autoUpdateBlocklist, onToggleAutoUpdate)
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "${config.builtinDomainCount + config.communityDomainCount} total rules active",
                            color = GuardColors.Safe,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (config.communityUpdatedAt > 0L) "Last sync: ${NetUtils.formatDateTime(config.communityUpdatedAt)}" else "Not synced yet",
                            color = GuardColors.TextMuted,
                            fontSize = 10.sp
                        )
                        if (!message.isNullOrBlank()) Text(message, color = GuardColors.Info, fontSize = 11.sp)
                    }
                    OutlinedButton(
                        onClick = onUpdateCommunityList,
                        enabled = !updating,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Info)
                    ) {
                        if (updating) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                        else Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(if (updating) "Sync…" else "Sync Now", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Live AdBlock Test Checker
        item {
            GlassCard {
                Text("Test Domain Against AdBlock", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = testInput,
                        onValueChange = { testInput = it },
                        placeholder = { Text("e.g. ads.flipkart.com", fontSize = 12.sp, color = GuardColors.TextMuted) },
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
                        onClick = { if (testInput.isNotBlank()) testResult = onTestDomain(testInput) },
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                    ) { Text("Test", fontSize = 12.sp, fontWeight = FontWeight.Bold) }
                }
                testResult?.let { res ->
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RiskBadge(if (res.blocked) "BLOCKED" else "ALLOWED", if (res.blocked) RiskLevel.CRITICAL else RiskLevel.SAFE)
                        Text(res.reason, color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                }
            }
        }

        // Upstream DNS Resolvers (multi-select)
        item {
            val count = config.selectedResolvers.size
            val allSelected = count == DnsResolver.entries.size
            val isDefault = count == 1 && config.selectedResolvers.first() == DnsResolver.CLOUDFLARE_SEC
            SectionHeader(title = "Upstream DNS Resolvers")
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = when {
                        count > 1 && config.hedgedDohEnabled -> "$count selected · Racing simultaneously (fastest wins)"
                        count > 1 -> "$count selected · Failover in numbered order"
                        else -> "1 selected · Tap multiple to race or failover"
                    },
                    color = GuardColors.TextSecondary,
                    fontSize = 11.sp,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = onSelectAllResolvers,
                        enabled = !allSelected,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, if (!allSelected) GuardColors.Safe else GuardColors.Border),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                        modifier = Modifier.height(28.dp)
                    ) {
                        Text("Select All", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = if (!allSelected) GuardColors.Safe else GuardColors.TextMuted)
                    }
                    OutlinedButton(
                        onClick = onResetResolvers,
                        enabled = !isDefault,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, if (!isDefault) GuardColors.Info else GuardColors.Border),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                        modifier = Modifier.height(28.dp)
                    ) {
                        Text("Reset (1)", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = if (!isDefault) GuardColors.Info else GuardColors.TextMuted)
                    }
                }
            }
        }
        items(DnsResolver.entries) { resolver ->
            val selectedIdx = config.selectedResolvers.indexOf(resolver)
            val selected = selectedIdx >= 0
            GlassCard(
                borderColor = if (selected) GuardColors.Safe else GuardColors.Border,
                containerColor = if (selected) GuardColors.SafeBg.copy(alpha = 0.45f) else GuardColors.Surface,
                onClick = { onSelectResolver(resolver) }
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(resolver.displayName, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("${resolver.ip} · ${resolver.tag}", color = GuardColors.TextSecondary, fontSize = 11.sp)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (selected) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(GuardColors.Safe.copy(alpha = 0.2f))
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            ) {
                                Text(
                                    text = "#${selectedIdx + 1}",
                                    color = GuardColors.Safe,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Icon(Icons.Rounded.CheckCircle, contentDescription = "Selected", tint = GuardColors.Safe)
                        } else {
                            Icon(Icons.Rounded.RadioButtonUnchecked, contentDescription = "Not selected", tint = GuardColors.TextMuted)
                        }
                    }
                }
            }
        }

        // Categories
        item { SectionHeader(title = "Blocklist Categories") }
        items(BlockCategory.entries) { cat ->
            val enabled = cat in config.blockCategories
            GlassCard {
                ToggleLine(cat.label, cat.description, enabled) { onToggleCategory(cat) }
            }
        }

        // Backup / Restore Rules
        item {
            GlassCard {
                Text("Backup & Restore Rules (JSON)", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text("Save or restore all custom rules, blocked apps, resolver & AdBlock settings.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onExportBackupJson,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Info)
                    ) {
                        Icon(Icons.Rounded.Upload, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Export", color = GuardColors.Info, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { showImportDialog = true },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Safe)
                    ) {
                        Icon(Icons.Rounded.Download, contentDescription = null, tint = GuardColors.Safe, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Import", color = GuardColors.Safe, fontSize = 12.sp)
                    }
                }
                if (!importStatus.isNullOrBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(importStatus!!, color = GuardColors.Info, fontSize = 11.sp)
                }
            }
        }

        // Custom Domain Rules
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
                        onClick = { if (domainInput.isNotBlank()) { onAddBlockDomain(domainInput); domainInput = "" } },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Block", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    Button(
                        onClick = { if (domainInput.isNotBlank()) { onAddAllowDomain(domainInput); domainInput = "" } },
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
                    config.customBlockDomains.sorted().forEach { dom -> RuleChipRow(dom, true) { onRemoveBlockDomain(dom) } }
                }
                if (config.customAllowDomains.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text("Allowed (${config.customAllowDomains.size})", color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    config.customAllowDomains.sorted().forEach { dom -> RuleChipRow(dom, false) { onRemoveAllowDomain(dom) } }
                }
            }
        }
    }

    if (showImportDialog) {
        var jsonText by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Restore Backup JSON", color = GuardColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                OutlinedTextField(
                    value = jsonText,
                    onValueChange = { jsonText = it },
                    placeholder = { Text("Paste exported JSON here…", fontSize = 12.sp) },
                    minLines = 5,
                    maxLines = 8,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = GuardColors.Safe,
                        unfocusedBorderColor = GuardColors.Border,
                        focusedTextColor = GuardColors.TextPrimary,
                        unfocusedTextColor = GuardColors.TextPrimary
                    )
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val r = onImportBackupJson(jsonText)
                        importStatus = r.getOrElse { it.message ?: "Import failed" }
                        showImportDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                ) { Text("Restore", fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { showImportDialog = false }) { Text("Cancel", color = GuardColors.TextSecondary) } }
        )
    }
}

@Composable
private fun ToggleLine(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Text(subtitle, color = GuardColors.TextSecondary, fontSize = 11.sp)
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(checkedThumbColor = GuardColors.Background, checkedTrackColor = GuardColors.Safe)
        )
    }
}

@Composable
private fun RuleChipRow(domain: String, isBlock: Boolean, onRemove: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(domain, color = if (isBlock) GuardColors.Critical else GuardColors.Safe, fontSize = 12.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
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
    var filter by remember { mutableIntStateOf(0) }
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
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
            IconButton(onClick = onShareCsv) { Icon(Icons.Rounded.Share, contentDescription = "Export CSV", tint = GuardColors.Info) }
            IconButton(onClick = onClearLogs) { Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear logs", tint = GuardColors.TextSecondary) }
        }
        Spacer(Modifier.height(4.dp))
        Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("All", "Blocked", "Allowed", "DNS", "Firewall").forEachIndexed { idx, label ->
                FilterChip(
                    selected = filter == idx,
                    onClick = { filter = idx },
                    label = { Text(label, fontSize = 11.sp) },
                    colors = FilterChipDefaults.filterChipColors(selectedContainerColor = GuardColors.InfoBg, selectedLabelColor = GuardColors.Info, labelColor = GuardColors.TextSecondary)
                )
            }
        }
        Spacer(Modifier.height(6.dp))

        if (filtered.isEmpty()) {
            GlassCard {
                Text("No matching traffic events yet. Enable OneGuard Shield to monitor live IPv4/IPv6 DNS queries and blocked firewall packets.", color = GuardColors.TextSecondary, fontSize = 12.sp, lineHeight = 16.sp)
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
                items(filtered, key = { it.id }) { entry ->
                    GlassCard(borderColor = if (entry.blocked) GuardColors.Critical.copy(alpha = 0.35f) else GuardColors.Border) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(entry.target, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            Spacer(Modifier.width(6.dp))
                            RiskBadge(if (entry.blocked) "BLOCKED" else entry.queryTypeOrProto, if (entry.blocked) RiskLevel.CRITICAL else RiskLevel.SAFE)
                        }
                        Spacer(Modifier.height(2.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            val latencyPart = if (entry.latencyMs > 0) " · ${entry.latencyMs}ms" else ""
                            val detailPart = if (entry.detail.isNotBlank()) " · ${entry.detail}" else ""
                            Text("${NetUtils.formatTime(entry.timestampMs)} · ${entry.reason}$latencyPart$detailPart", color = GuardColors.TextMuted, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            if (entry.type == TrafficType.DNS) {
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = if (entry.blocked) "Allow" else "Block",
                                    color = if (entry.blocked) GuardColors.Safe else GuardColors.Critical,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.clickable { if (entry.blocked) onAllowDomain(entry.target) else onBlockDomain(entry.target) }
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
