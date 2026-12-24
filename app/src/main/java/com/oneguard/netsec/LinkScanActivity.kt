package com.oneguard.netsec

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.PhishingScanReport
import com.oneguard.netsec.security.PhishingScanner
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.ui.theme.OneGuardTheme

/**
 * Android Share-to-Scan target ("Scan with OneGuard") for inspecting SMS/WhatsApp/email/UPI links.
 */
class LinkScanActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedText = if (intent?.action == Intent.ACTION_SEND) {
            intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
        } else {
            intent?.dataString.orEmpty()
        }
        val app = application as OneGuardApp

        setContent {
            OneGuardTheme(mode = app.prefs.themeMode) {
                var report by remember { mutableStateOf<PhishingScanReport?>(null) }
                LaunchedEffect(sharedText) {
                    report = PhishingScanner.scanLink(sharedText, app.blocklistEngine, followRedirects = true)
                }

                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(GuardColors.Background),
                    contentPadding = PaddingValues(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        Text("OneGuard Link Guard", color = GuardColors.TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
                        Text("Phishing, homograph, scam & blocklist inspector", color = GuardColors.TextSecondary, fontSize = 12.sp)
                    }
                    if (report == null) {
                        item {
                            GlassCard {
                                CircularProgressIndicator(color = GuardColors.Info)
                                Spacer(Modifier.height(8.dp))
                                Text("Scanning shared link…", color = GuardColors.TextSecondary, fontSize = 13.sp)
                            }
                        }
                    } else {
                        val r = report!!
                        item {
                            GlassCard(borderColor = riskColor(r.level)) {
                                RiskBadge("RISK ${r.riskScore}/100", r.level)
                                Spacer(Modifier.height(6.dp))
                                Text(r.verdict, color = riskColor(r.level), fontSize = 15.sp, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(4.dp))
                                Text(r.inputUrl, color = GuardColors.TextPrimary, fontSize = 12.sp)
                                if (r.finalRedirectUrl.isNotBlank() && r.finalRedirectUrl != r.inputUrl) {
                                    Text("Final target: ${r.finalRedirectUrl}", color = GuardColors.TextMuted, fontSize = 11.sp)
                                }
                            }
                        }
                        items(r.findings) { f -> FindingRow(f) }
                        item {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (r.host.isNotBlank() && r.riskScore >= 30) {
                                    Button(
                                        onClick = {
                                            app.prefs.addCustomBlock(r.host)
                                            app.syncBlocklistFromPrefs()
                                            finish()
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(10.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                                    ) { Text("Block ${r.host} in OneGuard", fontWeight = FontWeight.Bold) }
                                }
                                Button(
                                    onClick = { finish() },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.SurfaceElevated, contentColor = GuardColors.TextPrimary)
                                ) { Text("Close") }
                            }
                        }
                    }
                }
            }
        }
    }
}
