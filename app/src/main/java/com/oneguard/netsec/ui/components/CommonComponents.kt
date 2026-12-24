package com.oneguard.netsec.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.PingSample
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.SecurityFinding
import com.oneguard.netsec.ui.theme.GuardColors

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.SAFE -> GuardColors.Safe
    RiskLevel.INFO -> GuardColors.Info
    RiskLevel.WARNING -> GuardColors.Warning
    RiskLevel.CRITICAL -> GuardColors.Critical
}

fun riskBg(level: RiskLevel): Color = when (level) {
    RiskLevel.SAFE -> GuardColors.SafeBg
    RiskLevel.INFO -> GuardColors.InfoBg
    RiskLevel.WARNING -> GuardColors.WarningBg
    RiskLevel.CRITICAL -> GuardColors.CriticalBg
}

fun riskIcon(level: RiskLevel): ImageVector = when (level) {
    RiskLevel.SAFE -> Icons.Rounded.CheckCircle
    RiskLevel.INFO -> Icons.Rounded.Info
    RiskLevel.WARNING -> Icons.Rounded.Warning
    RiskLevel.CRITICAL -> Icons.Rounded.Error
}

@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    borderColor: Color = GuardColors.Border,
    containerColor: Color = GuardColors.Surface,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val clickMod = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
    Surface(
        modifier = modifier.fillMaxWidth().then(clickMod),
        shape = RoundedCornerShape(16.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            content = content
        )
    }
}

@Composable
fun RiskBadge(
    label: String,
    level: RiskLevel,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(riskBg(level))
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(
            text = label,
            color = riskColor(level),
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1
        )
    }
}

@Composable
fun SectionHeader(
    title: String,
    subtitle: String? = null,
    trailing: (@Composable () -> Unit)? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = GuardColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    color = GuardColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
        }
        if (trailing != null) trailing()
    }
}

@Composable
fun MetricTile(
    label: String,
    value: String,
    icon: ImageVector,
    accent: Color,
    modifier: Modifier = Modifier,
    sublabel: String? = null,
    onClick: (() -> Unit)? = null
) {
    GlassCard(
        modifier = modifier,
        onClick = onClick
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(17.dp)
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = label,
                color = GuardColors.TextSecondary,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(10.dp))
        Text(
            text = value,
            color = GuardColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )
        if (!sublabel.isNullOrBlank()) {
            Text(
                text = sublabel,
                color = GuardColors.TextMuted,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun ScoreArcGauge(
    score: Int,
    label: String,
    size: Dp = 132.dp,
    strokeWidth: Dp = 10.dp,
    activeColor: Color? = null
) {
    val clamped = score.coerceIn(0, 100)
    val animated by animateFloatAsState(
        targetValue = clamped / 100f,
        animationSpec = tween(durationMillis = 700),
        label = "scoreArc"
    )
    val color = activeColor ?: when {
        clamped >= 80 -> GuardColors.Safe
        clamped >= 55 -> GuardColors.Warning
        else -> GuardColors.Critical
    }

    Box(
        modifier = Modifier.size(size),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize().padding(strokeWidth / 2)) {
            val arcSize = Size(this.size.width, this.size.height)
            drawArc(
                color = GuardColors.BorderBright.copy(alpha = 0.45f),
                startAngle = 140f,
                sweepAngle = 260f,
                useCenter = false,
                size = arcSize,
                style = Stroke(width = strokeWidth.toPx(), cap = StrokeCap.Round)
            )
            drawArc(
                color = color.copy(alpha = 0.2f),
                startAngle = 140f,
                sweepAngle = 260f * animated,
                useCenter = false,
                size = arcSize,
                style = Stroke(width = (strokeWidth + 6.dp).toPx(), cap = StrokeCap.Round)
            )
            drawArc(
                color = color,
                startAngle = 140f,
                sweepAngle = 260f * animated,
                useCenter = false,
                size = arcSize,
                style = Stroke(width = strokeWidth.toPx(), cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$clamped",
                color = GuardColors.TextPrimary,
                fontSize = 32.sp,
                fontWeight = FontWeight.ExtraBold
            )
            Text(
                text = label,
                color = color,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@Composable
fun FindingRow(finding: SecurityFinding) {
    GlassCard(
        borderColor = riskColor(finding.level).copy(alpha = 0.35f),
        containerColor = GuardColors.Surface
    ) {
        Row(verticalAlignment = Alignment.Top) {
            Icon(
                imageVector = riskIcon(finding.level),
                contentDescription = null,
                tint = riskColor(finding.level),
                modifier = Modifier.size(20.dp).padding(top = 1.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = finding.title,
                    color = GuardColors.TextPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = finding.description,
                    color = GuardColors.TextSecondary,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
                if (finding.recommendation.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Tip: ${finding.recommendation}",
                        color = riskColor(finding.level),
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
            }
        }
    }
}

@Composable
fun SegmentedTabs(
    tabs: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(GuardColors.Surface)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        tabs.forEachIndexed { idx, title ->
            val selected = idx == selectedIndex
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(9.dp))
                    .background(if (selected) GuardColors.SurfaceElevated else Color.Transparent)
                    .clickable { onSelect(idx) }
                    .padding(vertical = 9.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = title,
                    color = if (selected) GuardColors.Safe else GuardColors.TextSecondary,
                    fontSize = 12.sp,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun LatencySparkline(
    samples: List<PingSample>,
    modifier: Modifier = Modifier
) {
    val valid = samples.filter { it.success }.map { it.rttMs }
    val maxVal = (valid.maxOrNull() ?: 50.0).coerceAtLeast(10.0) * 1.15

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(92.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(GuardColors.Background)
            .padding(10.dp)
    ) {
        if (samples.isEmpty()) {
            Text(
                text = "Run ping to plot live RTT latency",
                color = GuardColors.TextMuted,
                fontSize = 12.sp,
                modifier = Modifier.align(Alignment.Center)
            )
            return@Box
        }

        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            // Subtle baseline grid lines
            for (g in 0..2) {
                val y = h * (g / 2f)
                drawLine(
                    color = GuardColors.Border.copy(alpha = 0.5f),
                    start = Offset(0f, y),
                    end = Offset(w, y),
                    strokeWidth = 1f
                )
            }

            if (samples.size == 1) {
                val s = samples.first()
                val y = if (s.success) (h - ((s.rttMs / maxVal) * h).toFloat()).coerceIn(6f, h - 6f) else h - 6f
                drawCircle(
                    color = if (s.success) GuardColors.Info else GuardColors.Critical,
                    radius = 6f,
                    center = Offset(w / 2f, y)
                )
                return@Canvas
            }

            val step = w / (samples.size - 1).coerceAtLeast(1)
            val path = Path()
            var started = false
            samples.forEachIndexed { idx, s ->
                val x = idx * step
                if (s.success) {
                    val y = (h - ((s.rttMs / maxVal) * h).toFloat()).coerceIn(6f, h - 6f)
                    if (!started) {
                        path.moveTo(x, y)
                        started = true
                    } else {
                        path.lineTo(x, y)
                    }
                } else {
                    started = false
                }
            }
            drawPath(
                path = path,
                color = GuardColors.Info,
                style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
            )
            samples.forEachIndexed { idx, s ->
                val x = idx * step
                val y = if (s.success) (h - ((s.rttMs / maxVal) * h).toFloat()).coerceIn(6f, h - 6f) else h - 4f
                drawCircle(
                    color = if (s.success) GuardColors.Safe else GuardColors.Critical,
                    radius = 4.dp.toPx(),
                    center = Offset(x, y)
                )
            }
        }
    }
}

@Composable
fun KeyValueRow(label: String, value: String, valueColor: Color = GuardColors.TextPrimary) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = GuardColors.TextSecondary,
            fontSize = 12.sp
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            color = valueColor,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
