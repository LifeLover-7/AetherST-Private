package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.net.WarpAccount
import io.github.immaghzbad.aetherst.shared.net.WarpScoutEndpoint
import io.github.immaghzbad.aetherst.shared.net.WarpScoutOptions
import io.github.immaghzbad.aetherst.shared.net.WarpScoutProgress
import io.github.immaghzbad.aetherst.shared.net.WarpScoutService
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Full WARP / AmneziaWG endpoint scanner dialog (port of the warpscout-gui flow):
 * registers a real WARP account, scans with the bundled warpscout engine (real tunnel,
 * in-tunnel ping/loss, exit location) or the in-app handshake probe, lists the working
 * endpoints and stores the chosen one in `wgPeer`.
 */
@Composable
fun WarpScoutDialog(
    config: AetherConfig,
    onUpdateConfig: (AetherConfig) -> Unit,
    onShowToast: (String, Boolean) -> Unit = { _, _ -> },
    onDismiss: () -> Unit
) {
    val strings = LocalAppStrings.current
    val latestConfig by rememberUpdatedState(config)
    val scope = rememberCoroutineScope()
    val nativeEngine = remember { WarpScoutService.hasNativeEngine() }

    var isRunning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(WarpScoutProgress()) }
    var endpoints by remember { mutableStateOf<List<WarpScoutEndpoint>>(emptyList()) }
    var logs by remember { mutableStateOf<List<String>>(emptyList()) }
    var error by remember { mutableStateOf<String?>(null) }
    var proto by remember { mutableStateOf("awg31") }
    var tunPing by remember { mutableStateOf(true) }
    var speedTest by remember { mutableStateOf(false) }
    var sample by remember { mutableStateOf("5") }
    var timeoutSec by remember { mutableStateOf("3") }
    var excludeNodes by remember { mutableStateOf("") }
    var extraFlags by remember { mutableStateOf("") }
    var account by remember { mutableStateOf(WarpAccount.parse(config.warpAccount)) }
    var scanJob by remember { mutableStateOf<Job?>(null) }

    fun addLog(line: String) {
        logs = (logs + line).takeLast(60)
    }

    fun saveAccount(acc: WarpAccount) {
        account = acc
        onUpdateConfig(latestConfig.copy(warpAccount = acc.toJson()))
    }

    fun applyEndpoint(endpoint: String, toast: Boolean = true) {
        if (endpoint.isBlank()) return
        onUpdateConfig(latestConfig.copy(wgPeer = endpoint))
        if (toast) onShowToast("${strings.WG_SCAN_APPLIED}: $endpoint", false)
    }

    fun startScan(freshAccount: Boolean = false) {
        if (isRunning) return
        endpoints = emptyList()
        logs = emptyList()
        error = null
        progress = WarpScoutProgress(message = strings.WG_SCAN_PROGRESS)
        isRunning = true
        val options = WarpScoutOptions(
            proto = proto,
            tunPing = tunPing,
            speedTest = speedTest,
            samplePerSubnet = sample.toIntOrNull()?.coerceIn(1, 256) ?: 5,
            timeoutSec = timeoutSec.toIntOrNull()?.coerceIn(1, 15) ?: 3,
            excludeNodes = excludeNodes,
            extraFlags = extraFlags
        )
        val existing = if (freshAccount) null else WarpAccount.parse(latestConfig.warpAccount) ?: account
        scanJob = scope.launch {
            try {
                if (freshAccount) {
                    addLog(strings.WARP_ACCOUNT_NEW)
                    val acc = WarpScoutService.ensureAccount(null, fresh = true) { addLog(it) }
                    saveAccount(acc)
                }
                val summary = WarpScoutService.scan(
                    account = existing,
                    options = options,
                    onProgress = { progress = it },
                    onEndpoint = { ep ->
                        endpoints = WarpScoutService.orderEndpoints(
                            endpoints.filterNot { it.endpoint == ep.endpoint } + ep
                        )
                    },
                    onLog = { addLog(it) },
                    onAccount = { saveAccount(it) }
                )
                endpoints = summary.working
                val best = summary.best ?: summary.working.firstOrNull()?.endpoint
                if (best != null) {
                    applyEndpoint(best)
                } else {
                    error = strings.WG_SCAN_EMPTY
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                error = e.message ?: e.javaClass.simpleName
            } finally {
                isRunning = false
            }
        }
    }

    fun stopScan() {
        WarpScoutService.cancelActive()
        scanJob?.cancel()
        scanJob = null
        isRunning = false
    }

    AlertDialog(
        onDismissRequest = { if (!isRunning) onDismiss() },
        containerColor = AppPalette.surfaceRaised,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Radar, null, tint = AppPalette.statusConnected, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(10.dp))
                Text(strings.WARP_SCANNER, color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().heightIn(max = 520.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = if (nativeEngine) strings.WARP_ENGINE_NATIVE else strings.WARP_ENGINE_FALLBACK,
                    color = if (nativeEngine) AppPalette.statusConnected else AppPalette.statusScanning,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )

                // ---- WARP account ----
                Column(
                    modifier = Modifier.fillMaxWidth().background(AppPalette.surfaceSunken, RoundedCornerShape(12.dp)).padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(strings.WARP_ACCOUNT, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                            val acc = account
                            Text(
                                if (acc != null) "${strings.WARP_ACCOUNT_READY}${if (acc.ipv4.isNotBlank()) " · ${acc.ipv4}" else ""}"
                                else strings.WARP_ACCOUNT_NONE,
                                color = AppPalette.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
                            )
                        }
                        TextButton(
                            onClick = {
                                if (isRunning) return@TextButton
                                error = null
                                scope.launch {
                                    try {
                                        val acc = WarpScoutService.ensureAccount(null, fresh = true) { addLog(it) }
                                        saveAccount(acc)
                                        onShowToast(strings.WARP_ACCOUNT_NEW, false)
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Throwable) {
                                        error = e.message ?: e.javaClass.simpleName
                                    }
                                }
                            },
                            enabled = !isRunning
                        ) {
                            Icon(Icons.Default.Refresh, null, tint = AppPalette.accent, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.WARP_ACCOUNT_NEW, color = AppPalette.accent, fontSize = 12.sp)
                        }
                    }
                }

                // ---- Protocol ----
                Text(strings.WARP_SCAN_PROTO, color = AppPalette.textSecondary, fontSize = 11.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("awg31", "awg", "wg").forEach { p ->
                        val selected = proto == p
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .background(
                                    if (selected) AppPalette.accent.copy(alpha = 0.22f) else AppPalette.surfaceSunken,
                                    RoundedCornerShape(10.dp)
                                )
                                .border(
                                    1.dp,
                                    if (selected) AppPalette.accent else AppPalette.divider,
                                    RoundedCornerShape(10.dp)
                                )
                                .clickable(enabled = !isRunning) { proto = p }
                                .padding(vertical = 9.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = p,
                                color = if (selected) AppPalette.accent else Color.White,
                                fontSize = 13.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal
                            )
                        }
                    }
                }

                // ---- Toggles ----
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().clickable(enabled = !isRunning) { tunPing = !tunPing }) {
                    Checkbox(
                        checked = tunPing,
                        onCheckedChange = { tunPing = it },
                        enabled = !isRunning,
                        colors = CheckboxDefaults.colors(checkedColor = AppPalette.statusConnected)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.WARP_SCAN_TUN_PING, color = Color.White, fontSize = 13.sp)
                        Text(strings.WARP_SCAN_TUN_PING_SUB, color = AppPalette.textSecondary, fontSize = 10.sp, lineHeight = 14.sp)
                    }
                }
                if (nativeEngine) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().clickable(enabled = !isRunning) { speedTest = !speedTest }) {
                        Checkbox(
                            checked = speedTest,
                            onCheckedChange = { speedTest = it },
                            enabled = !isRunning,
                            colors = CheckboxDefaults.colors(checkedColor = AppPalette.statusConnected)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(strings.WARP_SCAN_SPEED, color = Color.White, fontSize = 13.sp)
                            Text(strings.WARP_SCAN_SPEED_SUB, color = AppPalette.textSecondary, fontSize = 10.sp, lineHeight = 14.sp)
                        }
                    }
                }

                if (nativeEngine) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IosInputField(
                            label = strings.WARP_SCAN_SAMPLE,
                            value = sample,
                            onValueChange = { v -> sample = v.filter { it.isDigit() }.take(3) },
                            testTag = "warp_scan_sample",
                            modifier = Modifier.weight(1f)
                        )
                        IosInputField(
                            label = strings.WARP_SCAN_TIMEOUT,
                            value = timeoutSec,
                            onValueChange = { v -> timeoutSec = v.filter { it.isDigit() }.take(2) },
                            testTag = "warp_scan_timeout",
                            modifier = Modifier.weight(1f)
                        )
                    }
                    IosInputField(
                        label = strings.WARP_SCAN_EXCLUDE,
                        value = excludeNodes,
                        onValueChange = { excludeNodes = it.uppercase() },
                        testTag = "warp_scan_exclude",
                        placeholder = "DME, FRA",
                        modifier = Modifier.fillMaxWidth()
                    )
                    IosInputField(
                        label = strings.WARP_SCAN_EXTRA,
                        value = extraFlags,
                        onValueChange = { extraFlags = it },
                        testTag = "warp_scan_extra",
                        placeholder = "-f  -jt 16  -random-trailers=false",
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                // ---- Run / Stop ----
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Button(
                        onClick = { if (isRunning) stopScan() else startScan() },
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isRunning) AppPalette.statusError.copy(alpha = 0.2f) else AppPalette.statusConnected.copy(alpha = 0.22f),
                            contentColor = if (isRunning) AppPalette.statusError else AppPalette.statusConnected
                        )
                    ) {
                        if (isRunning) {
                            CircularProgressIndicator(color = AppPalette.statusError, strokeWidth = 2.dp, modifier = Modifier.size(15.dp))
                        } else {
                            Icon(Icons.Default.Search, null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (isRunning) strings.WG_SCAN_STOP else strings.WARP_SCAN_START,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    if (endpoints.isNotEmpty() && !isRunning) {
                        Button(
                            onClick = {
                                val best = endpoints.firstOrNull()?.endpoint
                                if (best != null) applyEndpoint(best)
                            },
                            modifier = Modifier.height(44.dp),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = AppPalette.accent.copy(alpha = 0.2f),
                                contentColor = AppPalette.accent
                            )
                        ) {
                            Icon(Icons.Default.CheckCircle, null, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(strings.WARP_SCAN_APPLY_BEST, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }

                // ---- Progress ----
                val phaseLabel = when (progress.phase) {
                    "ports" -> strings.WARP_SCAN_PHASE_PORTS
                    "tunnels" -> strings.WARP_SCAN_PHASE_TUNNELS
                    "speed" -> strings.WARP_SCAN_PHASE_SPEED
                    else -> ""
                }
                if (isRunning) {
                    if (progress.total > 0) {
                        LinearProgressIndicator(
                            progress = { (progress.done.toFloat() / progress.total.toFloat()).coerceIn(0f, 1f) },
                            modifier = Modifier.fillMaxWidth().height(4.dp),
                            color = AppPalette.statusConnected,
                            trackColor = AppPalette.divider
                        )
                    } else {
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth().height(4.dp),
                            color = AppPalette.statusConnected,
                            trackColor = AppPalette.divider
                        )
                    }
                }
                val statusLine = when {
                    isRunning && progress.total > 0 && phaseLabel.isNotEmpty() ->
                        "$phaseLabel ${progress.done}/${progress.total} · ${endpoints.size}"
                    isRunning -> progress.message.ifBlank { strings.WG_SCAN_PROGRESS }
                    endpoints.isNotEmpty() -> "${strings.WARP_SCAN_RESULTS}: ${endpoints.size}"
                    else -> ""
                }
                if (statusLine.isNotBlank()) {
                    Text(statusLine, color = AppPalette.textSecondary, fontSize = 11.sp)
                }
                error?.let {
                    Text(it, color = AppPalette.statusError, fontSize = 12.sp, lineHeight = 16.sp)
                }

                // ---- Results ----
                if (endpoints.isNotEmpty()) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(strings.WARP_SCAN_RESULTS, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(strings.WG_SCAN_DONE, color = AppPalette.textSecondary, fontSize = 10.sp)
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        endpoints.take(40).forEach { ep ->
                            EndpointRow(
                                ep = ep,
                                selected = latestConfig.wgPeer.trim() == ep.endpoint,
                                nativeEngine = nativeEngine,
                                onClick = { if (!isRunning) applyEndpoint(ep.endpoint) }
                            )
                        }
                    }
                }

                // ---- Log ----
                if (logs.isNotEmpty()) {
                    Text(strings.WARP_SCAN_LOGS, color = AppPalette.textSecondary, fontSize = 11.sp)
                    Column(
                        modifier = Modifier.fillMaxWidth().background(Color.Black.copy(alpha = 0.3f), RoundedCornerShape(8.dp)).padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        logs.takeLast(6).forEach { line ->
                            Text(
                                line,
                                color = AppPalette.textSecondary,
                                fontSize = 9.sp,
                                lineHeight = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, enabled = !isRunning) {
                Text(strings.OK, color = AppPalette.accent, fontWeight = FontWeight.Bold)
            }
        }
    )
}

@Composable
private fun EndpointRow(
    ep: WarpScoutEndpoint,
    selected: Boolean,
    nativeEngine: Boolean,
    onClick: () -> Unit
) {
    val latency = ep.latencyMs
    val latencyColor = when {
        latency == null -> AppPalette.textSecondary
        latency <= 80.0 -> AppPalette.statusConnected
        latency <= 160.0 -> AppPalette.statusScanning
        else -> AppPalette.statusError
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                if (selected) AppPalette.statusConnected.copy(alpha = 0.12f) else AppPalette.surfaceSunken,
                RoundedCornerShape(10.dp)
            )
            .border(1.dp, if (selected) AppPalette.statusConnected.copy(alpha = 0.5f) else Color.Transparent, RoundedCornerShape(10.dp))
            .clickable { onClick() }
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                ep.endpoint,
                color = if (selected) AppPalette.statusConnected else Color.White,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium
            )
            val details = buildList {
                if (ep.locationLabel.isNotBlank()) add(ep.locationLabel)
                if (ep.lossPct != null) add("loss ${formatPct(ep.lossPct)}%")
                if (ep.speedMbps != null && ep.speedMbps > 0.0) add("${formatOne(ep.speedMbps)} Mbps")
                if (!nativeEngine) add("handshake")
            }.joinToString("  ·  ")
            if (details.isNotBlank()) {
                Text(details, color = AppPalette.textSecondary, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(Modifier.width(8.dp))
        if (latency != null) {
            Column(horizontalAlignment = Alignment.End) {
                Text("${formatOne(latency)} ms", color = latencyColor, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                if (ep.tunPingMs != null && ep.pingMs != null) {
                    Text("icmp ${formatOne(ep.pingMs)}", color = AppPalette.textSecondary, fontSize = 9.sp)
                } else if (ep.tunPingMs != null) {
                    Text("tun-ping", color = AppPalette.textSecondary, fontSize = 9.sp)
                }
            }
        } else {
            Icon(Icons.Default.Speed, null, tint = AppPalette.statusScanning, modifier = Modifier.size(16.dp))
        }
    }
}

private fun formatOne(v: Double): String {
    val rounded = kotlin.math.round(v * 10.0) / 10.0
    val whole = rounded.toLong()
    return if (rounded == whole.toDouble()) whole.toString() else rounded.toString()
}

private fun formatPct(v: Double): String = formatOne(v)
