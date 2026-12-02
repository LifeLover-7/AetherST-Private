package io.github.immaghzbad.aetherst.shared.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DataUsage
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getNetworkMonitorController
import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.platform.isWindows
import io.github.immaghzbad.aetherst.shared.data.SpeedTestRepository
import io.github.immaghzbad.aetherst.shared.i18n.AppStrings
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.net.DeliveryOptimizationLimitState
import io.github.immaghzbad.aetherst.shared.net.NetworkActivityEntry
import io.github.immaghzbad.aetherst.shared.net.NetworkActivitySnapshot
import io.github.immaghzbad.aetherst.shared.net.NetworkCategoryFilter
import io.github.immaghzbad.aetherst.shared.net.NetworkConsumerCategory
import io.github.immaghzbad.aetherst.shared.net.NetworkControlResult
import io.github.immaghzbad.aetherst.shared.net.NetworkMeasurementAccuracy
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorAggregator
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorSortBy
import io.github.immaghzbad.aetherst.shared.ui.components.IosConfirmationDialog
import io.github.immaghzbad.aetherst.shared.ui.components.PlatformBackHandler
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import io.github.immaghzbad.aetherst.shared.ui.theme.appColors
import kotlinx.coroutines.launch

@Composable
fun NetworkMonitorScreen(
    platformContext: PlatformContext,
    onBack: () -> Unit,
    onShowToast: (String, Boolean) -> Unit,
    bottomContentPadding: Dp = 0.dp
) {
    PlatformBackHandler(enabled = true, onBack = onBack)

    val strings = LocalAppStrings.current
    val scope = rememberCoroutineScope()
    val monitor = remember(platformContext) { getNetworkMonitorController(platformContext) }
    val snapshot by monitor.snapshot.collectAsStateWithLifecycle()

    var query by remember { mutableStateOf("") }
    var categoryFilter by remember { mutableStateOf(NetworkCategoryFilter.ALL) }
    var sortBy by remember { mutableStateOf(NetworkMonitorSortBy.TOTAL_RATE) }
    var selectedEntryId by remember { mutableStateOf<String?>(null) }
    var entryPendingKill by remember { mutableStateOf<NetworkActivityEntry?>(null) }

    // Opt-in lifecycle-bounded monitoring: start only while screen is open and stop automatically on close
    DisposableEffect(monitor) {
        monitor.startMonitoring()
        onDispose {
            monitor.stopMonitoring()
        }
    }

    val displayedEntries = remember(snapshot.entries, query, categoryFilter, sortBy) {
        NetworkMonitorAggregator.filterAndSort(
            entries = snapshot.entries,
            query = query,
            categoryFilter = categoryFilter,
            sortBy = sortBy
        )
    }

    val topConsumers = remember(snapshot.entries) {
        snapshot.entries
            .filter { it.category != NetworkConsumerCategory.VPN_ENGINE && (it.totalRateBps > 0L || it.sessionTotalBytes > 0L) }
            .sortedWith(
                compareByDescending<NetworkActivityEntry> { it.totalRateBps }
                    .thenByDescending { it.sessionTotalBytes }
            )
            .take(3)
    }

    val blockedCount = remember(snapshot.entries) {
        snapshot.entries.count { it.isNetworkBlocked }
    }

    val selectedEntry = remember(snapshot.entries, selectedEntryId) {
        selectedEntryId?.let { id -> snapshot.entries.firstOrNull { it.id == id } }
    }

    fun handleControlResult(result: NetworkControlResult) {
        when (result) {
            is NetworkControlResult.Success -> onShowToast(result.message, false)
            is NetworkControlResult.RequiresElevation -> onShowToast(result.message, true)
            is NetworkControlResult.RequiresSettings -> onShowToast(result.message, true)
            is NetworkControlResult.DeniedOrProtected -> onShowToast(result.message, true)
            is NetworkControlResult.Unsupported -> onShowToast(result.message, true)
            is NetworkControlResult.Failure -> onShowToast(result.message, true)
        }
    }

    val statusBarTopPadding = if (isDesktop) 0.dp else WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    val navBarBottomPadding = if (isDesktop) 0.dp else WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(appColors().surfaceSunken)
            .padding(top = statusBarTopPadding)
    ) {
        // Header bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onBack,
                modifier = Modifier.size(36.dp)
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null, tint = Color.White)
            }
            Spacer(modifier = Modifier.width(4.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = strings.NETMON_TITLE,
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp,
                    lineHeight = 20.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = strings.NETMON_SUBTITLE,
                    color = AppPalette.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(modifier = Modifier.width(6.dp))
            Surface(
                shape = RoundedCornerShape(50),
                color = if (snapshot.isMonitoring) AppPalette.statusConnected.copy(alpha = 0.18f) else appColors().surfaceRaised,
                modifier = Modifier.clickable {
                    if (snapshot.isMonitoring) monitor.stopMonitoring() else monitor.startMonitoring()
                }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (snapshot.isMonitoring) Icons.Default.Pause else Icons.Default.PlayArrow,
                        contentDescription = null,
                        tint = if (snapshot.isMonitoring) AppPalette.statusConnected else AppPalette.accent,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (snapshot.isMonitoring) strings.NETMON_PAUSE else strings.NETMON_START,
                        color = Color.White,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            IconButton(
                onClick = { monitor.refreshNow() },
                modifier = Modifier.size(36.dp)
            ) {
                Icon(Icons.Default.Refresh, contentDescription = strings.NETMON_REFRESH, tint = AppPalette.textSecondary, modifier = Modifier.size(20.dp))
            }
            IconButton(
                onClick = { monitor.resetSessionCounters() },
                modifier = Modifier.size(36.dp)
            ) {
                Icon(Icons.Default.DeleteSweep, contentDescription = strings.NETMON_RESET_SESSION, tint = AppPalette.textSecondary, modifier = Modifier.size(20.dp))
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 14.dp, end = 14.dp, bottom = bottomContentPadding + navBarBottomPadding + 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item(key = "summary") {
                SummaryDashboardCard(
                    snapshot = snapshot,
                    topConsumers = topConsumers,
                    strings = strings,
                    blockedCount = blockedCount,
                    onSelectEntry = { id -> selectedEntryId = id },
                    onRestoreAllBlocks = {
                        scope.launch { handleControlResult(monitor.restoreAllBlocks()) }
                    },
                    onToggleDoLimit = { limit ->
                        scope.launch { handleControlResult(monitor.setDeliveryOptimizationLimited(limit)) }
                    }
                )
            }

            item(key = "permissions") {
                PermissionAndCapabilityBanner(
                    snapshot = snapshot,
                    strings = strings,
                    onRequestPermission = { monitor.openPermissionOrElevationSettings() }
                )
            }

            item(key = "filters") {
                FilterAndSearchBar(
                    query = query,
                    onQueryChange = { query = it },
                    categoryFilter = categoryFilter,
                    onCategoryChange = { categoryFilter = it },
                    sortBy = sortBy,
                    onSortChange = { sortBy = it },
                    strings = strings
                )
            }

            if (displayedEntries.isEmpty()) {
                item(key = "empty") {
                    Surface(
                        color = appColors().surfaceRaised,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(Icons.Default.DataUsage, null, tint = AppPalette.textSecondary, modifier = Modifier.size(34.dp))
                            Text(
                                text = if (!snapshot.isMonitoring && snapshot.entries.isEmpty()) {
                                    strings.NETMON_EMPTY_PAUSED
                                } else {
                                    strings.NETMON_EMPTY_NO_RESULTS
                                },
                                color = AppPalette.textSecondary,
                                fontSize = 13.sp
                            )
                        }
                    }
                }
            } else {
                items(items = displayedEntries, key = { it.id }) { entry ->
                    NetworkConsumerRow(
                        entry = entry,
                        strings = strings,
                        onClick = { selectedEntryId = entry.id }
                    )
                }
            }
        }
    }

    selectedEntry?.let { entry ->
        EntryDetailDialog(
            entry = entry,
            snapshot = snapshot,
            strings = strings,
            onDismiss = { selectedEntryId = null },
            onRequestEndProcess = {
                selectedEntryId = null
                entryPendingKill = entry
            },
            onForceDisconnect = {
                scope.launch {
                    handleControlResult(monitor.forceStopConnections(entry))
                }
            },
            onToggleBlock = { block ->
                scope.launch {
                    handleControlResult(monitor.setAppNetworkBlocked(entry, block))
                }
            },
            onOpenSettingsOrFolder = { monitor.openApplicationSettings(entry) },
            onToggleDoLimit = { limit ->
                scope.launch { handleControlResult(monitor.setDeliveryOptimizationLimited(limit)) }
            },
            onRequestElevationOrUsageAccess = {
                selectedEntryId = null
                monitor.openPermissionOrElevationSettings()
            }
        )
    }

    entryPendingKill?.let { target ->
        IosConfirmationDialog(
            title = strings.NETMON_CONFIRM_END_PROCESS_TITLE,
            message = strings.NETMON_CONFIRM_END_PROCESS_MSG
                .replaceFirst("%s", target.displayName)
                .replaceFirst("%s", target.pid?.toString() ?: "?"),
            confirmText = strings.NETMON_ACTION_END_PROCESS,
            confirmColor = AppPalette.statusError,
            onConfirm = {
                entryPendingKill = null
                scope.launch {
                    handleControlResult(monitor.endProcess(target))
                }
            },
            onDismiss = { entryPendingKill = null }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SummaryDashboardCard(
    snapshot: NetworkActivitySnapshot,
    topConsumers: List<NetworkActivityEntry>,
    strings: AppStrings,
    blockedCount: Int,
    onSelectEntry: (String) -> Unit,
    onRestoreAllBlocks: () -> Unit,
    onToggleDoLimit: (Boolean) -> Unit
) {
    Surface(
        color = appColors().surfaceRaised,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                TrafficSummaryColumn(
                    modifier = Modifier.weight(1f),
                    title = strings.NETMON_APP_TRAFFIC,
                    rxRate = snapshot.logicalAppDownloadBps,
                    txRate = snapshot.logicalAppUploadBps,
                    rxTotal = snapshot.logicalAppSessionDownloadBytes,
                    txTotal = snapshot.logicalAppSessionUploadBytes,
                    accent = AppPalette.statusConnected
                )
                TrafficSummaryColumn(
                    modifier = Modifier.weight(1f),
                    title = strings.NETMON_VPN_TRANSPORT,
                    rxRate = snapshot.vpnEngineDownloadBps,
                    txRate = snapshot.vpnEngineUploadBps,
                    rxTotal = snapshot.vpnEngineSessionDownloadBytes,
                    txTotal = snapshot.vpnEngineSessionUploadBytes,
                    accent = AppPalette.accent
                )
            }

            if (snapshot.physicalInterfaceDownloadBps != null || snapshot.physicalInterfaceUploadBps != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(appColors().surfaceSunken.copy(alpha = 0.72f))
                        .border(1.dp, appColors().divider, RoundedCornerShape(10.dp))
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = strings.NETMON_PHYSICAL_NIC,
                        color = appColors().textPrimary.copy(alpha = 0.85f),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = "\u2193 ${SpeedTestRepository.formatBytesPerSecond((snapshot.physicalInterfaceDownloadBps ?: 0L).toDouble())}   \u2191 ${SpeedTestRepository.formatBytesPerSecond((snapshot.physicalInterfaceUploadBps ?: 0L).toDouble())}",
                        color = appColors().textPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }

            Text(
                text = strings.NETMON_VPN_NO_DOUBLE_COUNT_NOTE,
                color = appColors().textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )

            if (topConsumers.isNotEmpty()) {
                val nameCounts = topConsumers.groupingBy { it.displayName }.eachCount()
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    itemVerticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${strings.NETMON_TOP_CONSUMERS}:",
                        color = appColors().textSecondary,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(end = 2.dp)
                    )
                    for (item in topConsumers) {
                        val hasDuplicateName = (nameCounts[item.displayName] ?: 0) > 1
                        val pidTag = when {
                            !hasDuplicateName -> ""
                            item.pid != null -> " #${item.pid}"
                            item.uid != null -> " UID ${item.uid}"
                            else -> ""
                        }
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = appColors().surfaceSunken.copy(alpha = 0.72f),
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .border(1.dp, appColors().divider, RoundedCornerShape(8.dp))
                                .clickable { onSelectEntry(item.id) }
                        ) {
                            Text(
                                text = "${item.displayName}$pidTag (${SpeedTestRepository.formatBytes(item.sessionTotalBytes)})",
                                color = appColors().textPrimary,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            if (blockedCount > 0 || snapshot.doLimitState == DeliveryOptimizationLimitState.LIMITED_BY_AETHER) {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (blockedCount > 0) {
                        OutlinedButton(
                            onClick = onRestoreAllBlocks,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(32.dp)
                        ) {
                            Text("${strings.NETMON_RESTORE_ALL_BLOCKS} ($blockedCount)", fontSize = 11.sp)
                        }
                    }
                    if (snapshot.doLimitState == DeliveryOptimizationLimitState.LIMITED_BY_AETHER) {
                        OutlinedButton(
                            onClick = { onToggleDoLimit(false) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(32.dp)
                        ) {
                            Text(strings.NETMON_ACTION_RESTORE_DOSVC, fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TrafficSummaryColumn(
    modifier: Modifier,
    title: String,
    rxRate: Long,
    txRate: Long,
    rxTotal: Long,
    txTotal: Long,
    accent: Color
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(AppPalette.surfaceSunken.copy(alpha = 0.65f))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(title, color = accent, fontWeight = FontWeight.SemiBold, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(
            text = "\u2193 ${SpeedTestRepository.formatBytesPerSecond(rxRate.toDouble())}",
            color = Color.White,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp
        )
        Text(
            text = "\u2191 ${SpeedTestRepository.formatBytesPerSecond(txRate.toDouble())}",
            color = AppPalette.textSecondary,
            fontWeight = FontWeight.Medium,
            fontSize = 12.sp
        )
        Text(
            text = "${SpeedTestRepository.formatBytes(rxTotal)} / ${SpeedTestRepository.formatBytes(txTotal)}",
            color = AppPalette.textSecondary,
            fontSize = 10.sp
        )
    }
}

@Composable
private fun PermissionAndCapabilityBanner(
    snapshot: NetworkActivitySnapshot,
    strings: AppStrings,
    onRequestPermission: () -> Unit
) {
    val caps = snapshot.capabilities
    val badgeColor = if (caps.isElevatedOrGranted) AppPalette.statusConnected else AppPalette.statusScanning
    Surface(
        color = badgeColor.copy(alpha = 0.12f),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, badgeColor.copy(alpha = 0.3f), RoundedCornerShape(12.dp))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (caps.isElevatedOrGranted) Icons.Default.CheckCircle else Icons.Default.Warning,
                contentDescription = null,
                tint = badgeColor,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(caps.permissionTitle, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                Text(caps.permissionExplanation, color = AppPalette.textSecondary, fontSize = 11.sp, lineHeight = 15.sp)
                if (caps.attributionSummary.isNotBlank()) {
                    Text(caps.attributionSummary, color = badgeColor, fontSize = 10.sp, fontWeight = FontWeight.Medium)
                }
            }
            if (caps.canRequestPermissionOrElevation) {
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = onRequestPermission,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.height(32.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = badgeColor, contentColor = Color.Black)
                ) {
                    Text(
                        text = if (isWindows) strings.NETMON_ACTION_RELAUNCH_ADMIN else strings.NETMON_ACTION_GRANT_USAGE_ACCESS,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
private fun FilterAndSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    categoryFilter: NetworkCategoryFilter,
    onCategoryChange: (NetworkCategoryFilter) -> Unit,
    sortBy: NetworkMonitorSortBy,
    onSortChange: (NetworkMonitorSortBy) -> Unit,
    strings: AppStrings
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Surface(
            color = appColors().surfaceRaised,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Default.Search, null, tint = AppPalette.textSecondary, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Box(modifier = Modifier.weight(1f)) {
                    if (query.isEmpty()) {
                        Text(strings.NETMON_SEARCH_HINT, color = AppPalette.textSecondary, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    BasicTextField(
                        value = query,
                        onValueChange = onQueryChange,
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyMedium.copy(color = Color.White, fontSize = 13.sp),
                        cursorBrush = SolidColor(AppPalette.accent),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (query.isNotEmpty()) {
                    IconButton(onClick = { onQueryChange("") }, modifier = Modifier.size(22.dp)) {
                        Icon(Icons.Default.Close, null, tint = AppPalette.textSecondary, modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        val filters = listOf(
            NetworkCategoryFilter.ALL to strings.NETMON_FILTER_ALL,
            NetworkCategoryFilter.USER_APP to strings.NETMON_FILTER_USER_APPS,
            NetworkCategoryFilter.SYSTEM_SERVICE to strings.NETMON_FILTER_SYSTEM,
            NetworkCategoryFilter.VPN_ENGINE to strings.NETMON_FILTER_VPN_ENGINES,
            NetworkCategoryFilter.UNATTRIBUTED to strings.NETMON_FILTER_UNATTRIBUTED,
            NetworkCategoryFilter.BLOCKED_ONLY to strings.NETMON_FILTER_BLOCKED
        )
        @OptIn(ExperimentalLayoutApi::class)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            for ((filter, label) in filters) {
                FilterChip(
                    selected = categoryFilter == filter,
                    onClick = { onCategoryChange(filter) },
                    label = { Text(label, fontSize = 11.sp, maxLines = 1) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AppPalette.accent.copy(alpha = 0.22f),
                        selectedLabelColor = appColors().textPrimary,
                        labelColor = appColors().textSecondary
                    )
                )
            }
        }

        val sorts = listOf(
            NetworkMonitorSortBy.TOTAL_RATE to strings.NETMON_SORT_RATE,
            NetworkMonitorSortBy.DOWNLOAD_RATE to strings.NETMON_SORT_DOWNLOAD,
            NetworkMonitorSortBy.UPLOAD_RATE to strings.NETMON_SORT_UPLOAD,
            NetworkMonitorSortBy.SESSION_TOTAL to strings.NETMON_SORT_SESSION
        )
        @OptIn(ExperimentalLayoutApi::class)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            for ((sort, label) in sorts) {
                FilterChip(
                    selected = sortBy == sort,
                    onClick = { onSortChange(sort) },
                    label = { Text(label, fontSize = 11.sp, maxLines = 1) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AppPalette.statusConnected.copy(alpha = 0.2f),
                        selectedLabelColor = appColors().textPrimary,
                        labelColor = appColors().textSecondary
                    )
                )
            }
        }
    }
}

@Composable
private fun NetworkConsumerRow(
    entry: NetworkActivityEntry,
    strings: AppStrings,
    onClick: () -> Unit
) {
    val categoryColor = when (entry.category) {
        NetworkConsumerCategory.USER_APP -> AppPalette.accent
        NetworkConsumerCategory.SYSTEM_SERVICE -> AppPalette.statusScanning
        NetworkConsumerCategory.VPN_ENGINE -> AppPalette.statusConnected
        NetworkConsumerCategory.UNATTRIBUTED -> AppPalette.textSecondary
    }

    val categoryIcon = when (entry.category) {
        NetworkConsumerCategory.USER_APP -> Icons.Default.Apps
        NetworkConsumerCategory.SYSTEM_SERVICE -> Icons.Default.Tune
        NetworkConsumerCategory.VPN_ENGINE -> Icons.Default.Security
        NetworkConsumerCategory.UNATTRIBUTED -> Icons.Default.HelpOutline
    }

    Surface(
        color = appColors().surfaceRaised,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(categoryColor.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(categoryIcon, contentDescription = null, tint = categoryColor, modifier = Modifier.size(18.dp))
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(if (entry.isRunning) AppPalette.statusConnected else AppPalette.textSecondary.copy(alpha = 0.45f))
                        )
                        Text(
                            text = entry.displayName,
                            color = Color.White,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (entry.isNetworkBlocked) {
                            BadgePill(text = strings.NETMON_BLOCKED_BADGE, color = AppPalette.statusError)
                        }
                    }
                    val metaText = buildString {
                        entry.pid?.let { append("PID $it") }
                        entry.uid?.let {
                            if (isNotEmpty()) append(" \u2022 ")
                            append("UID $it")
                        }
                        if (!entry.secondaryLabel.isNullOrBlank()) {
                            if (isNotEmpty()) append(" \u2022 ")
                            append(entry.secondaryLabel)
                        }
                    }
                    if (metaText.isNotBlank()) {
                        Text(
                            text = metaText,
                            color = AppPalette.textSecondary,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Spacer(modifier = Modifier.width(8.dp))
                Column(horizontalAlignment = Alignment.End) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.ArrowDownward, null, tint = AppPalette.statusConnected, modifier = Modifier.size(12.dp))
                        Spacer(modifier = Modifier.width(2.dp))
                        Text(
                            text = SpeedTestRepository.formatBytesPerSecond(entry.downloadRateBps.toDouble()),
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.ArrowUpward, null, tint = AppPalette.accent, modifier = Modifier.size(12.dp))
                        Spacer(modifier = Modifier.width(2.dp))
                        Text(
                            text = SpeedTestRepository.formatBytesPerSecond(entry.uploadRateBps.toDouble()),
                            color = AppPalette.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${strings.NETMON_SESSION_TOTAL}: \u2193 ${SpeedTestRepository.formatBytes(entry.sessionDownloadBytes)}  \u2191 ${SpeedTestRepository.formatBytes(entry.sessionUploadBytes)}",
                    color = AppPalette.textSecondary,
                    fontSize = 11.sp
                )
                BadgePill(
                    text = accuracyShortLabel(entry.accuracy),
                    color = when (entry.accuracy) {
                        NetworkMeasurementAccuracy.EXACT_ETW,
                        NetworkMeasurementAccuracy.TUN_PER_UID -> AppPalette.statusConnected
                        NetworkMeasurementAccuracy.ROUTER_SOCKET_ATTRIBUTED -> AppPalette.accent
                        NetworkMeasurementAccuracy.SYSTEM_BUCKET_DELAYED,
                        NetworkMeasurementAccuracy.PROCESS_IO_ESTIMATE -> AppPalette.statusScanning
                        NetworkMeasurementAccuracy.RESTRICTED,
                        NetworkMeasurementAccuracy.UNATTRIBUTED -> AppPalette.textSecondary
                    }
                )
            }
        }
    }
}

@Composable
private fun BadgePill(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.16f)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            maxLines = 1
        )
    }
}

@Composable
private fun EntryDetailDialog(
    entry: NetworkActivityEntry,
    snapshot: NetworkActivitySnapshot,
    strings: AppStrings,
    onDismiss: () -> Unit,
    onRequestEndProcess: () -> Unit,
    onForceDisconnect: () -> Unit,
    onToggleBlock: (Boolean) -> Unit,
    onOpenSettingsOrFolder: () -> Unit,
    onToggleDoLimit: (Boolean) -> Unit,
    onRequestElevationOrUsageAccess: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(entry.displayName, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 17.sp)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                entry.executablePath?.let { path ->
                    DetailRow("Path", path)
                }
                entry.packageName?.let { pkg ->
                    DetailRow("Package", pkg)
                }
                entry.pid?.let { DetailRow("PID", it.toString()) }
                entry.uid?.let { DetailRow("UID", it.toString()) }
                DetailRow(strings.NETMON_SOURCE, entry.trafficSource.ifBlank { "-" })
                DetailRow(
                    strings.NETMON_ACCURACY,
                    "${accuracyShortLabel(entry.accuracy)}${entry.accuracyDetail?.let { " — $it" } ?: ""}"
                )
                DetailRow(
                    strings.NETMON_SESSION_TOTAL,
                    "\u2193 ${SpeedTestRepository.formatBytes(entry.sessionDownloadBytes)} / \u2191 ${SpeedTestRepository.formatBytes(entry.sessionUploadBytes)}"
                )
                if (entry.historicalDownloadBytes != null || entry.historicalUploadBytes != null) {
                    DetailRow(
                        strings.NETMON_HISTORICAL_TOTAL,
                        "\u2193 ${SpeedTestRepository.formatBytes(entry.historicalDownloadBytes ?: 0L)} / \u2191 ${SpeedTestRepository.formatBytes(entry.historicalUploadBytes ?: 0L)}"
                    )
                }
                if (entry.activeConnections > 0) {
                    DetailRow(strings.NETMON_CONNECTIONS, "${entry.activeConnections}")
                }
                if (entry.remoteEndpointsPreview.isNotEmpty()) {
                    DetailRow("Remote", entry.remoteEndpointsPreview.joinToString(", "))
                }
                if (entry.isSharedServiceHost) {
                    Text(
                        text = strings.NETMON_SHARED_SVCHOST_WARNING,
                        color = AppPalette.statusScanning,
                        fontSize = 11.sp
                    )
                }
                if (!isDesktop) {
                    Text(
                        text = strings.NETMON_ANDROID_SPLIT_TUNNEL_DISCLAIMER,
                        color = AppPalette.textSecondary,
                        fontSize = 11.sp
                    )
                }
                if (entry.isProtectedFromKill) {
                    Text(
                        text = strings.NETMON_PROTECTED_PROCESS,
                        color = AppPalette.statusScanning,
                        fontSize = 11.sp
                    )
                }
                if (entry.isNetworkBlocked && !entry.blockStateLabel.isNullOrBlank()) {
                    Text(
                        text = "${strings.NETMON_BLOCKED_BADGE}: ${entry.blockStateLabel}",
                        color = AppPalette.statusError,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                HorizontalDivider(color = AppPalette.divider)

                if (isWindows) {
                    if (entry.isDeliveryOptimization) {
                        val isLimited = snapshot.doLimitState == DeliveryOptimizationLimitState.LIMITED_BY_AETHER
                        Button(
                            onClick = { onToggleDoLimit(!isLimited) },
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (isLimited) AppPalette.statusConnected else AppPalette.statusScanning
                            )
                        ) {
                            Text(if (isLimited) strings.NETMON_ACTION_RESTORE_DOSVC else strings.NETMON_ACTION_LIMIT_DOSVC)
                        }
                    }

                    if (!entry.executablePath.isNullOrBlank() &&
                        entry.category == NetworkConsumerCategory.USER_APP &&
                        !entry.isSharedServiceHost
                    ) {
                        Button(
                            onClick = { onToggleBlock(!entry.isNetworkBlocked) },
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (entry.isNetworkBlocked) AppPalette.statusConnected else AppPalette.statusError
                            )
                        ) {
                            Icon(Icons.Default.Block, null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (entry.isNetworkBlocked) strings.NETMON_ACTION_UNBLOCK_NETWORK else strings.NETMON_ACTION_BLOCK_NETWORK)
                        }
                    }

                    if (!entry.isProtectedFromKill && entry.isRunning && entry.pid != null) {
                        OutlinedButton(
                            onClick = onForceDisconnect,
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppPalette.statusScanning)
                        ) {
                            Icon(Icons.Default.PowerSettingsNew, null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(strings.NETMON_ACTION_DISCONNECT_CONNS)
                        }
                        OutlinedButton(
                            onClick = onRequestEndProcess,
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppPalette.statusError)
                        ) {
                            Text(strings.NETMON_ACTION_END_PROCESS)
                        }
                    }

                    if (!entry.executablePath.isNullOrBlank()) {
                        OutlinedButton(onClick = onOpenSettingsOrFolder, modifier = Modifier.fillMaxWidth()) {
                            Icon(Icons.Default.FolderOpen, null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Open Folder")
                        }
                    }

                    if (!snapshot.capabilities.isElevatedOrGranted) {
                        TextButton(onClick = onRequestElevationOrUsageAccess, modifier = Modifier.fillMaxWidth()) {
                            Text(strings.NETMON_ACTION_RELAUNCH_ADMIN)
                        }
                    }
                } else {
                    if (!entry.packageName.isNullOrBlank()) {
                        OutlinedButton(onClick = onOpenSettingsOrFolder, modifier = Modifier.fillMaxWidth()) {
                            Icon(Icons.Default.Settings, null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(strings.NETMON_ACTION_APP_SETTINGS)
                        }
                        if (entry.category == NetworkConsumerCategory.USER_APP) {
                            if (entry.uid != null) {
                                OutlinedButton(
                                    onClick = onForceDisconnect,
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AppPalette.statusScanning)
                                ) {
                                    Icon(Icons.Default.PowerSettingsNew, null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(strings.NETMON_ACTION_DISCONNECT_CONNS)
                                }
                            }
                            Button(
                                onClick = { onToggleBlock(!entry.isNetworkBlocked) },
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (entry.isNetworkBlocked) AppPalette.statusConnected else AppPalette.accent
                                )
                            ) {
                                Text(if (entry.isNetworkBlocked) strings.NETMON_ACTION_UNBLOCK_NETWORK else "Drop in SOCKS-TUN Bridge")
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(strings.CANCEL)
            }
        }
    )
}

@Composable
private fun DetailRow(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, color = AppPalette.textSecondary, fontSize = 10.sp)
        Text(value, color = Color.White, fontSize = 12.sp)
    }
}

private fun accuracyShortLabel(accuracy: NetworkMeasurementAccuracy): String = when (accuracy) {
    NetworkMeasurementAccuracy.EXACT_ETW -> "ETW Exact"
    NetworkMeasurementAccuracy.ROUTER_SOCKET_ATTRIBUTED -> "Router Exact"
    NetworkMeasurementAccuracy.TUN_PER_UID -> "TUN Live UID"
    NetworkMeasurementAccuracy.SYSTEM_BUCKET_DELAYED -> "OS Bucket (Delayed)"
    NetworkMeasurementAccuracy.PROCESS_IO_ESTIMATE -> "Proc I/O Est."
    NetworkMeasurementAccuracy.RESTRICTED -> "Restricted"
    NetworkMeasurementAccuracy.UNATTRIBUTED -> "Unattributed"
}
