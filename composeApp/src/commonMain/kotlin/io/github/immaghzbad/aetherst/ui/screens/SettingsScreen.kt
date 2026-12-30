package io.github.immaghzbad.aetherst.shared.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.automirrored.filled.Rule
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.AllInclusive
import androidx.compose.material.icons.filled.BatteryAlert
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Business
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DataUsage
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.EnhancedEncryption
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FontDownload
import androidx.compose.material.icons.filled.Http
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Numbers
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Repeat
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Shuffle
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Straighten
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.SwapVert
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.TouchApp
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VerticalSplit
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.immaghzbad.aetherst.shared.ui.components.WarpScoutDialog
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import androidx.compose.foundation.lazy.rememberLazyListState
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.shared.core.NetworkUtils
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.AetherIpMode
import io.github.immaghzbad.aetherst.shared.model.AetherLogLevel
import io.github.immaghzbad.aetherst.shared.model.AetherNoise
import io.github.immaghzbad.aetherst.shared.model.AetherPerfProfile
import io.github.immaghzbad.aetherst.shared.model.AetherProtocol
import io.github.immaghzbad.aetherst.shared.model.AetherScanMode
import io.github.immaghzbad.aetherst.shared.model.ChainProvider
import io.github.immaghzbad.aetherst.shared.model.ConnectionMode
import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.IpInfoProvider
import io.github.immaghzbad.aetherst.shared.model.MasqueHttpVersion
import io.github.immaghzbad.aetherst.shared.model.TunnelEngine
import io.github.immaghzbad.aetherst.shared.ui.components.AppDivider
import io.github.immaghzbad.aetherst.shared.ui.components.CustomSocks5Dialog
import io.github.immaghzbad.aetherst.shared.ui.components.CustomWireGuardDialog
import io.github.immaghzbad.aetherst.shared.ui.components.FirefoxVpnDialog
import io.github.immaghzbad.aetherst.shared.ui.components.SingBoxProxyDialog
import io.github.immaghzbad.aetherst.shared.ui.components.IosActionRow
import io.github.immaghzbad.aetherst.shared.ui.components.IosConfirmationDialog
import io.github.immaghzbad.aetherst.shared.ui.components.IosGroupCard
import io.github.immaghzbad.aetherst.shared.ui.components.IosIconBadge
import io.github.immaghzbad.aetherst.shared.ui.components.IosInputField
import io.github.immaghzbad.aetherst.shared.ui.components.IosInputFieldRow
import io.github.immaghzbad.aetherst.shared.ui.components.IosPickerRow
import io.github.immaghzbad.aetherst.shared.ui.components.IosPresetItem
import io.github.immaghzbad.aetherst.shared.ui.components.IosSwitchRow
import io.github.immaghzbad.aetherst.shared.ui.components.PlatformBackHandler
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import io.github.immaghzbad.aetherst.shared.ui.components.statusBarTopPadding

private val IosCardBg get() = AppPalette.surfaceRaised
private val IosGroupBg get() = AppPalette.divider
private val IosSecondaryLabel get() = AppPalette.textSecondary
private val IosActiveBlue get() = AppPalette.accent
private val IosDividerColor get() = AppPalette.divider
private val IosActiveGreen get() = AppPalette.statusConnected

enum class SettingsPage(val title: String) {
    PRESETS("Configuration Profiles"),
    CONNECTION("Connection & Tunneling"),
    PROTOCOL("Protocol & Transport"),
    ZEROTRUST("Cloudflare Zero Trust"),
    NETWORK("Network Parameters"),
    SECURITY("Security & Reliability"),
    DIAGNOSTICS("Diagnostics & Core"),
    SYSTEM("System & Maintenance"),
    HEV_ENGINE("HEV Engine"),
    INTERFACE("User Interface"),
    ADVANCED("Advanced Core & Tuning")
}

@Composable
fun SettingsScreen(
    config: AetherConfig,
    platformContext: PlatformContext,
    connectionStatus: ConnectionStatus = ConnectionStatus.STOPPED,
    isBatteryOptimized: Boolean,
    onUpdateConfig: (AetherConfig) -> Unit,
    onUpdateTunnelEngine: (TunnelEngine) -> Unit,
    onApplyPreset: (String) -> Unit,
    onOpenSplitTunneling: () -> Unit,
    onOpenRoutingRules: () -> Unit,
    onOpenAutoDetect: () -> Unit = {},
    onOpenDnsOptimizer: () -> Unit = {},
    onOpenSpeedTest: () -> Unit = {},
    onOpenNetworkMonitor: () -> Unit = {},
    onRequestBatteryOptimization: () -> Unit,
    onOpenVpnSettings: () -> Unit = {},
    onResetAll: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onOptimizeMtu: () -> Unit,
    isOptimizingMtu: Boolean = false,
    onToggleBypassIran: (Boolean) -> Unit = {},
    onShowToast: (String, Boolean) -> Unit = { _, _ -> },
    initialPage: SettingsPage? = null,
    onSubPageClosed: () -> Unit = {},
    currentPage: SettingsPage? = null,
    onPageChange: ((SettingsPage?) -> Unit)? = null,
    bottomContentPadding: Dp = 0.dp,
) {
    val strings = LocalAppStrings.current
    var internalPage by remember { mutableStateOf(initialPage) }
    val activePage = if (onPageChange != null) currentPage else internalPage
    val setPage: (SettingsPage?) -> Unit = { newPage ->
        if (onPageChange != null) onPageChange(newPage) else internalPage = newPage
        if (newPage == null) onSubPageClosed()
    }

    // ذخیره محل اسکرول لیست اصلی تنظیمات تا با زدن دکمه برگشت به بالای لیست نپرد
    val mainListState = rememberLazyListState()

    LaunchedEffect(initialPage) {
        if (initialPage != null) setPage(initialPage)
    }

    val isAndroid = remember { try { Class.forName("android.os.Build"); true } catch(_: Throwable) { false } }

    if (activePage != null) {
        SettingsSubPage(
            page = activePage,
            config = config,
            platformContext = platformContext,
            connectionStatus = connectionStatus,
            isBatteryOptimized = isBatteryOptimized,
            onBack = { setPage(null) },
            onUpdateConfig = onUpdateConfig,
            onUpdateTunnelEngine = onUpdateTunnelEngine,
            onApplyPreset = onApplyPreset,
            onOpenSplitTunneling = onOpenSplitTunneling,
            onOpenRoutingRules = onOpenRoutingRules,
            onRequestBatteryOptimization = onRequestBatteryOptimization,
            onOpenVpnSettings = onOpenVpnSettings,
            onResetAll = onResetAll,
            onExportBackup = onExportBackup,
            onImportBackup = onImportBackup,
            onOptimizeMtu = onOptimizeMtu,
            isOptimizingMtu = isOptimizingMtu,
            onToggleBypassIran = onToggleBypassIran,
            onShowToast = onShowToast,
            bottomContentPadding = bottomContentPadding,
            onOpenDnsOptimizer = onOpenDnsOptimizer,
            onNavigatePage = setPage
        )
        return
    }

    LazyColumn(
        state = mainListState,
        modifier = Modifier.fillMaxSize().background(AppPalette.surfaceSunken),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = bottomContentPadding + 12.dp, top = statusBarTopPadding()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "header") {
            Column(modifier = Modifier.padding(bottom = 4.dp)) {
                Text(strings.SETTINGS_TITLE, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 26.sp, lineHeight = 30.sp)
                Text(strings.SETTINGS_SUBTITLE, color = IosSecondaryLabel, fontSize = 12.sp)
            }
        }
        item(key = "tools_top") {
            IosGroupCard {
                IosActionRow(
                    icon = Icons.Default.Radar,
                    iconBg = AppPalette.accent,
                    title = strings.AUTO_DETECT_TITLE,
                    subtitle = strings.AUTO_DETECT_SUBTITLE,
                    onClick = onOpenAutoDetect
                )
                AppDivider()
                IosSwitchRow(
                    icon = Icons.Default.Tune,
                    iconBg = AppPalette.accentVariantAlt,
                    title = if (strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa) "نمایش تنظیمات پیشرفته" else "Show advanced settings",
                    subtitle = if (strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa) "خاموش = حالت ساده؛ فقط گزینه‌های ضروری نمایش داده می‌شود" else "Off = Simple Mode; only essential options are shown",
                    checked = !config.simpleMode,
                    onCheckedChange = { onUpdateConfig(config.copy(simpleMode = !it)) },
                    testTag = "switch_simple_mode"
                )
            }
        }
        item(key = "protocol") { CategoryCard(icon = Icons.Default.Shield, iconBg = IosActiveBlue, title = strings.CAT_PROTOCOL_TRANSPORT, subtitle = strings.CAT_PROTOCOL_TRANSPORT_SUB, onClick = { setPage(SettingsPage.PROTOCOL) }) }
        item(key = "connection") { CategoryCard(icon = Icons.Default.VpnLock, iconBg = AppPalette.statusConnected, title = strings.CAT_CONNECTION_TUNNELING, subtitle = strings.CAT_CONNECTION_TUNNELING_SUB, onClick = { setPage(SettingsPage.CONNECTION) }) }
        if (config.protocol == AetherProtocol.ZERO_TRUST) {
            item(key = "zt") { CategoryCard(icon = Icons.Default.Business, iconBg = AppPalette.accentVariant, title = strings.CAT_ZEROTRUST, subtitle = strings.CAT_ZEROTRUST_SUB, onClick = { setPage(SettingsPage.ZEROTRUST) }) }
        }
        item(key = "security") { CategoryCard(icon = Icons.Default.Lock, iconBg = AppPalette.statusError, title = strings.CAT_SECURITY_RELIABILITY, subtitle = strings.CAT_SECURITY_RELIABILITY_SUB, onClick = { setPage(SettingsPage.SECURITY) }) }
        if (!config.simpleMode) {
            item(key = "advanced") { CategoryCard(icon = Icons.Default.Tune, iconBg = AppPalette.textSecondary, title = strings.CAT_ADVANCED_CORE, subtitle = strings.CAT_ADVANCED_CORE_SUB, onClick = { setPage(SettingsPage.ADVANCED) }) }
        }
        item(key = "system") { CategoryCard(icon = Icons.Default.PhoneAndroid, iconBg = AppPalette.accentVariant, title = strings.CAT_GENERAL_BACKUP, subtitle = strings.CAT_GENERAL_BACKUP_SUB, onClick = { setPage(SettingsPage.SYSTEM) }) }
        if (!config.simpleMode) {
            item(key = "speed_tools") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = strings.CAT_NETWORK_TOOLS,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = IosSecondaryLabel,
                        fontSize = 11.sp,
                        letterSpacing = 0.5.sp,
                        modifier = Modifier.padding(start = 8.dp, top = 4.dp)
                    )
                    IosGroupCard {
                        IosActionRow(
                            icon = Icons.Default.Speed,
                            iconBg = AppPalette.statusScanning,
                            title = strings.SPEED_TEST_TITLE,
                            subtitle = strings.SPEED_TEST_SUBTITLE,
                            onClick = onOpenSpeedTest
                        )
                        AppDivider()
                        IosActionRow(
                            icon = Icons.Default.DataUsage,
                            iconBg = AppPalette.accent,
                            title = strings.NETMON_TITLE,
                            subtitle = strings.NETMON_SUBTITLE,
                            onClick = onOpenNetworkMonitor
                        )
                    }
                }
            }
        }
        item(key = "footer") { Spacer(modifier = Modifier.height(16.dp)) }
    }
}
@Composable
private fun CategoryCard(icon: ImageVector, iconBg: Color, title: String, subtitle: String, onClick: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth().clickable { onClick() }, shape = RoundedCornerShape(14.dp), colors = CardDefaults.cardColors(containerColor = IosCardBg)) {
        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            IosIconBadge(icon = icon, backgroundColor = iconBg)
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) { Text(title, fontWeight = FontWeight.SemiBold, color = Color.White, fontSize = 15.sp); Text(subtitle, color = IosSecondaryLabel, fontSize = 12.sp) }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = IosSecondaryLabel, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun SettingsSubPage(
    page: SettingsPage,
    config: AetherConfig,
    platformContext: PlatformContext,
    connectionStatus: ConnectionStatus = ConnectionStatus.STOPPED,
    isBatteryOptimized: Boolean,
    onBack: () -> Unit,
    onUpdateConfig: (AetherConfig) -> Unit,
    onUpdateTunnelEngine: (TunnelEngine) -> Unit,
    onApplyPreset: (String) -> Unit,
    onOpenSplitTunneling: () -> Unit,
    onOpenRoutingRules: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    onResetAll: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onOptimizeMtu: () -> Unit,
    isOptimizingMtu: Boolean,
    onToggleBypassIran: (Boolean) -> Unit = {},
    onShowToast: (String, Boolean) -> Unit,
    bottomContentPadding: Dp,
    onOpenDnsOptimizer: () -> Unit = {},
    onNavigatePage: (SettingsPage) -> Unit = {}
) {
    var showResetDialog by remember { mutableStateOf(false) }
    var showAdvancedZt by remember { mutableStateOf(false) }
    val isAndroid = remember { try { Class.forName("android.os.Build"); true } catch(_: Throwable) { false } }
    val focusManager = LocalFocusManager.current

    PlatformBackHandler(enabled = true, onBack = onBack)

    Column(modifier = Modifier.fillMaxSize().background(AppPalette.surfaceSunken).clickable(interactionSource = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }, indication = null) { focusManager.clearFocus() }) {
        val strings = LocalAppStrings.current
        Row(modifier = Modifier.fillMaxWidth().padding(start = 4.dp, end = 16.dp, top = statusBarTopPadding(), bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack, modifier = Modifier.size(40.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, tint = Color.White, modifier = Modifier.size(24.dp)) }
            Text(
                when (page) {
                    SettingsPage.PRESETS -> strings.CAT_CONFIGURATION_PROFILES
                    SettingsPage.CONNECTION -> strings.CAT_CONNECTION_TUNNELING
                    SettingsPage.PROTOCOL -> strings.CAT_PROTOCOL_TRANSPORT
                    SettingsPage.ZEROTRUST -> strings.CAT_ZEROTRUST
                    SettingsPage.NETWORK -> strings.CAT_NETWORK_PARAMETERS
                    SettingsPage.SECURITY -> strings.CAT_SECURITY_RELIABILITY
                    SettingsPage.DIAGNOSTICS -> strings.CAT_DIAGNOSTICS_CORE
                    SettingsPage.HEV_ENGINE -> strings.CAT_HEV_ENGINE
                    SettingsPage.SYSTEM -> strings.CAT_GENERAL_BACKUP
                    SettingsPage.INTERFACE -> strings.CAT_USER_INTERFACE
                    SettingsPage.ADVANCED -> strings.CAT_ADVANCED_CORE
                }, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 20.sp
            )
        }
        LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = bottomContentPadding + 12.dp, top = 4.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            when (page) {
                SettingsPage.PRESETS -> item { PresetPage(config, onUpdateConfig, onApplyPreset, onShowToast) }
                SettingsPage.CONNECTION -> item { ConnectionPage(config, connectionStatus, isAndroid, onUpdateConfig, onOpenSplitTunneling, onOpenRoutingRules, onToggleBypassIran, onOpenDnsOptimizer, onShowToast = onShowToast, onOpenPresets = { onNavigatePage(SettingsPage.PRESETS) }) }
                SettingsPage.PROTOCOL -> item { ProtocolPage(config, platformContext, onUpdateConfig, onOptimizeMtu, isOptimizingMtu, onOpenZeroTrust = { onNavigatePage(SettingsPage.ZEROTRUST) }) }
                SettingsPage.ZEROTRUST -> item { ZeroTrustPage(config, showAdvancedZt, onUpdateConfig) { showAdvancedZt = it } }
                SettingsPage.NETWORK -> item { NetworkPage(config, platformContext, onUpdateConfig, onShowToast, onOpenDnsOptimizer, includeDnsControls = true) }
                SettingsPage.SECURITY -> item { SecurityPage(config, isAndroid, isBatteryOptimized, onUpdateConfig, onRequestBatteryOptimization, onOpenVpnSettings) }
                SettingsPage.DIAGNOSTICS -> item { DiagnosticsPage(config, onUpdateConfig) }
                SettingsPage.HEV_ENGINE -> item { HevEnginePage(config, onUpdateConfig) }
                SettingsPage.SYSTEM -> item {
                    InterfacePage(config, onUpdateConfig)
                    Spacer(modifier = Modifier.height(12.dp))
                    SystemPage(onExportBackup, onImportBackup) { showResetDialog = true }
                }
                SettingsPage.INTERFACE -> item { InterfacePage(config, onUpdateConfig) }
                SettingsPage.ADVANCED -> item { AdvancedCorePage(config, platformContext, isAndroid, onUpdateConfig, onUpdateTunnelEngine, onShowToast, onOpenDnsOptimizer) }
            }
            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }
    val strings = LocalAppStrings.current
    if (showResetDialog) IosConfirmationDialog(title = strings.SETTINGS_TITLE, message = strings.RESET_DEFAULTS_SUB, confirmText = strings.RESET_DEFAULTS, confirmColor = AppPalette.statusError, onConfirm = { onResetAll(); showResetDialog = false; onShowToast(strings.RESET_DEFAULTS_SUB, false) }, onDismiss = { showResetDialog = false })
}

@Composable
private fun PresetPage(
    config: AetherConfig,
    onUpdateConfig: (AetherConfig) -> Unit,
    onApplyPreset: (String) -> Unit,
    onShowToast: (String, Boolean) -> Unit
) {
    val strings = LocalAppStrings.current
    IosGroupCard {
        Column {
            IosPresetItem(
                icon = Icons.Default.Speed,
                iconBg = IosActiveGreen,
                title = "Gaming (Low Ping & UDP)",
                subtitle = "WARP-in-WARP (Gool) • Non-Iran IP • Native UDP for Online Games",
                isActive = config.presetId == "gaming",
                onClick = {
                    onApplyPreset("gaming")
                    onShowToast("پروفایل گیمینگ (GOOL + UDP) فعال شد", false)
                }
            )
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(IosActiveGreen.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("UDP NATIVE", color = IosActiveGreen, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1240", color = IosSecondaryLabel, fontSize = 10.sp) }
                Box(modifier = Modifier.background(IosActiveBlue.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("NON-IRAN IP", color = IosActiveBlue, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
            }
            AppDivider()
            IosPresetItem(
                icon = Icons.Default.NetworkCheck,
                iconBg = IosActiveBlue,
                title = strings.PRESETS_MCI,
                subtitle = strings.PRESETS_MCI_SUB,
                isActive = config.presetId == "mci",
                onClick = { onApplyPreset("mci"); onShowToast(strings.PRESETS_MCI, false) }
            )
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(IosActiveBlue.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_MCI, color = IosActiveBlue, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("H2 TCP", color = IosSecondaryLabel, fontSize = 10.sp) }
                Box(modifier = Modifier.background(IosActiveGreen.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("FRAGMENT", color = IosActiveGreen, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1280", color = IosSecondaryLabel, fontSize = 10.sp) }
            }
            AppDivider()
            IosPresetItem(
                icon = Icons.Default.NetworkCheck,
                iconBg = Color(0xFFFFCC00),
                title = strings.PRESETS_IRANCELL,
                subtitle = strings.PRESETS_IRANCELL_SUB,
                isActive = config.presetId == "irancell",
                onClick = { onApplyPreset("irancell"); onShowToast(strings.PRESETS_IRANCELL, false) }
            )
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(Color(0xFFFFCC00).copy(alpha = 0.2f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_IRANCELL, color = Color(0xFFCC9900), fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosActiveGreen.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("GOOL DUAL", color = IosActiveGreen, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("H2+FRAG", color = IosSecondaryLabel, fontSize = 10.sp) }
                Box(modifier = Modifier.background(IosActiveBlue.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("NON-IRAN IP", color = IosActiveBlue, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
            }
            AppDivider()
            IosPresetItem(icon = Icons.Default.Bolt, iconBg = AppPalette.statusScanning, title = strings.PRESETS_TURBO, subtitle = strings.PRESETS_TURBO_SUB, isActive = config.presetId == "turbo", onClick = { onApplyPreset("turbo"); onShowToast(strings.PRESETS_TURBO, false) })
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(AppPalette.statusScanning.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_SPEED, color = AppPalette.statusScanning, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1320", color = IosSecondaryLabel, fontSize = 10.sp) }
                if (config.presetId == "turbo") Box(modifier = Modifier.background(Color(0xFFFFD700).copy(alpha = 0.2f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("Recommended", color = Color(0xFFFFD700), fontSize = 10.sp, fontWeight = FontWeight.Bold) }
            }
            AppDivider()
            IosPresetItem(icon = Icons.Default.Search, iconBg = AppPalette.accent, title = strings.PRESETS_THOROUGH, subtitle = strings.PRESETS_THOROUGH_SUB, isActive = config.presetId == "thorough", onClick = { onApplyPreset("thorough"); onShowToast(strings.PRESETS_THOROUGH, false) })
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(AppPalette.accent.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_STABLE, color = AppPalette.accent, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1320", color = IosSecondaryLabel, fontSize = 10.sp) }
            }
            AppDivider()
            IosPresetItem(icon = Icons.Default.VisibilityOff, iconBg = AppPalette.accentVariant, title = strings.PRESETS_STEALTH, subtitle = strings.PRESETS_STEALTH_SUB, isActive = config.presetId == "stealth", onClick = { onApplyPreset("stealth"); onShowToast(strings.PRESETS_STEALTH, false) })
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(AppPalette.accentVariant.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_STEALTH, color = AppPalette.accentVariant, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1330", color = IosSecondaryLabel, fontSize = 10.sp) }
            }
            AppDivider()
            IosPresetItem(icon = Icons.Default.Shield, iconBg = IosActiveBlue, title = strings.PRESETS_IRONCLAD, subtitle = strings.PRESETS_IRONCLAD_SUB, isActive = config.presetId == "ironclad", onClick = { onApplyPreset("ironclad"); onShowToast(strings.PRESETS_IRONCLAD, false) })
            Row(modifier = Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.background(AppPalette.statusError.copy(alpha = 0.15f), RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text(strings.PRESET_CHIP_IRONCLAD, color = AppPalette.statusError, fontSize = 10.sp, fontWeight = FontWeight.Bold) }
                Box(modifier = Modifier.background(IosGroupBg, RoundedCornerShape(6.dp)).padding(horizontal = 6.dp, vertical = 2.dp)) { Text("MTU 1330", color = IosSecondaryLabel, fontSize = 10.sp) }
            }
            AppDivider()
            IosPresetItem(icon = Icons.Default.Tune, iconBg = AppPalette.textSecondary, title = strings.PRESETS_CUSTOM, subtitle = strings.PRESETS_CUSTOM_SUB, isActive = config.presetId == "custom", onClick = { onApplyPreset("custom"); onShowToast(strings.PRESETS_CUSTOM, false) })
        }
    }
}

@Composable
private fun ConnectionPage(
    config: AetherConfig,
    connectionStatus: ConnectionStatus = ConnectionStatus.STOPPED,
    isAndroid: Boolean,
    onUpdateConfig: (AetherConfig) -> Unit,
    onOpenSplitTunneling: () -> Unit,
    onOpenRoutingRules: () -> Unit,
    onToggleBypassIran: (Boolean) -> Unit = {},
    onOpenDnsOptimizer: () -> Unit = {},
    onShowToast: (String, Boolean) -> Unit = { _, _ -> },
    onOpenPresets: () -> Unit = {}
) {
    val strings = LocalAppStrings.current
    var showCustomWgDialog by remember { mutableStateOf(false) }
    var showCustomSocks5Dialog by remember { mutableStateOf(false) }
    var showFirefoxVpnDialog by remember { mutableStateOf(false) }
    var showSingBoxProxyDialog by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        IosGroupCard {
            Column {
                if (!config.simpleMode) {
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = AppPalette.textSecondary,
                        title = strings.CAT_CONFIGURATION_PROFILES,
                        subtitle = "${strings.CAT_CONFIGURATION_PROFILES_SUB} (${config.presetId.uppercase()})",
                        onClick = onOpenPresets
                    )
                    AppDivider()
                }
                val opts = if (isAndroid) {
                    listOf(strings.TUN_MODE, strings.PROXY_ONLY)
                } else {
                    listOf(strings.TUN_MODE_GLOBAL, strings.HOTSPOT_TUNNEL_MODE, strings.SYSTEM_PROXY, strings.PROXY_ONLY)
                }
                IosPickerRow(
                    icon = Icons.Default.VpnLock,
                    iconBg = AppPalette.statusConnected,
                    title = strings.CONNECTION_MODE,
                    value = when (config.connectionMode) {
                        ConnectionMode.TUNNEL -> if (isAndroid) strings.TUN_MODE else strings.TUN_MODE_GLOBAL
                        ConnectionMode.HOTSPOT_TUNNEL -> strings.HOTSPOT_TUNNEL_MODE
                        ConnectionMode.SYSTEM_PROXY -> strings.SYSTEM_PROXY
                        else -> strings.PROXY_ONLY
                    },
                    options = opts,
                    onOptionSelected = {
                        val m = if (isAndroid) {
                            if (it == 0) ConnectionMode.TUNNEL else ConnectionMode.PROXY_ONLY
                        } else {
                            when (it) {
                                0 -> ConnectionMode.TUNNEL
                                1 -> ConnectionMode.HOTSPOT_TUNNEL
                                2 -> ConnectionMode.SYSTEM_PROXY
                                else -> ConnectionMode.PROXY_ONLY
                            }
                        }
                        onUpdateConfig(config.copy(connectionMode = m))
                    }
                )
                Text(if (strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa) "اتصال" else "Connection", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 16.dp, top = 10.dp, bottom = 4.dp))
                if (config.connectionMode.isFullSystemTun()) {
                    AppDivider()
                    IosSwitchRow(icon = Icons.Default.AllInclusive, iconBg = IosActiveBlue, title = strings.TUNNEL_WHOLE_DEVICE, subtitle = strings.TUNNEL_WHOLE_DEVICE_SUB, checked = config.tunnelAllApps, onCheckedChange = { onUpdateConfig(config.copy(tunnelAllApps = it)) }, testTag = "switch_tunnel_all")
                    AppDivider()
                    val activeSplitCount = if (config.tunnelAllApps) {
                        config.excludedPackages.size + config.blockedPackages.size
                    } else {
                        config.tunneledPackages.size + config.blockedPackages.size
                    }
                    IosPickerRow(icon = Icons.Default.Tune, iconBg = AppPalette.accentVariant, title = strings.SPLIT_TUNNELING, value = "$activeSplitCount ${strings.SPLIT_TUNNELING_CUSTOM}", options = emptyList(), onOptionSelected = {}, onClickOverride = onOpenSplitTunneling, enabled = true)
                }
                AppDivider()
                IosPickerRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = IosActiveBlue, title = strings.DOMAIN_IP_ROUTING, value = "${config.routingRules.size} ${strings.ROUTING_RULES_TITLE}", options = emptyList(), onOptionSelected = {}, onClickOverride = onOpenRoutingRules)
                AppDivider()
                IosSwitchRow(
                    icon = Icons.Default.Public,
                    iconBg = IosActiveGreen,
                    title = strings.BYPASS_IRAN_TITLE,
                    subtitle = strings.BYPASS_IRAN_DESC,
                    checked = config.bypassIran,
                    onCheckedChange = { onToggleBypassIran(it) },
                    testTag = "switch_bypass_iran"
                )
                if (isAndroid) {
                    AppDivider()
                    IosSwitchRow(icon = Icons.Default.Share, iconBg = AppPalette.accentVariantAlt, title = strings.SHARE_HOTSPOT, subtitle = strings.SHARE_HOTSPOT_SUB, checked = config.shareHotspot, onCheckedChange = { onUpdateConfig(config.copy(shareHotspot = it)) }, testTag = "switch_share_hotspot")
                    if (config.shareHotspot) HotspotInfo(config)
                }
            }
        }

        IosGroupCard {
            Column {
                Text(if (strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa) "مسیریابی و خروج" else "Routing & Exit", fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 16.dp, top = 10.dp, bottom = 4.dp))
                val exitOptions = listOf(
                    strings.EXIT_NODE_DIRECT,
                    strings.EXIT_NODE_PSIPHON_POOL,
                    strings.EXIT_NODE_CUSTOM_WG,
                    strings.EXIT_NODE_CUSTOM_SOCKS5,
                    if (strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa) "پروکسی (sing-box)" else "Proxy (sing-box)",
                    strings.EXIT_NODE_FIREFOX_VPN
                )
                val exitIdx = when (config.exitNodeMode) {
                    ExitNodeMode.DIRECT -> 0
                    ExitNodeMode.PSIPHON_POOL -> 1
                    ExitNodeMode.CUSTOM_WG -> 2
                    ExitNodeMode.CUSTOM_SOCKS5 -> 3
                    ExitNodeMode.CUSTOM_PROXY -> 4
                    ExitNodeMode.FIREFOX_VPN -> 5
                }
                IosPickerRow(
                    icon = Icons.AutoMirrored.Filled.AltRoute,
                    iconBg = AppPalette.accent,
                    title = strings.EXIT_NODE_TITLE,
                    value = exitOptions[exitIdx],
                    options = exitOptions,
                    onOptionSelected = { idx ->
                        val mode = when (idx) {
                            1 -> ExitNodeMode.PSIPHON_POOL
                            2 -> ExitNodeMode.CUSTOM_WG
                            3 -> ExitNodeMode.CUSTOM_SOCKS5
                            4 -> ExitNodeMode.CUSTOM_PROXY
                            5 -> ExitNodeMode.FIREFOX_VPN
                            else -> ExitNodeMode.DIRECT
                        }
                        onUpdateConfig(config.copy(exitNodeMode = mode))
                    }
                )
                if (config.exitNodeMode == ExitNodeMode.CUSTOM_WG) {
                    AppDivider()
                    val wgSummary = config.customWgConfig.endpoint.ifBlank { strings.EXIT_NODE_CONFIGURE }
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = IosActiveBlue,
                        title = strings.EXIT_NODE_CUSTOM_WG,
                        subtitle = wgSummary,
                        onClick = { showCustomWgDialog = true }
                    )
                } else if (config.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5) {
                    AppDivider()
                    val socksSummary = if (config.customSocks5Host.isNotBlank()) "${config.customSocks5Host}:${config.customSocks5Port}" else strings.EXIT_NODE_CONFIGURE
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = IosActiveBlue,
                        title = strings.EXIT_NODE_CUSTOM_SOCKS5,
                        subtitle = socksSummary,
                        onClick = { showCustomSocks5Dialog = true }
                    )
                } else if (config.exitNodeMode == ExitNodeMode.CUSTOM_PROXY) {
                    AppDivider()
                    val isFaProxy = strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa
                    val selectedProxy = config.singBoxProfiles.firstOrNull { it.id == config.singBoxProfileId }
                        ?: config.singBoxProfiles.firstOrNull()
                    val proxySummary = if (selectedProxy != null) {
                        val failoverNote = if (config.singBoxProfiles.size > 1) {
                            if (isFaProxy) " • ${config.singBoxProfiles.size - 1} پروفایل پشتیبان" else " • ${config.singBoxProfiles.size - 1} failover"
                        } else ""
                        val autoNote = if (config.singBoxAutoSelect) {
                            if (isFaProxy) " • خودکار (سریع‌ترین)" else " • auto (fastest)"
                        } else ""
                        "${selectedProxy.name} (${selectedProxy.protocol}) • ${selectedProxy.host}:${selectedProxy.port}$autoNote$failoverNote"
                    } else {
                        strings.EXIT_NODE_CONFIGURE
                    }
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = Color(0xFF1E2A45),
                        title = if (isFaProxy) "پروکسی لایهٔ دوم (sing-box)" else "Layer-2 Proxy (sing-box)",
                        subtitle = proxySummary,
                        onClick = { showSingBoxProxyDialog = true }
                    )
                } else if (config.exitNodeMode == ExitNodeMode.FIREFOX_VPN) {
                    AppDivider()
                    val ffSummary = if (config.firefoxVpnToken.isNotBlank()) "${config.firefoxVpnCountry.uppercase()} :${config.firefoxVpnPort}" else strings.EXIT_NODE_CONFIGURE
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = Color(0xFFFF944D),
                        title = strings.EXIT_NODE_FIREFOX_VPN,
                        subtitle = ffSummary,
                        onClick = { showFirefoxVpnDialog = true }
                    )
                }

                if (config.exitNodeMode != ExitNodeMode.CUSTOM_WG) {
                    AppDivider()
                    val savedWgCount = config.customWgProfiles.size.let { if (it == 0 && config.customWgConfig.isValid()) 1 else it }
                    val protonManageSub = if (savedWgCount > 0) {
                        "${strings.PROTON_MANAGE_SAVED_PREFIX}$savedWgCount • ${strings.PROTON_MANAGE_SUBTITLE}"
                    } else {
                        strings.PROTON_MANAGE_SUBTITLE
                    }
                    IosActionRow(
                        icon = Icons.Default.Shield,
                        iconBg = Color(0xFF6D4AFF),
                        title = strings.PROTON_MANAGE_TITLE,
                        subtitle = protonManageSub,
                        onClick = { showCustomWgDialog = true }
                    )
                }

                if (config.exitNodeMode != ExitNodeMode.CUSTOM_PROXY) {
                    AppDivider()
                    val isFaProxyRow = strings is io.github.immaghzbad.aetherst.shared.i18n.StringsFa
                    val proxyRowSub = if (config.singBoxProfiles.isNotEmpty()) {
                        val selName = config.singBoxProfiles.firstOrNull { it.id == config.singBoxProfileId }?.name
                            ?: config.singBoxProfiles.first().name
                        if (isFaProxyRow) "${config.singBoxProfiles.size} پروفایل ذخیره‌شده • $selName"
                        else "${config.singBoxProfiles.size} saved profile(s) • $selName"
                    } else {
                        if (isFaProxyRow) "افزودن لینک VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC"
                        else "Import VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC links"
                    }
                    IosActionRow(
                        icon = Icons.Default.Tune,
                        iconBg = Color(0xFF1E2A45),
                        title = if (isFaProxyRow) "پروکسی لایهٔ دوم (sing-box)" else "Layer-2 Proxy (sing-box)",
                        subtitle = proxyRowSub,
                        onClick = { showSingBoxProxyDialog = true }
                    )
                }

                if (config.exitNodeMode != ExitNodeMode.FIREFOX_VPN) {
                    AppDivider()
                    val ffStatusSub = if (config.firefoxVpnToken.isNotBlank()) {
                        "${config.firefoxVpnCountry.ifBlank { "de" }.uppercase()} • ${strings.FIREFOX_MANAGE_SUBTITLE}"
                    } else {
                        strings.FIREFOX_MANAGE_SUBTITLE
                    }
                    IosActionRow(
                        icon = Icons.Default.VpnKey,
                        iconBg = Color(0xFFFF944D),
                        title = strings.FIREFOX_MANAGE_TITLE,
                        subtitle = ffStatusSub,
                        onClick = { showFirefoxVpnDialog = true }
                    )
                }

            }
        }

        if (!config.simpleMode) IosGroupCard {
            Column {
                Text(strings.CAT_NETWORK_PARAMETERS, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 16.dp, top = 10.dp, bottom = 4.dp))
                IosSwitchRow(icon = Icons.Default.Dns, iconBg = IosActiveBlue, title = strings.CUSTOM_DNS, subtitle = strings.CUSTOM_DNS_SUB, checked = config.dnsEnabled, onCheckedChange = { onUpdateConfig(config.copy(dnsEnabled = it, dnsList = if (it) config.dnsList.ifBlank { "1.1.1.1,1.0.0.1" } else config.dnsList)) }, testTag = "switch_custom_dns")
                if (config.dnsEnabled) {
                    AppDivider()
                    Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.Bottom) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                            IosIconBadge(icon = Icons.Default.Dns, backgroundColor = IosActiveBlue)
                            Spacer(modifier = Modifier.width(12.dp))
                            IosInputField(label = if (isDesktop) strings.TUNNEL_DNS_DESKTOP else strings.TUNNEL_DNS, value = config.dnsList, onValueChange = { onUpdateConfig(config.copy(dnsList = it.replace(Regex("\\s*,\\s*"), ","))) }, modifier = Modifier.weight(1f), placeholder = "1.1.1.1,1.0.0.1", testTag = "dns_list_input")
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Button(onClick = onOpenDnsOptimizer, modifier = Modifier.height(46.dp), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = IosActiveBlue.copy(alpha = 0.15f), contentColor = IosActiveBlue), contentPadding = PaddingValues(horizontal = 16.dp)) {
                            Text(strings.DNS_OPTIMIZE, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    if (isDesktop) {
                        AppDivider()
                        Row(modifier = Modifier.fillMaxWidth().background(AppPalette.statusConnected.copy(alpha = 0.08f)).padding(10.dp), verticalAlignment = Alignment.Top) {
                            Icon(Icons.Default.Info, null, tint = AppPalette.statusConnected, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Windows: Uses 127.0.0.1 local DNS relay via SOCKS (port 53 when Admin, otherwise falls back to ${config.dnsList}).", color = AppPalette.statusConnected, fontSize = 11.sp, lineHeight = 14.sp)
                        }
                    }
                }
            }
        }

        if (!config.simpleMode) IosGroupCard {
            Column {
                Text(strings.CAT_PSIPHON_CHAIN, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 16.dp, top = 10.dp, bottom = 4.dp))
                val providerOptions = listOf("Psiphon", "Tor")
                val providerIdx = if (config.chainProvider == ChainProvider.TOR) 1 else 0
                IosPickerRow(icon = Icons.Default.Shield, iconBg = AppPalette.accentVariant, title = strings.CHAIN_PROVIDER, value = providerOptions[providerIdx], options = providerOptions, onOptionSelected = { idx ->
                    val provider = if (idx == 1) ChainProvider.TOR else ChainProvider.PSIPHON
                    onUpdateConfig(config.copy(
                        chainProvider = provider,
                        psiphonEnabled = provider == ChainProvider.PSIPHON,
                        torEnabled = provider == ChainProvider.TOR
                    ))
                })
                if (config.chainProvider == ChainProvider.PSIPHON) {
                    AppDivider()
                    IosSwitchRow(icon = Icons.Default.Shield, iconBg = IosActiveGreen, title = strings.PSIPHON_ONLY, subtitle = strings.PSIPHON_ONLY_SUB, checked = config.psiphonOnly, onCheckedChange = { onUpdateConfig(config.copy(psiphonOnly = it)) }, testTag = "switch_psiphon_only")
                }
            }
        }
    }

    val controlPlaneSocksPort = remember(config, connectionStatus) {
        io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(config)
    }

    if (showCustomWgDialog) {
        CustomWireGuardDialog(
            initialConfig = config.customWgConfig,
            profiles = config.customWgProfiles,
            autoSelect = config.customWgAutoSelect,
            initialSortOrder = config.customWgSortOrder,
            initialFavoritesOnly = config.customWgFavoritesOnly,
            connectionStatus = connectionStatus,
            preferredSocksPort = controlPlaneSocksPort,
            onSave = { updatedWg ->
                onUpdateConfig(config.copy(customWgConfig = updatedWg))
            },
            onSaveAll = { updatedWg, updatedProfiles, updatedAutoSelect ->
                onUpdateConfig(
                    config.copy(
                        customWgConfig = updatedWg,
                        customWgProfiles = updatedProfiles,
                        customWgAutoSelect = updatedAutoSelect
                    )
                )
            },
            onSaveAllWithPrefs = { updatedWg, updatedProfiles, updatedAutoSelect, sortOrder, favoritesOnly ->
                onUpdateConfig(
                    config.copy(
                        customWgConfig = updatedWg,
                        customWgProfiles = updatedProfiles,
                        customWgAutoSelect = updatedAutoSelect,
                        customWgSortOrder = sortOrder,
                        customWgFavoritesOnly = favoritesOnly
                    )
                )
            },
            onDismiss = { showCustomWgDialog = false },
            onSuccessToast = { msg -> onShowToast(msg, false) }
        )
    }

    if (showCustomSocks5Dialog) {
        CustomSocks5Dialog(
            initialHost = config.customSocks5Host,
            initialPort = config.customSocks5Port,
            initialUser = config.customSocks5Username,
            initialPass = config.customSocks5Password,
            onSave = { host, port, user, pass ->
                onUpdateConfig(
                    config.copy(
                        customSocks5Host = host,
                        customSocks5Port = port,
                        customSocks5Username = user,
                        customSocks5Password = pass
                    )
                )
            },
            onDismiss = { showCustomSocks5Dialog = false }
        )
    }

    if (showFirefoxVpnDialog) {
        FirefoxVpnDialog(
            initialAccount = config.firefoxVpnAccount,
            initialToken = config.firefoxVpnToken,
            initialCountry = config.firefoxVpnCountry,
            initialPort = config.firefoxVpnPort,
            controlPlaneSocksPort = controlPlaneSocksPort,
            onSave = { account, token, country, port ->
                onUpdateConfig(
                    config.copy(
                        firefoxVpnAccount = account,
                        firefoxVpnToken = token,
                        firefoxVpnCountry = country,
                        firefoxVpnPort = port
                    )
                )
            },
            onSignOut = {
                io.github.immaghzbad.aetherst.shared.net.FirefoxVpnAccountManager.performSignOutCleanup()
                onUpdateConfig(
                    io.github.immaghzbad.aetherst.shared.net.FirefoxVpnAccountManager.clearedConfig(config)
                )
            },
            onDismiss = { showFirefoxVpnDialog = false }
        )
    }

    if (showSingBoxProxyDialog) {
        SingBoxProxyDialog(
            initialProfiles = config.singBoxProfiles,
            initialSelectedId = config.singBoxProfileId,
            initialAutoSelect = config.singBoxAutoSelect,
            onSave = { updatedProfiles, selectedId, autoSelect ->
                onUpdateConfig(
                    config.copy(
                        singBoxProfiles = updatedProfiles,
                        singBoxProfileId = selectedId,
                        singBoxAutoSelect = autoSelect
                    )
                )
            },
            onDismiss = { showSingBoxProxyDialog = false }
        )
    }
}

@Composable
private fun InterfacePage(config: AetherConfig, onUpdateConfig: (AetherConfig) -> Unit) {
    val strings = LocalAppStrings.current
    val isSwipeSelected = config.connectButtonStyle == "swipe_manual"
    val themeCodes = listOf("default", "glass", "emerald", "amethyst", "crimson", "ocean", "midnight", "cyberpunk")
    val themeNames = listOf(
        "تیره کلاسیک (Default Dark)",
        "شیشه‌ای مات (Frosted Glass)",
        "زمردی نئون (Emerald)",
        "بنفش سلطنتی (Amethyst)",
        "سرخ گیمینگ (Crimson)",
        "اقیانوسی (Ocean)",
        "نیمه‌شب (Midnight)",
        "سایبرپانک (Cyberpunk)"
    )
    val currentThemeIdx = themeCodes.indexOf(AppPalette.currentTheme).coerceAtLeast(0)

    IosGroupCard {
        Column {
            IosPickerRow(
                icon = Icons.Default.Palette,
                iconBg = AppPalette.accentVariantAlt,
                title = "پوسته و ظاهر برنامه (Theme)",
                value = themeNames[currentThemeIdx],
                options = themeNames,
                onOptionSelected = { idx ->
                    val newTheme = themeCodes[idx]
                    AppPalette.currentTheme = newTheme
                    onUpdateConfig(config.copy(appTheme = newTheme))
                }
            )
            AppDivider()
            IosPickerRow(
                icon = Icons.Default.TouchApp,
                iconBg = IosActiveBlue,
                title = strings.INTERFACE_CONNECT_BUTTON,
                value = if (isSwipeSelected) strings.CONNECT_BUTTON_SWIPE else strings.CONNECT_BUTTON_CAPSULE,
                options = listOf(strings.CONNECT_BUTTON_CAPSULE, strings.CONNECT_BUTTON_SWIPE),
                onOptionSelected = { idx ->
                    onUpdateConfig(config.copy(connectButtonStyle = if (idx == 0) "capsule" else "swipe_manual"))
                }
            )
            AppDivider()
            val langOptions = listOf(strings.LANGUAGE_AUTO, strings.LANGUAGE_ENGLISH, strings.LANGUAGE_PERSIAN)
            val langCodes = listOf("auto", "en", "fa")
            val currentLangIdx = langCodes.indexOf(config.appLanguage).coerceAtLeast(0)
            IosPickerRow(
                icon = Icons.Default.Language,
                iconBg = AppPalette.accentVariant,
                title = strings.APP_LANGUAGE,
                value = langOptions[currentLangIdx],
                options = langOptions,
                onOptionSelected = { idx -> onUpdateConfig(config.copy(appLanguage = langCodes[idx])) }
            )
        }
    }
}

@Composable
private fun HotspotInfo(config: AetherConfig) {
    val strings = LocalAppStrings.current
    Column(modifier = Modifier.fillMaxWidth().background(IosGroupBg.copy(alpha = 0.4f)).padding(14.dp)) {
        var localIp by remember { mutableStateOf<String?>(null) }
        LaunchedEffect(Unit) { localIp = NetworkUtils.getLocalIpAddress() }
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { Icon(if (localIp != null) Icons.Default.CheckCircle else Icons.Default.Warning, null, tint = if (localIp != null) IosActiveGreen else AppPalette.statusScanning, modifier = Modifier.size(16.dp)); Spacer(modifier = Modifier.width(8.dp)); Text(if (localIp != null) strings.HOTSPOT_ACTIVE else strings.HOTSPOT_INACTIVE, color = if (localIp != null) IosActiveGreen else AppPalette.statusScanning, fontWeight = FontWeight.Bold, fontSize = 13.sp) }
            IconButton(onClick = { localIp = NetworkUtils.getLocalIpAddress() }, modifier = Modifier.size(28.dp)) { Icon(Icons.Default.Refresh, null, tint = IosActiveBlue, modifier = Modifier.size(18.dp)) }
        }
        if (localIp != null) {
            val sPort = config.socksPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 2020
            val rawHttp = config.httpPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 2021
            val hPort = if (rawHttp == sPort) (if (sPort < 65535) sPort + 1 else sPort - 1) else rawHttp
            Spacer(modifier = Modifier.height(10.dp))
            Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(10.dp), color = Color.Black.copy(alpha = 0.3f)) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(strings.PROXY_ADDRESS, color = IosSecondaryLabel, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp)
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("SOCKS5 $localIp:$sPort  •  HTTP $localIp:$hPort", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun ProtocolPage(
    config: AetherConfig,
    platformContext: PlatformContext,
    onUpdateConfig: (AetherConfig) -> Unit,
    onOptimizeMtu: () -> Unit,
    isOptimizingMtu: Boolean,
    onOpenZeroTrust: () -> Unit = {}
) {
    val strings = LocalAppStrings.current
    var showAdvancedTransport by remember { mutableStateOf(false) }
    var showWarpScout by remember { mutableStateOf(false) }
    val isMasqueOrMim = config.protocol == AetherProtocol.MASQUE || config.protocol == AetherProtocol.MIM
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        IosGroupCard { Column {
            IosPickerRow(icon = Icons.Default.VpnLock, iconBg = IosActiveBlue, title = strings.TRANSPORT_PROTOCOL, value = config.protocol.displayName, options = AetherProtocol.entries.map { it.displayName }, onOptionSelected = { onUpdateConfig(config.copy(protocol = AetherProtocol.entries[it])) })
            if (config.protocol == AetherProtocol.ZERO_TRUST) {
                AppDivider()
                IosActionRow(
                    icon = Icons.Default.Business,
                    iconBg = AppPalette.accentVariant,
                    title = strings.CAT_ZEROTRUST,
                    subtitle = if (config.normalizedTeamName().isNotBlank()) config.normalizedTeamName() else strings.CAT_ZEROTRUST_SUB,
                    onClick = onOpenZeroTrust
                )
            }
            if (isMasqueOrMim) {
                AppDivider()
                IosPickerRow(
                    icon = Icons.Default.Http,
                    iconBg = IosActiveBlue,
                    title = "HTTP Transport Version (H1 / H2 / H3)",
                    value = config.httpVersion.displayName,
                    options = MasqueHttpVersion.entries.map { it.displayName },
                    onOptionSelected = { idx ->
                        val selected = MasqueHttpVersion.entries[idx]
                        onUpdateConfig(config.copy(httpVersion = selected, h2Mode = selected == MasqueHttpVersion.H2 || selected == MasqueHttpVersion.AUTO))
                    }
                )
            }
            AppDivider()
            val availNoise = if (isMasqueOrMim) listOf(AetherNoise.FIREWALL, AetherNoise.GFW, AetherNoise.OFF) else listOf(AetherNoise.BALANCED, AetherNoise.AGGRESSIVE, AetherNoise.LIGHT, AetherNoise.OFF)
            IosPickerRow(icon = Icons.Default.Tune, iconBg = AppPalette.accentVariantAlt, title = strings.BYPASS_OBFUSCATION, value = config.noise.displayName.substringBefore(" ("), options = availNoise.map { it.displayName }, onOptionSelected = { onUpdateConfig(config.copy(noise = availNoise[it])) }); AppDivider()
            IosPickerRow(icon = Icons.Default.NetworkCheck, iconBg = AppPalette.statusScanning, title = strings.SPEED_STRATEGY, value = config.scanMode.name.lowercase().replaceFirstChar { it.uppercase() }, options = AetherScanMode.entries.map { "${it.name.lowercase().replaceFirstChar { c -> c.uppercase() }} (${it.description})" }, onOptionSelected = { onUpdateConfig(config.copy(scanMode = AetherScanMode.entries[it])) }); AppDivider()
            IosPickerRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariant, title = strings.NETWORK_STACK, value = config.ipMode.rawValue, options = AetherIpMode.entries.map { it.displayName }, onOptionSelected = { onUpdateConfig(config.copy(ipMode = AetherIpMode.entries[it])) }); AppDivider()
            Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.Bottom) { Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Tune, backgroundColor = IosActiveGreen); Spacer(modifier = Modifier.width(12.dp)); IosInputField(label = strings.CUSTOM_MTU, value = config.mtu.toString(), onValueChange = { onUpdateConfig(config.copy(mtu = it.toIntOrNull() ?: 1100)) }, modifier = Modifier.weight(1f), placeholder = "1100", keyboardType = KeyboardType.Number, testTag = "mtu_input") }; Spacer(modifier = Modifier.width(8.dp)); Button(onClick = onOptimizeMtu, enabled = !isOptimizingMtu, modifier = Modifier.height(46.dp), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = IosActiveBlue.copy(alpha = 0.15f), contentColor = IosActiveBlue, disabledContainerColor = IosActiveBlue.copy(alpha = 0.05f), disabledContentColor = IosActiveBlue.copy(alpha = 0.3f)), contentPadding = PaddingValues(horizontal = 16.dp)) { if (isOptimizingMtu) CircularProgressIndicator(modifier = Modifier.size(18.dp), color = IosActiveBlue, strokeWidth = 2.dp) else Text(strings.OPTIMIZE, fontSize = 13.sp, fontWeight = FontWeight.Bold) } }
            AppDivider()
            IosInputFieldRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariant, label = strings.FORCED_PEER_IP, value = config.peer, onValueChange = { onUpdateConfig(config.copy(peer = it)) }, placeholder = "e.g. 1.2.3.4:443", testTag = "peer_input")
            if (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL) {
                AppDivider()
                IosInputFieldRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariant, label = strings.WG_PEER, value = config.wgPeer, onValueChange = { onUpdateConfig(config.copy(wgPeer = it)) }, placeholder = "e.g. 162.159.192.1:2408", testTag = "wg_peer_input")
                AppDivider()
                IosSwitchRow(icon = Icons.Default.Radar, iconBg = AppPalette.statusScanning, title = strings.AUTO_WARP_SCAN, subtitle = strings.AUTO_WARP_SCAN_SUB, checked = config.autoWarpScan, onCheckedChange = { onUpdateConfig(config.copy(autoWarpScan = it)) }, testTag = "switch_auto_warp_scan")
            }
            AppDivider()
            IosActionRow(
                icon = Icons.Default.Radar,
                iconBg = AppPalette.statusConnected,
                title = strings.WARP_SCANNER,
                subtitle = strings.WARP_SCAN_SHORTCUT_SUB,
                onClick = { showWarpScout = true }
            )
        } }

        if (!config.simpleMode) IosGroupCard {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth().clickable { showAdvancedTransport = !showAdvancedTransport }.padding(horizontal = 16.dp, vertical = 14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IosIconBadge(icon = Icons.Default.Security, backgroundColor = IosSecondaryLabel)
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(strings.PROTOCOL_ADVANCED_TUNING, fontWeight = FontWeight.Medium, color = Color.White, fontSize = 15.sp)
                    }
                    Icon(if (showAdvancedTransport) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null, tint = IosSecondaryLabel, modifier = Modifier.size(18.dp))
                }
                AnimatedVisibility(visible = showAdvancedTransport, enter = fadeIn() + expandVertically(), exit = fadeOut() + shrinkVertically()) {
                    Column {
                        AppDivider()
                        if (isMasqueOrMim) {
                            IosSwitchRow(icon = Icons.Default.VerticalSplit, iconBg = AppPalette.accentVariant, title = strings.PACKET_FRAGMENTATION, subtitle = strings.PACKET_FRAGMENTATION_SUB, checked = config.h2Fragment, onCheckedChange = { onUpdateConfig(config.copy(h2Fragment = it)) }, testTag = "switch_fragment")
                            if (config.h2Fragment) {
                                AppDivider()
                                IosInputFieldRow(icon = Icons.Default.Straighten, iconBg = IosSecondaryLabel, label = strings.FRAGMENT_SIZE, value = config.fragmentSize, onValueChange = { onUpdateConfig(config.copy(fragmentSize = it)) }, placeholder = "16-32", testTag = "fragment_size_input")
                                AppDivider()
                                IosInputFieldRow(icon = Icons.Default.Timer, iconBg = IosSecondaryLabel, label = strings.FRAGMENT_DELAY, value = config.fragmentDelay, onValueChange = { onUpdateConfig(config.copy(fragmentDelay = it)) }, placeholder = "2-10", testTag = "fragment_delay_input")
                            }
                            AppDivider()
                            IosSwitchRow(icon = Icons.Default.EnhancedEncryption, iconBg = IosActiveGreen, title = strings.ECH, subtitle = strings.ECH_SUB, checked = config.echEnabled, onCheckedChange = { onUpdateConfig(config.copy(echEnabled = it)) }, testTag = "switch_ech_enabled")
                            AppDivider()
                            IosInputFieldRow(icon = Icons.Default.Straighten, iconBg = IosSecondaryLabel, label = strings.MASQUE_INNER_MTU, value = if (config.masqueMtu > 0) config.masqueMtu.toString() else "", onValueChange = { onUpdateConfig(config.copy(masqueMtu = it.toIntOrNull()?.coerceIn(0, 9000) ?: 0)) }, placeholder = "Auto", keyboardType = KeyboardType.Number, testTag = "masque_mtu_input")
                            AppDivider()
                            IosSwitchRow(icon = Icons.Default.SwapHoriz, iconBg = Color(0xFF30B0C7), title = strings.MIM_ENABLE, subtitle = strings.MIM_ENABLE_SUB, checked = config.mimEnabled, onCheckedChange = { onUpdateConfig(config.copy(mimEnabled = it)) }, testTag = "switch_mim_enabled")
                            if (config.mimEnabled) {
                                AppDivider()
                                IosInputFieldRow(icon = Icons.AutoMirrored.Filled.Send, iconBg = AppPalette.accentVariant, label = strings.MIM_OUTER, value = config.mimOuter, onValueChange = { onUpdateConfig(config.copy(mimOuter = it.trim())) }, placeholder = "e.g. 162.159.192.1:443", testTag = "mim_outer_input")
                                AppDivider()
                                IosInputFieldRow(icon = Icons.AutoMirrored.Filled.Send, iconBg = AppPalette.accentVariant, label = strings.MIM_INNER, value = config.mimInner, onValueChange = { onUpdateConfig(config.copy(mimInner = it.trim())) }, placeholder = "e.g. 188.114.96.1:443", testTag = "mim_inner_input")
                                AppDivider()
                                IosSwitchRow(icon = Icons.Default.Refresh, iconBg = AppPalette.statusScanning, title = strings.MIM_SCAN, subtitle = null, checked = config.mimScan, onCheckedChange = { onUpdateConfig(config.copy(mimScan = it)) }, testTag = "switch_mim_scan")
                            }
                            AppDivider()
                            IosSwitchRow(icon = Icons.Default.Speed, iconBg = AppPalette.statusScanning, title = strings.QUIC_V2_PROBE, subtitle = strings.QUIC_V2_PROBE_SUB, checked = config.quicV2Probe, onCheckedChange = { onUpdateConfig(config.copy(quicV2Probe = it)) }, testTag = "switch_quic_v2")
                            AppDivider()
                            IosInputFieldRow(icon = Icons.Default.Shield, iconBg = IosSecondaryLabel, label = strings.FIREWALL_MARK, value = config.firewallMark, onValueChange = { onUpdateConfig(config.copy(firewallMark = it.trim())) }, placeholder = "0xff", testTag = "firewall_mark_input")
                            AppDivider()
                        }
                        IosSwitchRow(icon = Icons.Default.DataUsage, iconBg = AppPalette.statusScanning, title = strings.DISABLE_DATA_VERIFICATION, subtitle = strings.DISABLE_DATA_VERIFICATION_SUB, checked = config.noDataCheck, onCheckedChange = { onUpdateConfig(config.copy(noDataCheck = it)) }, testTag = "switch_no_data_check")
                        AppDivider()
                        IosSwitchRow(icon = Icons.Default.Security, iconBg = AppPalette.accentVariant, title = strings.CLOAK_DECOY, subtitle = if (config.cloakEnabled) strings.CLOAK_DECOY_ON else if (isDesktop) strings.CLOAK_DECOY_OFF_WIN else strings.CLOAK_DECOY_OFF_ANDROID, checked = config.cloakEnabled, onCheckedChange = { onUpdateConfig(config.copy(cloakEnabled = it)) }, testTag = "switch_cloak_enabled")
                        if (config.cloakEnabled) {
                            AppDivider()
                            if (isDesktop) {
                                Row(modifier = Modifier.fillMaxWidth().background(AppPalette.statusConnected.copy(alpha = 0.12f)).padding(10.dp), verticalAlignment = Alignment.Top) {
                                    Icon(Icons.Default.Info, null, tint = AppPalette.statusConnected, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(strings.CLOAK_WINDOWS_INFO, color = AppPalette.statusConnected, fontSize = 11.sp, lineHeight = 14.sp)
                                }
                                AppDivider()
                            }
                            if (config.protocol != AetherProtocol.MASQUE || !config.h2Mode) {
                                Row(modifier = Modifier.fillMaxWidth().background(AppPalette.statusScanning.copy(alpha = 0.12f)).padding(10.dp), verticalAlignment = Alignment.Top) {
                                    Icon(Icons.Default.Info, null, tint = AppPalette.statusScanning, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("${strings.CLOAK_H2_ONLY_INFO} ${config.protocol.displayName} ${if (config.h2Mode) "H2" else "H3"}", color = AppPalette.statusScanning, fontSize = 11.sp, lineHeight = 14.sp)
                                }
                                AppDivider()
                            }
                            IosInputFieldRow(icon = Icons.Default.Public, iconBg = IosActiveGreen, label = strings.CLOAK_DECOY_SNI_LIST, value = config.cloakSniList, onValueChange = { onUpdateConfig(config.copy(cloakSniList = it)) }, placeholder = "www.bing.com,www.hcaptcha.com", testTag = "cloak_sni_input"); AppDivider()
                            IosInputFieldRow(icon = Icons.Default.Timer, iconBg = AppPalette.statusScanning, label = strings.CLOAK_TTL_LIST, value = config.cloakTtlList, onValueChange = { onUpdateConfig(config.copy(cloakTtlList = it)) }, placeholder = "4,5,6,8", testTag = "cloak_ttl_input"); AppDivider()
                            Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Timer, backgroundColor = IosSecondaryLabel); Spacer(modifier = Modifier.width(12.dp)); IosInputField(label = strings.CLOAK_JITTER_MIN, value = config.cloakJitterMin.toString(), onValueChange = { onUpdateConfig(config.copy(cloakJitterMin = it.toIntOrNull() ?: 20)) }, placeholder = "20", keyboardType = KeyboardType.Number, testTag = "cloak_jitter_min") }
                                Spacer(modifier = Modifier.width(12.dp))
                                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosInputField(label = strings.CLOAK_JITTER_MAX, value = config.cloakJitterMax.toString(), onValueChange = { onUpdateConfig(config.copy(cloakJitterMax = it.toIntOrNull() ?: 80)) }, placeholder = "80", keyboardType = KeyboardType.Number, testTag = "cloak_jitter_max") }
                            }; AppDivider()
                            IosSwitchRow(icon = Icons.Default.VerticalSplit, iconBg = AppPalette.accentVariant, title = strings.CLOAK_FRAGMENT_REAL_HELLO, subtitle = strings.CLOAK_FRAGMENT_REAL_HELLO_SUB, checked = config.cloakFragment, onCheckedChange = { onUpdateConfig(config.copy(cloakFragment = it)) }, testTag = "switch_cloak_fragment"); AppDivider()
                            IosSwitchRow(icon = Icons.Default.Refresh, iconBg = IosActiveGreen, title = strings.CLOAK_ADAPTIVE_STATS, subtitle = strings.CLOAK_ADAPTIVE_STATS_SUB, checked = config.cloakAdaptive, onCheckedChange = { onUpdateConfig(config.copy(cloakAdaptive = it)) }, testTag = "switch_cloak_adaptive"); AppDivider()
                            IosSwitchRow(icon = Icons.Default.FontDownload, iconBg = IosSecondaryLabel, title = strings.CLOAK_RANDOMIZE_SNI_CASE, subtitle = strings.CLOAK_RANDOMIZE_SNI_CASE_SUB, checked = config.cloakRandomizeSniCase, onCheckedChange = { onUpdateConfig(config.copy(cloakRandomizeSniCase = it)) }, testTag = "switch_cloak_randomize"); AppDivider()
                            IosInputFieldRow(icon = Icons.Default.Dns, iconBg = IosActiveBlue, label = strings.CLOAK_FALLBACK_PORTS, value = config.cloakFallbackPorts, onValueChange = { onUpdateConfig(config.copy(cloakFallbackPorts = it)) }, placeholder = "443,2053,2083,2087,2096,8443", testTag = "cloak_fallback_input"); AppDivider()
                            IosPickerRow(icon = Icons.Default.BugReport, iconBg = IosSecondaryLabel, title = strings.CLOAK_LOG_LEVEL_TITLE, value = config.cloakLogLevel, options = listOf("error", "warn", "info", "debug"), onOptionSelected = { idx -> val lvl = listOf("error", "warn", "info", "debug")[idx]; onUpdateConfig(config.copy(cloakLogLevel = lvl)) })
                        }
                    }
                }
            }
        }
    }
    if (showWarpScout) {
        WarpScoutDialog(config, platformContext, onUpdateConfig, onDismiss = { showWarpScout = false })
    }
}

@Composable
private fun ZeroTrustPage(config: AetherConfig, showAdvanced: Boolean, onUpdateConfig: (AetherConfig) -> Unit, onToggleAdvanced: (Boolean) -> Unit) {
    val strings = LocalAppStrings.current
    val isZt = config.protocol == AetherProtocol.ZERO_TRUST
    val ztError = if (isZt) config.zeroTrustErrorLocalized(strings) else null
    val hasAuth = config.normalizedTeamName().isNotBlank() &&
        (config.accessEmail.isNotBlank() || config.accessId.isNotBlank() || config.accessSecret.isNotBlank() || config.accessToken.isNotBlank())

    IosGroupCard {
        Row(modifier = Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.Top) {
            Icon(Icons.Default.Info, null, tint = AppPalette.accentVariant, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(10.dp))
            Column {
                Text(strings.ZT_FREE_PLAN_TITLE, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 13.sp)
                Spacer(modifier = Modifier.height(4.dp))
                Text(strings.ZT_FREE_PLAN_GUIDE, color = IosSecondaryLabel, fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
    }
    Spacer(modifier = Modifier.height(12.dp))
    IosGroupCard { Column {
        IosInputFieldRow(icon = Icons.Default.Business, iconBg = AppPalette.accentVariant, label = if (isZt) strings.ZT_TEAM_NAME_REQUIRED else strings.ZT_TEAM_NAME, value = config.teamName, onValueChange = { onUpdateConfig(config.copy(teamName = AetherConfig.sanitizeTeamName(it))) }, placeholder = "e.g. my-org", testTag = "zt_team_input"); AppDivider()
        IosInputFieldRow(icon = Icons.Default.Language, iconBg = IosActiveBlue, label = strings.ZT_ACCESS_EMAIL, value = config.accessEmail, onValueChange = { onUpdateConfig(config.copy(accessEmail = it.trim())) }, placeholder = "user@example.com", testTag = "zt_email_input"); AppDivider()
        IosSwitchRow(icon = Icons.Default.CheckCircle, iconBg = IosActiveBlue, title = strings.ZT_STAY_SIGNED_IN, subtitle = strings.ZT_STAY_SIGNED_IN_SUB, checked = config.ztStaySignedIn, onCheckedChange = { onUpdateConfig(config.copy(ztStaySignedIn = it)) }, testTag = "switch_zt_stay_signed_in"); AppDivider()
        if (hasAuth) {
            Row(modifier = Modifier.fillMaxWidth().clickable { onUpdateConfig(config.copy(teamName = "", accessEmail = "", accessId = "", accessSecret = "", accessToken = "", ztTokenExpiry = 0, ztStaySignedIn = false, useGateway = false)) }.padding(horizontal = 16.dp, vertical = 14.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) { Row(verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.AutoMirrored.Filled.Logout, backgroundColor = AppPalette.statusError); Spacer(modifier = Modifier.width(12.dp)); Text(strings.ZT_SIGN_OUT, fontWeight = FontWeight.Medium, color = AppPalette.statusError, fontSize = 15.sp) } }
            AppDivider()
        }
        Row(modifier = Modifier.fillMaxWidth().clickable { onToggleAdvanced(!showAdvanced) }.padding(horizontal = 16.dp, vertical = 14.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) { Row(verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Lock, backgroundColor = IosSecondaryLabel); Spacer(modifier = Modifier.width(12.dp)); Text(strings.ZT_ADVANCED_AUTH, fontWeight = FontWeight.Medium, color = Color.White, fontSize = 15.sp) }; Icon(if (showAdvanced) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null, tint = IosSecondaryLabel, modifier = Modifier.size(18.dp)) }
        AnimatedVisibility(visible = showAdvanced, enter = fadeIn() + expandVertically(), exit = fadeOut() + shrinkVertically()) {
            Column(modifier = Modifier.fillMaxWidth().background(IosGroupBg.copy(alpha = 0.4f)).padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(strings.ZT_CHOOSE_ONE_METHOD, color = IosSecondaryLabel, fontSize = 12.sp)
                IosInputField(label = strings.ZT_ACCESS_TOKEN, value = config.accessToken, onValueChange = { onUpdateConfig(config.copy(accessToken = it.trim(), ztTokenExpiry = config.parseJwtExpiry(it.trim()))) }, placeholder = "Existing JWT from <team>.cloudflareaccess.com/warp", testTag = "zt_access_token")
                IosInputField(label = strings.ZT_ACCESS_ID, value = config.accessId, onValueChange = { onUpdateConfig(config.copy(accessId = it.trim())) }, placeholder = "Service Token Client ID", testTag = "zt_access_id")
                IosInputField(label = strings.ZT_ACCESS_SECRET, value = config.accessSecret, onValueChange = { onUpdateConfig(config.copy(accessSecret = it.trim())) }, placeholder = "Service Token Client Secret", testTag = "zt_access_secret")
                AppDivider()
                IosSwitchRow(icon = Icons.Default.Shield, iconBg = IosActiveGreen, title = strings.ZT_GATEWAY, subtitle = strings.ZT_GATEWAY_SUB, checked = config.useGateway, onCheckedChange = { onUpdateConfig(config.copy(useGateway = it)) }, testTag = "switch_zt_gateway")
            }
        }
    } }
    if (ztError != null) {
        Text(text = ztError, color = AppPalette.statusError, fontSize = 13.sp, fontWeight = FontWeight.Medium, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 4.dp))
    }
}

@Composable
private fun NetworkPage(
    config: AetherConfig,
    platformContext: PlatformContext,
    onUpdateConfig: (AetherConfig) -> Unit,
    onShowToast: (String, Boolean) -> Unit = { _, _ -> },
    onOpenDnsOptimizer: () -> Unit = {},
    includeDnsControls: Boolean = false
) {
    val strings = LocalAppStrings.current
    val httpLocked = config.isPsiphonActive() || config.isTorActive()
    val httpLockToast = if (config.isTorActive()) strings.TOAST_DISABLE_TOR_FIRST else strings.TOAST_DISABLE_PSIPHON_FIRST
    val httpLockSub = if (config.isTorActive()) strings.INTERNAL_HTTP_PROXY_LOCKED_BY_TOR else strings.INTERNAL_HTTP_PROXY_LOCKED_BY_PSIPHON
    IosGroupCard { Column {
        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Language, backgroundColor = IosActiveBlue); Spacer(modifier = Modifier.width(12.dp)); IosInputField(label = strings.SOCKS5_HOST, value = config.socksHost, onValueChange = { onUpdateConfig(config.copy(socksHost = it)) }, modifier = Modifier.weight(1f), placeholder = "127.0.0.1", testTag = "socks_host_input"); Spacer(modifier = Modifier.width(10.dp)); IosInputField(label = strings.SOCKS_PORT, value = config.socksPort, onValueChange = { onUpdateConfig(config.copy(socksPort = it)) }, modifier = Modifier.width(75.dp), placeholder = "2020", keyboardType = KeyboardType.Number, testTag = "socks_port_input"); Spacer(modifier = Modifier.width(8.dp)); IosInputField(label = strings.HTTP_PORT, value = config.httpPort, onValueChange = { onUpdateConfig(config.copy(httpPort = it)) }, modifier = Modifier.width(75.dp), placeholder = "2021", keyboardType = KeyboardType.Number, testTag = "http_port_input") }
        AppDivider(); Box(modifier = if (httpLocked) Modifier.fillMaxWidth().clickable { onShowToast(httpLockToast, true) } else Modifier.fillMaxWidth()) { IosSwitchRow(icon = Icons.Default.Http, iconBg = IosActiveBlue, title = strings.INTERNAL_HTTP_PROXY, subtitle = if (httpLocked) httpLockSub else strings.INTERNAL_HTTP_PROXY_SUB, checked = config.httpProxyEnabled, enabled = !httpLocked, onCheckedChange = { if (httpLocked && !it) { onShowToast(httpLockToast, true); return@IosSwitchRow }; onUpdateConfig(config.copy(httpProxyEnabled = it)) }, testTag = "switch_http_proxy_enabled") }; AppDivider()
        IosInputFieldRow(icon = Icons.Default.Code, iconBg = IosSecondaryLabel, label = strings.TLS_KEY_GROUPS, value = config.tlsGroups, onValueChange = { onUpdateConfig(config.copy(tlsGroups = it)) }, placeholder = "P-256:X25519:P-384", testTag = "tls_groups_input"); AppDivider()
        if (includeDnsControls) {
            IosSwitchRow(icon = Icons.Default.Dns, iconBg = IosActiveBlue, title = strings.CUSTOM_DNS, subtitle = strings.CUSTOM_DNS_SUB, checked = config.dnsEnabled, onCheckedChange = { onUpdateConfig(config.copy(dnsEnabled = it, dnsList = if (it) config.dnsList.ifBlank { "1.1.1.1,1.0.0.1" } else config.dnsList)) }, testTag = "switch_custom_dns"); AppDivider()
            if (config.dnsEnabled) { Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.Bottom) { Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Dns, backgroundColor = IosActiveBlue); Spacer(modifier = Modifier.width(12.dp)); IosInputField(label = if (isDesktop) strings.TUNNEL_DNS_DESKTOP else strings.TUNNEL_DNS, value = config.dnsList, onValueChange = { onUpdateConfig(config.copy(dnsList = it.replace(Regex("\\s*,\\s*"), ","))) }, modifier = Modifier.weight(1f), placeholder = "1.1.1.1,1.0.0.1", testTag = "dns_list_input") }; Spacer(modifier = Modifier.width(8.dp)); Button(onClick = onOpenDnsOptimizer, modifier = Modifier.height(46.dp), shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = IosActiveBlue.copy(alpha = 0.15f), contentColor = IosActiveBlue), contentPadding = PaddingValues(horizontal = 16.dp)) { Text(strings.DNS_OPTIMIZE, fontSize = 13.sp, fontWeight = FontWeight.Bold) } }; AppDivider() }
        }
        IosInputFieldRow(
            icon = Icons.Default.Public,
            iconBg = IosActiveBlue,
            label = strings.MASQUE_SNI,
            value = config.masqueSni,
            onValueChange = { onUpdateConfig(config.copy(masqueSni = it.trim())) },
            placeholder = "consumer-masque.cloudflareclient.com",
            testTag = "masque_sni_input"
        )
        if (config.protocol == AetherProtocol.GOOL) {
            IosSwitchRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accent, title = strings.GOOL_CLASSIC_MODE, subtitle = strings.GOOL_CLASSIC_MODE_SUB, checked = config.goolClassic, onCheckedChange = { onUpdateConfig(config.copy(goolClassic = it)) }, testTag = "switch_gool_classic"); AppDivider()
            IosInputFieldRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariant, label = strings.WIW_OUTER, value = config.wiwOuter, onValueChange = { onUpdateConfig(config.copy(wiwOuter = it)) }, placeholder = "e.g. 162.159.192.1:2408", testTag = "wiw_outer_input"); AppDivider()
            IosInputFieldRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariant, label = strings.WIW_INNER, value = config.wiwInner, onValueChange = { onUpdateConfig(config.copy(wiwInner = it)) }, placeholder = "e.g. 188.114.96.1:2408", testTag = "wiw_inner_input"); AppDivider()
            IosSwitchRow(icon = Icons.Default.Radar, iconBg = AppPalette.statusScanning, title = strings.WIW_SCAN, subtitle = strings.WIW_SCAN_SUB, checked = config.wiwScan, onCheckedChange = { onUpdateConfig(config.copy(wiwScan = it)) }, testTag = "switch_wiw_scan"); AppDivider()
        }
        if (config.exitNodeMode == ExitNodeMode.DIRECT) {
            IosSwitchRow(icon = Icons.Default.Public, iconBg = IosActiveGreen, title = strings.AVOID_IRAN_EXIT, subtitle = strings.AVOID_IRAN_EXIT_SUB, checked = config.goolNeighborEgress, onCheckedChange = { onUpdateConfig(config.copy(goolNeighborEgress = it)) }, testTag = "switch_gool_neighbor"); AppDivider()
        }
        if (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL) {
            IosSwitchRow(icon = Icons.Default.Bolt, iconBg = AppPalette.statusScanning, title = strings.KEEPALIVE_PACKETS, subtitle = if (config.keepaliveEnabled) strings.KEEPALIVE_ON_SUB else strings.KEEPALIVE_OFF_SUB, checked = config.keepaliveEnabled, onCheckedChange = { onUpdateConfig(config.copy(keepaliveEnabled = it)) }, testTag = "switch_keepalive_enabled"); AppDivider()
            AnimatedVisibility(visible = config.keepaliveEnabled, enter = fadeIn() + expandVertically(), exit = fadeOut() + shrinkVertically()) { Column { IosInputFieldRow(icon = Icons.Default.Bolt, iconBg = AppPalette.statusScanning, label = strings.KEEPALIVE_INTERVAL, value = config.keepalive.toString(), onValueChange = { onUpdateConfig(config.copy(keepalive = it.toIntOrNull()?.coerceIn(1, 300) ?: 25)) }, placeholder = "25", keyboardType = KeyboardType.Number, testTag = "keepalive_input"); AppDivider() } }
        }
        IosInputFieldRow(icon = Icons.Default.Timer, iconBg = IosSecondaryLabel, label = strings.VALIDATION_INTERVAL, value = config.validateSecs.toString(), onValueChange = { onUpdateConfig(config.copy(validateSecs = it.toIntOrNull()?.coerceIn(1, 300) ?: 60)) }, placeholder = "60", keyboardType = KeyboardType.Number, testTag = "validate_secs_input"); AppDivider()
        if (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL) {
            IosInputFieldRow(icon = Icons.Default.Timer, iconBg = IosSecondaryLabel, label = "Endpoint Cooldown", value = config.wgEndpointCooldownSecs.toString(), onValueChange = { onUpdateConfig(config.copy(wgEndpointCooldownSecs = it.toIntOrNull()?.coerceIn(30, 3600) ?: 300)) }, placeholder = "300", keyboardType = KeyboardType.Number, testTag = "wg_cooldown_input"); AppDivider()
        }
        IosInputFieldRow(icon = Icons.Default.Memory, iconBg = IosSecondaryLabel, label = strings.NETSTACK_TCP_RX, value = if (config.netstackTcpRx > 0) config.netstackTcpRx.toString() else "", onValueChange = { onUpdateConfig(config.copy(netstackTcpRx = it.toIntOrNull()?.coerceIn(0, 67108864) ?: 0)) }, placeholder = "Auto (bytes)", keyboardType = KeyboardType.Number, testTag = "netstack_rx_input"); AppDivider()
        IosInputFieldRow(icon = Icons.Default.Memory, iconBg = IosSecondaryLabel, label = strings.NETSTACK_TCP_TX, value = if (config.netstackTcpTx > 0) config.netstackTcpTx.toString() else "", onValueChange = { onUpdateConfig(config.copy(netstackTcpTx = it.toIntOrNull()?.coerceIn(0, 67108864) ?: 0)) }, placeholder = "Auto (bytes)", keyboardType = KeyboardType.Number, testTag = "netstack_tx_input")
    } }
}

@Composable
private fun SecurityPage(config: AetherConfig, isAndroid: Boolean, isBatteryOptimized: Boolean, onUpdateConfig: (AetherConfig) -> Unit, onRequestBatteryOptimization: () -> Unit, onOpenVpnSettings: () -> Unit = {}) {
    val strings = LocalAppStrings.current
    IosGroupCard { Column {
        IosSwitchRow(icon = Icons.Default.VpnLock, iconBg = AppPalette.accentVariant, title = strings.STRICT_KILL_SWITCH, subtitle = strings.STRICT_KILL_SWITCH_SUB, checked = config.strictKillSwitch, onCheckedChange = { onUpdateConfig(config.copy(strictKillSwitch = it)) }, testTag = "switch_strict_kill_switch"); AppDivider()
        IosSwitchRow(icon = Icons.Default.Lock, iconBg = AppPalette.statusError, title = strings.KILL_SWITCH, subtitle = strings.KILL_SWITCH_SUB, checked = config.killSwitch, onCheckedChange = { onUpdateConfig(config.copy(killSwitch = it)) }, testTag = "switch_kill_switch"); AppDivider()
        IosSwitchRow(icon = Icons.Default.Security, iconBg = AppPalette.accentVariant, title = strings.IPV6_LEAK, subtitle = strings.IPV6_LEAK_SUB, checked = config.ipv6Leak, onCheckedChange = { onUpdateConfig(config.copy(ipv6Leak = it)) }, testTag = "switch_ipv6_leak"); AppDivider()
        IosSwitchRow(icon = Icons.Default.Restore, iconBg = IosActiveGreen, title = strings.SMART_RECONNECT, subtitle = strings.SMART_RECONNECT_SUB, checked = config.smartReconnect, onCheckedChange = { onUpdateConfig(config.copy(smartReconnect = it)) }, testTag = "switch_smart_reconnect")
        if (config.smartReconnect) { AppDivider(); Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) { Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosIconBadge(icon = Icons.Default.Repeat, backgroundColor = IosSecondaryLabel); Spacer(modifier = Modifier.width(12.dp)); IosInputField(label = strings.MAX_RETRIES, value = config.reconnectRetryLimit.toString(), onValueChange = { onUpdateConfig(config.copy(reconnectRetryLimit = it.toIntOrNull() ?: 10)) }, placeholder = "10", keyboardType = KeyboardType.Number, testTag = "reconnect_limit_input") }; Spacer(modifier = Modifier.width(12.dp)); Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { IosInputField(label = strings.DELAY_SECS, value = config.reconnectSecs.toString(), onValueChange = { onUpdateConfig(config.copy(reconnectSecs = it.toIntOrNull() ?: 2)) }, placeholder = "2", keyboardType = KeyboardType.Number, testTag = "reconnect_secs_input") } } }
        AppDivider(); IosSwitchRow(icon = Icons.Default.Sync, iconBg = IosActiveGreen, title = strings.REPROVISION, subtitle = strings.REPROVISION_SUB, checked = config.reprovision, onCheckedChange = { onUpdateConfig(config.copy(reprovision = it)) }, testTag = "switch_reprovision")
        if (isAndroid) {
            AppDivider(); IosActionRow(icon = Icons.Default.Lock, iconBg = Color(0xFF0A84FF), title = strings.ALWAYS_ON_VPN, subtitle = strings.ALWAYS_ON_VPN_SUB, onClick = onOpenVpnSettings)
            AppDivider(); IosSwitchRow(icon = Icons.Default.BatteryAlert, iconBg = AppPalette.statusError, title = strings.BATTERY_OPTIMIZATION, subtitle = strings.BATTERY_OPTIMIZATION_SUB, checked = isBatteryOptimized, enabled = !isBatteryOptimized, onCheckedChange = { if (it) onRequestBatteryOptimization() }, testTag = "switch_battery_opt")
            AppDivider(); MockLocationSection(config, onUpdateConfig)
        }
    } }
}

/**
 * Android-only experimental GPS mock location controls. Effective only after the user selects
 * AetherST under Developer options -> Select mock location app; affects apps that read device
 * location but does not change IP/account region (see README_FA.md for the limitations).
 */
@Composable
private fun MockLocationSection(config: AetherConfig, onUpdateConfig: (AetherConfig) -> Unit) {
    val isFa = LocalAppStrings.current is io.github.immaghzbad.aetherst.shared.i18n.StringsFa
    fun t(fa: String, en: String) = if (isFa) fa else en
    // Reset the text fields whenever auto-sync updates the stored coordinates.
    var latText by remember(config.mockLocationLat, config.mockLocationAuto) { mutableStateOf(config.mockLocationLat.toString()) }
    var lonText by remember(config.mockLocationLon, config.mockLocationAuto) { mutableStateOf(config.mockLocationLon.toString()) }

    Column {
        IosSwitchRow(
            icon = Icons.Default.LocationOn,
            iconBg = Color(0xFF0A84FF),
            title = t("جعل موقعیت مکانی GPS (آزمایشی)", "Mock GPS location (experimental)"),
            subtitle = t(
                "نیاز به انتخاب AetherST در «گزینه‌های برنامه‌نویس ← برنامهٔ موقعیت مکانی جعلی» دارد",
                "Requires selecting AetherST in Developer options → Select mock location app"
            ),
            checked = config.mockLocationEnabled,
            onCheckedChange = { enabled ->
                onUpdateConfig(config.copy(mockLocationEnabled = enabled))
                io.github.immaghzbad.aetherst.shared.platform.Bridge.applyMockLocation?.invoke(
                    enabled,
                    config.mockLocationLat,
                    config.mockLocationLon
                )
            },
            testTag = "switch_mock_location"
        )
        if (config.mockLocationEnabled) {
            AppDivider()
            IosSwitchRow(
                icon = Icons.Default.LocationOn,
                iconBg = Color(0xFF30D158),
                title = t("پیروی از موقعیت IP خروجی", "Follow exit IP location"),
                subtitle = t(
                    "مختصات بعد از اتصال VPN و از طریق IP خروجی گرفته می‌شود؛ تا قبل از اتصال، آخرین مختصات ذخیره‌شده استفاده می‌شود",
                    "Coordinates are fetched through the exit IP after the VPN connects; until then the last saved position is used"
                ),
                checked = config.mockLocationAuto,
                onCheckedChange = { auto ->
                    onUpdateConfig(config.copy(mockLocationAuto = auto))
                    io.github.immaghzbad.aetherst.shared.platform.Bridge.applyMockLocation?.invoke(
                        true,
                        config.mockLocationLat,
                        config.mockLocationLon
                    )
                },
                testTag = "switch_mock_location_auto"
            )
        }
        if (config.mockLocationEnabled && !config.mockLocationAuto) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IosInputField(
                    label = t("عرض جغرافیایی (Latitude)", "Latitude"),
                    value = latText,
                    onValueChange = { raw ->
                        latText = raw
                        val parsed = raw.trim().replace(',', '.').toDoubleOrNull()
                        if (parsed != null && parsed in -90.0..90.0) {
                            onUpdateConfig(config.copy(mockLocationLat = parsed))
                            io.github.immaghzbad.aetherst.shared.platform.Bridge.applyMockLocation?.invoke(
                                true,
                                parsed,
                                config.mockLocationLon
                            )
                        }
                    },
                    modifier = Modifier.weight(1f),
                    placeholder = "35.6892",
                    keyboardType = KeyboardType.Decimal,
                    testTag = "mock_location_lat"
                )
                Spacer(modifier = Modifier.width(12.dp))
                IosInputField(
                    label = t("طول جغرافیایی (Longitude)", "Longitude"),
                    value = lonText,
                    onValueChange = { raw ->
                        lonText = raw
                        val parsed = raw.trim().replace(',', '.').toDoubleOrNull()
                        if (parsed != null && parsed in -180.0..180.0) {
                            onUpdateConfig(config.copy(mockLocationLon = parsed))
                            io.github.immaghzbad.aetherst.shared.platform.Bridge.applyMockLocation?.invoke(
                                true,
                                config.mockLocationLat,
                                parsed
                            )
                        }
                    },
                    modifier = Modifier.weight(1f),
                    placeholder = "51.3890",
                    keyboardType = KeyboardType.Decimal,
                    testTag = "mock_location_lon"
                )
            }
            Text(
                text = t(
                    "فقط اپ‌هایی که موقعیت را از سیستم می‌خوانند فریب می‌خورند؛ گوگل و اپ‌های بانکی معمولاً موقعیت جعلی را تشخیص می‌دهند و این کار کشور حساب/پرداخت یا IP را عوض نمی‌کند.",
                    "Only apps reading system location see this; Google and banking apps usually detect mock fixes, and it does not change your account/payment region or IP."
                ),
                color = AppPalette.textSecondary,
                fontSize = 11.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)
            )
        }
    }
}

private data class ParsedUpstreamProxy(val scheme: String, val host: String, val port: String, val user: String, val pass: String)

private fun parseUpstreamProxy(raw: String): ParsedUpstreamProxy {
    if (raw.isBlank()) return ParsedUpstreamProxy("socks5", "127.0.0.1", "", "", "")
    val scheme = if (raw.startsWith("http://", ignoreCase = true)) "http" else "socks5"
    val body = raw.removePrefix("socks5://").removePrefix("http://")
    val authHost = if (body.contains("@")) body.substringBefore("@") to body.substringAfter("@") else "" to body
    val (userRaw, passRaw) = if (authHost.first.contains(":")) authHost.first.substringBefore(":") to authHost.first.substringAfter(":") else authHost.first to ""
    val hostPort = authHost.second
    val (host, port) = if (hostPort.startsWith("[")) {
        val end = hostPort.indexOf("]")
        hostPort.substring(0, end + 1) to hostPort.substringAfter("]:").substringBefore("/")
    } else {
        val i = hostPort.lastIndexOf(":")
        if (i < 0) hostPort to "" else hostPort.substring(0, i) to hostPort.substring(i + 1)
    }
    return ParsedUpstreamProxy(scheme, host, port, decodeUpstreamCredential(userRaw), decodeUpstreamCredential(passRaw))
}

private fun buildUpstreamProxy(p: ParsedUpstreamProxy): String {
    if (p.host.isBlank() || p.port.isBlank()) return ""
    val auth = if (p.user.isBlank()) "" else "${encodeUpstreamCredential(p.user)}:${encodeUpstreamCredential(p.pass)}@"
    return "${p.scheme}://$auth${p.host}:${p.port}"
}

private fun decodeUpstreamCredential(s: String): String = s.replace("%40", "@").replace("%3A", ":")
private fun encodeUpstreamCredential(s: String): String = s.replace("@", "%40").replace(":", "%3A")

@Composable
private fun DiagnosticsPage(config: AetherConfig, onUpdateConfig: (AetherConfig) -> Unit) {
    val strings = LocalAppStrings.current
    IosGroupCard { Column {
        IosInputFieldRow(icon = Icons.Default.Speed, iconBg = AppPalette.statusScanning, label = strings.PING_URL_LABEL, value = config.pingUrl, onValueChange = { onUpdateConfig(config.copy(pingUrl = it)) }, placeholder = "https://www.gstatic.com/generate_204", testTag = "ping_url_input"); AppDivider()
        IosPickerRow(icon = Icons.Default.Public, iconBg = IosActiveBlue, title = strings.IP_INFO_PROVIDER_LABEL, value = config.ipInfoProvider.displayName, options = IpInfoProvider.entries.map { it.displayName }, onOptionSelected = { onUpdateConfig(config.copy(ipInfoProvider = IpInfoProvider.entries[it])) }); AppDivider()
        val logLevelLocalized = mapOf("off" to strings.LOG_LEVEL_OFF, "error" to strings.LOG_LEVEL_ERROR, "warn" to strings.LOG_LEVEL_WARN, "info" to strings.LOG_LEVEL_INFO, "debug" to strings.LOG_LEVEL_DEBUG)
        IosPickerRow(icon = Icons.Default.BugReport, iconBg = AppPalette.debugCyan, title = strings.APP_SYSTEM_LOGGING, value = logLevelLocalized[config.appLogLevel.rawValue] ?: config.appLogLevel.displayName.substringBefore(" ("), options = logLevelLocalized.values.toList(), onOptionSelected = { idx -> val key = logLevelLocalized.keys.toList()[idx]; val level = AetherLogLevel.entries.find { it.rawValue == key } ?: AetherLogLevel.INFO; onUpdateConfig(config.copy(appLogLevel = level)) }); AppDivider()
        IosPickerRow(icon = Icons.Default.VpnLock, iconBg = IosSecondaryLabel, title = strings.AETHER_CORE_LOGGING, value = logLevelLocalized[config.coreLogLevel.rawValue] ?: config.coreLogLevel.displayName.substringBefore(" ("), options = logLevelLocalized.values.toList(), onOptionSelected = { idx -> val key = logLevelLocalized.keys.toList()[idx]; val level = AetherLogLevel.entries.find { it.rawValue == key } ?: AetherLogLevel.INFO; onUpdateConfig(config.copy(coreLogLevel = level)) }); AppDivider()
        IosPickerRow(icon = Icons.Default.Speed, iconBg = IosActiveGreen, title = strings.PERFORMANCE_PROFILE, value = config.perfProfile.displayName, options = AetherPerfProfile.entries.map { it.displayName }, onOptionSelected = { onUpdateConfig(config.copy(perfProfile = AetherPerfProfile.entries[it])) }); AppDivider()
        Column {
            IosSwitchRow(icon = Icons.AutoMirrored.Filled.AltRoute, iconBg = AppPalette.accentVariantAlt, title = strings.CHAIN_EXTERNAL_PROXY, subtitle = strings.CHAIN_EXTERNAL_PROXY_SUB, checked = config.upstreamProxyEnabled, onCheckedChange = { onUpdateConfig(config.copy(upstreamProxyEnabled = it, upstreamProxy = if (it) config.upstreamProxy.ifBlank { "socks5://127.0.0.1:1080" } else "")) }, testTag = "switch_upstream_proxy")
            if (config.upstreamProxyEnabled) {
                AppDivider()
                val up = remember(config.upstreamProxy) { parseUpstreamProxy(config.upstreamProxy) }
                val updateUpstream: (ParsedUpstreamProxy) -> Unit = { onUpdateConfig(config.copy(upstreamProxy = buildUpstreamProxy(it))) }
                IosPickerRow(icon = Icons.Default.Shuffle, iconBg = AppPalette.accentVariantAlt, title = strings.PROXY_TYPE, value = up.scheme.uppercase(), options = listOf(strings.PROXY_TYPE_SOCKS5, strings.PROXY_TYPE_HTTP), onOptionSelected = { idx -> updateUpstream(up.copy(scheme = if (idx == 0) "socks5" else "http")) })
                AppDivider()
                IosInputFieldRow(icon = Icons.Default.Dns, iconBg = AppPalette.textSecondary, label = strings.PROXY_HOST, value = up.host, onValueChange = { updateUpstream(up.copy(host = it)) }, placeholder = "127.0.0.1", testTag = "upstream_proxy_host")
                AppDivider()
                IosInputFieldRow(icon = Icons.Default.Numbers, iconBg = AppPalette.textSecondary, label = strings.PROXY_PORT_LABEL, value = up.port, onValueChange = { updateUpstream(up.copy(port = it.filter { c -> c.isDigit() }.take(5))) }, placeholder = "1080", keyboardType = KeyboardType.Number, testTag = "upstream_proxy_port")
                AppDivider()
                IosInputFieldRow(icon = Icons.Default.Person, iconBg = AppPalette.textSecondary, label = strings.PROXY_USERNAME, value = up.user, onValueChange = { updateUpstream(up.copy(user = it)) }, placeholder = "user", testTag = "upstream_proxy_user")
                AppDivider()
                IosInputFieldRow(icon = Icons.Default.Lock, iconBg = AppPalette.textSecondary, label = strings.PROXY_PASSWORD, value = up.pass, onValueChange = { updateUpstream(up.copy(pass = it)) }, placeholder = "password", testTag = "upstream_proxy_pass")
            }
        }; AppDivider()
        IosSwitchRow(icon = Icons.AutoMirrored.Filled.Rule, iconBg = IosActiveBlue, title = strings.DOMAIN_SNIFFING, subtitle = strings.DOMAIN_SNIFFING_SUB, checked = config.routeSniffing, onCheckedChange = { onUpdateConfig(config.copy(routeSniffing = it)) }, testTag = "switch_route_sniffing")
        if (config.routeSniffing) { AppDivider(); IosInputFieldRow(icon = Icons.Default.Timer, iconBg = IosSecondaryLabel, label = strings.SNIFFING_TIMEOUT_LABEL, value = config.sniffingTimeoutMs.toString(), onValueChange = { onUpdateConfig(config.copy(sniffingTimeoutMs = it.toIntOrNull() ?: 100)) }, placeholder = "100", keyboardType = KeyboardType.Number, testTag = "sniffing_timeout_input") }
        AppDivider(); IosSwitchRow(icon = Icons.Default.Restore, iconBg = IosActiveGreen, title = strings.QUICK_RECONNECT_STRATEGY, subtitle = strings.QUICK_RECONNECT_STRATEGY_SUB, checked = config.quickReconnect, onCheckedChange = { onUpdateConfig(config.copy(quickReconnect = it)) }, testTag = "switch_quick_reconnect"); AppDivider()
        IosSwitchRow(icon = Icons.Default.Block, iconBg = AppPalette.statusError, title = strings.STRICT_PROFILE_LOCK, subtitle = strings.STRICT_PROFILE_LOCK_SUB, checked = config.noProfileRetry, onCheckedChange = { onUpdateConfig(config.copy(noProfileRetry = it)) }, testTag = "switch_no_profile_retry")
    } }
}

@Composable
private fun HevEnginePage(config: AetherConfig, onUpdateConfig: (AetherConfig) -> Unit) {
    val strings = LocalAppStrings.current
    val hevLevels = listOf("error", "warn", "info", "debug")
    val levelLabels = mapOf("error" to strings.LOG_LEVEL_ERROR, "warn" to strings.HEV_LOG_WARN_DEFAULT, "info" to strings.HEV_LOG_INFO, "debug" to strings.HEV_LOG_DEBUG)
    val currentLevel = if (config.hevLogLevel in hevLevels) config.hevLogLevel else "warn"
    val hevUdpOptions = listOf("udp", "tcp", "off")
    val hevUdpLabels = mapOf("udp" to strings.HEV_UDP_ASSOCIATE, "tcp" to strings.HEV_UDP_ICMP_TCP, "off" to strings.HEV_UDP_DISABLED)
    val rawMode = config.hevUdpMode.lowercase().trim().let { if (it == "icmp" || it == "true") "tcp" else it }
    val hevUdpMode = if (rawMode in hevUdpOptions) rawMode else "tcp"

    IosGroupCard { Column {
        IosPickerRow(
            icon = Icons.Default.BugReport,
            iconBg = AppPalette.accentVariantAlt,
            title = strings.HEV_LOG_LEVEL,
            value = levelLabels[currentLevel] ?: strings.HEV_LOG_WARN_DEFAULT,
            options = hevLevels.map { levelLabels[it]!! },
            onOptionSelected = { index -> onUpdateConfig(config.copy(hevLogLevel = hevLevels[index])) }
        ); AppDivider()
        Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                IosIconBadge(icon = Icons.Default.Timer, backgroundColor = IosActiveBlue); Spacer(modifier = Modifier.width(12.dp))
                IosInputField(label = strings.HEV_CONNECT_TIMEOUT_MS, value = config.hevConnectTimeoutMs.toString(), onValueChange = { onUpdateConfig(config.copy(hevConnectTimeoutMs = it.toIntOrNull()?.coerceIn(500, 120000) ?: 5000)) }, modifier = Modifier.weight(1f), placeholder = "5000", keyboardType = KeyboardType.Number, testTag = "hev_connect_timeout_input")
            }
            Spacer(modifier = Modifier.width(12.dp))
            Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                IosIconBadge(icon = Icons.Default.SwapHoriz, backgroundColor = IosActiveGreen); Spacer(modifier = Modifier.width(12.dp))
                IosInputField(label = strings.HEV_RW_TIMEOUT_MS, value = config.hevReadWriteTimeoutMs.toString(), onValueChange = { onUpdateConfig(config.copy(hevReadWriteTimeoutMs = it.toIntOrNull()?.coerceIn(1000, 600000) ?: 60000)) }, modifier = Modifier.weight(1f), placeholder = "60000", keyboardType = KeyboardType.Number, testTag = "hev_rw_timeout_input")
            }
        }
        AppDivider()
        IosInputFieldRow(icon = Icons.Default.Layers, iconBg = AppPalette.accentVariant, label = strings.HEV_MAX_SESSIONS_LABEL, value = config.hevMaxSessionCount.toString(), onValueChange = { onUpdateConfig(config.copy(hevMaxSessionCount = it.toIntOrNull()?.coerceIn(0, 200000) ?: 0)) }, placeholder = "0", keyboardType = KeyboardType.Number, testTag = "hev_max_sessions_input"); AppDivider()
        IosInputFieldRow(icon = Icons.Default.Storage, iconBg = AppPalette.statusScanning, label = strings.HEV_MAPDNS_CACHE_SIZE_LABEL, value = config.hevMapdnsCacheSize.toString(), onValueChange = { onUpdateConfig(config.copy(hevMapdnsCacheSize = it.toIntOrNull()?.coerceIn(100, 1000000) ?: 10000)) }, placeholder = "10000", keyboardType = KeyboardType.Number, testTag = "hev_mapdns_cache_input")
        AppDivider()
        IosPickerRow(
            icon = Icons.Default.SwapVert,
            iconBg = Color(0xFF30B0C7),
            title = strings.HEV_UDP_FORWARDING_MODE,
            value = hevUdpLabels[hevUdpMode] ?: strings.HEV_UDP_ASSOCIATE,
            options = hevUdpOptions.map { hevUdpLabels[it]!! },
            onOptionSelected = { index -> onUpdateConfig(config.copy(hevUdpMode = hevUdpOptions[index])) }
        )
    } }
    Spacer(modifier = Modifier.height(8.dp))
    IosGroupCard {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Text(strings.ABOUT_HEV_ENGINE, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 14.sp)
            Spacer(modifier = Modifier.height(6.dp))
            Text(strings.HEV_ABOUT_DESC, color = IosSecondaryLabel, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
private fun SystemPage(onExportBackup: () -> Unit, onImportBackup: () -> Unit, onResetClick: () -> Unit) {
    IosGroupCard { Column {
        val strings = LocalAppStrings.current
        IosActionRow(icon = Icons.Default.CloudUpload, iconBg = AppPalette.accentVariant, title = strings.FULL_BACKUP_TITLE, subtitle = strings.FULL_BACKUP_SUB, onClick = onExportBackup); AppDivider()
        IosActionRow(icon = Icons.Default.CloudDownload, iconBg = IosActiveGreen, title = strings.RESTORE_BACKUP_TITLE, subtitle = strings.RESTORE_BACKUP_SUB, onClick = onImportBackup); AppDivider()
        IosActionRow(icon = Icons.Default.DeleteForever, iconBg = AppPalette.statusError, title = strings.RESET_DEFAULTS, subtitle = strings.RESET_DEFAULTS_SUB, onClick = onResetClick, titleColor = AppPalette.statusError)
    } }
}

@Composable
private fun AdvancedCorePage(
    config: AetherConfig,
    platformContext: PlatformContext,
    isAndroid: Boolean,
    onUpdateConfig: (AetherConfig) -> Unit,
    onUpdateTunnelEngine: (TunnelEngine) -> Unit,
    onShowToast: (String, Boolean) -> Unit,
    onOpenDnsOptimizer: () -> Unit
) {
    val strings = LocalAppStrings.current
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(strings.CAT_NETWORK_PARAMETERS, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, fontSize = 11.sp, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 8.dp))
        NetworkPage(config, platformContext, onUpdateConfig, onShowToast, onOpenDnsOptimizer, includeDnsControls = false)

        Text(strings.CAT_DIAGNOSTICS_CORE, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, fontSize = 11.sp, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 8.dp, top = 4.dp))
        DiagnosticsPage(config, onUpdateConfig)

        if (config.connectionMode.isFullSystemTun() || isAndroid) {
            Text(strings.TUNNEL_ENGINE, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, fontSize = 11.sp, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 8.dp, top = 4.dp))
            IosGroupCard {
                val engineOptions = TunnelEngine.entries.filter { it != TunnelEngine.SOCKS_TUN_BRIDGE }
                val currentEngine = if (config.tunnelEngine == TunnelEngine.SOCKS_TUN_BRIDGE) TunnelEngine.HEV_TUN2SOCKS else config.tunnelEngine
                IosPickerRow(
                    icon = Icons.Default.VpnLock,
                    iconBg = AppPalette.accentVariant,
                    title = strings.TUNNEL_ENGINE,
                    value = currentEngine.displayName,
                    options = engineOptions.map { it.displayName },
                    onOptionSelected = { onUpdateTunnelEngine(engineOptions[it]) }
                )
            }
        }
        if (isAndroid) {
            Text(strings.CAT_HEV_ENGINE, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = IosSecondaryLabel, fontSize = 11.sp, letterSpacing = 0.5.sp, modifier = Modifier.padding(start = 8.dp, top = 4.dp))
            HevEnginePage(config, onUpdateConfig)
        }
    }
}
