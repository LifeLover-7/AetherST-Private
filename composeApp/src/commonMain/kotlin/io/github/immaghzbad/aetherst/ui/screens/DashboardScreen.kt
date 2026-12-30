package io.github.immaghzbad.aetherst.shared.ui.screens

import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import io.github.immaghzbad.aetherst.shared.ui.components.*
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.*
import androidx.compose.foundation.interaction.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.*
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.*
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.*
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.immaghzbad.aetherst.platform.*
import io.github.immaghzbad.aetherst.shared.data.IpInfo
import io.github.immaghzbad.aetherst.shared.data.PingState
import io.github.immaghzbad.aetherst.shared.data.PsiphonEgressRegistry
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.i18n.StringsFa
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.shared.ui.components.CountryFlag
import io.github.immaghzbad.aetherst.shared.util.CountryNames
import kotlinx.coroutines.launch
import io.github.immaghzbad.aetherst.shared.ui.components.statusBarTopPadding

private val IosCardBg get() = AppPalette.surfaceRaised
private val IosGroupBg get() = AppPalette.divider
private val IosSecondaryLabel get() = AppPalette.textSecondary
private val IosActiveGreen get() = AppPalette.statusConnected
private val IosActiveBlue get() = AppPalette.accent
private val IosScanningAmber get() = AppPalette.statusScanning
private val IosErrorRed get() = AppPalette.statusError

private var isInitialThemeLoaded = false

@Composable
fun DashboardScreen(
    config: AetherConfig,
    connectionStatus: ConnectionStatus,
    elapsedSeconds: Long,
    sessionTraffic: SessionTraffic,
    ipInfo: IpInfo = IpInfo(),
    pingState: PingState = PingState(),
    appVersion: String = "1.0.0",
    onToggleVpn: () -> Unit,
    onForceStop: () -> Unit = {},
    onUpdateConfig: (AetherConfig) -> Unit = {},
    onUpdateProtocol: (AetherProtocol) -> Unit,
    onTogglePsiphon: (Boolean) -> Unit = {},
    onToggleTor: (Boolean) -> Unit = {},
    onRefreshIpInfo: () -> Unit = {},
    onRefreshPing: () -> Unit = {},
    onCopy: (String) -> Unit = {},
    onOpenSettingsToZeroTrust: () -> Unit = {},
    onOpenSettingsToProtocol: () -> Unit = {},
    bottomContentPadding: Dp = 0.dp,
    platformContext: PlatformContext? = null,
    onSwipeDragging: (Boolean) -> Unit = {},
    onShowToast: (String, Boolean) -> Unit = { _, _ -> }
) {
    var showProxyOverlay by remember { mutableStateOf(true) }
    var showAdminRequiredDialog by remember { mutableStateOf(false) }
    var showPsiphonSheet by remember { mutableStateOf(false) }
    var showTorSheet by remember { mutableStateOf(false) }
    var showCustomWgDialog by remember { mutableStateOf(false) }
    var showCustomSocks5Dialog by remember { mutableStateOf(false) }
    var showFirefoxVpnDialog by remember { mutableStateOf(false) }
    var showSingBoxProxyDialog by remember { mutableStateOf(false) }
    var showRoutingModal by remember { mutableStateOf(false) }
    val strings = LocalAppStrings.current
    val settings = platformContext?.let { getSettings(it) }

    // بازیابی تم ذخیره‌شده هنگام باز شدن برنامه
    LaunchedEffect(Unit) {
        if (settings != null) {
            if (!isInitialThemeLoaded) {
                isInitialThemeLoaded = true
                val savedTheme = settings.getString("app_theme_pref", "default")
                if (savedTheme.isNotEmpty()) {
                    AppPalette.currentTheme = savedTheme
                    if (config.appTheme != savedTheme) {
                        onUpdateConfig(config.copy(appTheme = savedTheme))
                    }
                }
            }
        }
    }

    // ذخیره دائمی تم در حافظه گوشی به محض تغییر
    LaunchedEffect(AppPalette.currentTheme) {
        if (isInitialThemeLoaded && settings != null && AppPalette.currentTheme.isNotEmpty()) {
            settings.putString("app_theme_pref", AppPalette.currentTheme)
        }
    }

    val systemUtils = platformContext?.let { getSystemUtils(it) }

    LaunchedEffect(connectionStatus) {
        if (connectionStatus != ConnectionStatus.RUNNING) {
            showProxyOverlay = true
        }
    }

    val isGlass = AppPalette.currentTheme == "glass"

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(
                if (isGlass) {
                    Brush.verticalGradient(listOf(Color(0xFF0F172A), Color(0xFF090D16), Color(0xFF050811)))
                } else {
                    Brush.verticalGradient(listOf(AppPalette.surfaceSunken, AppPalette.surfaceSunken))
                }
            )
    ) {
        val screenWidth = this.maxWidth
        val screenHeight = this.maxHeight
        val baseScale = screenWidth.value / 411f
        val scaleFactor = if (isDesktop) (baseScale * 0.82f).coerceIn(0.65f, 0.90f) else baseScale.coerceIn(0.7f, 1.1f)
        val isCompactHeight = screenHeight < 640.dp
        val isVeryCompactHeight = screenHeight < 580.dp
        val horizontalPadding = when {
            isDesktop -> 12.dp
            screenWidth < 360.dp -> 12.dp
            else -> 16.dp
        }

        val dashboardScrollState = rememberScrollState()
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(dashboardScrollState)
                .padding(start = horizontalPadding, end = horizontalPadding, bottom = bottomContentPadding + 16.dp),
            verticalArrangement = Arrangement.spacedBy(if (isDesktop) (12 * scaleFactor).dp else (16 * scaleFactor).dp)
        ) {
            Column(
                modifier = Modifier.padding(top = statusBarTopPadding(desktopDp = 8.dp)),
                verticalArrangement = Arrangement.spacedBy(if (isDesktop) (10 * scaleFactor).dp else (14 * scaleFactor).dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Top
                ) {
                    Column {
                        Text(
                            text = strings.APP_TITLE,
                            style = MaterialTheme.typography.headlineMedium,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                            fontSize = (26 * scaleFactor).sp,
                            lineHeight = (30 * scaleFactor).sp
                        )
                        Text(
                            text = when (config.connectionMode) {
                                ConnectionMode.HOTSPOT_TUNNEL -> strings.SUBTITLE_HOTSPOT_TUNNEL
                                ConnectionMode.TUNNEL -> strings.SUBTITLE_TUNNEL
                                else -> strings.SUBTITLE_PROXY
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = IosSecondaryLabel,
                            fontSize = (12 * scaleFactor).sp,
                            lineHeight = (16 * scaleFactor).sp
                        )
                        if (config.protocol == AetherProtocol.ZERO_TRUST && connectionStatus == ConnectionStatus.RUNNING && config.teamName.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.VerifiedUser, null, tint = IosActiveGreen, modifier = Modifier.size((14 * scaleFactor).dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = buildString {
                                        append(config.teamName)
                                        val who = config.accessEmail.ifBlank { config.accessId.ifBlank { config.accessToken.takeIf { it.isNotBlank() }?.let { "token" } } }
                                        if (!who.isNullOrBlank()) append(" • $who")
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = IosActiveGreen,
                                    fontWeight = FontWeight.Medium,
                                    fontSize = (12 * scaleFactor).sp
                                )
                            }
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = IosGroupBg
                        ) {
                            Text(
                                text = "v$appVersion",
                                modifier = Modifier.padding(horizontal = (12 * scaleFactor).dp, vertical = (6 * scaleFactor).dp),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = IosActiveBlue,
                                fontSize = (10 * scaleFactor).sp
                            )
                        }
                    }
                }

                IosStatusHeroCard(
                    connectionStatus = connectionStatus,
                    elapsedSeconds = elapsedSeconds,
                    sessionTraffic = sessionTraffic,
                    config = config,
                    ipInfo = ipInfo,
                    pingState = pingState,
                    onRefreshIpInfo = onRefreshIpInfo,
                    onRefreshPing = onRefreshPing,
                    onCopy = onCopy,
                    onOpenSettingsToProtocol = onOpenSettingsToProtocol,
                    hideConfigChips = isCompactHeight,
                    scaleFactor = scaleFactor
                )

                if (isWindows && (connectionStatus == ConnectionStatus.RUNNING || connectionStatus == ConnectionStatus.TUN_ACTIVE)) {
                    WindowsProxyPortsCard(config = config, onCopy = onCopy, scaleFactor = scaleFactor)
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp),
                verticalArrangement = Arrangement.spacedBy((12 * scaleFactor).dp)
            ) {
                Box(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    contentAlignment = Alignment.Center
                ) {
                    val isWindowsOs = remember { try { System.getProperty("os.name")?.lowercase()?.contains("win") == true } catch (_: Throwable) { false } }
                    val isAndroid = remember { !isDesktop }
                    val handleToggle: () -> Boolean = {
                        if (connectionStatus == ConnectionStatus.STOPPING) {
                            onForceStop()
                            true
                        } else if (config.protocol == AetherProtocol.ZERO_TRUST && connectionStatus == ConnectionStatus.STOPPED) {
                            if (config.zeroTrustError() != null) {
                                onOpenSettingsToZeroTrust()
                                false
                            } else {
                                onToggleVpn()
                                true
                            }
                        } else if ((connectionStatus == ConnectionStatus.STOPPED || connectionStatus == ConnectionStatus.ERROR) &&
                            config.exitNodeMode == ExitNodeMode.FIREFOX_VPN && config.firefoxVpnToken.isBlank()
                        ) {
                            onShowToast(
                                if (strings is StringsFa) "ابتدا وارد حساب فایرفاکس شوید یا توکن را ثبت کنید."
                                else "Please sign in to Firefox Account first.",
                                true
                            )
                            showFirefoxVpnDialog = true
                            false
                        } else if (isDesktop && (connectionStatus == ConnectionStatus.STOPPED || connectionStatus == ConnectionStatus.ERROR) &&
                            config.exitNodeMode == ExitNodeMode.CUSTOM_WG &&
                            !config.customWgConfig.isValid() && config.customWgProfiles.none { it.isValid() }
                        ) {
                            showCustomWgDialog = true
                            false
                        } else if (isDesktop && (connectionStatus == ConnectionStatus.STOPPED || connectionStatus == ConnectionStatus.ERROR) &&
                            config.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5 && config.customSocks5Host.isBlank()
                        ) {
                            showCustomSocks5Dialog = true
                            false
                        } else if (isWindowsOs && (config.connectionMode.isFullSystemTun() || config.killSwitch) && systemUtils?.isAdministrator() == false) {
                            showAdminRequiredDialog = true
                            false
                        } else {
                            onToggleVpn()
                            true
                        }
                    }
                    if (isDesktop && isWindowsOs && config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) {
                        Text(
                            text = if (strings is StringsFa) {
                                "برای اتصال، دکمهٔ «اتصال تونل هات‌اسپات» را در تنظیمات مسیریابی بزنید."
                            } else {
                                "Use the Connect Hotspot Tunnel button in Routing Configuration."
                            },
                            color = IosSecondaryLabel,
                            fontSize = (12 * scaleFactor).sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp)
                        )
                    } else if (config.connectButtonStyle != "swipe_manual") {
                        CapsuleConnectButton(
                            connectionStatus = connectionStatus,
                            onToggle = handleToggle,
                            onRecover = onForceStop,
                            modifier = Modifier.fillMaxWidth(),
                            scaleFactor = scaleFactor
                        )
                    } else if ((isDesktop && isWindowsOs) || isAndroid) {
                        WindowsSwipeSwitch(
                            connectionStatus = connectionStatus,
                            onToggle = handleToggle,
                            onRecover = onForceStop,
                            onAdminCancelResetKey = if (showAdminRequiredDialog) 1 else 0,
                            modifier = Modifier.fillMaxWidth(),
                            scaleFactor = scaleFactor,
                            onDraggingChanged = onSwipeDragging,
                            isSwipeMode = true
                        )
                    } else {
                        val minDim = if (screenWidth < screenHeight) screenWidth else screenHeight
                        val buttonSize = (minDim * 0.28f).coerceIn(90.dp, 140.dp)
                        IosPowerButton(
                            connectionStatus = connectionStatus,
                            onToggle = { handleToggle().let {} },
                            onRecover = onForceStop,
                            size = buttonSize
                        )
                    }
                }

                if (!isVeryCompactHeight) {
                    RoutingHubCard(
                        config = config,
                        connectionStatus = connectionStatus,
                        onClick = { showRoutingModal = true },
                        enabled = true,
                        scaleFactor = scaleFactor
                    )
                }
            }
        }

        if (showAdminRequiredDialog) {
            AdminRequiredDialog(
                onRelaunch = {
                    showAdminRequiredDialog = false
                    systemUtils?.relaunchAsAdmin()
                },
                onDismiss = { showAdminRequiredDialog = false },
                scaleFactor = scaleFactor
            )
        }

        if (showRoutingModal) {
            RoutingModalDialog(
                config = config,
                connectionStatus = connectionStatus,
                onToggleHotspotTunnel = {
                    val isWindowsHost = runCatching {
                        System.getProperty("os.name")?.lowercase()?.contains("win") == true
                    }.getOrDefault(false)
                    val starting = connectionStatus == ConnectionStatus.STOPPED ||
                        connectionStatus == ConnectionStatus.ERROR ||
                        connectionStatus == ConnectionStatus.FAILED
                    if (starting && isWindowsHost && systemUtils?.isAdministrator() == false) {
                        showAdminRequiredDialog = true
                    } else {
                        onToggleVpn()
                    }
                },
                onUpdateConfig = onUpdateConfig,
                onUpdateProtocol = onUpdateProtocol,
                onOpenPsiphonSheet = {
                    showRoutingModal = false
                    showPsiphonSheet = true
                },
                onOpenWgDialog = {
                    showRoutingModal = false
                    showCustomWgDialog = true
                },
                onOpenSocks5Dialog = {
                    showRoutingModal = false
                    showCustomSocks5Dialog = true
                },
                onOpenFirefoxVpnDialog = {
                    showRoutingModal = false
                    showFirefoxVpnDialog = true
                },
                onOpenProxyDialog = {
                    showRoutingModal = false
                    showSingBoxProxyDialog = true
                },
                onDismiss = { showRoutingModal = false },
                scaleFactor = scaleFactor
            )
        }
        if (showPsiphonSheet) {
            PsiphonOptionsSheet(
                config = config,
                onUpdateConfig = onUpdateConfig,
                onDismiss = { showPsiphonSheet = false },
                scaleFactor = scaleFactor
            )
        }
        if (showTorSheet) {
            TorOptionsSheet(
                config = config,
                onUpdateConfig = onUpdateConfig,
                onDismiss = { showTorSheet = false },
                scaleFactor = scaleFactor
            )
        }
        if (showCustomWgDialog) {
            val ctrlPort = io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(config)
            CustomWireGuardDialog(
                initialConfig = config.customWgConfig,
                profiles = config.customWgProfiles,
                autoSelect = config.customWgAutoSelect,
                initialSortOrder = config.customWgSortOrder,
                initialFavoritesOnly = config.customWgFavoritesOnly,
                connectionStatus = connectionStatus,
                preferredSocksPort = ctrlPort,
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
                controlPlaneSocksPort = io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(config),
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
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun IosStatusHeroCard(
    connectionStatus: ConnectionStatus,
    elapsedSeconds: Long,
    sessionTraffic: SessionTraffic,
    config: AetherConfig,
    ipInfo: IpInfo = IpInfo(),
    pingState: PingState = PingState(),
    onRefreshIpInfo: () -> Unit = {},
    onRefreshPing: () -> Unit = {},
    onCopy: (String) -> Unit = {},
    onOpenSettingsToProtocol: () -> Unit = {},
    hideConfigChips: Boolean = false,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current
    val isRtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val statusColor by animateColorAsState(
        targetValue = when (connectionStatus) {
            ConnectionStatus.RUNNING, ConnectionStatus.TUN_ACTIVE -> IosActiveGreen
            ConnectionStatus.STARTING, ConnectionStatus.VALIDATING, ConnectionStatus.DATAPLANE_VALIDATED, ConnectionStatus.SOCKS_READY, ConnectionStatus.RECONNECTING, ConnectionStatus.STOPPING -> IosScanningAmber
            ConnectionStatus.ERROR, ConnectionStatus.FAILED -> IosErrorRed
            ConnectionStatus.STOPPED -> IosSecondaryLabel
        },
        label = "statusColor"
    )

    Card(
        modifier = Modifier.fillMaxWidth().testTag("status_hero_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = IosCardBg),
        border = if (AppPalette.currentTheme == "glass") BorderStroke(1.dp, Color.White.copy(alpha = 0.14f)) else null,
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(Brush.verticalGradient(colors = listOf(statusColor.copy(alpha = 0.12f), Color.Transparent)))
                .padding((14 * scaleFactor).dp)
        ) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(modifier = Modifier.size((7 * scaleFactor).dp).clip(CircleShape).background(statusColor))
                        Spacer(modifier = Modifier.width((5 * scaleFactor).dp))
                        Text(
                            text = when (connectionStatus) {
                                ConnectionStatus.RUNNING, ConnectionStatus.TUN_ACTIVE -> if (config.connectionMode.isFullSystemTun()) strings.STATUS_PROTECTED_CONNECTED else strings.STATUS_PROXY_ACTIVE
                                ConnectionStatus.STARTING -> strings.STATUS_FINDING_SERVERS
                                ConnectionStatus.VALIDATING, ConnectionStatus.DATAPLANE_VALIDATED -> strings.STATUS_ESTABLISHING_LINK
                                ConnectionStatus.SOCKS_READY -> strings.STATUS_CONNECTING
                                ConnectionStatus.RECONNECTING -> strings.STATUS_RECONNECTING
                                ConnectionStatus.STOPPING -> strings.STATUS_SWIPE_FORCE_STOP
                                ConnectionStatus.ERROR, ConnectionStatus.FAILED -> strings.STATUS_CONNECTION_ERROR
                                ConnectionStatus.STOPPED -> strings.STATUS_READY_TO_CONNECT
                            },
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp,
                            color = statusColor,
                            fontSize = (8.5 * scaleFactor).sp
                        )
                    }

                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = IosGroupBg,
                        modifier = Modifier.clickable { onOpenSettingsToProtocol() }
                    ) {
                        val protocolText = if (config.protocol == AetherProtocol.MASQUE) {
                            if (config.h2Mode) "MASQUE (H2)" else "MASQUE (H3)"
                        } else {
                            config.protocol.displayName
                        }
                        Text(
                            text = protocolText,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = IosActiveBlue,
                            fontSize = (8.5 * scaleFactor).sp
                        )
                    }
                }

                Spacer(modifier = Modifier.height((10 * scaleFactor).dp))

                Row(
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column {
                        Text(
                            text = formatTime(elapsedSeconds),
                            style = MaterialTheme.typography.headlineLarge,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                            fontSize = (28 * scaleFactor).sp
                        )
                    }

                    if (connectionStatus == ConnectionStatus.RUNNING) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable { onRefreshPing() }.padding(2.dp)
                        ) {
                            if (pingState.isPinging) {
                                CircularProgressIndicator(modifier = Modifier.size((11 * scaleFactor).dp), color = IosActiveBlue, strokeWidth = 1.5.dp)
                            } else {
                                Icon(
                                    imageVector = Icons.Default.Speed,
                                    contentDescription = "Ping",
                                    tint = if (pingState.error != null) IosErrorRed else IosActiveBlue,
                                    modifier = Modifier.size((15 * scaleFactor).dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(2.dp))
                            Text(
                                text = when {
                                    pingState.isPinging -> "..."
                                    pingState.error != null -> "TIMEOUT"
                                    pingState.ms >= 0 -> "${pingState.ms}ms"
                                    else -> "PING"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = if (pingState.error != null) IosErrorRed else IosActiveBlue,
                                fontSize = (12 * scaleFactor).sp
                            )
                        }
                    } else {
                        Text(
                            text = if (connectionStatus == ConnectionStatus.RECONNECTING) strings.DASHBOARD_RETRY else strings.DASHBOARD_NO_UPLINK,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (connectionStatus == ConnectionStatus.RECONNECTING) IosScanningAmber else IosSecondaryLabel,
                            modifier = Modifier.clickable { onRefreshPing() },
                            fontSize = (10 * scaleFactor).sp
                        )
                    }
                }

                Spacer(modifier = Modifier.height((8 * scaleFactor).dp))

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    if (connectionStatus == ConnectionStatus.RUNNING) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(IosGroupBg)
                                .padding(horizontal = 8.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            TrafficValue(
                                label = "UPLOAD",
                                value = formatTrafficBytes(sessionTraffic.uploadedBytes),
                                speed = sessionTraffic.uploadSpeedBps,
                                color = IosActiveBlue,
                                alignment = Alignment.Start,
                                modifier = Modifier.weight(1f),
                                scaleFactor = scaleFactor
                            )

                            // Live Speedometer Badge in the center
                            val totalSpeed = sessionTraffic.uploadSpeedBps + sessionTraffic.downloadSpeedBps
                            val isActiveSpeed = totalSpeed > 20.0
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier.padding(horizontal = 6.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Speed,
                                    contentDescription = "Live Speed",
                                    tint = if (isActiveSpeed) IosActiveGreen else IosSecondaryLabel,
                                    modifier = Modifier.size((16 * scaleFactor).dp)
                                )
                                Spacer(modifier = Modifier.height(1.dp))
                                Text(
                                    text = formatTrafficSpeed(totalSpeed),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = if (isActiveSpeed) Color.White else IosSecondaryLabel,
                                    fontSize = (8 * scaleFactor).sp
                                )
                            }

                            TrafficValue(
                                label = "DOWNLOAD",
                                value = formatTrafficBytes(sessionTraffic.downloadedBytes),
                                speed = sessionTraffic.downloadSpeedBps,
                                color = IosActiveGreen,
                                alignment = Alignment.End,
                                modifier = Modifier.weight(1f),
                                scaleFactor = scaleFactor
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height((8 * scaleFactor).dp))

                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp)),
                        color = AppPalette.groupBg
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(6.dp))
                                    .clickable {
                                        if (ipInfo.ip.isNotEmpty()) {
                                            onCopy(ipInfo.ip)
                                        } else {
                                            onRefreshIpInfo()
                                        }
                                    }
                                    .padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                if (ipInfo.countryCode.isNotEmpty()) {
                                    CountryFlag(countryCode = ipInfo.countryCode, size = (20 * scaleFactor).dp)
                                } else {
                                    Text(text = "🌐", fontSize = (16 * scaleFactor).sp)
                                }
                                Spacer(modifier = Modifier.width(6.dp))
                                Column {
                                    Text(
                                        text = when {
                                            ipInfo.country.isNotEmpty() -> if (ipInfo.countryCode.isNotEmpty()) "${ipInfo.country} (${ipInfo.countryCode})" else ipInfo.country
                                            ipInfo.isLoading -> strings.DASHBOARD_IP_WAIT
                                            ipInfo.error != null -> strings.DASHBOARD_IP_ERROR
                                            else -> strings.DASHBOARD_IP_UNKNOWN
                                        },
                                        style = MaterialTheme.typography.labelLarge.copy(
                                            textDirection = if (ipInfo.country.isNotEmpty()) TextDirection.Ltr else if (isRtl) TextDirection.Rtl else TextDirection.Ltr
                                        ),
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White,
                                        fontSize = (11 * scaleFactor).sp
                                    )
                                    Text(
                                        text = when {
                                            ipInfo.ip.isNotEmpty() -> ipInfo.ip
                                            ipInfo.isLoading -> strings.DASHBOARD_IP_LOCATING
                                            ipInfo.error != null -> strings.DASHBOARD_IP_NOT_FOUND
                                            else -> strings.DASHBOARD_IP_SHOW
                                        },
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            textDirection = if (ipInfo.ip.isNotEmpty()) TextDirection.Ltr else if (isRtl) TextDirection.Rtl else TextDirection.Ltr
                                        ),
                                        color = when {
                                            ipInfo.error != null -> IosErrorRed
                                            ipInfo.isLoading -> IosScanningAmber
                                            else -> IosSecondaryLabel
                                        },
                                        fontSize = (9 * scaleFactor).sp
                                    )
                                }
                            }

                            IconButton(
                                onClick = { onRefreshIpInfo() },
                                modifier = Modifier.size((34 * scaleFactor).dp)
                            ) {
                                if (ipInfo.isLoading) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size((14 * scaleFactor).dp),
                                        color = IosActiveBlue,
                                        strokeWidth = 2.dp
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Default.Refresh,
                                        contentDescription = "Refresh IP",
                                        tint = IosActiveBlue,
                                        modifier = Modifier.size((18 * scaleFactor).dp)
                                    )
                                }
                            }
                        }
                    }
                }

                // با لمس کادر BYPASS | SPEED | NETWORK مستقیماً منوی Protocol & Transport باز می‌شود
                if (!hideConfigChips) {
                    Spacer(modifier = Modifier.height((10 * scaleFactor).dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(IosGroupBg)
                            .clickable { onOpenSettingsToProtocol() }
                            .padding(6.dp),
                        horizontalArrangement = Arrangement.SpaceAround
                    ) {
                        IosConfigChip(label = "BYPASS", value = config.noise.displayName.split(" ")[0], scaleFactor = scaleFactor)
                        IosConfigChip(label = "SPEED", value = config.scanMode.name.take(6), scaleFactor = scaleFactor)
                        IosConfigChip(label = "NETWORK", value = config.ipMode.rawValue, scaleFactor = scaleFactor)
                    }
                }
            }
        }
    }
}

@Composable
fun WindowsProxyPortsCard(config: AetherConfig, onCopy: (String) -> Unit, scaleFactor: Float) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = IosCardBg)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = (12 * scaleFactor).dp, vertical = (10 * scaleFactor).dp),
            verticalArrangement = Arrangement.spacedBy((6 * scaleFactor).dp)
        ) {
            Text(
                text = "PROXY PORTS",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = IosSecondaryLabel,
                fontSize = (8.5 * scaleFactor).sp
            )
            ProxyCopyRow(label = "Core Socks", address = "${config.socksHost}:${config.socksPort}", onCopy = { onCopy("${config.socksHost}:${config.socksPort}") }, scaleFactor = scaleFactor)
            HorizontalDivider(color = Color.White.copy(alpha = 0.08f), thickness = 0.5.dp)
            ProxyCopyRow(label = "Core HTTP", address = "${config.socksHost}:${config.httpPort}", onCopy = { onCopy("${config.socksHost}:${config.httpPort}") }, scaleFactor = scaleFactor)
        }
    }
}

@Composable
private fun ProxyCopyRow(label: String, address: String, onCopy: () -> Unit, scaleFactor: Float) {
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable { onCopy() }.padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
            Text(text = "$label:", style = MaterialTheme.typography.labelSmall, color = IosActiveBlue, fontWeight = FontWeight.ExtraBold, fontSize = (9 * scaleFactor).sp)
            Spacer(modifier = Modifier.width(6.dp))
            Text(text = address, style = MaterialTheme.typography.bodyMedium, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = (12 * scaleFactor).sp, maxLines = 1)
        }
        Icon(imageVector = Icons.Default.ContentCopy, contentDescription = "Copy", tint = Color.White.copy(alpha = 0.6f), modifier = Modifier.size((14 * scaleFactor).dp))
    }
}

@Composable
fun CapsuleConnectButton(
    connectionStatus: ConnectionStatus,
    onToggle: () -> Boolean,
    modifier: Modifier = Modifier,
    scaleFactor: Float = 1f,
    onRecover: () -> Unit = {}
) {
    val strings = LocalAppStrings.current
    val sf = scaleFactor.coerceIn(0.7f, 1.1f)
    val isConnected = connectionStatus == ConnectionStatus.RUNNING
    val isWorking = connectionStatus in setOf(
        ConnectionStatus.STARTING, ConnectionStatus.VALIDATING, ConnectionStatus.DATAPLANE_VALIDATED,
        ConnectionStatus.SOCKS_READY, ConnectionStatus.TUN_ACTIVE, ConnectionStatus.RECONNECTING, ConnectionStatus.STOPPING
    )
    val isError = connectionStatus == ConnectionStatus.ERROR
    val trackColor = when {
        isConnected -> IosActiveGreen
        isWorking -> IosScanningAmber
        isError -> IosErrorRed
        else -> IosGroupBg
    }
    val label = when {
        connectionStatus == ConnectionStatus.STOPPING -> strings.FORCE_STOP
        isWorking -> strings.CONNECTING_DOTS
        isConnected -> strings.DISCONNECT
        isError -> strings.RECONNECT
        else -> strings.CONNECT
    }
    Box(
        modifier = modifier
            .height((56 * sf).dp.coerceIn(48.dp, 64.dp))
            .clip(RoundedCornerShape(28.dp))
            .background(trackColor)
            .clickable { if (connectionStatus == ConnectionStatus.STOPPING) onRecover() else onToggle() },
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = (16 * sf).dp)) {
            if (isWorking) {
                CircularProgressIndicator(modifier = Modifier.size((18 * sf).dp), color = Color.White, strokeWidth = 2.5.dp)
                Spacer(modifier = Modifier.width((8 * sf).dp))
            }
            CompositionLocalProvider(LocalLayoutDirection provides if (strings is StringsFa) LayoutDirection.Rtl else LayoutDirection.Ltr) {
                Text(
                    text = label,
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = ((if (strings is StringsFa) 13 else 14) * sf).coerceIn(11f, 15f).sp,
                    letterSpacing = (if (strings is StringsFa) 0.1f else 0.6f * sf).sp,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                    textAlign = TextAlign.Center
                )
            }
        }
    }
}

@Composable
fun WindowsSwipeSwitch(
    connectionStatus: ConnectionStatus,
    onToggle: () -> Boolean,
    modifier: Modifier = Modifier,
    scaleFactor: Float = 1f,
    onAdminCancelResetKey: Int = 0,
    onRecover: () -> Unit = {},
    onDraggingChanged: (Boolean) -> Unit = {},
    isSwipeMode: Boolean = true
) {
    val strings = LocalAppStrings.current
    val isConnected = connectionStatus == ConnectionStatus.RUNNING
    val isWorking = connectionStatus == ConnectionStatus.STARTING ||
            connectionStatus == ConnectionStatus.VALIDATING ||
            connectionStatus == ConnectionStatus.DATAPLANE_VALIDATED ||
            connectionStatus == ConnectionStatus.SOCKS_READY ||
            connectionStatus == ConnectionStatus.TUN_ACTIVE ||
            connectionStatus == ConnectionStatus.RECONNECTING ||
            connectionStatus == ConnectionStatus.STOPPING
    val isError = connectionStatus == ConnectionStatus.ERROR
    val canSwipe = true
    val scope = rememberCoroutineScope()
    val offsetX = remember { Animatable(0f) }
    var isDragging by remember { mutableStateOf(false) }
    val latestOnToggle by rememberUpdatedState(onToggle)
    val latestOnRecover by rememberUpdatedState(onRecover)
    val latestConnectionStatus by rememberUpdatedState(connectionStatus)
    val latestIsConnected by rememberUpdatedState(isConnected)
    val latestIsWorking by rememberUpdatedState(isWorking)
    val trackColor by animateColorAsState(
        targetValue = when {
            isConnected -> IosActiveGreen
            isWorking -> IosScanningAmber
            isError -> IosErrorRed
            else -> IosGroupBg
        }, label = "trackColor"
    )
    val text = when (connectionStatus) {
        ConnectionStatus.STARTING -> strings.FINDING_SERVERS
        ConnectionStatus.VALIDATING -> strings.VALIDATING
        ConnectionStatus.DATAPLANE_VALIDATED, ConnectionStatus.SOCKS_READY, ConnectionStatus.TUN_ACTIVE -> strings.CONNECTING_DOTS
        ConnectionStatus.RECONNECTING -> strings.STATUS_RECONNECTING
        ConnectionStatus.STOPPING -> strings.STATUS_SWIPE_FORCE_STOP
        ConnectionStatus.RUNNING -> if (isSwipeMode) strings.SWIPE_TO_DISCONNECT else strings.TAP_TO_DISCONNECT
        ConnectionStatus.ERROR, ConnectionStatus.FAILED -> if (isSwipeMode) strings.SWIPE_TO_RECONNECT else strings.TAP_TO_RECONNECT
        ConnectionStatus.STOPPED -> if (isSwipeMode) strings.SWIPE_TO_CONNECT else strings.TAP_TO_CONNECT
    }
    val hintTransition = rememberInfiniteTransition(label = "hint")
    val hintShift by hintTransition.animateFloat(
        initialValue = 0f,
        targetValue = 10f,
        animationSpec = infiniteRepeatable(tween(900, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "hintShift"
    )
    val sf = scaleFactor.coerceIn(0.7f, 1.1f)
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        BoxWithConstraints(
            modifier = modifier
                .widthIn(min = (280 * sf).dp, max = (360 * sf).dp)
                .height((64 * sf).dp.coerceIn(52.dp, 72.dp))
                .shadow(12.dp, RoundedCornerShape(36.dp), spotColor = trackColor.copy(alpha = 0.3f))
                .clip(RoundedCornerShape(36.dp))
                .background(Color.Transparent),
            contentAlignment = Alignment.Center
        ) {
            val maxWidthPx = with(LocalDensity.current) { maxWidth.toPx() }
            val thumbSize = (48 * sf).dp.coerceIn(42.dp, 56.dp)
            val thumbPx = with(LocalDensity.current) { thumbSize.toPx() }
            val horizontalPadding = (8 * sf).dp
            val paddingPx = with(LocalDensity.current) { horizontalPadding.toPx() }
            val maxDrag = (maxWidthPx - thumbPx - paddingPx * 2).coerceAtLeast(0f)
            val dragFraction = when {
                !canSwipe || maxDrag == 0f -> 0f
                isConnected -> (1f - offsetX.value / maxDrag).coerceIn(0f, 1f)
                isWorking -> (offsetX.value / maxDrag).coerceIn(0f, 1f)
                else -> 0f
            }
            val isDisconnectDrag = (isConnected || isWorking) && isDragging && dragFraction > 0.05f
            val effectiveTrackColor = if (isDisconnectDrag) lerp(trackColor, IosErrorRed, dragFraction) else trackColor

            LaunchedEffect(isConnected, isWorking, maxDrag) {
                if (isDragging) return@LaunchedEffect
                if (isWorking) {
                    offsetX.snapTo(if (isConnected) maxDrag else 0f)
                } else {
                    offsetX.animateTo(
                        targetValue = if (isConnected) maxDrag else 0f,
                        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium)
                    )
                }
            }
            LaunchedEffect(onAdminCancelResetKey) {
                if (!isConnected && !isWorking && offsetX.value != 0f && !isDragging) {
                    offsetX.animateTo(0f, spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow))
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(36.dp))
                    .background(effectiveTrackColor.copy(alpha = if (isConnected || isDisconnectDrag) 1f else 0.95f)),
                contentAlignment = Alignment.Center
            ) {
                CompositionLocalProvider(LocalLayoutDirection provides if (strings is StringsFa) LayoutDirection.Rtl else LayoutDirection.Ltr) {
                    Text(
                        text = if (isDisconnectDrag) strings.RELEASE_TO_DISCONNECT else text,
                        color = Color.White.copy(alpha = 0.95f),
                        fontWeight = FontWeight.Bold,
                        fontSize = ((if (strings is StringsFa) 10 else 11) * sf).coerceIn(9f, 12f).sp,
                        letterSpacing = (if (strings is StringsFa) 0.15f else 0.6f * sf).sp,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = ((if (strings is StringsFa) 50 else 56) * sf).dp)
                    )
                }
            }

            val hintOffset = if (!isDragging && !isWorking) {
                if (!isConnected) hintShift else -hintShift
            } else 0f
            Box(
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .padding(horizontal = horizontalPadding)
                    .offset { IntOffset((offsetX.value + hintOffset).toInt(), 0) }
                    .size(thumbSize)
                    .shadow(8.dp, CircleShape, clip = false)
                    .clip(CircleShape)
                    .background(Color.White)
                    .pointerInput(canSwipe, maxDrag) {
                        if (!canSwipe) return@pointerInput
                        detectHorizontalDragGestures(
                            onDragStart = { isDragging = true; onDraggingChanged(true) },
                            onDragEnd = {
                                isDragging = false
                                onDraggingChanged(false)
                                scope.launch {
                                    val threshold = if (latestIsWorking) maxDrag * 0.25f else maxDrag * 0.5f
                                    val shouldTrigger = if (latestIsWorking) {
                                        if (!latestIsConnected) offsetX.value > threshold else offsetX.value < maxDrag - threshold
                                    } else {
                                        if (!latestIsConnected) offsetX.value > threshold else offsetX.value < threshold
                                    }
                                    if (shouldTrigger) {
                                        val success = if (latestConnectionStatus == ConnectionStatus.STOPPING) {
                                            latestOnRecover()
                                            true
                                        } else latestOnToggle()
                                        if (success) {
                                            if (latestIsWorking) {
                                                offsetX.animateTo(0f, spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow))
                                            } else {
                                                offsetX.animateTo(
                                                    if (!latestIsConnected) maxDrag else 0f,
                                                    spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow)
                                                )
                                            }
                                        } else {
                                            offsetX.animateTo(
                                                if (latestIsConnected) maxDrag else 0f,
                                                spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow)
                                            )
                                        }
                                    } else {
                                        offsetX.animateTo(
                                            if (latestIsConnected) maxDrag else 0f,
                                            animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow)
                                        )
                                    }
                                }
                            },
                            onDragCancel = {
                                isDragging = false
                                onDraggingChanged(false)
                                scope.launch {
                                    offsetX.animateTo(
                                        if (latestIsConnected) maxDrag else 0f,
                                        spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow)
                                    )
                                }
                            },
                            onHorizontalDrag = { change, dragAmount ->
                                change.consume()
                                scope.launch {
                                    val next = (offsetX.value + dragAmount).coerceIn(0f, maxDrag)
                                    offsetX.snapTo(next)
                                }
                            }
                        )
                    },
                contentAlignment = Alignment.Center
            ) {
                if (isWorking && !isDragging) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp), color = effectiveTrackColor, strokeWidth = 2.5.dp)
                } else {
                    Icon(
                        imageVector = if (isConnected || isWorking) Icons.AutoMirrored.Filled.ArrowBack else Icons.AutoMirrored.Filled.ArrowForward,
                        contentDescription = null,
                        tint = IosActiveBlue,
                        modifier = Modifier.size(24.dp)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun IosPowerButton(
    connectionStatus: ConnectionStatus,
    onToggle: () -> Unit,
    onRecover: () -> Unit = {},
    size: Dp = 140.dp
) {
    val isConnected = connectionStatus == ConnectionStatus.RUNNING
    val isWorking = connectionStatus == ConnectionStatus.STARTING ||
            connectionStatus == ConnectionStatus.VALIDATING ||
            connectionStatus == ConnectionStatus.RECONNECTING ||
            connectionStatus == ConnectionStatus.STOPPING
    val isError = connectionStatus == ConnectionStatus.ERROR

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val scope = rememberCoroutineScope()

    val infiniteTransition = rememberInfiniteTransition(label = "refinedGlow")
    val breathingScale by infiniteTransition.animateFloat(
        initialValue = 1f,
        targetValue = if (isWorking) 1.12f else 1f,
        animationSpec = infiniteRepeatable(tween(1200, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "breathingScale"
    )
    val buttonScale by animateFloatAsState(
        targetValue = if (isPressed) 0.88f else if (isWorking) breathingScale else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow),
        label = "buttonScale"
    )
    val cornerRadiusPercent by animateFloatAsState(
        targetValue = if (isConnected || isWorking) 0.28f else 0.5f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "cornerRadius"
    )
    val buttonColor by animateColorAsState(
        targetValue = when {
            isConnected -> IosActiveGreen
            isWorking -> IosScanningAmber
            isError -> IosErrorRed
            else -> IosActiveBlue
        },
        animationSpec = tween(durationMillis = 600),
        label = "buttonColor"
    )

    Box(modifier = Modifier.size(size * 2.5f), contentAlignment = Alignment.Center) {
        Surface(
            modifier = Modifier
                .size(size)
                .graphicsLayer { scaleX = buttonScale; scaleY = buttonScale }
                .shadow(
                    elevation = if (isPressed) 6.dp else 24.dp,
                    shape = RoundedCornerShape(size * cornerRadiusPercent),
                    ambientColor = buttonColor.copy(alpha = 0.6f),
                    spotColor = buttonColor
                )
                .clip(RoundedCornerShape(size * cornerRadiusPercent))
                .combinedClickable(
                    interactionSource = interactionSource,
                    indication = null,
                    enabled = true,
                    onClick = { scope.launch { if (connectionStatus == ConnectionStatus.STOPPING) onRecover() else onToggle() } }
                ),
            color = buttonColor,
            tonalElevation = 14.dp
        ) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Icon(imageVector = Icons.Default.PowerSettingsNew, contentDescription = null, tint = Color.White, modifier = Modifier.size(size * 0.45f))
            }
        }
    }
}

@Composable
fun IosConnectionModeSegmentedControl(
    selectedMode: ConnectionMode,
    onModeSelected: (ConnectionMode) -> Unit,
    enabled: Boolean = true,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current
    val modes = listOf(
        ConnectionMode.TUNNEL to strings.TUN_MODE,
        ConnectionMode.HOTSPOT_TUNNEL to strings.HOTSPOT_TUNNEL_SHORT,
        ConnectionMode.SYSTEM_PROXY to strings.SYSTEM_PROXY,
        ConnectionMode.PROXY_ONLY to strings.PROXY_ONLY
    )
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = Color(0xFF0D0F17),
        border = BorderStroke(1.dp, Color(0xFF262C3D)),
        shadowElevation = 0.dp,
        tonalElevation = 0.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().background(Color(0xFF0D0F17)).padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            modes.forEach { (mode, label) ->
                val selected = mode == selectedMode
                val bg by animateColorAsState(targetValue = if (selected) IosActiveBlue else Color.Transparent, animationSpec = tween(250), label = "modeBg")
                val textColor by animateColorAsState(targetValue = if (selected) Color.White else Color(0xFFCBD5E1), animationSpec = tween(250), label = "modeText")
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height((36 * scaleFactor).dp)
                        .clip(RoundedCornerShape(50))
                        .background(bg)
                        .clickable(enabled = enabled) { onModeSelected(mode) },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold,
                        color = textColor,
                        fontSize = (10 * scaleFactor).sp,
                        letterSpacing = 0.3.sp,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

@Composable
fun ExitNodeCard(
    config: AetherConfig,
    onUpdateConfig: (AetherConfig) -> Unit,
    onOpenPsiphonSheet: () -> Unit = {},
    onOpenWgDialog: () -> Unit,
    onOpenSocks5Dialog: () -> Unit,
    onOpenFirefoxVpnDialog: () -> Unit = {},
    onOpenProxyDialog: () -> Unit = {},
    enabled: Boolean = true,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current
    val currentMode = config.exitNodeMode

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF141721)),
        border = BorderStroke(1.dp, Color(0xFF262C3D))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(IosActiveBlue),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.AutoMirrored.Filled.AltRoute, null, tint = Color.White, modifier = Modifier.size(16.dp))
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = strings.EXIT_NODE_TITLE,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        fontSize = (13 * scaleFactor).sp
                    )
                    Text(
                        text = strings.EXIT_NODE_SUBTITLE,
                        color = Color(0xFFCBD5E1),
                        fontSize = (10 * scaleFactor).sp
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // 5-item Segmented Selector
            val options = listOf(
                ExitNodeMode.DIRECT to (if (strings is StringsFa) "مستقیم" else "Direct"),
                ExitNodeMode.PSIPHON_POOL to (if (strings is StringsFa) "سایفون" else "Psiphon"),
                ExitNodeMode.CUSTOM_WG to (if (strings is StringsFa) "وایرگارد" else "WireGuard"),
                ExitNodeMode.CUSTOM_SOCKS5 to (if (strings is StringsFa) "ساکس ۵" else "SOCKS5"),
                ExitNodeMode.CUSTOM_PROXY to (if (strings is StringsFa) "پروکسی" else "Proxy"),
                ExitNodeMode.FIREFOX_VPN to (if (strings is StringsFa) "فایرفاکس" else "Firefox")
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xFF0D0F17))
                    .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(12.dp))
                    .padding(3.dp),
                horizontalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                options.forEach { (mode, label) ->
                    val selected = currentMode == mode
                    val bg by animateColorAsState(targetValue = if (selected) IosActiveBlue else Color.Transparent, label = "exitBg")
                    val textColor by animateColorAsState(targetValue = if (selected) Color.White else Color(0xFFCBD5E1), label = "exitText")
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height((32 * scaleFactor).dp)
                            .clip(RoundedCornerShape(9.dp))
                            .background(bg)
                            .clickable(enabled = enabled) {
                                onUpdateConfig(
                                    config.copy(
                                        exitNodeMode = mode,
                                        psiphonEnabled = (mode == ExitNodeMode.PSIPHON_POOL),
                                        chainProvider = if (mode == ExitNodeMode.PSIPHON_POOL) ChainProvider.PSIPHON else config.chainProvider
                                    )
                                )
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = label,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                            color = textColor,
                            fontSize = (10.5 * scaleFactor).sp,
                            maxLines = 1
                        )
                    }
                }
            }

            // Description / Action Banner based on active selection
            Spacer(modifier = Modifier.height(8.dp))
            when (currentMode) {
                ExitNodeMode.DIRECT -> {
                    Text(
                        text = strings.EXIT_NODE_DIRECT_DESC,
                        color = IosSecondaryLabel,
                        fontSize = (10 * scaleFactor).sp,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp)
                    )
                }
                ExitNodeMode.PSIPHON_POOL -> {
                    val selectedRegion = config.psiphonEgressRegion.trim().uppercase()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D0F17))
                            .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(10.dp))
                            .clickable(enabled = enabled) { onOpenPsiphonSheet() }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Box(
                                modifier = Modifier
                                    .size(28.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(Color(0xFF30B0C7)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Default.Public, null, tint = Color.White, modifier = Modifier.size(16.dp))
                            }
                            Spacer(modifier = Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = strings.EXIT_COUNTRY,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Color.White,
                                    fontSize = (11 * scaleFactor).sp
                                )
                                Text(
                                    text = CountryNames.label(selectedRegion),
                                    color = IosActiveBlue,
                                    fontWeight = FontWeight.Medium,
                                    fontSize = (10 * scaleFactor).sp,
                                    maxLines = 1
                                )
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(IosActiveGreen.copy(alpha = 0.2f))
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            ) {
                                Text(
                                    text = "Auto/Pool",
                                    color = IosActiveGreen,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 9.sp
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            Icon(
                                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                contentDescription = null,
                                tint = IosSecondaryLabel,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
                ExitNodeMode.CUSTOM_WG -> {
                    val wgEndpoint = config.customWgConfig.endpoint.ifBlank { null }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D0F17))
                            .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(10.dp))
                            .clickable { onOpenWgDialog() }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = strings.EXIT_NODE_CUSTOM_WG,
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White,
                                fontSize = (11 * scaleFactor).sp
                            )
                            Text(
                                text = wgEndpoint ?: strings.EXIT_NODE_CONFIGURE,
                                color = if (wgEndpoint != null) IosActiveGreen else IosActiveBlue,
                                fontSize = (10 * scaleFactor).sp,
                                maxLines = 1
                            )
                        }
                        Icon(
                            Icons.Default.Edit,
                            contentDescription = null,
                            tint = IosActiveBlue,
                            modifier = Modifier.size(16.dp)
                        )
                    }

                }
                ExitNodeMode.CUSTOM_SOCKS5 -> {
                    val socksTarget = if (config.customSocks5Host.isNotBlank()) "${config.customSocks5Host}:${config.customSocks5Port}" else null
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D0F17))
                            .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(10.dp))
                            .clickable { onOpenSocks5Dialog() }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = strings.EXIT_NODE_CUSTOM_SOCKS5,
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White,
                                fontSize = (11 * scaleFactor).sp
                            )
                            Text(
                                text = socksTarget ?: strings.EXIT_NODE_CONFIGURE,
                                color = if (socksTarget != null) IosActiveGreen else IosActiveBlue,
                                fontSize = (10 * scaleFactor).sp,
                                maxLines = 1
                            )
                        }
                        Icon(
                            Icons.Default.Edit,
                            contentDescription = null,
                            tint = IosActiveBlue,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
                ExitNodeMode.CUSTOM_PROXY -> {
                    val isFaProxy = strings is StringsFa
                    val selectedProxy = config.singBoxProfiles.firstOrNull { it.id == config.singBoxProfileId }
                        ?: config.singBoxProfiles.firstOrNull()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D0F17))
                            .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(10.dp))
                            .clickable { onOpenProxyDialog() }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isFaProxy) "پروکسی لایهٔ دوم (sing-box)" else "Layer-2 Proxy (sing-box)",
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White,
                                fontSize = (11 * scaleFactor).sp
                            )
                            Text(
                                text = selectedProxy?.let { "${it.name} · ${it.host}:${it.port}" } ?: strings.EXIT_NODE_CONFIGURE,
                                color = if (selectedProxy != null) Color(0xFF60A5FA) else Color(0xFFFACC15),
                                fontSize = (10 * scaleFactor).sp,
                                maxLines = 1
                            )
                        }
                        Icon(
                            Icons.Default.Edit,
                            contentDescription = null,
                            tint = Color(0xFF60A5FA),
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
                ExitNodeMode.FIREFOX_VPN -> {
                    val rawCountrySpec = config.firefoxVpnCountry.trim().ifBlank { "de" }
                    val ffCc = when {
                        rawCountrySpec.contains("|") -> rawCountrySpec.substringBefore("|").trim().uppercase()
                        rawCountrySpec.contains(".") -> rawCountrySpec.substringBefore(".").trim().uppercase()
                        else -> rawCountrySpec.take(2).uppercase()
                    }.let { if (it == "UK") "GB" else it }
                    val ffHostLabel = if (rawCountrySpec.contains("|")) {
                        "${CountryNames.label(ffCc)} • ${rawCountrySpec.substringAfter("|").substringBefore(":")}"
                    } else {
                        CountryNames.label(ffCc)
                    }
                    val ffTarget = if (config.firefoxVpnToken.isNotBlank()) "$ffHostLabel (:${config.firefoxVpnPort})" else null
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0D0F17))
                            .border(BorderStroke(1.dp, Color(0xFF262C3D)), RoundedCornerShape(10.dp))
                            .clickable { onOpenFirefoxVpnDialog() }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            CountryFlag(countryCode = ffCc, size = (20 * scaleFactor).dp)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = strings.EXIT_NODE_FIREFOX_VPN,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Color.White,
                                    fontSize = (11 * scaleFactor).sp
                                )
                                Text(
                                    text = ffTarget ?: strings.EXIT_NODE_CONFIGURE,
                                    color = if (ffTarget != null) Color(0xFFFF944D) else IosActiveBlue,
                                    fontSize = (10 * scaleFactor).sp,
                                    maxLines = 1
                                )
                            }
                        }
                        Icon(
                            Icons.Default.Edit,
                            contentDescription = null,
                            tint = Color(0xFFFF944D),
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun IosProtocolSegmentedControl(
    selectedProtocol: AetherProtocol,
    onProtocolSelected: (AetherProtocol) -> Unit,
    enabled: Boolean = true,
    allowedProtocols: Set<AetherProtocol>? = null,
    scaleFactor: Float = 1f
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = Color(0xFF0D0F17),
        border = BorderStroke(1.dp, Color(0xFF262C3D)),
        shadowElevation = 0.dp,
        tonalElevation = 0.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().background(Color(0xFF0D0F17)).padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            AetherProtocol.entries.forEach { proto ->
                val selected = proto == selectedProtocol
                val itemEnabled = enabled && (allowedProtocols == null || proto in allowedProtocols)
                val bg by animateColorAsState(targetValue = if (selected) IosActiveBlue else Color.Transparent, animationSpec = tween(250), label = "protoBg")
                val textColor by animateColorAsState(targetValue = if (selected) Color.White else Color(0xFFCBD5E1), animationSpec = tween(250), label = "protoText")
                val label = if (proto == AetherProtocol.ZERO_TRUST) "Z-TRUST" else proto.displayName.split(" ")[0].uppercase()
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height((36 * scaleFactor).dp)
                        .clip(RoundedCornerShape(50))
                        .background(bg)
                        .clickable(enabled = itemEnabled) { onProtocolSelected(proto) },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold,
                        color = textColor,
                        fontSize = (10 * scaleFactor).sp,
                        letterSpacing = 0.3.sp,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

@Composable
fun AdminRequiredDialog(
    onRelaunch: () -> Unit,
    onDismiss: () -> Unit,
    scaleFactor: Float = 1f
) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        val strings = LocalAppStrings.current
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.6f))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onDismiss)
                .padding(horizontal = (24 * scaleFactor).dp),
            contentAlignment = Alignment.Center
        ) {
            Card(
                modifier = Modifier.widthIn(max = (340 * scaleFactor).dp).fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = IosCardBg.copy(alpha = 1f)),
                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.12f))
            ) {
                Column(modifier = Modifier.padding((24 * scaleFactor).dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = strings.ADMIN_REQUIRED,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        fontSize = (20 * scaleFactor).sp,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height((12 * scaleFactor).dp))
                    Text(
                        text = strings.ADMIN_REQUIRED_DESC,
                        style = MaterialTheme.typography.bodyMedium,
                        color = Color.White.copy(alpha = 0.7f),
                        fontSize = (14 * scaleFactor).sp,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height((24 * scaleFactor).dp))
                    Button(
                        onClick = onRelaunch,
                        modifier = Modifier.fillMaxWidth().height((50 * scaleFactor).dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AppPalette.accent)
                    ) {
                        Text(text = strings.RELAUNCH_AS_ADMIN, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PsiphonOptionsSheet(
    config: AetherConfig,
    onUpdateConfig: (AetherConfig) -> Unit,
    onDismiss: () -> Unit,
    scaleFactor: Float
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val strings = LocalAppStrings.current
    // پس‌زمینه کاملاً مات (alpha = 1f) تا با متن‌های داشبورد زیرش قاطی نشود
    val solidSheetBg = if (AppPalette.currentTheme == "glass") Color(0xFF151E2E) else IosCardBg.copy(alpha = 1f)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = solidSheetBg, contentColor = Color.White) {
        Column(
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(strings.PSIPHON_OPTIONS_TITLE, fontWeight = FontWeight.Bold, fontSize = (18 * scaleFactor).sp, color = Color.White)

            val outerOptions = listOf("WireGuard", "MASQUE", "Gool")
            val outerValues = listOf("wg", "masque", "gool")
            val currentOuter = when (config.psiphonChainOuter) {
                "masque" -> "MASQUE"
                "gool" -> "Gool"
                else -> "WireGuard"
            }
            IosPickerRow(
                icon = Icons.Default.VpnLock,
                iconBg = AppPalette.statusConnected,
                title = strings.OUTER_PROTOCOL,
                value = currentOuter,
                options = outerOptions,
                onOptionSelected = { idx ->
                    val outer = outerValues[idx]
                    val proto = when (outer) {
                        "masque" -> AetherProtocol.MASQUE
                        "gool" -> AetherProtocol.GOOL
                        else -> AetherProtocol.WG
                    }
                    onUpdateConfig(config.copy(psiphonChainOuter = outer, protocol = proto))
                }
            )

            val availableRegions by PsiphonEgressRegistry.availableRegions.collectAsStateWithLifecycle()
            val selectedRegion = config.psiphonEgressRegion.trim().uppercase()
            val regionCodes = buildList {
                add("")
                addAll(availableRegions)
                if (selectedRegion.isNotEmpty() && selectedRegion !in availableRegions) add(selectedRegion)
            }
            val regionOptions = regionCodes.map { CountryNames.label(it) }
            IosPickerRow(
                icon = Icons.Default.Public,
                iconBg = Color(0xFF30B0C7),
                title = strings.EXIT_COUNTRY,
                value = CountryNames.label(selectedRegion),
                options = regionOptions,
                onOptionSelected = { idx -> onUpdateConfig(config.copy(psiphonEgressRegion = regionCodes[idx])) }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TorOptionsSheet(
    config: AetherConfig,
    onUpdateConfig: (AetherConfig) -> Unit,
    onDismiss: () -> Unit,
    scaleFactor: Float
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val strings = LocalAppStrings.current
    val solidSheetBg = if (AppPalette.currentTheme == "glass") Color(0xFF151E2E) else IosCardBg.copy(alpha = 1f)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = solidSheetBg, contentColor = Color.White) {
        Column(
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(strings.TOR_OPTIONS_TITLE, fontWeight = FontWeight.Bold, fontSize = (18 * scaleFactor).sp, color = Color.White)
        }
    }
}

private fun formatTime(seconds: Long): String {
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    fun pad(n: Long) = if (n < 10) "0$n" else n.toString()
    return "${pad(h)}:${pad(m)}:${pad(s)}"
}

private fun formatTrafficBytes(bytes: Long): String {
    val safeBytes = bytes.coerceAtLeast(0).coerceAtMost(9_000_000_000_000_000L)
    val units = arrayOf("B", "KB", "MB", "GB", "TB", "PB")
    var value = safeBytes.toDouble()
    var unitIndex = 0
    while (value >= 1024.0 && unitIndex < units.lastIndex) {
        value /= 1024.0
        unitIndex += 1
    }
    val roundedValue = (value * 100).toLong() / 100.0
    return if (unitIndex == 0) {
        "$safeBytes ${units[unitIndex]}"
    } else {
        val formatted = if (roundedValue >= 100) "${roundedValue.toLong()}" else "$roundedValue"
        "$formatted ${units[unitIndex]}"
    }
}

private fun formatTrafficSpeed(bytesPerSec: Double): String {
    val safeBps = bytesPerSec.coerceAtLeast(0.0)
    val units = arrayOf("B/s", "KB/s", "MB/s", "GB/s")
    var value = safeBps
    var unitIndex = 0
    while (value >= 1024.0 && unitIndex < units.lastIndex) {
        value /= 1024.0
        unitIndex += 1
    }
    val rounded = (value * 10).toLong() / 10.0
    val formatted = if (rounded >= 100 || unitIndex == 0) "${rounded.toLong()}" else "$rounded"
    return "$formatted ${units[unitIndex]}"
}

@Composable
private fun TrafficValue(
    label: String,
    value: String,
    color: Color,
    alignment: Alignment.Horizontal,
    modifier: Modifier = Modifier,
    speed: Double = 0.0,
    scaleFactor: Float = 1f
) {
    val isUpload = label.contains("UP", ignoreCase = true)
    val arrow = if (isUpload) "↑" else "↓"
    val formattedSpeed = formatTrafficSpeed(speed)
    val hasTraffic = speed > 10.0

    Column(modifier = modifier.heightIn(min = 40.dp), horizontalAlignment = alignment) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = IosSecondaryLabel,
                fontSize = (8 * scaleFactor).sp
            )
            Spacer(modifier = Modifier.width((4 * scaleFactor).dp))
            Surface(
                color = if (hasTraffic) color.copy(alpha = 0.16f) else Color.White.copy(alpha = 0.06f),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text(
                    text = "$arrow $formattedSpeed",
                    color = if (hasTraffic) color else IosSecondaryLabel,
                    fontWeight = FontWeight.Bold,
                    fontSize = (7.5 * scaleFactor).sp,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                )
            }
        }
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = Color.White,
            fontSize = (12 * scaleFactor).sp
        )
    }
}

@Composable
fun IosConfigChip(label: String, value: String, scaleFactor: Float = 1f) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = label, style = MaterialTheme.typography.labelSmall, color = IosSecondaryLabel, fontSize = (8 * scaleFactor).sp, fontWeight = FontWeight.Bold)
        Text(text = value, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, color = Color.White, fontSize = (10 * scaleFactor).sp)
    }
}
