package io.github.immaghzbad.aetherst.shared.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.platform.isWindows
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.i18n.StringsFa
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette

@Composable
fun RoutingHubCard(
    config: AetherConfig,
    connectionStatus: ConnectionStatus,
    onClick: () -> Unit,
    enabled: Boolean = true,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current
    val isFa = strings is StringsFa

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(enabled = enabled, onClick = onClick),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF141721)),
        border = BorderStroke(1.dp, Color(0xFF262C3D))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = (14 * scaleFactor).dp, vertical = (12 * scaleFactor).dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            // Icon & Summary
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size((36 * scaleFactor).dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(Color(0xFF1D263B)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.AltRoute,
                        contentDescription = null,
                        tint = Color(0xFF38BDF8),
                        modifier = Modifier.size((20 * scaleFactor).dp)
                    )
                }

                Spacer(modifier = Modifier.width((12 * scaleFactor).dp))

                Column {
                    Text(
                        text = strings.ROUTING_HUB_TITLE,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        fontSize = (13 * scaleFactor).sp,
                        maxLines = 1
                    )
                    Spacer(modifier = Modifier.height(3.dp))
                    // Badges row: Protocol | Exit Node | Connection Mode
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (isDesktop && isWindows && config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) {
                            // The Android phone supplies the upstream proxy in this mode;
                            // primary protocol and exit-node selections do not apply.
                            HubBadge(
                                text = if (isFa) "هات‌اسپات اندروید" else "Android Hotspot",
                                bg = Color(0xFF1E2330),
                                fg = Color(0xFFCBD5E1),
                                scaleFactor = scaleFactor
                            )
                        } else {
                            // Protocol Badge
                            val protoLabel = if (config.protocol == AetherProtocol.ZERO_TRUST) "Z-TRUST" else config.protocol.displayName.split(" ")[0].uppercase()
                            HubBadge(
                                text = protoLabel,
                                bg = Color(0xFF1E3A5F),
                                fg = Color(0xFF60A5FA),
                                scaleFactor = scaleFactor
                            )

                            // Exit Node Badge
                            val (exitLabel, exitBg, exitFg) = when (config.exitNodeMode) {
                                ExitNodeMode.DIRECT -> Triple(if (isFa) "مستقیم" else "Direct", Color(0xFF1E2330), Color(0xFFCBD5E1))
                                ExitNodeMode.PSIPHON_POOL -> {
                                    val reg = config.psiphonEgressRegion.trim().uppercase()
                                    Triple(if (reg.isNotEmpty()) "سایفون ($reg)" else if (isFa) "سایفون" else "Psiphon", Color(0xFF163840), Color(0xFF38BDF8))
                                }
                                ExitNodeMode.CUSTOM_WG -> Triple(if (isFa) "وایرگارد" else "WireGuard", Color(0xFF143825), Color(0xFF4ADE80))
                                ExitNodeMode.CUSTOM_SOCKS5 -> Triple(if (isFa) "ساکس ۵" else "SOCKS5", Color(0xFF3D2E14), Color(0xFFFACC15))
                                ExitNodeMode.CUSTOM_PROXY -> Triple(if (isFa) "پروکسی" else "Proxy", Color(0xFF1E2A45), Color(0xFF60A5FA))
                                ExitNodeMode.FIREFOX_VPN -> Triple(if (isFa) "فایرفاکس" else "Firefox", Color(0xFF381E14), Color(0xFFFF944D))
                            }
                            HubBadge(
                                text = exitLabel,
                                bg = exitBg,
                                fg = exitFg,
                                scaleFactor = scaleFactor
                            )

                            // Desktop Mode Badge
                            if (isDesktop && isWindows) {
                                val modeLabel = when (config.connectionMode) {
                                    ConnectionMode.TUNNEL -> "TUN"
                                    ConnectionMode.HOTSPOT_TUNNEL -> "Hotspot TUN"
                                    ConnectionMode.SYSTEM_PROXY -> "Proxy"
                                    ConnectionMode.PROXY_ONLY -> "Manual"
                                }
                                HubBadge(
                                    text = modeLabel,
                                    bg = Color(0xFF1E2330),
                                    fg = Color(0xFFCBD5E1),
                                    scaleFactor = scaleFactor
                                )
                            }
                        }

                        if (config.bypassIran) {
                            HubBadge(
                                text = strings.IR_DIRECT_BADGE,
                                bg = Color(0xFF143825),
                                fg = Color(0xFF4ADE80),
                                scaleFactor = scaleFactor
                            )
                        }
                    }
                }
            }

            // Navigation indicator
            Box(
                modifier = Modifier
                    .size((28 * scaleFactor).dp)
                    .clip(CircleShape)
                    .background(Color(0xFF1A1F2C)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = Color(0xFF94A3B8),
                    modifier = Modifier.size((18 * scaleFactor).dp)
                )
            }
        }
    }
}

@Composable
private fun HubBadge(
    text: String,
    bg: Color,
    fg: Color,
    scaleFactor: Float
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(bg)
            .padding(horizontal = (6 * scaleFactor).dp, vertical = (2 * scaleFactor).dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = fg,
            fontWeight = FontWeight.Bold,
            fontSize = (9.5 * scaleFactor).sp,
            maxLines = 1
        )
    }
}

@Composable
fun RoutingModalDialog(
    config: AetherConfig,
    connectionStatus: ConnectionStatus,
    onToggleHotspotTunnel: () -> Unit,
    onUpdateConfig: (AetherConfig) -> Unit,
    onUpdateProtocol: (AetherProtocol) -> Unit,
    onOpenPsiphonSheet: () -> Unit,
    onOpenWgDialog: () -> Unit,
    onOpenSocks5Dialog: () -> Unit,
    onOpenFirefoxVpnDialog: () -> Unit = {},
    onOpenProxyDialog: () -> Unit = {},
    onDismiss: () -> Unit,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.75f))
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onDismiss
                )
                .padding(horizontal = (16 * scaleFactor).dp, vertical = (24 * scaleFactor).dp),
            contentAlignment = Alignment.Center
        ) {
            Card(
                modifier = Modifier
                    .widthIn(max = (460 * scaleFactor).dp)
                    .fillMaxWidth()
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = {} // Consume click inside dialog
                    ),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF0F1117)),
                border = BorderStroke(1.dp, Color(0xFF262C3D))
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding((18 * scaleFactor).dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy((14 * scaleFactor).dp)
                ) {
                    // Header with Title and Close Button
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size((32 * scaleFactor).dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(Color(0xFF1D263B)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.AltRoute,
                                    contentDescription = null,
                                    tint = Color(0xFF38BDF8),
                                    modifier = Modifier.size((18 * scaleFactor).dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = strings.ROUTING_HUB_TITLE,
                                    fontWeight = FontWeight.Bold,
                                    color = Color.White,
                                    fontSize = (15 * scaleFactor).sp
                                )
                                Text(
                                    text = strings.ROUTING_HUB_SUBTITLE,
                                    color = Color(0xFFCBD5E1),
                                    fontSize = (11 * scaleFactor).sp
                                )
                            }
                        }

                        IconButton(
                            onClick = onDismiss,
                            modifier = Modifier.size((32 * scaleFactor).dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "Close",
                                tint = Color(0xFF94A3B8),
                                modifier = Modifier.size((18 * scaleFactor).dp)
                            )
                        }
                    }

                    HorizontalDivider(color = Color(0xFF262C3D), thickness = 1.dp)

                    if (config.connectionMode != ConnectionMode.HOTSPOT_TUNNEL) {
                    // Section 1: Primary Protocol
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = strings.ROUTING_PRIMARY_PROTOCOL,
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFE2E8F0),
                            fontSize = (12 * scaleFactor).sp
                        )
                        IosProtocolSegmentedControl(
                            selectedProtocol = config.protocol,
                            onProtocolSelected = onUpdateProtocol,
                            allowedProtocols = if (config.isPsiphonActive() || config.isTorActive()) setOf(AetherProtocol.MASQUE, AetherProtocol.WG, AetherProtocol.GOOL) else null,
                            scaleFactor = scaleFactor
                        )
                    }

                    // Section 2: Exit Node
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = strings.ROUTING_EXIT_NODE,
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFE2E8F0),
                            fontSize = (12 * scaleFactor).sp
                        )
                        ExitNodeCard(
                            config = config,
                            onUpdateConfig = onUpdateConfig,
                            onOpenPsiphonSheet = onOpenPsiphonSheet,
                            onOpenWgDialog = onOpenWgDialog,
                            onOpenSocks5Dialog = onOpenSocks5Dialog,
                            onOpenFirefoxVpnDialog = onOpenFirefoxVpnDialog,
                            onOpenProxyDialog = onOpenProxyDialog,
                            scaleFactor = scaleFactor
                        )
                    }

                    }

                    // Section 3: Connection Mode (Desktop Windows only)
                    if (isDesktop && isWindows) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = strings.ROUTING_CONNECTION_MODE,
                                fontWeight = FontWeight.SemiBold,
                                color = Color(0xFFE2E8F0),
                                fontSize = (12 * scaleFactor).sp
                            )
                            if (!config.simpleMode && io.github.immaghzbad.aetherst.platform.isDesktop && io.github.immaghzbad.aetherst.platform.isWindows) {
                                IosConnectionModeSegmentedControl(
                                selectedMode = config.connectionMode,
                                onModeSelected = { onUpdateConfig(config.copy(connectionMode = it)) },
                                enabled = connectionStatus == ConnectionStatus.STOPPED ||
                                    connectionStatus == ConnectionStatus.ERROR ||
                                    connectionStatus == ConnectionStatus.FAILED,
                                scaleFactor = scaleFactor
                            )
                            }
                            if (config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) {
                                HotspotTunnelDiagnosticsPanel(
                                    config = config,
                                    connectionStatus = connectionStatus,
                                    onToggleHotspotTunnel = onToggleHotspotTunnel,
                                    onUpdateConfig = onUpdateConfig,
                                    scaleFactor = scaleFactor
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height((4 * scaleFactor).dp))

                    // Done / Confirm Button
                    Button(
                        onClick = onDismiss,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height((46 * scaleFactor).dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AppPalette.accent)
                    ) {
                        Text(
                            text = strings.OK,
                            fontWeight = FontWeight.Bold,
                            fontSize = (14 * scaleFactor).sp,
                            color = Color.White
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun HotspotTunnelDiagnosticsPanel(
    config: AetherConfig,
    connectionStatus: ConnectionStatus,
    onToggleHotspotTunnel: () -> Unit,
    onUpdateConfig: (AetherConfig) -> Unit,
    scaleFactor: Float = 1f
) {
    val strings = LocalAppStrings.current
    val diag by io.github.immaghzbad.aetherst.shared.model.HotspotTunnelStatusRegistry.diagnostics.collectAsState()
    var hostInput by remember(config.hotspotSocksHost) { mutableStateOf(config.hotspotSocksHost) }
    var portInput by remember(config.hotspotSocksPort) { mutableStateOf(config.hotspotSocksPort.toString()) }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = Color(0xFF0D0F17),
        border = BorderStroke(1.dp, Color(0xFF262C3D))
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding((12 * scaleFactor).dp),
            verticalArrangement = Arrangement.spacedBy((8 * scaleFactor).dp)
        ) {
            Text(
                text = strings.HOTSPOT_TUNNEL_MODE,
                fontWeight = FontWeight.Bold,
                color = Color(0xFF38BDF8),
                fontSize = (12 * scaleFactor).sp
            )
            Text(
                text = diag.stageMessage,
                color = if (diag.lastError != null) Color(0xFFF87171) else Color(0xFF94A3B8),
                fontSize = (11 * scaleFactor).sp
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy((8 * scaleFactor).dp)
            ) {
                OutlinedTextField(
                    value = hostInput,
                    onValueChange = {
                        hostInput = it
                        onUpdateConfig(config.copy(hotspotSocksHost = it.trim()))
                    },
                    label = { Text(strings.HOTSPOT_GATEWAY_HOST_LABEL, fontSize = (10 * scaleFactor).sp) },
                    placeholder = { Text(strings.HOTSPOT_GATEWAY_HOST_HINT, fontSize = (10 * scaleFactor).sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1.7f)
                )
                OutlinedTextField(
                    value = portInput,
                    onValueChange = { raw ->
                        val filtered = raw.filter { it.isDigit() }.take(5)
                        portInput = filtered
                        val parsed = filtered.toIntOrNull()
                        if (parsed != null && parsed in 1..65535) {
                            onUpdateConfig(config.copy(hotspotSocksPort = parsed))
                        }
                    },
                    label = { Text(strings.HOTSPOT_SOCKS_PORT_LABEL, fontSize = (10 * scaleFactor).sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy((3 * scaleFactor).dp)) {
                HotspotDiagRow("1. Wi-Fi / Hotspot Adapter", diag.wifiAdapter, scaleFactor)
                HotspotDiagRow("2. Discovered Gateway IP", diag.gatewayIp, scaleFactor)
                HotspotDiagRow("3. Target SOCKS5 Endpoint", diag.targetSocksEndpoint, scaleFactor)
                HotspotDiagRow("4. SOCKS5 Probe Status", diag.socksProbeStatus, scaleFactor)
                HotspotDiagRow("5. Wintun Adapter Status", diag.tunAdapterStatus, scaleFactor)
                HotspotDiagRow("6. DNS Leak Protection", diag.dnsProtectionStatus, scaleFactor)
                HotspotDiagRow("7. IPv6 Leak Protection", diag.ipv6ProtectionStatus, scaleFactor)
                HotspotDiagRow("8. Kill Switch Status", diag.killSwitchStatus, scaleFactor)
            }
            val isBusy = connectionStatus == ConnectionStatus.STARTING ||
                connectionStatus == ConnectionStatus.VALIDATING ||
                connectionStatus == ConnectionStatus.STOPPING
            val isRunning = connectionStatus == ConnectionStatus.RUNNING
            Button(
                onClick = onToggleHotspotTunnel,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth().height((46 * scaleFactor).dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AppPalette.accent,
                    disabledContainerColor = Color(0xFF263244)
                )
            ) {
                Text(
                    text = when {
                        connectionStatus == ConnectionStatus.STOPPING ->
                            if (strings is StringsFa) "در حال قطع..." else "Disconnecting..."
                        connectionStatus == ConnectionStatus.STARTING || connectionStatus == ConnectionStatus.VALIDATING ->
                            if (strings is StringsFa) "در حال اتصال..." else "Connecting..."
                        isRunning ->
                            if (strings is StringsFa) "قطع تونل هات‌اسپات" else "Disconnect Hotspot Tunnel"
                        else ->
                            if (strings is StringsFa) "اتصال تونل هات‌اسپات" else "Connect Hotspot Tunnel"
                    },
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = (13 * scaleFactor).sp
                )
            }
            Text(
                text = if (strings is StringsFa) {
                    "این حالت مستقل از پروتکل اصلی و Exit Node انتخاب‌شده است؛ فقط پراکسی SOCKS5 گوشی را به تونل سراسری ویندوز تبدیل می‌کند."
                } else {
                    "Independent of the selected primary protocol and exit node. It converts the phone's SOCKS5 proxy into a full-system Windows tunnel."
                },
                color = Color(0xFF94A3B8),
                fontSize = (10 * scaleFactor).sp
            )
        }
    }
}

@Composable
private fun HotspotDiagRow(label: String, value: String, scaleFactor: Float) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = Color(0xFF94A3B8),
            fontSize = (10 * scaleFactor).sp
        )
        Text(
            text = value,
            color = Color(0xFFE2E8F0),
            fontWeight = FontWeight.SemiBold,
            fontSize = (10 * scaleFactor).sp
        )
    }
}
