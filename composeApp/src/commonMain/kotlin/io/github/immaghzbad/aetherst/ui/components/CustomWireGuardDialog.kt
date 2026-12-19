package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.zIndex
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.i18n.AppStrings
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ProtonProfileSortOrder
import io.github.immaghzbad.aetherst.shared.net.ProfileMergeResult
import io.github.immaghzbad.aetherst.shared.net.ProtonConfigImportPolicy
import io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel
import io.github.immaghzbad.aetherst.shared.platform.Bridge
import io.github.immaghzbad.aetherst.shared.ui.components.CountryFlag
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import io.github.immaghzbad.aetherst.shared.util.CountryNames
import io.github.immaghzbad.aetherst.shared.util.WireGuardConfigParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun CustomWireGuardDialog(
    initialConfig: CustomWireGuardConfig,
    profiles: List<CustomWireGuardConfig> = emptyList(),
    autoSelect: Boolean = false,
    initialSortOrder: ProtonProfileSortOrder = ProtonProfileSortOrder.MANUAL,
    initialFavoritesOnly: Boolean = false,
    connectionStatus: ConnectionStatus = ConnectionStatus.STOPPED,
    preferredSocksPort: Int = 2020,
    onSave: (CustomWireGuardConfig) -> Unit = {},
    onSaveAll: ((CustomWireGuardConfig, List<CustomWireGuardConfig>, Boolean) -> Unit)? = null,
    onSaveAllWithPrefs: ((CustomWireGuardConfig, List<CustomWireGuardConfig>, Boolean, ProtonProfileSortOrder, Boolean) -> Unit)? = null,
    onDismiss: () -> Unit,
    onSuccessToast: ((String) -> Unit)? = null
) {
    val strings = LocalAppStrings.current
    val clipboardManager = LocalClipboardManager.current
    val coroutineScope = rememberCoroutineScope()

    var profileList by remember {
        val initialList = if (profiles.isNotEmpty()) {
            profiles
        } else if (initialConfig.isValid()) {
            listOf(initialConfig)
        } else {
            emptyList()
        }
        mutableStateOf(initialList)
    }

    var activeConfig by remember {
        val initialKey = ProtonConfigImportPolicy.identityKey(initialConfig)
        val selected = profileList.firstOrNull { ProtonConfigImportPolicy.identityKey(it) == initialKey }
            ?: profileList.firstOrNull { it.endpoint == initialConfig.endpoint }
            ?: profileList.firstOrNull()
            ?: initialConfig
        mutableStateOf(selected)
    }

    var autoSelectState by remember { mutableStateOf(autoSelect) }
    var sortOrderState by remember { mutableStateOf(initialSortOrder) }
    var favoritesOnlyState by remember { mutableStateOf(initialFavoritesOnly) }
    var isProbingPing by remember { mutableStateOf(false) }

    var showAddMenu by remember { mutableStateOf(false) }
    var showSortMenu by remember { mutableStateOf(false) }
    var showProtonWebView by remember { mutableStateOf(false) }
    var showTunnelAdvisoryDialog by remember { mutableStateOf(false) }
    var showPasteModal by remember { mutableStateOf(false) }
    var pasteDraftText by remember { mutableStateOf("") }

    var importBannerMessage by remember { mutableStateOf<String?>(null) }
    var importBannerIsError by remember { mutableStateOf(false) }

    var webViewImportedCount by remember { mutableStateOf(0) }
    var webViewFeedbackMessage by remember { mutableStateOf<String?>(null) }
    var webViewFeedbackIsError by remember { mutableStateOf(false) }
    var webViewFeedbackSeq by remember { mutableStateOf(0) }

    var draggedKey by remember { mutableStateOf<String?>(null) }
    var dragDeltaY by remember { mutableStateOf(0f) }
    val itemHeights = remember { mutableStateMapOf<String, Int>() }

    LaunchedEffect(showProtonWebView) {
        if (showProtonWebView) {
            webViewImportedCount = 0
            webViewFeedbackMessage = null
            webViewFeedbackIsError = false
        }
    }

    fun persistState(savedActive: CustomWireGuardConfig, updatedProfiles: List<CustomWireGuardConfig>) {
        when {
            onSaveAllWithPrefs != null -> onSaveAllWithPrefs(
                savedActive,
                updatedProfiles,
                autoSelectState,
                sortOrderState,
                favoritesOnlyState
            )
            onSaveAll != null -> onSaveAll(savedActive, updatedProfiles, autoSelectState)
            else -> onSave(savedActive)
        }
    }

    fun addOrUpdateProfile(newCfg: CustomWireGuardConfig, persistImmediately: Boolean = false): ProfileMergeResult? {
        val merged = ProtonConfigImportPolicy.mergeConfig(profileList, newCfg) ?: return null
        profileList = merged.profiles
        activeConfig = merged.activeConfig
        LogRepository.i("[ProtonImport] ${ProtonConfigImportPolicy.sanitizeForLog(merged.activeConfig)} total=${merged.totalCount} replaced=${merged.duplicateReplaced}")
        if (persistImmediately) {
            persistState(merged.activeConfig, merged.profiles)
        }
        return merged
    }

    fun removeProfile(cfg: CustomWireGuardConfig) {
        val targetKey = ProtonConfigImportPolicy.identityKey(cfg)
        val updated = profileList.filter { ProtonConfigImportPolicy.identityKey(it) != targetKey }
        profileList = updated
        if (ProtonConfigImportPolicy.identityKey(activeConfig) == targetKey) {
            activeConfig = updated.firstOrNull() ?: CustomWireGuardConfig()
        }
    }

    fun exportProfileText(profile: CustomWireGuardConfig): String =
        WireGuardConfigParser.serialize(profile)

    fun triggerPingProbe() {
        if (isProbingPing || profileList.isEmpty()) return
        isProbingPing = true
        coroutineScope.launch {
            try {
                val probed = withContext(Dispatchers.Default) {
                    WireGuardExitTunnel.probeProfilesFast(profileList, timeoutMs = 1500, preferredSocksPort = preferredSocksPort)
                }
                profileList = probed
                val activeKey = ProtonConfigImportPolicy.identityKey(activeConfig)
                val updatedActive = probed.firstOrNull { ProtonConfigImportPolicy.identityKey(it) == activeKey } ?: activeConfig
                activeConfig = updatedActive
                // Ping results must survive closing the dialog, otherwise every profile shows "—"
                // again the next time it is opened and "select fastest" has nothing to sort by.
                persistState(updatedActive, probed)
                val okCount = probed.count { it.lastPingMs > 0 }
                val summary = probed.joinToString(", ") { p ->
                    val ms = p.lastPingMs.takeIf { it > 0 }?.toString() ?: "timeout"
                    "${p.displayName}=${ms}ms"
                }
                LogRepository.i("[WgPing] probed ${probed.size} profile(s), $okCount reachable: $summary")
                onSuccessToast?.invoke("Ping: $okCount/${probed.size} reachable")
            } finally {
                isProbingPing = false
            }
        }
    }

    fun openProtonWebPortal() {
        val isPrimaryConnected = connectionStatus == ConnectionStatus.RUNNING ||
            connectionStatus == ConnectionStatus.TUN_ACTIVE ||
            connectionStatus == ConnectionStatus.SOCKS_READY ||
            connectionStatus == ConnectionStatus.DATAPLANE_VALIDATED
        if (!isPrimaryConnected) {
            showTunnelAdvisoryDialog = true
        } else {
            showProtonWebView = true
        }
    }

    fun handleImportedFiles(files: List<io.github.immaghzbad.aetherst.shared.platform.PickedTextFile>) {
        if (files.isEmpty()) return
        var addedCount = 0
        var updatedCount = 0
        var invalidCount = 0
        var currentList = profileList
        var latestActive = activeConfig

        for (file in files) {
            val suggestedName = file.name.substringBeforeLast(".").trim()
            val parsed = WireGuardConfigParser.parse(file.content, fileName = suggestedName)
            if (parsed.isValid()) {
                val merged = ProtonConfigImportPolicy.mergeConfig(currentList, parsed)
                if (merged != null) {
                    currentList = merged.profiles
                    latestActive = merged.activeConfig
                    if (merged.duplicateReplaced) updatedCount++ else addedCount++
                    LogRepository.i("[ProtonImport] File '${file.name}': ${ProtonConfigImportPolicy.sanitizeForLog(merged.activeConfig)} total=${merged.totalCount} replaced=${merged.duplicateReplaced}")
                }
            } else {
                invalidCount++
            }
        }

        val totalImported = addedCount + updatedCount
        if (totalImported > 0) {
            profileList = currentList
            activeConfig = latestActive
            val msg = buildString {
                if (addedCount > 0) append("$addedCount added")
                if (updatedCount > 0) {
                    if (isNotEmpty()) append(", ")
                    append("$updatedCount updated")
                }
                if (invalidCount > 0) {
                    append(" ($invalidCount invalid skipped)")
                }
            }
            importBannerIsError = false
            importBannerMessage = msg
            onSuccessToast?.invoke(msg)
        } else {
            importBannerIsError = true
            importBannerMessage = strings.PROTON_IMPORT_INVALID
        }
    }

    fun importFromFiles() {
        val multiPicker = Bridge.pickFiles
        if (multiPicker != null) {
            multiPicker.invoke { files ->
                handleImportedFiles(files)
            }
        } else {
            Bridge.pickFile?.invoke { fileContent ->
                if (!fileContent.isNullOrBlank()) {
                    handleImportedFiles(
                        listOf(
                            io.github.immaghzbad.aetherst.shared.platform.PickedTextFile(
                                name = "imported.conf",
                                content = fileContent
                            )
                        )
                    )
                }
            }
        }
    }

    val visibleProfiles = remember(profileList, sortOrderState, favoritesOnlyState) {
        ProtonConfigImportPolicy.sortProfiles(profileList, sortOrderState, favoritesOnlyState)
    }
    val currentProfilesState by rememberUpdatedState(profileList)
    val currentVisibleState by rememberUpdatedState(visibleProfiles)

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.85f))
                .clickable(enabled = false) {},
            contentAlignment = Alignment.Center
        ) {
            Card(
                modifier = Modifier
                    .fillMaxWidth(0.95f)
                    .fillMaxHeight(0.92f)
                    .clip(RoundedCornerShape(24.dp))
                    .background(Color(0xFF0F1117))
                    .border(1.dp, Color(0xFF262C3D), RoundedCornerShape(24.dp)),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF0F1117)),
                shape = RoundedCornerShape(24.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(20.dp)
                ) {
                    // Top Header with prominent + Add Profile primary action menu
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(AppPalette.accentVariant),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Default.VpnKey, null, tint = Color.White, modifier = Modifier.size(20.dp))
                            }
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = strings.EXIT_NODE_WG_DIALOG_TITLE,
                                    color = Color.White,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 15.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = strings.EXIT_NODE_CUSTOM_WG_DESC,
                                    color = AppPalette.textSecondary,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }

                        Spacer(modifier = Modifier.width(8.dp))

                        Box {
                            Button(
                                onClick = { showAddMenu = true },
                                shape = RoundedCornerShape(10.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = Color(0xFF6D4AFF),
                                    contentColor = Color.White
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                            ) {
                                Icon(Icons.Default.Add, null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = strings.EXIT_NODE_WG_ADD_PROFILE,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }

                            DropdownMenu(
                                expanded = showAddMenu,
                                onDismissRequest = { showAddMenu = false },
                                modifier = Modifier.background(Color(0xFF1A2030))
                            ) {
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = strings.PROTON_ADD_MENU_WEB,
                                            color = Color.White,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.Medium
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(Icons.Default.Shield, null, tint = Color(0xFF8B73FF), modifier = Modifier.size(18.dp))
                                    },
                                    onClick = {
                                        showAddMenu = false
                                        openProtonWebPortal()
                                    }
                                )
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = strings.PROTON_ADD_MENU_FILE,
                                            color = Color.White,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.Medium
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(Icons.Default.FileOpen, null, tint = AppPalette.accent, modifier = Modifier.size(18.dp))
                                    },
                                    onClick = {
                                        showAddMenu = false
                                        importFromFiles()
                                    }
                                )
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = strings.PROTON_ADD_MENU_PASTE,
                                            color = Color.White,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.Medium
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(Icons.Default.ContentPaste, null, tint = Color(0xFF10B981), modifier = Modifier.size(18.dp))
                                    },
                                    onClick = {
                                        showAddMenu = false
                                        pasteDraftText = ""
                                        showPasteModal = true
                                    }
                                )
                            }
                        }
                    }

                    if (!importBannerMessage.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        val bannerColor = if (importBannerIsError) Color(0xFFEF4444) else Color(0xFF10B981)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(bannerColor.copy(alpha = 0.14f))
                                .border(1.dp, bannerColor.copy(alpha = 0.4f), RoundedCornerShape(10.dp))
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = importBannerMessage.orEmpty(),
                                color = Color.White,
                                fontSize = 12.sp,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = { importBannerMessage = null },
                                modifier = Modifier.size(20.dp)
                            ) {
                                Icon(Icons.Default.Close, null, tint = AppPalette.textSecondary, modifier = Modifier.size(14.dp))
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    // Scrollable content
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .verticalScroll(rememberScrollState(), enabled = draggedKey == null)
                    ) {
                        // Auto-Select Switch Card
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            colors = CardDefaults.cardColors(
                                containerColor = if (autoSelectState) Color(0xFF1E293B) else Color(0xFF141721)
                            ),
                            border = BorderStroke(1.dp, if (autoSelectState) AppPalette.accent else Color(0xFF262C3D))
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = strings.EXIT_NODE_WG_AUTO_SELECT,
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White,
                                        fontSize = 13.sp
                                    )
                                    Text(
                                        text = strings.EXIT_NODE_WG_AUTO_SELECT_DESC,
                                        color = AppPalette.textSecondary,
                                        fontSize = 11.sp
                                    )
                                }
                                Switch(
                                    checked = autoSelectState,
                                    onCheckedChange = { autoSelectState = it },
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = Color.White,
                                        checkedTrackColor = AppPalette.accent
                                    )
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(14.dp))

                        // Profiles Header, Ping Button, Sort & Favorites Toolbar
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${strings.EXIT_NODE_WG_PROFILES} (${profileList.size})",
                                color = Color.White,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold
                            )
                            if (profileList.isNotEmpty()) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    TextButton(
                                        onClick = { triggerPingProbe() },
                                        enabled = !isProbingPing,
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                    ) {
                                        Icon(Icons.Default.Speed, null, modifier = Modifier.size(14.dp), tint = AppPalette.accent)
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = if (isProbingPing) "..." else strings.SPEEDTEST_LABEL_PING,
                                            fontSize = 11.sp,
                                            color = AppPalette.accent,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }
                            }
                        }

                        if (profileList.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                // Visible Sort Mode Selector
                                Box {
                                    OutlinedButton(
                                        onClick = { showSortMenu = true },
                                        shape = RoundedCornerShape(10.dp),
                                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White),
                                        border = BorderStroke(1.dp, Color(0xFF2E384D)),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Default.Sort, null, modifier = Modifier.size(14.dp), tint = AppPalette.accent)
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(
                                            text = "${strings.PROTON_SORT_LABEL}: ${sortOrderLabel(sortOrderState, strings)}",
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                        Spacer(modifier = Modifier.width(2.dp))
                                        Icon(Icons.Default.ArrowDropDown, null, modifier = Modifier.size(16.dp))
                                    }

                                    DropdownMenu(
                                        expanded = showSortMenu,
                                        onDismissRequest = { showSortMenu = false },
                                        modifier = Modifier.background(Color(0xFF1A2030))
                                    ) {
                                        ProtonProfileSortOrder.entries.forEach { order ->
                                            val selected = sortOrderState == order
                                            DropdownMenuItem(
                                                text = {
                                                    Text(
                                                        text = sortOrderLabel(order, strings),
                                                        color = if (selected) AppPalette.accent else Color.White,
                                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                                                        fontSize = 12.sp
                                                    )
                                                },
                                                trailingIcon = {
                                                    if (selected) {
                                                        Icon(Icons.Default.Check, null, tint = AppPalette.accent, modifier = Modifier.size(15.dp))
                                                    }
                                                },
                                                onClick = {
                                                    sortOrderState = order
                                                    showSortMenu = false
                                                }
                                            )
                                        }
                                    }
                                }

                                // Visible Favorites Filter Toggle Chip
                                OutlinedButton(
                                    onClick = { favoritesOnlyState = !favoritesOnlyState },
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = if (favoritesOnlyState) Color(0xFFF59E0B).copy(alpha = 0.16f) else Color.Transparent,
                                        contentColor = if (favoritesOnlyState) Color(0xFFFBBF24) else Color.White
                                    ),
                                    border = BorderStroke(
                                        1.dp,
                                        if (favoritesOnlyState) Color(0xFFF59E0B).copy(alpha = 0.65f) else Color(0xFF2E384D)
                                    ),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                                ) {
                                    Icon(
                                        imageVector = if (favoritesOnlyState) Icons.Default.Star else Icons.Default.StarBorder,
                                        contentDescription = null,
                                        modifier = Modifier.size(14.dp),
                                        tint = if (favoritesOnlyState) Color(0xFFFBBF24) else Color(0xFF94A3B8)
                                    )
                                    Spacer(modifier = Modifier.width(5.dp))
                                    Text(
                                        text = strings.PROTON_FAVORITES_FILTER,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            }

                            if (visibleProfiles.size > 1) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = strings.PROTON_DRAG_REORDER_HINT,
                                    color = AppPalette.textSecondary.copy(alpha = 0.78f),
                                    fontSize = 10.sp
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(8.dp))

                        // Multi-Profile Card List
                        if (profileList.isEmpty()) {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = Color(0xFF141721)),
                                border = BorderStroke(1.dp, Color(0xFF262C3D))
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(20.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    Icon(Icons.Default.Shield, null, tint = Color(0xFF8B73FF), modifier = Modifier.size(28.dp))
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Text(
                                        text = strings.PROTON_IMPORT_BUTTON,
                                        color = Color.White,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp
                                    )
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(
                                        text = strings.PROTON_WEBVIEW_SUBTITLE,
                                        color = AppPalette.textSecondary,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                        } else if (visibleProfiles.isEmpty()) {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = Color(0xFF141721)),
                                border = BorderStroke(1.dp, Color(0xFF262C3D))
                            ) {
                                Text(
                                    text = strings.PROTON_FAVORITES_EMPTY,
                                    color = AppPalette.textSecondary,
                                    fontSize = 12.sp,
                                    modifier = Modifier.padding(16.dp)
                                )
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                        } else {
                            val activeIdentity = ProtonConfigImportPolicy.identityKey(activeConfig)
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                visibleProfiles.forEach { profile ->
                                    val itemKey = ProtonConfigImportPolicy.identityKey(profile)
                                    val isSelected = activeIdentity == itemKey
                                    val isBeingDragged = draggedKey == itemKey

                                    Card(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .zIndex(if (isBeingDragged) 2f else 0f)
                                            .graphicsLayer {
                                                translationY = if (isBeingDragged) dragDeltaY else 0f
                                            }
                                            .onSizeChanged { size ->
                                                if (size.height > 0) itemHeights[itemKey] = size.height
                                            }
                                            .clip(RoundedCornerShape(12.dp))
                                            .clickable { activeConfig = profile },
                                        shape = RoundedCornerShape(12.dp),
                                        colors = CardDefaults.cardColors(
                                            containerColor = when {
                                                isBeingDragged -> Color(0xFF232C42)
                                                isSelected -> Color(0xFF1E2638)
                                                else -> Color(0xFF141721)
                                            }
                                        ),
                                        border = BorderStroke(
                                            1.dp,
                                            if (isSelected || isBeingDragged) AppPalette.accent else Color(0xFF262C3D)
                                        )
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 10.dp, vertical = 10.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                modifier = Modifier.weight(1f)
                                            ) {
                                                // Drag Handle for manual reordering
                                                Box(
                                                    modifier = Modifier
                                                        .padding(end = 6.dp)
                                                        .pointerInput(itemKey) {
                                                            detectDragGestures(
                                                                onDragStart = {
                                                                    draggedKey = itemKey
                                                                    dragDeltaY = 0f
                                                                },
                                                                onDragEnd = {
                                                                    draggedKey = null
                                                                    dragDeltaY = 0f
                                                                },
                                                                onDragCancel = {
                                                                    draggedKey = null
                                                                    dragDeltaY = 0f
                                                                },
                                                                onDrag = { change, dragAmount ->
                                                                    change.consume()
                                                                    dragDeltaY += dragAmount.y
                                                                    val visibleNow = currentVisibleState
                                                                    val idx = visibleNow.indexOfFirst {
                                                                        ProtonConfigImportPolicy.identityKey(it) == itemKey
                                                                    }
                                                                    if (idx >= 0) {
                                                                        val rowHeightPx = (itemHeights[itemKey] ?: 64).toFloat().coerceAtLeast(36f)
                                                                        val threshold = rowHeightPx * 0.65f
                                                                        if (dragDeltaY > threshold && idx < visibleNow.lastIndex) {
                                                                            val neighborKey = ProtonConfigImportPolicy.identityKey(visibleNow[idx + 1])
                                                                            profileList = ProtonConfigImportPolicy.reorderManual(currentProfilesState, itemKey, neighborKey, visibleOrder = visibleNow)
                                                                            sortOrderState = ProtonProfileSortOrder.MANUAL
                                                                            dragDeltaY -= rowHeightPx
                                                                        } else if (dragDeltaY < -threshold && idx > 0) {
                                                                            val neighborKey = ProtonConfigImportPolicy.identityKey(visibleNow[idx - 1])
                                                                            profileList = ProtonConfigImportPolicy.reorderManual(currentProfilesState, itemKey, neighborKey, visibleOrder = visibleNow)
                                                                            sortOrderState = ProtonProfileSortOrder.MANUAL
                                                                            dragDeltaY += rowHeightPx
                                                                        }
                                                                    }
                                                                }
                                                            )
                                                        },
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Default.DragIndicator,
                                                        contentDescription = null,
                                                        tint = if (isBeingDragged) AppPalette.accent else Color(0xFF64748B),
                                                        modifier = Modifier.size(18.dp)
                                                    )
                                                }

                                                Box(
                                                    modifier = Modifier
                                                        .size(18.dp)
                                                        .clip(CircleShape)
                                                        .background(if (isSelected) AppPalette.accent else Color(0xFF334155)),
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    if (isSelected) {
                                                        Icon(Icons.Default.Check, null, tint = Color.White, modifier = Modifier.size(12.dp))
                                                    }
                                                }
                                                Spacer(modifier = Modifier.width(8.dp))
                                                // Proton names usually carry the country ("US-FREE#2",
                                                // "NL-1", "ProtonVPN Netherlands"). Show the flag next to
                                                // the name; hide it when nothing can be resolved.
                                                val flagCode = remember(profile.name, profile.endpoint) {
                                                    CountryNames.codeFromText(profile.displayName)
                                                }
                                                if (flagCode != null) {
                                                    CountryFlag(countryCode = flagCode, size = 16.dp)
                                                    Spacer(modifier = Modifier.width(6.dp))
                                                }
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(
                                                        text = profile.displayName,
                                                        color = Color.White,
                                                        fontSize = 13.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Text(
                                                        text = profile.endpoint,
                                                        color = AppPalette.textSecondary,
                                                        fontSize = 10.sp,
                                                        fontFamily = FontFamily.Monospace,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }

                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                                            ) {
                                                // Ping Badge
                                                val ping = profile.lastPingMs
                                                val (pingColor, pingText) = when {
                                                    ping in 1..180 -> Color(0xFF10B981) to "${ping}ms"
                                                    ping in 181..320 -> Color(0xFFF59E0B) to "${ping}ms"
                                                    ping > 320 -> Color(0xFFEF4444) to "${ping}ms"
                                                    // 0 = probe finished without a handshake reply,
                                                    // -1 = never probed yet.
                                                    ping == 0L -> Color(0xFFEF4444) to "timeout"
                                                    else -> Color(0xFF64748B) to "—"
                                                }
                                                Box(
                                                    modifier = Modifier
                                                        .clip(RoundedCornerShape(6.dp))
                                                        .background(pingColor.copy(alpha = 0.15f))
                                                        .border(0.5.dp, pingColor.copy(alpha = 0.4f), RoundedCornerShape(6.dp))
                                                        .padding(horizontal = 6.dp, vertical = 2.dp)
                                                ) {
                                                    Text(
                                                        text = pingText,
                                                        color = pingColor,
                                                        fontSize = 10.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        maxLines = 1,
                                                        softWrap = false
                                                    )
                                                }

                                                // Copy and export the selected profile's complete WireGuard configuration.
                                                IconButton(
                                                    onClick = {
                                                        clipboardManager.setText(androidx.compose.ui.text.AnnotatedString(exportProfileText(profile)))
                                                        importBannerIsError = false
                                                        importBannerMessage = strings.PROTON_CONFIG_COPIED
                                                        onSuccessToast?.invoke(strings.PROTON_CONFIG_COPIED)
                                                    },
                                                    modifier = Modifier.size(26.dp)
                                                ) {
                                                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy config", tint = Color(0xFF94A3B8), modifier = Modifier.size(15.dp))
                                                }
                                                IconButton(
                                                    onClick = {
                                                        val safeName = profile.displayName
                                                            .replace(Regex("[^A-Za-z0-9._-]+"), "_")
                                                            .trim('_', '.')
                                                            .ifBlank { "proton-profile" }
                                                        Bridge.saveFile?.invoke("$safeName.conf", exportProfileText(profile)) { saved ->
                                                            if (saved) onSuccessToast?.invoke("WireGuard config exported")
                                                        }
                                                    },
                                                    modifier = Modifier.size(26.dp),
                                                    enabled = Bridge.saveFile != null
                                                ) {
                                                    Icon(Icons.Default.FileDownload, contentDescription = "Export config", tint = Color(0xFF94A3B8), modifier = Modifier.size(15.dp))
                                                }

                                                // Favorite Toggle
                                                IconButton(
                                                    onClick = {
                                                        val updated = ProtonConfigImportPolicy.toggleFavorite(profileList, profile)
                                                        profileList = updated
                                                        val curKey = ProtonConfigImportPolicy.identityKey(activeConfig)
                                                        updated.firstOrNull { ProtonConfigImportPolicy.identityKey(it) == curKey }?.let {
                                                            activeConfig = it
                                                        }
                                                    },
                                                    modifier = Modifier.size(26.dp)
                                                ) {
                                                    Icon(
                                                        imageVector = if (profile.isFavorite) Icons.Default.Star else Icons.Default.StarBorder,
                                                        contentDescription = null,
                                                        tint = if (profile.isFavorite) Color(0xFFFBBF24) else Color(0xFF64748B),
                                                        modifier = Modifier.size(16.dp)
                                                    )
                                                }

                                                // Delete Profile
                                                IconButton(
                                                    onClick = { removeProfile(profile) },
                                                    modifier = Modifier.size(24.dp)
                                                ) {
                                                    Icon(
                                                        Icons.Default.Delete,
                                                        contentDescription = strings.EXIT_NODE_WG_DELETE,
                                                        tint = Color(0xFFEF4444).copy(alpha = 0.7f),
                                                        modifier = Modifier.size(16.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                        }

                        // Parsed Active Config Summary Card
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            colors = CardDefaults.cardColors(containerColor = Color(0xFF161B26)),
                            border = BorderStroke(1.dp, Color(0xFF2E384D))
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = strings.EXIT_NODE_WG_PARSED_SUMMARY,
                                        color = Color.White,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp
                                    )
                                    val isValid = activeConfig.isValid()
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            imageVector = if (isValid) Icons.Default.CheckCircle else Icons.Default.Error,
                                            contentDescription = null,
                                            tint = if (isValid) AppPalette.statusConnected else AppPalette.statusError,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = if (isValid) "Valid" else "Incomplete",
                                            color = if (isValid) AppPalette.statusConnected else AppPalette.statusError,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 11.sp
                                        )
                                    }
                                }

                                Spacer(modifier = Modifier.height(10.dp))

                                ConfigSummaryRow(strings.EXIT_NODE_WG_ENDPOINT, activeConfig.endpoint.ifBlank { "—" })
                                ConfigSummaryRow(
                                    strings.EXIT_NODE_WG_ADDRESS,
                                    listOfNotNull(
                                        activeConfig.addressV4.takeIf { it.isNotBlank() },
                                        activeConfig.addressV6.takeIf { it.isNotBlank() }
                                    ).joinToString(", ").ifBlank { "—" }
                                )
                                ConfigSummaryRow(strings.EXIT_NODE_WG_MTU, "${activeConfig.mtu}")
                                ConfigSummaryRow(
                                    strings.EXIT_NODE_WG_PUBLIC_KEY,
                                    if (activeConfig.publicKey.isNotBlank()) "${activeConfig.publicKey.take(12)}...${activeConfig.publicKey.takeLast(6)}" else "—"
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    // Bottom Action Buttons
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = onDismiss,
                            modifier = Modifier.weight(1f).height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppPalette.textSecondary)
                        ) {
                            Text(strings.CANCEL, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        }

                        Button(
                            onClick = {
                                val merged = ProtonConfigImportPolicy.mergeConfig(profileList, activeConfig)
                                val updatedProfiles = merged?.profiles ?: if (activeConfig.isValid()) listOf(activeConfig) else profileList
                                val savedActive = merged?.activeConfig ?: activeConfig
                                persistState(savedActive, updatedProfiles)
                                onDismiss()
                            },
                            modifier = Modifier.weight(1f).height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = AppPalette.accent,
                                contentColor = Color.White
                            )
                        ) {
                            Text(strings.SAVE, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        }
                    }
                }
            }
        }
    }

    // Fresh Empty Paste Config Modal
    if (showPasteModal) {
        val parsedDraft = remember(pasteDraftText) {
            if (pasteDraftText.isBlank()) null else WireGuardConfigParser.parse(pasteDraftText)
        }
        val isDraftValid = parsedDraft?.isValid() == true
        val isDuplicate = parsedDraft != null && isDraftValid &&
            ProtonConfigImportPolicy.findDuplicateIndex(profileList, parsedDraft) >= 0

        Dialog(
            onDismissRequest = {
                showPasteModal = false
                pasteDraftText = ""
            },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Card(
                modifier = Modifier
                    .fillMaxWidth(0.9f)
                    .clip(RoundedCornerShape(20.dp))
                    .border(1.dp, Color(0xFF2E384D), RoundedCornerShape(20.dp)),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF141721)),
                shape = RoundedCornerShape(20.dp)
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = strings.PROTON_PASTE_DIALOG_TITLE,
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        TextButton(
                            onClick = {
                                clipboardManager.getText()?.text?.let { clip ->
                                    pasteDraftText = clip
                                }
                            },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Icon(Icons.Default.ContentPaste, null, tint = AppPalette.accent, modifier = Modifier.size(14.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = strings.PROTON_PASTE_CLIPBOARD_BTN,
                                color = AppPalette.accent,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    Text(
                        text = strings.PROTON_PASTE_DIALOG_HINT,
                        color = AppPalette.textSecondary,
                        fontSize = 11.sp
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    OutlinedTextField(
                        value = pasteDraftText,
                        onValueChange = { pasteDraftText = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(150.dp),
                        placeholder = {
                            Text(
                                text = strings.EXIT_NODE_WG_CONF_PLACEHOLDER,
                                color = AppPalette.textSecondary.copy(alpha = 0.5f),
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        },
                        textStyle = LocalTextStyle.current.copy(
                            color = Color.White,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        ),
                        shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = AppPalette.accent,
                            unfocusedBorderColor = Color(0xFF262C3D),
                            focusedContainerColor = Color(0xFF0F1117),
                            unfocusedContainerColor = Color(0xFF0F1117),
                            focusedTextColor = Color.White,
                            unfocusedTextColor = Color.White
                        )
                    )

                    if (pasteDraftText.isNotBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        if (isDraftValid && parsedDraft != null) {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                                colors = CardDefaults.cardColors(containerColor = Color(0xFF161B26)),
                                border = BorderStroke(1.dp, Color(0xFF10B981).copy(alpha = 0.45f))
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(
                                        text = "${parsedDraft.displayName} • ${parsedDraft.endpoint} • MTU ${parsedDraft.mtu}",
                                        color = Color.White,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (isDuplicate) {
                                        Spacer(modifier = Modifier.height(4.dp))
                                        Text(
                                            text = strings.PROTON_PASTE_DUPLICATE_NOTE,
                                            color = Color(0xFFF59E0B),
                                            fontSize = 11.sp
                                        )
                                    }
                                }
                            }
                        } else {
                            Text(
                                text = strings.PROTON_IMPORT_INVALID,
                                color = Color(0xFFEF4444),
                                fontSize = 11.sp
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                showPasteModal = false
                                pasteDraftText = ""
                            },
                            modifier = Modifier.weight(1f).height(42.dp),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppPalette.textSecondary)
                        ) {
                            Text(strings.CANCEL, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        }

                        Button(
                            onClick = {
                                val parsed = parsedDraft
                                if (parsed != null && parsed.isValid()) {
                                    val result = addOrUpdateProfile(parsed)
                                    if (result != null) {
                                        val msg = "${result.activeConfig.displayName} (${result.totalCount})"
                                        importBannerIsError = false
                                        importBannerMessage = msg
                                        onSuccessToast?.invoke(strings.PROTON_CONFIG_SUCCESS)
                                    }
                                    showPasteModal = false
                                    pasteDraftText = ""
                                }
                            },
                            enabled = isDraftValid,
                            modifier = Modifier.weight(1f).height(42.dp),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = AppPalette.accent,
                                contentColor = Color.White,
                                disabledContainerColor = Color(0xFF262C3D),
                                disabledContentColor = Color(0xFF64748B)
                            )
                        ) {
                            Text(strings.SAVE, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                    }
                }
            }
        }
    }

    // Advisory dialog when primary tunnel is not connected
    if (showTunnelAdvisoryDialog) {
        IosConfirmationDialog(
            title = strings.PROTON_CONNECT_PRIMARY_FIRST_TITLE,
            message = strings.PROTON_CONNECT_PRIMARY_FIRST_DESC,
            confirmText = strings.PROTON_OPEN_ANYWAY,
            confirmColor = Color(0xFF6D4AFF),
            onConfirm = {
                showTunnelAdvisoryDialog = false
                showProtonWebView = true
            },
            onDismiss = {
                showTunnelAdvisoryDialog = false
            }
        )
    }

    // In-app Proton VPN WebView keeping session open across multiple config downloads
    if (showProtonWebView) {
        val isFa = strings.PROTON_WEBVIEW_TITLE.any { it in '\u0600'..'\u06FF' }
        ProtonVpnWebView(
            url = "https://account.protonvpn.com/downloads",
            onConfigExtracted = { extractedContent ->
                val parsed = WireGuardConfigParser.parse(extractedContent)
                if (parsed.isValid()) {
                    val result = addOrUpdateProfile(parsed, persistImmediately = true)
                    if (result != null) {
                        webViewImportedCount++
                        webViewFeedbackIsError = false
                        webViewFeedbackMessage = if (result.duplicateReplaced) {
                            if (isFa) "کانفیگ تکراری بروزرسانی شد • ${result.activeConfig.displayName}"
                            else "Updated existing profile • ${result.activeConfig.displayName}"
                        } else {
                            if (isFa) "کانفیگ اضافه شد (#${result.totalCount}) • ${result.activeConfig.displayName}"
                            else "Config added (#${result.totalCount}) • ${result.activeConfig.displayName}"
                        }
                        webViewFeedbackSeq++
                    }
                } else {
                    webViewFeedbackIsError = true
                    webViewFeedbackMessage = strings.PROTON_IMPORT_INVALID
                    webViewFeedbackSeq++
                }
            },
            importedCount = webViewImportedCount,
            feedbackMessage = webViewFeedbackMessage,
            feedbackIsError = webViewFeedbackIsError,
            feedbackSequence = webViewFeedbackSeq,
            onClose = {
                showProtonWebView = false
                if (webViewImportedCount > 0) {
                    onSuccessToast?.invoke(strings.PROTON_CONFIG_SUCCESS)
                }
            }
        )
    }
}

private fun sortOrderLabel(order: ProtonProfileSortOrder, strings: AppStrings): String {
    return when (order) {
        ProtonProfileSortOrder.MANUAL -> strings.PROTON_SORT_MANUAL
        ProtonProfileSortOrder.NAME_ASC -> strings.PROTON_SORT_NAME_ASC
        ProtonProfileSortOrder.NAME_DESC -> strings.PROTON_SORT_NAME_DESC
        ProtonProfileSortOrder.NEWEST_FIRST -> strings.PROTON_SORT_NEWEST
        ProtonProfileSortOrder.FAVORITES_FIRST -> strings.PROTON_SORT_FAVORITES
    }
}

@Composable
private fun ConfigSummaryRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, color = Color(0xFFCBD5E1), fontSize = 12.sp, fontWeight = FontWeight.Medium)
        Text(
            text = value,
            color = Color.White,
            fontWeight = FontWeight.Bold,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace
        )
    }
}
