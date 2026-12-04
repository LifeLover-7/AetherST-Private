package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import kotlinx.coroutines.delay
import java.awt.Desktop
import java.net.URI
import javax.swing.JFileChooser
import javax.swing.filechooser.FileNameExtensionFilter

@Composable
actual fun ProtonVpnWebView(
    url: String,
    onConfigExtracted: (String) -> Unit,
    importedCount: Int,
    feedbackMessage: String?,
    feedbackIsError: Boolean,
    feedbackSequence: Int,
    onClose: () -> Unit
) {
    val strings = LocalAppStrings.current
    val clipboardManager = LocalClipboardManager.current
    var hasOpenedBrowser by remember { mutableStateOf(false) }
    var localErrorBanner by remember { mutableStateOf<String?>(null) }
    var showFeedbackBanner by remember { mutableStateOf(false) }

    LaunchedEffect(feedbackSequence, feedbackMessage) {
        if (!feedbackMessage.isNullOrBlank() && feedbackSequence > 0) {
            localErrorBanner = null
            showFeedbackBanner = true
            delay(2400)
            showFeedbackBanner = false
        }
    }

    LaunchedEffect(localErrorBanner) {
        if (localErrorBanner != null) {
            delay(2400)
            localErrorBanner = null
        }
    }

    LaunchedEffect(Unit) {
        if (!hasOpenedBrowser) {
            hasOpenedBrowser = true
            try {
                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                    Desktop.getDesktop().browse(URI(url))
                }
            } catch (_: Exception) {}
        }
    }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Card(
            modifier = Modifier
                .fillMaxWidth(0.86f)
                .clip(RoundedCornerShape(24.dp))
                .border(1.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(24.dp)),
            colors = CardDefaults.cardColors(containerColor = AppPalette.surfaceRaised),
            shape = RoundedCornerShape(24.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color(0xFF6D4AFF)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Default.Shield, null, tint = Color.White, modifier = Modifier.size(20.dp))
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = strings.PROTON_WEBVIEW_TITLE,
                                color = Color.White,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp
                            )
                            Text(
                                text = "account.protonvpn.com",
                                color = AppPalette.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (importedCount > 0) {
                            Surface(
                                color = AppPalette.statusConnected.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                Text(
                                    text = "Added: $importedCount",
                                    color = AppPalette.statusConnected,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                        TextButton(onClick = onClose) {
                            Text("Done", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                        IconButton(onClick = onClose) {
                            Icon(Icons.Default.Close, null, tint = AppPalette.textSecondary)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                Text(
                    text = strings.PROTON_DESKTOP_NOTICE,
                    color = Color.White,
                    fontSize = 13.sp,
                    lineHeight = 20.sp,
                    modifier = Modifier.fillMaxWidth()
                )

                val activeToastText = localErrorBanner ?: if (showFeedbackBanner) feedbackMessage else null
                val activeIsErr = localErrorBanner != null || feedbackIsError
                AnimatedVisibility(visible = !activeToastText.isNullOrBlank(), enter = fadeIn(), exit = fadeOut()) {
                    if (!activeToastText.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    if (activeIsErr) AppPalette.statusError.copy(alpha = 0.16f)
                                    else AppPalette.statusConnected.copy(alpha = 0.16f)
                                )
                                .border(
                                    1.dp,
                                    if (activeIsErr) AppPalette.statusError.copy(alpha = 0.4f)
                                    else AppPalette.statusConnected.copy(alpha = 0.4f),
                                    RoundedCornerShape(12.dp)
                                )
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (activeIsErr) Icons.Default.Error else Icons.Default.CheckCircle,
                                contentDescription = null,
                                tint = if (activeIsErr) AppPalette.statusError else AppPalette.statusConnected,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = activeToastText,
                                color = Color.White,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(20.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            try {
                                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                                    Desktop.getDesktop().browse(URI(url))
                                }
                            } catch (_: Exception) {}
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White)
                    ) {
                        Icon(Icons.Default.OpenInBrowser, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Browser", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }

                    OutlinedButton(
                        onClick = {
                            runCatching {
                                val chooser = JFileChooser().apply {
                                    isMultiSelectionEnabled = true
                                    dialogTitle = "Select Proton WireGuard .conf File(s)"
                                    fileFilter = FileNameExtensionFilter("WireGuard Config (*.conf)", "conf", "txt")
                                }
                                if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) {
                                    var addedAny = false
                                    chooser.selectedFiles.forEach { file ->
                                        val txt = runCatching { file.readText() }.getOrNull().orEmpty()
                                        if (txt.contains("[Interface]") && txt.contains("[Peer]")) {
                                            onConfigExtracted(txt)
                                            addedAny = true
                                        }
                                    }
                                    if (!addedAny) {
                                        localErrorBanner = "No valid WireGuard .conf found in selected file(s)"
                                    }
                                }
                            }
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFA78BFA))
                    ) {
                        Icon(Icons.Default.FolderOpen, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Import .conf(s)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }

                    Button(
                        onClick = {
                            val clipText = clipboardManager.getText()?.text.orEmpty()
                            if (clipText.contains("\\\\"sessionToken\\\\"")) {
                                clipText = clipText.replace("\\\\\"", "\"")
                            }
                            if (clipText.startsWith("AETHER_FXA_ERROR:")) {
                                feedbackMsg = clipText
                            } else {
                                val hasSession = Regex(""""sessionToken"\\s*:\\s*"[0-9a-fA-F]{64}"""").containsMatchIn(clipText)
                                val hasOAuth = Regex(""""access_token"\\s*:\\s*"[^"]+"""").containsMatchIn(clipText)
                                val hasJwt = clipText.startsWith("eyJ") && clipText.count { it == '.' } == 2
                                val hasBundle = clipText.startsWith("fxa:", ignoreCase = true)
                                if (hasSession || hasOAuth || hasJwt || hasBundle) {
                                    val emailMatch = Regex(""""email"\\s*:\\s*"([^"]+)"""").find(clipText)
                                    val extractedEmail = emailMatch?.groupValues?.get(1).orEmpty()
                                    onTokenExtracted(extractedEmail, clipText)
                                } else {
                                    feedbackMsg = "Clipboard does not contain a valid Firefox sessionToken or OAuth token. Copy the command result from accounts.firefox.com."
                                }
                            }
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF6D4AFF))
                    ) {
                        Icon(Icons.Default.ContentPaste, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Add Paste", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
actual fun FirefoxVpnWebView(
    url: String,
    onTokenExtracted: (email: String, sessionOrOAuthToken: String) -> Unit,
    onClose: () -> Unit
) {
    val clipboardManager = LocalClipboardManager.current
    var hasOpenedBrowser by remember { mutableStateOf(false) }
    var feedbackMsg by remember { mutableStateOf<String?>(null) }

    val consoleCommand = """(()=>{try{const raw=localStorage.getItem('__fxa_storage.accounts');if(!raw){copy('AETHER_FXA_ERROR: No Firefox account session found in this browser profile. Sign in first.');return;}const accounts=JSON.parse(raw);const acc=Object.values(accounts||{}).find(a=>a&&/^[0-9a-fA-F]{64}$/.test(a.sessionToken||''));if(!acc){copy('AETHER_FXA_ERROR: No 64-character FxA sessionToken found. Complete Firefox sign-in and email verification first.');return;}copy(JSON.stringify({email:acc.email||'',sessionToken:acc.sessionToken,verified:acc.verified===true}));}catch(e){copy('AETHER_FXA_ERROR: '+String(e));}})()"""

    LaunchedEffect(Unit) {
        if (!hasOpenedBrowser) {
            hasOpenedBrowser = true
            try {
                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                    Desktop.getDesktop().browse(URI(url))
                }
            } catch (_: Exception) {}
        }
    }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Card(
            modifier = Modifier
                .fillMaxWidth(0.86f)
                .clip(RoundedCornerShape(24.dp))
                .border(1.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(24.dp)),
            colors = CardDefaults.cardColors(containerColor = AppPalette.surfaceRaised),
            shape = RoundedCornerShape(24.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color(0xFFFF944D)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Default.VpnKey, null, tint = Color.White, modifier = Modifier.size(20.dp))
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "Firefox Account Browser Login",
                                color = Color.White,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp
                            )
                            Text(
                                text = "accounts.firefox.com",
                                color = AppPalette.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                    }
                    IconButton(onClick = onClose) {
                        Icon(Icons.Default.Close, null, tint = AppPalette.textSecondary)
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                Text(
                    text = "1. Sign in to your Firefox Account in the opened browser tab (complete any email code or 2FA).\n" +
                        "2. Once signed in on accounts.firefox.com, press F12 -> Console, paste the one-line command below, and press Enter.\n" +
                        "3. Click 'Paste Session from Clipboard' below to automatically exchange it for a ProxyPass token.",
                    color = Color.White,
                    fontSize = 12.5.sp,
                    lineHeight = 19.sp,
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(12.dp))

                OutlinedButton(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(consoleCommand))
                        feedbackMsg = "Copied console command to clipboard!"
                    },
                    modifier = Modifier.fillMaxWidth().height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFFF944D))
                ) {
                    Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Copy Console Command: $consoleCommand", fontSize = 11.sp)
                }

                if (feedbackMsg != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = feedbackMsg!!,
                        color = Color(0xFF4ADE80),
                        fontSize = 11.sp
                    )
                }

                Spacer(modifier = Modifier.height(18.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            try {
                                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                                    Desktop.getDesktop().browse(URI(url))
                                }
                            } catch (_: Exception) {}
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White)
                    ) {
                        Icon(Icons.Default.OpenInBrowser, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Reopen Browser", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }

                    Button(
                        onClick = {
                            var clipText = clipboardManager.getText()?.text?.trim().orEmpty()
                            if ((clipText.startsWith("\"") && clipText.endsWith("\"")) ||
                                (clipText.startsWith("'") && clipText.endsWith("'"))
                            ) {
                                clipText = clipText.substring(1, clipText.length - 1).trim()
                            }
                            if (clipText.contains("\\\"sessionToken\\\"")) {
                                clipText = clipText.replace("\\\"", "\"")
                            }
                            if (clipText.isNotEmpty()) {
                                val emailMatch = Regex(""""email"\s*:\s*"([^"]+)"""").find(clipText)
                                val extractedEmail = emailMatch?.groupValues?.get(1).orEmpty()
                                onTokenExtracted(extractedEmail, clipText)
                            } else {
                                feedbackMsg = "Clipboard is empty."
                            }
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFFF944D))
                    ) {
                        Icon(Icons.Default.ContentPaste, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Paste Session from Clipboard", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}
