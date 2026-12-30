package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.i18n.StringsFa
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyLinks
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyProfile
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Manage Layer-2 sing-box proxy profiles (VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC).
 * Links are imported from a share-link URL, stored in [AetherConfig.singBoxProfiles] and the
 * selected one is tried first when the proxy exit connects (the remaining ones act as failover).
 */
@Composable
fun SingBoxProxyDialog(
    initialProfiles: List<SingBoxProxyProfile>,
    initialSelectedId: String,
    onSave: (List<SingBoxProxyProfile>, String) -> Unit,
    onDismiss: () -> Unit
) {
    val strings = LocalAppStrings.current
    val isFa = strings is StringsFa
    val scope = rememberCoroutineScope()

    var profileList by remember { mutableStateOf(initialProfiles) }
    var selectedId by remember {
        mutableStateOf(
            initialSelectedId.takeIf { id -> initialProfiles.any { it.id == id } }
                ?: initialProfiles.firstOrNull()?.id.orEmpty()
        )
    }
    var linkInput by remember { mutableStateOf("") }
    var inputError by remember { mutableStateOf<String?>(null) }
    var isPinging by remember { mutableStateOf(false) }

    fun t(key: String, en: String): String = if (isFa) key else en

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Card(
            modifier = Modifier
                .fillMaxWidth(0.93f)
                .clip(RoundedCornerShape(24.dp))
                .border(1.dp, Color(0xFF262C3D), RoundedCornerShape(24.dp)),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF0F1117)),
            shape = RoundedCornerShape(24.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(AppPalette.accent),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Default.Tune, null, tint = Color.White, modifier = Modifier.size(20.dp))
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = t("پروکسی لایهٔ دوم (sing-box)", "Layer-2 Proxy (sing-box)"),
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 16.sp
                        )
                        Text(
                            text = t(
                                "VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC",
                                "VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC"
                            ),
                            color = AppPalette.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                Text(
                    text = t("لینک اشتراک (هر خط یک لینک)", "Share link (one link per line)"),
                    color = AppPalette.textSecondary,
                    fontSize = 10.sp,
                    modifier = Modifier.padding(bottom = 4.dp)
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(84.dp)
                        .background(Color(0xFF161A24), RoundedCornerShape(10.dp))
                        .border(1.dp, Color(0xFF262C3D), RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    BasicTextField(
                        value = linkInput,
                        onValueChange = { linkInput = it; inputError = null },
                        modifier = Modifier.fillMaxSize(),
                        textStyle = MaterialTheme.typography.bodyMedium.copy(color = Color.White, fontSize = 12.sp),
                        cursorBrush = SolidColor(AppPalette.accent),
                        decorationBox = { inner ->
                            if (linkInput.isEmpty()) {
                                Text(
                                    "vless://…  vmess://…  trojan://…  ss://…  hysteria2://…  tuic://…",
                                    color = AppPalette.textSecondary,
                                    fontSize = 11.sp
                                )
                            }
                            inner()
                        }
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = {
                        val parsed = SingBoxProxyLinks.parseBatch(linkInput)
                        if (parsed.isEmpty()) {
                            inputError = t("لینک معتبری پیدا نشد", "No valid share link found")
                        } else {
                            val added = parsed.filter { p -> profileList.none { it.id == p.id } }
                            val duplicates = parsed.size - added.size
                            profileList = profileList + added
                            if (selectedId.isBlank()) selectedId = added.firstOrNull()?.id ?: profileList.firstOrNull()?.id.orEmpty()
                            linkInput = ""
                            inputError = if (duplicates > 0) {
                                t("$duplicates لینک تکراری نادیده گرفته شد", "$duplicates duplicate link(s) skipped")
                            } else null
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(42.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1E2A45), contentColor = Color.White)
                ) {
                    Text(t("افزودن پروفایل", "Add profile"), fontWeight = FontWeight.Bold, fontSize = 13.sp)
                }
                inputError?.let { err ->
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(err, color = Color(0xFFF87171), fontSize = 11.sp)
                }

                Spacer(modifier = Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = t("پروفایل‌ها (${profileList.size})", "Profiles (${profileList.size})"),
                        color = AppPalette.textSecondary,
                        fontSize = 10.sp
                    )
                    if (profileList.isNotEmpty()) {
                        TextButton(
                            enabled = !isPinging,
                            onClick = {
                                if (isPinging) return@TextButton
                                isPinging = true
                                scope.launch {
                                    val probed = withContext(Dispatchers.Default) {
                                        profileList.map { p ->
                                            val ms = tcpLatencyMs(p.host, p.port, 2500)
                                            p.copy(lastPingMs = ms)
                                        }
                                    }
                                    profileList = probed
                                    isPinging = false
                                }
                            }
                        ) {
                            Text(
                                if (isPinging) t("در حال تست…", "Testing…") else t("تست تأخیر", "Test latency"),
                                color = AppPalette.accent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
                if (profileList.isEmpty()) {
                    Text(
                        text = t("هنوز پروفایلی اضافه نشده است.", "No profiles added yet."),
                        color = AppPalette.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        profileList.forEach { profile ->
                            val selected = profile.id == selectedId
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(if (selected) Color(0xFF16233F) else Color(0xFF161A24))
                                    .border(
                                        1.dp,
                                        if (selected) AppPalette.accent else Color(0xFF262C3D),
                                        RoundedCornerShape(12.dp)
                                    )
                                    .clickable { selectedId = profile.id }
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                RadioButton(
                                    selected = selected,
                                    onClick = { selectedId = profile.id },
                                    colors = RadioButtonDefaults.colors(selectedColor = AppPalette.accent)
                                )
                                Column(modifier = Modifier.weight(1f).padding(start = 2.dp)) {
                                    Text(
                                        text = profile.name,
                                        color = Color.White,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 12.sp,
                                        maxLines = 1
                                    )
                                    Text(
                                        text = "${profile.protocol} · ${profile.host}:${profile.port}",
                                        color = AppPalette.textSecondary,
                                        fontSize = 10.sp,
                                        maxLines = 1
                                    )
                                }
                                Text(
                                    text = if (profile.lastPingMs > 0) "${profile.lastPingMs} ms" else "—",
                                    color = if (profile.lastPingMs > 0) Color(0xFF4ADE80) else AppPalette.textSecondary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 6.dp)
                                )
                                IconButton(
                                    onClick = {
                                        profileList = profileList.filter { it.id != profile.id }
                                        if (selectedId == profile.id) selectedId = profileList.firstOrNull()?.id.orEmpty()
                                    },
                                    modifier = Modifier.size(30.dp)
                                ) {
                                    Icon(Icons.Default.Close, null, tint = Color(0xFFF87171), modifier = Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(18.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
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
                            val finalSelected = selectedId.takeIf { id -> profileList.any { it.id == id } }
                                ?: profileList.firstOrNull()?.id.orEmpty()
                            onSave(profileList, finalSelected)
                            onDismiss()
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AppPalette.accent, contentColor = Color.White)
                    ) {
                        Text(strings.SAVE, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    }
                }
            }
        }
    }
}

/** Simple TCP connect latency used only for ordering profiles in the dialog. -1 means unreachable. */
private fun tcpLatencyMs(host: String, port: Int, timeoutMs: Int): Long {
    val start = System.nanoTime()
    return try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L)
        }
    } catch (_: Exception) {
        -1L
    }
}
