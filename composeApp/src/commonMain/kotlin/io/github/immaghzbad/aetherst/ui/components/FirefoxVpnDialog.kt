package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Login
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.i18n.StringsFa
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnAccountManager
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel
import io.github.immaghzbad.aetherst.shared.net.FxaVerificationRequiredException
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import io.github.immaghzbad.aetherst.shared.util.CountryNames
import kotlinx.coroutines.launch

@Composable
fun FirefoxVpnDialog(
    initialAccount: String,
    initialToken: String,
    initialCountry: String,
    initialPort: Int,
    controlPlaneSocksHost: String = "127.0.0.1",
    controlPlaneSocksPort: Int = 2020,
    onSave: (account: String, token: String, country: String, port: Int) -> Unit,
    onDismiss: () -> Unit,
    onSignOut: (() -> Unit)? = null
) {
    val strings = LocalAppStrings.current
    val isFa = strings is StringsFa
    val scope = rememberCoroutineScope()

    var account by remember { mutableStateOf(initialAccount) }
    var password by remember { mutableStateOf("") }
    var token by remember { mutableStateOf(initialToken) }
    var country by remember { mutableStateOf(if (initialCountry.isNotBlank()) initialCountry.trim() else "de") }
    var port by remember { mutableStateOf(if (initialPort > 0) initialPort.toString() else "10810") }

    var showFirefoxWebView by remember { mutableStateOf(false) }
    var showSignOutConfirm by remember { mutableStateOf(false) }
    var pendingSessionToken by remember { mutableStateOf<String?>(null) }
    var emailVerifyCode by remember { mutableStateOf("") }

    var isSigningIn by remember { mutableStateOf(false) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var isErrorStatus by remember { mutableStateOf(false) }
    var usageSnapshot by remember(token) { mutableStateOf<io.github.immaghzbad.aetherst.shared.net.FirefoxAccountUsage?>(null) }
    var isRefreshingUsage by remember { mutableStateOf(false) }
    var usageError by remember { mutableStateOf<String?>(null) }

    var serverOptions by remember { mutableStateOf(FirefoxVpnExitTunnel.BUILTIN_SERVER_OPTIONS) }
    var isFetchingServers by remember { mutableStateOf(false) }

    if (showFirefoxWebView) {
        FirefoxVpnWebView(
            url = "https://accounts.firefox.com/signin",
            onTokenExtracted = { extractedEmail, rawSessionOrOAuth ->
                if (extractedEmail.isNotBlank()) {
                    account = extractedEmail
                }
                isSigningIn = true
                isErrorStatus = false
                statusMessage = "در حال تبدیل نشست فایرفاکس به توکن ProxyPass..."
                scope.launch {
                    val result = FirefoxVpnExitTunnel.exchangeSessionOrOAuthForProxyPass(
                        rawTokenOrJson = rawSessionOrOAuth,
                        socksHost = controlPlaneSocksHost,
                        socksPort = controlPlaneSocksPort
                    )
                    isSigningIn = false
                    result.onSuccess { fetchedToken ->
                        // Only close the sign-in page once the native exchange succeeded, and persist
                        // the token immediately so a later activity kill / dialog dismiss cannot lose it.
                        showFirefoxWebView = false
                        token = fetchedToken
                        pendingSessionToken = null
                        isErrorStatus = false
                        val savePort = port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10810
                        onSave(
                            account.trim().ifBlank { extractedEmail.trim() },
                            fetchedToken,
                            country.trim().lowercase().ifBlank { "de" },
                            savePort
                        )
                        statusMessage = "✅ ورود از طریق WebView انجام شد و نشست فایرفاکس ذخیره گردید! سرور مورد نظر را از بخش پایین انتخاب و روی Save بزنید."
                    }.onFailure { err ->
                        isErrorStatus = true
                        statusMessage = "خطا در دریافت توکن از نشست WebView: ${err.message}"
                    }
                }
            },
            onClose = { showFirefoxWebView = false }
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Card(
            modifier = Modifier
                .fillMaxWidth(0.92f)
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
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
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
                            text = strings.EXIT_NODE_FIREFOX_DIALOG_TITLE,
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 16.sp
                        )
                        Text(
                            text = strings.EXIT_NODE_FIREFOX_VPN_DESC,
                            color = AppPalette.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                if (showSignOutConfirm) {
                    AlertDialog(
                        onDismissRequest = { showSignOutConfirm = false },
                        containerColor = Color(0xFF151A24),
                        titleContentColor = Color.White,
                        textContentColor = AppPalette.textSecondary,
                        title = {
                            Text(
                                text = if (isFa) "خروج و تغییر حساب فایرفاکس" else "Sign Out / Change Account",
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp
                            )
                        },
                        text = {
                            Text(
                                text = if (isFa) {
                                    "ایمیل، توکن نشست فایرفاکس، کش سهمیه و نشست فعال خروجی فایرفاکس پاک می‌شوند تا با حساب جدید وارد شوید. تنظیمات کشور و پورت حفظ خواهند شد."
                                } else {
                                    "Stored Firefox credentials, cached quota, WebView cookies, and any active Firefox exit tunnel will be cleared so you can sign in to another account. Country and port settings are preserved."
                                },
                                fontSize = 12.sp,
                                lineHeight = 17.sp
                            )
                        },
                        confirmButton = {
                            Button(
                                onClick = {
                                    showSignOutConfirm = false
                                    showFirefoxWebView = false
                                    val preservedCountry = country.trim().lowercase().ifBlank { "de" }
                                    val preservedPort = port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10810
                                    if (onSignOut != null) {
                                        onSignOut()
                                    } else {
                                        FirefoxVpnAccountManager.performSignOutCleanup()
                                        onSave("", "", preservedCountry, preservedPort)
                                    }
                                    account = ""
                                    password = ""
                                    token = ""
                                    pendingSessionToken = null
                                    emailVerifyCode = ""
                                    usageSnapshot = null
                                    usageError = null
                                    isErrorStatus = false
                                    statusMessage = if (isFa) {
                                        "از حساب فایرفاکس خارج شدید. اکنون می‌توانید با حساب جدید وارد شوید."
                                    } else {
                                        "Signed out of Firefox account. You can sign in with another account now."
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFEF4444))
                            ) {
                                Text(if (isFa) "تایید خروج" else "Confirm Sign Out", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showSignOutConfirm = false }) {
                                Text(strings.CANCEL, color = AppPalette.textSecondary, fontSize = 12.sp)
                            }
                        }
                    )
                }

                if (account.isNotBlank() || token.isNotBlank() || pendingSessionToken != null) {
                    Card(
                        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF151A24))
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = if (isFa) "حساب فعلی" else "Current account",
                                    color = AppPalette.textSecondary,
                                    fontSize = 10.5.sp
                                )
                                Text(
                                    text = account.ifBlank {
                                        if (isFa) "نشست فایرفاکس ذخیره شده است" else "Stored Firefox session active"
                                    },
                                    color = Color.White,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1
                                )
                            }
                            OutlinedButton(
                                onClick = { showSignOutConfirm = true },
                                enabled = !isSigningIn,
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFF87171))
                            ) {
                                Icon(Icons.AutoMirrored.Filled.Logout, null, modifier = Modifier.size(14.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = if (isFa) "خروج / تغییر حساب" else "Sign out / Switch",
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                }

                // Section 1: In-App WebView Sign-In (Recommended) + Direct Sign-In
                Text(
                    text = "1. ورود به حساب فایرفاکس (دریافت خودکار توکن ProxyPass)",
                    color = Color(0xFFFF944D),
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp
                )
                Spacer(modifier = Modifier.height(8.dp))

                Button(
                    onClick = { showFirefoxWebView = true },
                    enabled = !isSigningIn,
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFFF7139))
                ) {
                    Icon(Icons.Default.OpenInBrowser, null, modifier = Modifier.size(18.dp), tint = Color.White)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "ورود با پنجره درون‌برنامه‌ای فایرفاکس (WebView)",
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                IosInputField(
                    label = strings.EXIT_NODE_FIREFOX_ACCOUNT,
                    value = account,
                    onValueChange = { account = it },
                    placeholder = "firefox-user@example.com",
                    testTag = "input_firefox_account",
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(8.dp))

                IosInputField(
                    label = "Firefox Account Password (ورود مستقیم)",
                    value = password,
                    onValueChange = { password = it },
                    placeholder = "Enter password (or use WebView button above)",
                    testTag = "input_firefox_password",
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(10.dp))

                Button(
                    onClick = {
                        if (isSigningIn) return@Button
                        isSigningIn = true
                        statusMessage = "Signing in to Firefox Accounts & fetching ProxyPass..."
                        isErrorStatus = false
                        scope.launch {
                            val result = FirefoxVpnExitTunnel.signInWithFirefoxAccount(
                                email = account,
                                password = password,
                                socksHost = controlPlaneSocksHost,
                                socksPort = controlPlaneSocksPort
                            )
                            isSigningIn = false
                            result.onSuccess { fetchedToken ->
                                token = fetchedToken
                                password = ""
                                pendingSessionToken = null
                                isErrorStatus = false
                                val savePort = port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10810
                                onSave(account.trim(), fetchedToken, country.trim().lowercase().ifBlank { "de" }, savePort)
                                statusMessage = "✅ ProxyPass token fetched and saved! Select your server below if you want to change it."
                            }.onFailure { err ->
                                if (err is FxaVerificationRequiredException) {
                                    pendingSessionToken = err.sessionTokenHex
                                    isErrorStatus = false
                                    statusMessage = "📩 کد تایید ۶ رقمی ارسال‌شده به ایمیل را در کادر زیر وارد کنید:"
                                } else {
                                    isErrorStatus = true
                                    statusMessage = err.message ?: "Sign-in failed."
                                }
                            }
                        }
                    },
                    enabled = !isSigningIn && account.isNotBlank() && password.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(42.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2563EB))
                ) {
                    if (isSigningIn) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            color = Color.White,
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Authenticating...", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    } else {
                        Icon(Icons.AutoMirrored.Filled.Login, null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Direct Sign In with Email & Password", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }

                // 2-Step Email Verification Code Box (shown automatically when FxA requires OTP)
                AnimatedVisibility(visible = pendingSessionToken != null) {
                    Column(modifier = Modifier.fillMaxWidth().padding(top = 10.dp)) {
                        IosInputField(
                            label = "کد تایید ایمیل فایرفاکس (6-Digit Verification Code)",
                            value = emailVerifyCode,
                            onValueChange = { emailVerifyCode = it },
                            placeholder = "123456",
                            keyboardType = KeyboardType.Number,
                            testTag = "input_firefox_otp",
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Button(
                            onClick = {
                                val sess = pendingSessionToken ?: return@Button
                                if (isSigningIn) return@Button
                                isSigningIn = true
                                isErrorStatus = false
                                statusMessage = "Verifying code & fetching ProxyPass token..."
                                scope.launch {
                                    val res = FirefoxVpnExitTunnel.verifySessionEmailCodeAndFetchToken(
                                        sessionTokenHex = sess,
                                        code = emailVerifyCode,
                                        socksHost = controlPlaneSocksHost,
                                        socksPort = controlPlaneSocksPort
                                    )
                                    isSigningIn = false
                                    res.onSuccess { fetchedToken ->
                                        token = fetchedToken
                                        pendingSessionToken = null
                                        emailVerifyCode = ""
                                        password = ""
                                        isErrorStatus = false
                                        val savePort = port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10810
                                        onSave(account.trim(), fetchedToken, country.trim().lowercase().ifBlank { "de" }, savePort)
                                        statusMessage = "✅ کد تایید شد، توکن ProxyPass دریافت و ذخیره گردید!"
                                    }.onFailure { err ->
                                        isErrorStatus = true
                                        statusMessage = err.message ?: "Code verification failed."
                                    }
                                }
                            },
                            enabled = !isSigningIn && emailVerifyCode.trim().length >= 4,
                            modifier = Modifier.fillMaxWidth().height(40.dp),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF10B981))
                        ) {
                            Icon(Icons.Default.CheckCircle, null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("تایید کد و دریافت توکن (Verify Code)", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }

                val currentMsg = statusMessage
                if (currentMsg != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = currentMsg,
                        color = if (isErrorStatus) Color(0xFFF87171) else Color(0xFF4ADE80),
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF151A24))
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (isFa) "مصرف و سهمیه حساب فایرفاکس" else "Firefox account usage",
                                color = Color.White,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp
                            )
                            TextButton(
                                onClick = {
                                    if (isRefreshingUsage || token.isBlank()) return@TextButton
                                    isRefreshingUsage = true
                                    usageError = null
                                    scope.launch {
                                        try {
                                            FirefoxVpnExitTunnel.fetchAccountUsage(
                                                rawTokenOrBundle = token,
                                                socksHost = controlPlaneSocksHost,
                                                socksPort = controlPlaneSocksPort
                                            ).onSuccess { usageSnapshot = it }
                                                .onFailure { usageError = it.message ?: "Guardian account usage could not be fetched." }
                                        } finally {
                                            isRefreshingUsage = false
                                        }
                                    }
                                },
                                enabled = !isRefreshingUsage && token.isNotBlank(),
                                contentPadding = PaddingValues(horizontal = 7.dp, vertical = 2.dp)
                            ) {
                                if (isRefreshingUsage) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(14.dp),
                                        color = Color(0xFF38BDF8),
                                        strokeWidth = 2.dp
                                    )
                                } else {
                                    Icon(
                                        Icons.Default.Refresh,
                                        contentDescription = null,
                                        tint = Color(0xFF38BDF8),
                                        modifier = Modifier.size(14.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = if (isFa) "به‌روزرسانی" else "Refresh",
                                    color = Color(0xFF38BDF8),
                                    fontSize = 11.sp
                                )
                            }
                        }

                        val snapshot = usageSnapshot
                        if (snapshot != null) {
                            val limit = snapshot.quotaLimitBytes ?: snapshot.maxBytes
                            val remaining = snapshot.quotaRemainingBytes
                            if (limit != null && remaining != null) {
                                val used = (limit - remaining).coerceAtLeast(0L)
                                Text(
                                    text = if (isFa) {
                                        "مصرف‌شده: ${formatFirefoxDataSize(used)} از ${formatFirefoxDataSize(limit)}"
                                    } else {
                                        "Used: ${formatFirefoxDataSize(used)} of ${formatFirefoxDataSize(limit)}"
                                    },
                                    color = Color.White,
                                    fontSize = 12.sp
                                )
                                Text(
                                    text = if (isFa) "باقی‌مانده: ${formatFirefoxDataSize(remaining)}" else "Remaining: ${formatFirefoxDataSize(remaining)}",
                                    color = Color(0xFF4ADE80),
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            } else {
                                Text(
                                    text = if (isFa) {
                                        "اطلاعات دقیق مصرف در پاسخ سرور موجود نبود؛ مقدار مصرف محلی جایگزین نمی‌شود."
                                    } else {
                                        "The server did not provide a complete quota snapshot; local traffic is not substituted."
                                    },
                                    color = AppPalette.textSecondary,
                                    fontSize = 11.sp
                                )
                            }
                            if (snapshot.quotaExhausted) {
                                Text(
                                    text = if (isFa) "سهمیه ماهانه تمام شده است." else "The monthly allowance is exhausted.",
                                    color = Color(0xFFF87171),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            snapshot.quotaResetAt?.let { reset ->
                                val resetLabel = formatFirefoxQuotaReset(reset)
                                Text(
                                    text = if (isFa) "زمان بازنشانی اعلام‌شده توسط سرور: $resetLabel" else "Server quota reset: $resetLabel",
                                    color = AppPalette.textSecondary,
                                    fontSize = 10.sp
                                )
                            }
                            if (snapshot.limitedBandwidth == true) {
                                Text(
                                    text = if (isFa) "این حساب دارای محدودیت پهنای‌باند است." else "This account has limited bandwidth.",
                                    color = Color(0xFFFBBF24),
                                    fontSize = 10.sp
                                )
                            }
                            Text(
                                text = if (isFa) "آخرین بررسی: ${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(snapshot.fetchedAtEpochMs))}" else "Last checked: ${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(snapshot.fetchedAtEpochMs))}",
                                color = AppPalette.textSecondary,
                                fontSize = 10.sp
                            )
                        } else if (usageError == null) {
                            Text(
                                text = if (isFa) "برای مشاهدهٔ اطلاعات واقعی حساب، دکمهٔ به‌روزرسانی را بزنید." else "Tap Refresh to retrieve the account's server-reported allowance.",
                                color = AppPalette.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                        usageError?.let { error ->
                            Text(
                                text = if (usageSnapshot != null) {
                                    if (isFa) "به‌روزرسانی ناموفق؛ اطلاعات قبلی حفظ شده است: $error" else "Refresh failed; previous values are preserved: $error"
                                } else error,
                                color = Color(0xFFF87171),
                                fontSize = 10.sp
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))
                HorizontalDivider(color = Color(0xFF1E293B), thickness = 1.dp)
                Spacer(modifier = Modifier.height(14.dp))

                // Section 2: Server & Country Picker + Token Settings
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isFa) "2. انتخاب سرور و کشور خروجی فایرفاکس" else "2. Select Firefox VPN Exit Server",
                        color = Color(0xFFFF944D),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp
                    )
                    TextButton(
                        onClick = {
                            if (isFetchingServers) return@TextButton
                            isFetchingServers = true
                            scope.launch {
                                val fetched = FirefoxVpnExitTunnel.fetchLiveServerOptions(
                                    socksHost = controlPlaneSocksHost,
                                    socksPort = controlPlaneSocksPort
                                )
                                serverOptions = fetched
                                isFetchingServers = false
                                val liveCount = (fetched.size - FirefoxVpnExitTunnel.BUILTIN_SERVER_OPTIONS.size).coerceAtLeast(0)
                                statusMessage = if (liveCount > 0) {
                                    "✅ لیست سرورهای زنده موزیلا بروزرسانی شد ($liveCount سرور اختصاصی اضافه شد)."
                                } else {
                                    "✅ لیست ۲۵ کشور رسمی موزیلا آماده انتخاب است."
                                }
                                isErrorStatus = false
                            }
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Icon(
                            Icons.Default.Refresh,
                            contentDescription = null,
                            tint = Color(0xFF38BDF8),
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (isFetchingServers) (if (isFa) "در حال دریافت..." else "Fetching...") else (if (isFa) "دریافت سرورهای زنده" else "Fetch Live Servers"),
                            color = Color(0xFF38BDF8),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                Spacer(modifier = Modifier.height(6.dp))

                // Quick-Select Popular Country Chips with Flags
                val quickCountries = listOf(
                    "de" to (if (isFa) "آلمان" else "Germany"),
                    "nl" to (if (isFa) "هلند" else "Netherlands"),
                    "us" to (if (isFa) "آمریکا" else "USA"),
                    "gb" to (if (isFa) "انگلیس" else "UK"),
                    "fr" to (if (isFa) "فرانسه" else "France"),
                    "ch" to (if (isFa) "سوئیس" else "Swiss"),
                    "se" to (if (isFa) "سوئد" else "Sweden"),
                    "fi" to (if (isFa) "فنلاند" else "Finland"),
                    "ca" to (if (isFa) "کانادا" else "Canada"),
                    "at" to (if (isFa) "اتریش" else "Austria"),
                    "jp" to (if (isFa) "ژاپن" else "Japan"),
                    "sg" to (if (isFa) "سنگاپور" else "Singapore")
                )
                val activeCc = FirefoxVpnExitTunnel.extractCountryCode(country).lowercase()

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    quickCountries.forEach { (cc, label) ->
                        val isSelected = country.trim().lowercase() == cc || (activeCc == cc && !country.contains("|"))
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isSelected) Color(0xFFFF944D).copy(alpha = 0.22f) else Color(0xFF161922))
                                .border(
                                    width = 1.dp,
                                    color = if (isSelected) Color(0xFFFF944D) else Color(0xFF262C3D),
                                    shape = RoundedCornerShape(10.dp)
                                )
                                .clickable { country = cc }
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            CountryFlag(countryCode = cc.uppercase(), size = 16.dp)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "$label (${cc.uppercase()})",
                                color = if (isSelected) Color.White else Color(0xFFCBD5E1),
                                fontSize = 11.sp,
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Full Server / Country Dropdown Picker
                val pickerLabels = remember(serverOptions, isFa) {
                    serverOptions.map { opt ->
                        if (isFa) "${opt.titleFa} [${opt.countryCode}]" else "${opt.titleEn} [${opt.countryCode}]"
                    }
                }
                val selectedOption = serverOptions.firstOrNull { it.id.equals(country.trim(), ignoreCase = true) }
                    ?: serverOptions.firstOrNull { it.countryCode.equals(activeCc, ignoreCase = true) }
                val currentDisplayLabel = when {
                    selectedOption != null -> if (isFa) selectedOption.titleFa else selectedOption.titleEn
                    else -> CountryNames.label(activeCc.uppercase())
                }

                IosGroupCard {
                    IosPickerRow(
                        icon = Icons.Default.Public,
                        iconBg = Color(0xFFFF944D),
                        title = if (isFa) "سرور / کشور خروجی" else "Exit Server / Country",
                        value = currentDisplayLabel,
                        options = pickerLabels,
                        onOptionSelected = { idx ->
                            serverOptions.getOrNull(idx)?.let { picked ->
                                country = picked.id
                            }
                        }
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                IosInputField(
                    label = if (isFa) "کد کشور یا آدرس سرور اختصاصی (Country Code / Custom Host)" else strings.EXIT_NODE_FIREFOX_COUNTRY,
                    value = country,
                    onValueChange = { country = it },
                    placeholder = "de, nl, us, gb, fr, ch, se, ca (or cc|host:port)",
                    testTag = "input_firefox_country",
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(10.dp))

                IosInputField(
                    label = strings.EXIT_NODE_FIREFOX_TOKEN,
                    value = token,
                    onValueChange = { token = it },
                    placeholder = "Guardian-Proxy-Pass / Session token (auto-filled)",
                    testTag = "input_firefox_token",
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(10.dp))

                IosInputField(
                    label = strings.EXIT_NODE_FIREFOX_PORT,
                    value = port,
                    onValueChange = { port = it },
                    placeholder = "10810",
                    keyboardType = KeyboardType.Number,
                    testTag = "input_firefox_port",
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(20.dp))

                // Actions: Cancel & Save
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
                            val parsedPort = port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10810
                            onSave(account.trim(), token.trim(), country.trim().lowercase().ifBlank { "de" }, parsedPort)
                            onDismiss()
                        },
                        modifier = Modifier.weight(1f).height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFFF944D))
                    ) {
                        Text(strings.SAVE, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    }
                }
            }
        }
    }
}

private fun formatFirefoxQuotaReset(rawValue: String): String {
    val epoch = rawValue.toLongOrNull() ?: return rawValue
    val millis = if (epoch >= 100_000_000_000L) epoch else epoch * 1_000L
    val formatter = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm 'UTC'", java.util.Locale.US)
    formatter.timeZone = java.util.TimeZone.getTimeZone("UTC")
    return runCatching { formatter.format(java.util.Date(millis)) }.getOrDefault(rawValue)
}

private fun formatFirefoxDataSize(bytes: Long): String {
    val gigabytes = bytes.coerceAtLeast(0L).toDouble() / 1_000_000_000.0
    return String.format(java.util.Locale.US, "%.2f GB", gigabytes)
}
