package io.github.immaghzbad.aetherst.shared.ui.components

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Bitmap
import android.util.Base64
import android.view.ViewGroup
import android.webkit.*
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
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.shared.core.ConnectionController
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.i18n.LocalAppStrings
import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge
import io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.net.URLDecoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

private class ProtonJavascriptBridge(private val onExtracted: (String) -> Unit) {
    @JavascriptInterface
    fun onConfigDownloaded(content: String) {
        if (content.contains("[Interface]") && content.contains("[Peer]")) {
            onExtracted(content)
        }
    }

    @JavascriptInterface
    fun onLog(msg: String) {
        LogRepository.i("[ProtonWebView] JS: $msg")
    }
}

private class FirefoxJavascriptBridge(
    private val onExtracted: (email: String, token: String) -> Unit
) {
    private val delivered = AtomicBoolean(false)

    @JavascriptInterface
    fun onFxaSessionExtracted(email: String?, token: String?) {
        val cleanToken = token?.trim().orEmpty()
        if (cleanToken.length >= 32 && delivered.compareAndSet(false, true)) {
            LogRepository.i("[FirefoxWebView] Intercepted FxA session/OAuth token for ${email.orEmpty()}", "FirefoxVpn")
            onExtracted(email?.trim().orEmpty(), cleanToken)
        }
    }

    @JavascriptInterface
    fun onLog(msg: String) {
        LogRepository.i("[FirefoxWebView] JS: $msg", "FirefoxVpn")
    }
}

@Composable
private fun rememberWebViewTunnelProxyPort(tag: String): Pair<Boolean, Int?> {
    val context = LocalContext.current
    val status by ConnectionController.status.collectAsState()
    val tunnelConnected = status == ConnectionStatus.RUNNING ||
        status == ConnectionStatus.TUN_ACTIVE ||
        status == ConnectionStatus.SOCKS_READY ||
        status == ConnectionStatus.DATAPLANE_VALIDATED

    var ready by remember { mutableStateOf(!tunnelConnected) }
    var activeHttpBridgePort by remember { mutableStateOf<Int?>(null) }

    DisposableEffect(tunnelConnected) {
        if (!tunnelConnected) {
            ready = true
            activeHttpBridgePort = null
            onDispose { }
        } else {
            val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(context))).config.value
            val upstreamSocks = LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(cfg, isDesktopPlatform = false)
            val bridge = runCatching {
                LocalHttpToSocks5Bridge("127.0.0.1", upstreamSocks).also { it.start() }
            }.getOrNull()
            val bridgePort = bridge?.listenPort?.takeIf { it > 0 }
            activeHttpBridgePort = bridgePort

            if (bridgePort != null && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                val latch = CountDownLatch(1)
                val proxyCfg = ProxyConfig.Builder()
                    .addProxyRule("127.0.0.1:$bridgePort")
                    .addBypassRule("<-loopback>")
                    .build()
                ProxyController.getInstance().setProxyOverride(
                    proxyCfg,
                    Executor { it.run() },
                    Runnable {
                        LogRepository.i("[$tag] WebView ProxyOverride -> 127.0.0.1:$bridgePort (via SOCKS5 :$upstreamSocks)", tag)
                        latch.countDown()
                    }
                )
                runCatching { latch.await(800, TimeUnit.MILLISECONDS) }
            } else {
                LogRepository.w("[$tag] WebView PROXY_OVERRIDE unavailable; using system route", tag)
            }
            ready = true

            onDispose {
                if (WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                    runCatching {
                        ProxyController.getInstance().clearProxyOverride(Executor { it.run() }, Runnable { })
                    }
                }
                runCatching { bridge?.close() }
                activeHttpBridgePort = null
            }
        }
    }
    return ready to activeHttpBridgePort
}

@SuppressLint("SetJavaScriptEnabled")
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
    val coroutineScope = rememberCoroutineScope()
    val (proxyReady, activeBridgePort) = rememberWebViewTunnelProxyPort("ProtonWebView")
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var pageProgress by remember { mutableStateOf(0) }
    var isLoading by remember { mutableStateOf(true) }
    var showFeedbackBanner by remember { mutableStateOf(false) }

    LaunchedEffect(feedbackSequence, feedbackMessage) {
        if (!feedbackMessage.isNullOrBlank() && feedbackSequence > 0) {
            showFeedbackBanner = true
            delay(2400)
            showFeedbackBanner = false
        }
    }

    PlatformBackHandler {
        if (webViewRef?.canGoBack() == true) {
            webViewRef?.goBack()
        } else {
            onClose()
        }
    }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(AppPalette.surfaceRaised)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Surface(
                    color = AppPalette.surfaceRaised,
                    shadowElevation = 4.dp,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .statusBarsPadding()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(36.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(Color(0xFF6D4AFF)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        Icons.Default.Shield,
                                        contentDescription = null,
                                        tint = Color.White,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            Icons.Default.Lock,
                                            contentDescription = null,
                                            tint = AppPalette.statusConnected,
                                            modifier = Modifier.size(12.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = strings.PROTON_WEBVIEW_TITLE,
                                            color = Color.White,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 15.sp
                                        )
                                    }
                                    Text(
                                        text = strings.PROTON_WEBVIEW_SUBTITLE,
                                        color = AppPalette.textSecondary,
                                        fontSize = 10.5.sp,
                                        maxLines = 1
                                    )
                                }
                            }

                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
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
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                                IconButton(onClick = { webViewRef?.reload() }) {
                                    Icon(
                                        Icons.Default.Refresh,
                                        contentDescription = "Reload",
                                        tint = Color.White,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                IconButton(onClick = onClose) {
                                    Icon(
                                        Icons.Default.Close,
                                        contentDescription = "Close",
                                        tint = Color.White,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }

                        AnimatedVisibility(visible = isLoading && pageProgress < 100) {
                            LinearProgressIndicator(
                                progress = { pageProgress / 100f },
                                modifier = Modifier.fillMaxWidth().height(2.5.dp),
                                color = Color(0xFF6D4AFF),
                                trackColor = Color.Transparent
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .navigationBarsPadding()
                ) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            WebView(ctx).apply {
                                webViewRef = this
                                layoutParams = ViewGroup.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                    ViewGroup.LayoutParams.MATCH_PARENT
                                )

                                settings.apply {
                                    javaScriptEnabled = true
                                    domStorageEnabled = true
                                    databaseEnabled = true
                                    useWideViewPort = true
                                    loadWithOverviewMode = true
                                    setSupportZoom(true)
                                    builtInZoomControls = true
                                    displayZoomControls = false
                                    cacheMode = WebSettings.LOAD_DEFAULT
                                    userAgentString = "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
                                }

                                val cookieManager = CookieManager.getInstance()
                                cookieManager.setAcceptCookie(true)
                                cookieManager.setAcceptThirdPartyCookies(this, true)

                                val bridge = ProtonJavascriptBridge { extractedConf ->
                                    (ctx as? Activity)?.runOnUiThread {
                                        onConfigExtracted(extractedConf)
                                    } ?: onConfigExtracted(extractedConf)
                                }
                                addJavascriptInterface(bridge, "ProtonBridge")

                                webChromeClient = object : WebChromeClient() {
                                    override fun onProgressChanged(view: WebView?, newProgress: Int) {
                                        pageProgress = newProgress
                                        isLoading = newProgress < 100
                                    }
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                                        isLoading = true
                                    }

                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        isLoading = false
                                        val injectScript = """
                                            (function() {
                                                if (window._protonBlobHooked) return;
                                                window._protonBlobHooked = true;

                                                function checkAndSend(txt) {
                                                    if (typeof txt === 'string' && txt.includes('[Interface]') && txt.includes('[Peer]')) {
                                                        if (window.ProtonBridge) window.ProtonBridge.onConfigDownloaded(txt);
                                                    }
                                                }

                                                document.addEventListener('click', function(e) {
                                                    var a = e.target.closest('a');
                                                    if (a && a.href) {
                                                        if (a.href.startsWith('blob:')) {
                                                            fetch(a.href).then(function(r){ return r.text(); }).then(checkAndSend).catch(function(){});
                                                        } else if (a.href.startsWith('data:')) {
                                                            var commaIdx = a.href.indexOf(',');
                                                            if (commaIdx !== -1) {
                                                                checkAndSend(decodeURIComponent(a.href.substring(commaIdx + 1)));
                                                            }
                                                        }
                                                    }
                                                }, true);

                                                var origCreate = URL.createObjectURL;
                                                URL.createObjectURL = function(blob) {
                                                    var bUrl = origCreate.apply(URL, arguments);
                                                    try {
                                                        if (blob && (blob.size < 65536)) {
                                                            var reader = new FileReader();
                                                            reader.onload = function() {
                                                                checkAndSend(reader.result);
                                                            };
                                                            reader.readAsText(blob);
                                                        }
                                                    } catch(e) {}
                                                    return bUrl;
                                                };
                                            })();
                                        """.trimIndent()
                                        view?.evaluateJavascript(injectScript, null)
                                    }

                                    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                        return false
                                    }
                                }

                                setDownloadListener { downloadUrl, _, _, _, _ ->
                                    LogRepository.i("[ProtonWebView] DownloadListener triggered: $downloadUrl")
                                    if (downloadUrl.startsWith("blob:")) {
                                        val js = """
                                            (function() {
                                                fetch('$downloadUrl')
                                                    .then(function(r) { return r.text(); })
                                                    .then(function(txt) {
                                                        if (window.ProtonBridge) window.ProtonBridge.onConfigDownloaded(txt);
                                                    })
                                                    .catch(function(err) {
                                                        var xhr = new XMLHttpRequest();
                                                        xhr.open('GET', '$downloadUrl', true);
                                                        xhr.onload = function() {
                                                            if (window.ProtonBridge) window.ProtonBridge.onConfigDownloaded(xhr.responseText);
                                                        };
                                                        xhr.send();
                                                    });
                                            })();
                                        """.trimIndent()
                                        evaluateJavascript(js, null)
                                    } else if (downloadUrl.startsWith("data:")) {
                                        runCatching {
                                            val raw = if (downloadUrl.contains("base64,")) {
                                                val b64 = downloadUrl.substringAfter("base64,")
                                                Base64.decode(b64, Base64.DEFAULT).decodeToString()
                                            } else {
                                                URLDecoder.decode(downloadUrl.substringAfter(","), "UTF-8")
                                            }
                                            if (raw.contains("[Interface]") && raw.contains("[Peer]")) {
                                                (ctx as? Activity)?.runOnUiThread {
                                                    onConfigExtracted(raw)
                                                } ?: onConfigExtracted(raw)
                                            }
                                        }
                                    } else if (downloadUrl.startsWith("http://") || downloadUrl.startsWith("https://")) {
                                        val cookieStr = CookieManager.getInstance().getCookie(downloadUrl)
                                        val uaStr = settings.userAgentString
                                        coroutineScope.launch(Dispatchers.IO) {
                                            runCatching {
                                                val proxy = if (activeBridgePort != null) {
                                                    Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", activeBridgePort))
                                                } else {
                                                    Proxy.NO_PROXY
                                                }
                                                val conn = (URL(downloadUrl).openConnection(proxy) as HttpURLConnection).apply {
                                                    connectTimeout = 10_000
                                                    readTimeout = 15_000
                                                    instanceFollowRedirects = true
                                                    if (!cookieStr.isNullOrBlank()) setRequestProperty("Cookie", cookieStr)
                                                    setRequestProperty("User-Agent", uaStr)
                                                }
                                                val raw = try {
                                                    conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                                                } finally {
                                                    conn.disconnect()
                                                }
                                                if (raw.contains("[Interface]") && raw.contains("[Peer]")) {
                                                    withContext(Dispatchers.Main) {
                                                        onConfigExtracted(raw)
                                                    }
                                                }
                                            }.onFailure { err ->
                                                LogRepository.w("[ProtonWebView] HTTP download fetch failed: ${err.message}")
                                            }
                                        }
                                    }
                                }

                                if (proxyReady) {
                                    loadUrl(url)
                                }
                            }
                        },
                        update = { view ->
                            if (proxyReady && view.url.isNullOrBlank()) {
                                view.loadUrl(url)
                            }
                        }
                    )

                    androidx.compose.animation.AnimatedVisibility(
                        visible = showFeedbackBanner && !feedbackMessage.isNullOrBlank(),
                        enter = fadeIn(),
                        exit = fadeOut(),
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .padding(horizontal = 16.dp, vertical = 18.dp)
                    ) {
                        val bannerMsg = feedbackMessage.orEmpty()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(
                                    if (feedbackIsError) AppPalette.statusError.copy(alpha = 0.94f)
                                    else Color(0xFF134E2E).copy(alpha = 0.96f)
                                )
                                .border(
                                    1.dp,
                                    if (feedbackIsError) Color.White.copy(alpha = 0.25f)
                                    else AppPalette.statusConnected.copy(alpha = 0.65f),
                                    RoundedCornerShape(14.dp)
                                )
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (feedbackIsError) Icons.Default.Error else Icons.Default.CheckCircle,
                                contentDescription = null,
                                tint = Color.White,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = bannerMsg,
                                color = Color.White,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = onClose,
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                            ) {
                                Text("Done", color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Volatile
internal var pendingFirefoxWebViewSessionReset: Boolean = false

fun clearAndroidFirefoxWebViewSession() {
    pendingFirefoxWebViewSessionReset = true
    val runCleanup = {
        runCatching {
            val cookieManager = CookieManager.getInstance()
            val targetOrigins = listOf(
                "https://accounts.firefox.com",
                "https://api.accounts.firefox.com",
                "https://oauth.accounts.firefox.com",
                "https://vpn.mozilla.org",
                "https://firefox.com",
                "https://mozilla.org"
            )
            for (origin in targetOrigins) {
                val rawCookies = cookieManager.getCookie(origin) ?: continue
                rawCookies.split(";").forEach { entry ->
                    val name = entry.substringBefore("=").trim()
                    if (name.isNotEmpty()) {
                        cookieManager.setCookie(origin, "$name=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
                        cookieManager.setCookie(origin, "$name=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Domain=.firefox.com; Path=/")
                        cookieManager.setCookie(origin, "$name=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Domain=.mozilla.org; Path=/")
                    }
                }
            }
            cookieManager.flush()
        }
        runCatching {
            val storage = WebStorage.getInstance()
            storage.deleteOrigin("https://accounts.firefox.com")
            storage.deleteOrigin("https://vpn.mozilla.org")
        }
    }
    if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
        runCleanup()
    } else {
        android.os.Handler(android.os.Looper.getMainLooper()).post { runCleanup() }
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
actual fun FirefoxVpnWebView(
    url: String,
    onTokenExtracted: (email: String, sessionOrOAuthToken: String) -> Unit,
    onClose: () -> Unit
) {
    val (proxyReady, _) = rememberWebViewTunnelProxyPort("FirefoxWebView")
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var pageProgress by remember { mutableStateOf(0) }
    var isLoading by remember { mutableStateOf(true) }

    PlatformBackHandler {
        if (webViewRef?.canGoBack() == true) {
            webViewRef?.goBack()
        } else {
            onClose()
        }
    }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(AppPalette.surfaceRaised)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Top App Bar
                Surface(
                    color = AppPalette.surfaceRaised,
                    shadowElevation = 4.dp,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .statusBarsPadding()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(36.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(Color(0xFFFF944D)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        Icons.Default.VpnKey,
                                        contentDescription = null,
                                        tint = Color.White,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            Icons.Default.Lock,
                                            contentDescription = null,
                                            tint = AppPalette.statusConnected,
                                            modifier = Modifier.size(12.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = "ورود به حساب فایرفاکس (Mozilla Accounts)",
                                            color = Color.White,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 14.sp
                                        )
                                    }
                                    Text(
                                        text = "وارد شوید؛ توکن پس از تایید ایمیل/کد به‌صورت خودکار دریافت می‌شود",
                                        color = AppPalette.textSecondary,
                                        fontSize = 10.5.sp,
                                        maxLines = 1
                                    )
                                }
                            }

                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(onClick = { webViewRef?.reload() }) {
                                    Icon(
                                        Icons.Default.Refresh,
                                        contentDescription = "Reload",
                                        tint = Color.White,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                IconButton(onClick = onClose) {
                                    Icon(
                                        Icons.Default.Close,
                                        contentDescription = "Close",
                                        tint = Color.White,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }

                        AnimatedVisibility(visible = isLoading && pageProgress < 100) {
                            LinearProgressIndicator(
                                progress = { pageProgress / 100f },
                                modifier = Modifier.fillMaxWidth().height(2.5.dp),
                                color = Color(0xFFFF944D),
                                trackColor = Color.Transparent
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .navigationBarsPadding()
                ) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            WebView(ctx).apply {
                                webViewRef = this
                                layoutParams = ViewGroup.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                    ViewGroup.LayoutParams.MATCH_PARENT
                                )

                                settings.apply {
                                    javaScriptEnabled = true
                                    domStorageEnabled = true
                                    databaseEnabled = true
                                    useWideViewPort = true
                                    loadWithOverviewMode = true
                                    setSupportZoom(true)
                                    builtInZoomControls = true
                                    displayZoomControls = false
                                    cacheMode = WebSettings.LOAD_DEFAULT
                                    userAgentString = "Mozilla/5.0 (Android 14; Mobile; rv:132.0) Gecko/132.0 Firefox/132.0"
                                }

                                val cookieManager = CookieManager.getInstance()
                                cookieManager.setAcceptCookie(true)
                                cookieManager.setAcceptThirdPartyCookies(this, true)

                                val bridge = FirefoxJavascriptBridge { email, extractedToken ->
                                    (ctx as? Activity)?.runOnUiThread {
                                        onTokenExtracted(email, extractedToken)
                                    } ?: onTokenExtracted(email, extractedToken)
                                }
                                addJavascriptInterface(bridge, "FirefoxBridge")

                                val fxaHookScript = """
                                    (function() {
                                        if (window._fxaHookInstalled) return;
                                        window._fxaHookInstalled = true;
                                        window._fxaPendingSession = null;
                                        window._fxaPendingEmail = '';
                                        window._fxaDelivered = false;

                                        function hexToBytes(hex) {
                                            var bytes = new Uint8Array(hex.length / 2);
                                            for (var i = 0; i < bytes.length; i++) {
                                                bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
                                            }
                                            return bytes;
                                        }

                                        function bytesToHex(bytes) {
                                            var arr = new Uint8Array(bytes);
                                            var s = '';
                                            for (var i = 0; i < arr.length; i++) {
                                                s += ('0' + arr[i].toString(16)).slice(-2);
                                            }
                                            return s;
                                        }

                                        function bytesToB64(bytes) {
                                            var bin = '';
                                            var arr = new Uint8Array(bytes);
                                            for (var i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
                                            return btoa(bin);
                                        }

                                        async function tryMintVpnOAuthInBrowser(sessionTokenHex) {
                                            try {
                                                if (!window.crypto || !window.crypto.subtle) return null;
                                                var ikm = hexToBytes(sessionTokenHex);
                                                var zeroSalt = new Uint8Array(32);
                                                var enc = new TextEncoder();
                                                var prkKey = await crypto.subtle.importKey('raw', zeroSalt, {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
                                                var prk = await crypto.subtle.sign('HMAC', prkKey, ikm);
                                                var prkImport = await crypto.subtle.importKey('raw', prk, {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
                                                var info = enc.encode('identity.mozilla.com/picl/v1/sessionToken');
                                                var t1In = new Uint8Array(info.length + 1);
                                                t1In.set(info, 0); t1In[info.length] = 1;
                                                var t1 = new Uint8Array(await crypto.subtle.sign('HMAC', prkImport, t1In));
                                                var t2In = new Uint8Array(t1.length + info.length + 1);
                                                t2In.set(t1, 0); t2In.set(info, t1.length); t2In[t1.length + info.length] = 2;
                                                var t2 = new Uint8Array(await crypto.subtle.sign('HMAC', prkImport, t2In));
                                                var tokenIdHex = bytesToHex(t1);
                                                var reqHmacKey = await crypto.subtle.importKey('raw', t2, {name:'HMAC', hash:'SHA-256'}, false, ['sign']);

                                                var bodyStr = JSON.stringify({
                                                    client_id: '5882386c6d801776',
                                                    grant_type: 'fxa-credentials',
                                                    scope: 'profile https://identity.mozilla.com/apps/vpn',
                                                    access_type: 'offline'
                                                });
                                                var payloadNorm = 'hawk.1.payload\napplication/json\n' + bodyStr + '\n';
                                                var payloadHash = bytesToB64(await crypto.subtle.digest('SHA-256', enc.encode(payloadNorm)));
                                                var ts = Math.floor(Date.now() / 1000).toString();
                                                var nonce = Math.random().toString(36).substring(2, 10);

                                                var hosts = [
                                                    {host: 'oauth.accounts.firefox.com', url: 'https://oauth.accounts.firefox.com/v1/oauth/token'},
                                                    {host: 'api.accounts.firefox.com', url: 'https://api.accounts.firefox.com/v1/oauth/token'}
                                                ];
                                                for (var i = 0; i < hosts.length; i++) {
                                                    var h = hosts[i];
                                                    var norm = 'hawk.1.header\n' + ts + '\n' + nonce + '\nPOST\n/v1/oauth/token\n' + h.host + '\n443\n' + payloadHash + '\n\n';
                                                    var macB64 = bytesToB64(await crypto.subtle.sign('HMAC', reqHmacKey, enc.encode(norm)));
                                                    var hawk = 'Hawk id="' + tokenIdHex + '", ts="' + ts + '", nonce="' + nonce + '", hash="' + payloadHash + '", mac="' + macB64 + '"';
                                                    var resp = await fetch(h.url, {
                                                        method: 'POST',
                                                        headers: {'Content-Type': 'application/json', 'Authorization': hawk},
                                                        body: bodyStr
                                                    });
                                                    if (resp.ok) {
                                                        var js = await resp.json();
                                                        if (js && js.access_token) return js.access_token;
                                                    }
                                                }
                                            } catch (e) {}
                                            return null;
                                        }

                                        function deliverSession(email, sessionTokenHex) {
                                            if (window._fxaDelivered) return;
                                            if (!sessionTokenHex || !/^[0-9a-fA-F]{64}$/.test(sessionTokenHex)) return;
                                            window._fxaDelivered = true;
                                            var finalEmail = email || window._fxaPendingEmail || '';
                                            var done = false;
                                            var timer = setTimeout(function() {
                                                if (!done && window.FirefoxBridge) {
                                                    done = true;
                                                    window.FirefoxBridge.onFxaSessionExtracted(finalEmail, sessionTokenHex);
                                                }
                                            }, 2500);
                                            tryMintVpnOAuthInBrowser(sessionTokenHex).then(function(vpnOAuth) {
                                                if (done) return;
                                                done = true;
                                                clearTimeout(timer);
                                                var payload = vpnOAuth ? ('fxa:' + sessionTokenHex + ':' + vpnOAuth) : sessionTokenHex;
                                                if (window.FirefoxBridge) {
                                                    window.FirefoxBridge.onFxaSessionExtracted(finalEmail, payload);
                                                }
                                            }).catch(function() {
                                                if (done) return;
                                                done = true;
                                                clearTimeout(timer);
                                                if (window.FirefoxBridge) {
                                                    window.FirefoxBridge.onFxaSessionExtracted(finalEmail, sessionTokenHex);
                                                }
                                            });
                                        }

                                        function inspectFxaStorage() {
                                            try {
                                                var raw = localStorage.getItem('__fxa_storage.accounts');
                                                if (!raw) return;
                                                var accounts = JSON.parse(raw);
                                                for (var uid in accounts) {
                                                    var acc = accounts[uid];
                                                    if (acc && acc.sessionToken && /^[0-9a-fA-F]{64}$/.test(acc.sessionToken)) {
                                                        if (acc.email) window._fxaPendingEmail = acc.email;
                                                        window._fxaPendingSession = acc.sessionToken;
                                                        var onVerifyPage = location.pathname.indexOf('signin_token_code') !== -1 ||
                                                                           location.pathname.indexOf('confirm') !== -1 ||
                                                                           location.pathname.indexOf('totp') !== -1 ||
                                                                           location.pathname.indexOf('unblock') !== -1;
                                                        if (acc.verified === true || (!onVerifyPage && location.pathname.indexOf('/settings') === 0)) {
                                                            deliverSession(acc.email || '', acc.sessionToken);
                                                            return;
                                                        }
                                                    }
                                                }
                                            } catch (e) {}
                                        }

                                        var origFetch = window.fetch;
                                        if (origFetch) {
                                            window.fetch = function() {
                                                var reqUrl = (arguments[0] && arguments[0].url) ? arguments[0].url : String(arguments[0] || '');
                                                return origFetch.apply(this, arguments).then(function(response) {
                                                    try {
                                                        var clone = response.clone();
                                                        clone.text().then(function(bodyText) {
                                                            if (!bodyText) return;
                                                            if (reqUrl.indexOf('/v1/account/login') !== -1) {
                                                                var data = JSON.parse(bodyText);
                                                                if (data && data.sessionToken) {
                                                                    window._fxaPendingSession = data.sessionToken;
                                                                    if (data.verified === true) {
                                                                        deliverSession(window._fxaPendingEmail, data.sessionToken);
                                                                    }
                                                                }
                                                            } else if (reqUrl.indexOf('/v1/session/verify_code') !== -1 ||
                                                                       reqUrl.indexOf('/v1/totp/verify') !== -1 ||
                                                                       reqUrl.indexOf('/v1/recovery_email/verify_code') !== -1) {
                                                                if (response.ok && window._fxaPendingSession) {
                                                                    deliverSession(window._fxaPendingEmail, window._fxaPendingSession);
                                                                } else if (response.ok) {
                                                                    setTimeout(inspectFxaStorage, 300);
                                                                }
                                                            }
                                                        }).catch(function(){});
                                                    } catch (e) {}
                                                    return response;
                                                });
                                            };
                                        }

                                        document.addEventListener('input', function(e) {
                                            if (e.target && (e.target.type === 'email' || e.target.name === 'email')) {
                                                window._fxaPendingEmail = e.target.value || '';
                                            }
                                        }, true);

                                        setInterval(inspectFxaStorage, 900);
                                        inspectFxaStorage();
                                    })();
                                """.trimIndent()

                                webChromeClient = object : WebChromeClient() {
                                    override fun onProgressChanged(view: WebView?, newProgress: Int) {
                                        pageProgress = newProgress
                                        isLoading = newProgress < 100
                                        if (newProgress >= 30) {
                                            view?.evaluateJavascript(fxaHookScript, null)
                                        }
                                    }
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                                        isLoading = true
                                        if (pendingFirefoxWebViewSessionReset) {
                                            pendingFirefoxWebViewSessionReset = false
                                            view?.evaluateJavascript(
                                                "try{localStorage.removeItem('__fxa_storage.accounts');localStorage.removeItem('__fxa_storage.currentAccountUid');sessionStorage.clear();}catch(e){}",
                                                null
                                            )
                                        }
                                        view?.evaluateJavascript(fxaHookScript, null)
                                    }

                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        isLoading = false
                                        view?.evaluateJavascript(fxaHookScript, null)
                                    }

                                    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                        return false
                                    }
                                }

                                if (proxyReady) {
                                    loadUrl(url)
                                }
                            }
                        },
                        update = { view ->
                            if (proxyReady && view.url.isNullOrBlank()) {
                                view.loadUrl(url)
                            }
                        }
                    )
                }
            }
        }
    }
}
