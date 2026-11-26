package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.runtime.Composable

@Composable
expect fun ProtonVpnWebView(
    url: String,
    onConfigExtracted: (String) -> Unit,
    importedCount: Int = 0,
    feedbackMessage: String? = null,
    feedbackIsError: Boolean = false,
    feedbackSequence: Int = 0,
    onClose: () -> Unit
)

@Composable
expect fun FirefoxVpnWebView(
    url: String,
    onTokenExtracted: (email: String, sessionOrOAuthToken: String) -> Unit,
    onClose: () -> Unit
)
