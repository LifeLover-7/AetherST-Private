package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.platform.Bridge

/**
 * Coordinates explicit Firefox VPN sign-out and account switching without stopping Layer-1 Aether
 * or wiping unrelated application settings/cookies.
 */
object FirefoxVpnAccountManager {
    fun clearedConfig(current: AetherConfig): AetherConfig =
        current.copy(
            firefoxVpnAccount = "",
            firefoxVpnToken = ""
        )

    fun performSignOutCleanup(
        stopFirefoxExitOnly: () -> Unit = { Bridge.stopFirefoxVpnExitOnly?.invoke() },
        clearWebViewSession: () -> Unit = { Bridge.clearFirefoxWebViewSession?.invoke() },
        clearHttpSessionState: () -> Unit = { FirefoxVpnExitTunnel.clearCachedSessionState() }
    ) {
        runCatching { stopFirefoxExitOnly() }
        ActiveProxyProvider.firefoxVpnPort = null
        runCatching { clearHttpSessionState() }
        runCatching { clearWebViewSession() }
        LogRepository.i("[FirefoxVpn] Signed out current Firefox account cleanly; country/port prefs and Layer-1 preserved", "FirefoxVpn")
    }

    fun signOut(
        repo: AetherConfigRepository,
        stopFirefoxExitOnly: () -> Unit = { Bridge.stopFirefoxVpnExitOnly?.invoke() },
        clearWebViewSession: () -> Unit = { Bridge.clearFirefoxWebViewSession?.invoke() },
        clearHttpSessionState: () -> Unit = { FirefoxVpnExitTunnel.clearCachedSessionState() }
    ): AetherConfig {
        performSignOutCleanup(
            stopFirefoxExitOnly = stopFirefoxExitOnly,
            clearWebViewSession = clearWebViewSession,
            clearHttpSessionState = clearHttpSessionState
        )
        val cleared = clearedConfig(repo.config.value)
        repo.updateConfig(cleared)
        return cleared
    }
}
