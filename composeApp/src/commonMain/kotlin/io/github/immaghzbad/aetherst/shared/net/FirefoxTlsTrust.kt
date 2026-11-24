package io.github.immaghzbad.aetherst.shared.net

import java.security.cert.X509Certificate
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSession
import javax.net.ssl.StandardConstants
import javax.net.ssl.TrustManager

internal expect fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager>

internal fun formatCertChainSummary(chain: Array<out X509Certificate>?): String =
    chain.orEmpty().mapIndexed { index, cert ->
        "#$index subject=${cert.subjectX500Principal.name}; issuer=${cert.issuerX500Principal.name}; " +
            "notBefore=${cert.notBefore.time}; notAfter=${cert.notAfter.time}; sig=${cert.sigAlgName}"
    }.joinToString(" | ")

internal fun resolveVerifiedSessionHost(session: SSLSession?, expectedHost: String): String? {
    if (session == null) return null
    val normalizedExpected = expectedHost.trim().trimEnd('.')
    if (normalizedExpected.isEmpty()) return null

    val sniHost = (session as? ExtendedSSLSession)?.requestedServerNames
        ?.firstOrNull { it.type == StandardConstants.SNI_HOST_NAME }
        ?.let { serverName ->
            (serverName as? SNIHostName)?.asciiName
                ?: String(serverName.encoded, Charsets.US_ASCII)
        }
        ?.trim()
        ?.trimEnd('.')
        ?.takeIf { it.isNotEmpty() }

    val peerHost = session.peerHost
        ?.trim()
        ?.trimEnd('.')
        ?.takeIf { it.isNotEmpty() }

    if (sniHost != null && peerHost != null && !sniHost.equals(peerHost, ignoreCase = true)) {
        return null
    }

    val resolvedHost = sniHost ?: peerHost ?: return null
    if (!resolvedHost.equals(normalizedExpected, ignoreCase = true)) {
        return null
    }
    return resolvedHost
}
