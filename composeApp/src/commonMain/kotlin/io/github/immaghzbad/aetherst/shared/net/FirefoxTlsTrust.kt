package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertPathBuilderException
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CertificateRevokedException
import java.security.cert.X509Certificate
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.StandardConstants
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedTrustManager

/**
 * Official GlobalSign cross-signed intermediate certificate (`r5e46cross2019.crt`):
 * Subject: CN=GlobalSign Root E46, O=GlobalSign nv-sa, C=BE
 * Issuer:  CN=GlobalSign, O=GlobalSign, OU=GlobalSign ECC Root CA - R5
 * Valid:   2019-11-20 to 2038-01-19 (ECC P-384, SHA-256: 0f1554c2...cd3c6c1b)
 *
 * Used strictly as an UNTRUSTED intermediate candidate when the device's system CA store
 * does not yet include `GlobalSign Root E46` (Android < 14 / un-updated OEM trust stores),
 * allowing the platform TrustManager to validate up to the built-in `GlobalSign ECC Root CA - R5`
 * TrustAnchor without adding any custom TrustAnchor or relaxing certificate/hostname checks.
 */
private const val GLOBALSIGN_R5_E46_CROSS_SHA256 =
    "0f1554c2fd591b0256a608e1c136a837e7a6e041561ee08a911b2afdcd3c6c1b"

private const val GLOBALSIGN_R5_E46_CROSS_PEM =
    "-----BEGIN CERTIFICATE-----\n" +
        "MIIC+DCCAn+gAwIBAgIQdai61XOlIHXSkEohAa7VYDAKBggqhkjOPQQDAzBQMSQw\n" +
        "IgYDVQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0gUjUxEzARBgNVBAoTCkds\n" +
        "b2JhbFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMTkxMTIwMDAwMDAwWhcN\n" +
        "MzgwMTE5MDAwMDAwWjBGMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2ln\n" +
        "biBudi1zYTEcMBoGA1UEAxMTR2xvYmFsU2lnbiBSb290IEU0NjB2MBAGByqGSM49\n" +
        "AgEGBSuBBAAiA2IABJwOsc+36J5Sd3U0+qVGp60yGTK0B6knypS7DNIKEMfaibCX\n" +
        "DHATCQGO2OpH6r6ygCvN/CgN26y8pIY37XAIAHXqkwt7LlKcI2gjBkPski9ThNv7\n" +
        "RxQH6F+UZ13JeoE8IKOCASYwggEiMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8E\n" +
        "BTADAQH/MB0GA1UdDgQWBBQxCpCPtsad0kRLgLWi5h+xEk8blTAfBgNVHSMEGDAW\n" +
        "gBQ95ilIm+oHyiFESibebt7Sg9CfWTA+BggrBgEFBQcBAQQyMDAwLgYIKwYBBQUH\n" +
        "MAGGImh0dHA6Ly9vY3NwMi5nbG9iYWxzaWduLmNvbS9yb290cjUwNgYDVR0fBC8w\n" +
        "LTAroCmgJ4YlaHR0cDovL2NybC5nbG9iYWxzaWduLmNvbS9yb290LXI1LmNybDBH\n" +
        "BgNVHSAEQDA+MDwGBFUdIAAwNDAyBggrBgEFBQcCARYmaHR0cHM6Ly93d3cuZ2xv\n" +
        "YmFsc2lnbi5jb20vcmVwb3NpdG9yeS8wCgYIKoZIzj0EAwMDZwAwZAIwdcO2G9mq\n" +
        "2xNIKGBzXe9VuAQRDjgxz+n/YyUHZsLrTXi3eljceYiw7PSPzqk+Q3m1AjAv/kua\n" +
        "GEx9TzT1Y58y0bahUa1yexla9zlt47OuPWuSUMVZ3XSxpHdSBDH1wrZUdNg=\n" +
        "-----END CERTIFICATE-----"

private val globalSignR5E46CrossIntermediate: X509Certificate? by lazy {
    runCatching {
        val factory = CertificateFactory.getInstance("X.509")
        val cert = factory.generateCertificate(
            ByteArrayInputStream(GLOBALSIGN_R5_E46_CROSS_PEM.toByteArray(Charsets.US_ASCII))
        ) as X509Certificate
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded)
            .joinToString("") { "%02x".format(it) }
        require(sha256 == GLOBALSIGN_R5_E46_CROSS_SHA256) { "Cross-cert fingerprint mismatch" }
        require(cert.basicConstraints >= 0) { "Cross-cert is not a CA" }
        require(cert.issuerX500Principal != cert.subjectX500Principal) { "Cross-cert must not be self-signed" }
        cert
    }.getOrNull()
}

internal expect fun createFirefoxPlatformTrustManager(): X509ExtendedTrustManager

internal expect fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager>

/**
 * Distinguishes actual X.509 certificate / hostname / trust-anchor failures (never retried)
 * from transient TLS transport / TCP handshake interruptions over proxy tunnels (safe to retry).
 */
internal fun isCertificateVerificationFailure(error: Throwable?): Boolean {
    var current = error
    val visited = HashSet<Throwable>()
    while (current != null && visited.add(current)) {
        if (current is CertificateException ||
            current is CertPathValidatorException ||
            current is CertPathBuilderException ||
            current is SSLPeerUnverifiedException
        ) {
            return true
        }
        val msg = current.message.orEmpty().lowercase()
        if (msg.contains("certificate") ||
            msg.contains("certpath") ||
            msg.contains("trust anchor") ||
            msg.contains("certification path") ||
            msg.contains("subjectaltname") ||
            msg.contains("hostname") ||
            msg.contains("pkix path") ||
            msg.contains("unknown_ca") ||
            msg.contains("bad_certificate") ||
            msg.contains("expired") ||
            msg.contains("revoked") ||
            msg.contains("self signed") ||
            msg.contains("self-signed")
        ) {
            return true
        }
        current = current.cause
    }
    return false
}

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

internal fun isMissingTrustAnchorFailure(error: Throwable): Boolean {
    var hasTrustAnchorGap = false
    var current: Throwable? = error
    val visited = HashSet<Throwable>()
    while (current != null && visited.add(current)) {
        if (current is CertificateExpiredException ||
            current is CertificateNotYetValidException ||
            current is CertificateRevokedException ||
            current is SSLPeerUnverifiedException
        ) {
            return false
        }
        val msg = current.message.orEmpty().lowercase()
        if (msg.contains("subjectaltname") ||
            msg.contains("hostname") ||
            msg.contains("blocklisted") ||
            msg.contains("revoked") ||
            msg.contains("expired") ||
            msg.contains("not yet valid")
        ) {
            return false
        }
        if (current is CertPathValidatorException ||
            current is CertPathBuilderException ||
            msg.contains("trust anchor for certification path not found") ||
            msg.contains("unable to find valid certification path") ||
            msg.contains("no trusted certificate found")
        ) {
            hasTrustAnchorGap = true
        }
        current = current.cause
    }
    return hasTrustAnchorGap
}

internal fun buildGlobalSignE46ViaR5CrossChain(chain: Array<out X509Certificate>): Array<X509Certificate>? {
    if (chain.isEmpty()) return null
    val crossCert = globalSignR5E46CrossIntermediate ?: return null
    if (runCatching { crossCert.checkValidity() }.isFailure) return null
    if (chain.any { it.encoded.contentEquals(crossCert.encoded) }) return null

    val e46Principal = crossCert.subjectX500Principal
    val e46Spki = crossCert.publicKey.encoded

    val hasCertIssuedByE46 = chain.any {
        it.issuerX500Principal == e46Principal && it.subjectX500Principal != e46Principal
    }
    if (!hasCertIssuedByE46) return null

    // If the server sent self-signed GlobalSign Root E46 at the tail, verify it matches E46 SPKI
    // before replacing that untrusted self-signed root with the R5->E46 cross-signed intermediate.
    val selfSignedE46Mismatched = chain.any {
        it.subjectX500Principal == e46Principal &&
            it.issuerX500Principal == e46Principal &&
            !it.publicKey.encoded.contentEquals(e46Spki)
    }
    if (selfSignedE46Mismatched) return null

    val filtered = chain.filterNot {
        it.subjectX500Principal == e46Principal && it.issuerX500Principal == e46Principal
    }
    return (filtered + crossCert).toTypedArray()
}

internal fun verifyPeerCertificateHostname(expectedHost: String, cert: X509Certificate?): Boolean {
    if (cert == null) return false
    val host = expectedHost.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
    if (host.isEmpty()) return false

    val isIpLiteral = host.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || host.contains(':')
    val sans = runCatching { cert.subjectAlternativeNames }.getOrNull().orEmpty()
    if (isIpLiteral) {
        val targetAddr = runCatching { java.net.InetAddress.getByName(host) }.getOrNull() ?: return false
        return sans.any { entry ->
            val type = (entry.getOrNull(0) as? Number)?.toInt()
            if (type != 7) return@any false
            val sanIpStr = entry.getOrNull(1) as? String ?: return@any false
            runCatching { java.net.InetAddress.getByName(sanIpStr) == targetAddr }.getOrDefault(false)
        }
    }

    val dnsSans = sans.mapNotNull { entry ->
        val type = (entry.getOrNull(0) as? Number)?.toInt()
        if (type == 2) (entry.getOrNull(1) as? String)?.trim()?.trimEnd('.')?.lowercase(java.util.Locale.ROOT) else null
    }.filter { it.isNotEmpty() }

    if (dnsSans.isEmpty()) return false
    return dnsSans.any { pattern -> matchStrictRfc6125Hostname(host, pattern) }
}

internal fun matchStrictRfc6125Hostname(host: String, pattern: String): Boolean {
    val cleanHost = host.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
    val cleanPattern = pattern.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
    if (cleanHost.isEmpty() || cleanPattern.isEmpty()) return false
    if (!cleanPattern.contains('*')) {
        return cleanHost == cleanPattern
    }
    // RFC 6125 6.4.3: allow only a single complete leftmost wildcard label `*.domain.tld`
    if (!cleanPattern.startsWith("*.")) return false
    val suffix = cleanPattern.substring(2)
    if (suffix.isEmpty() || suffix.contains('*') || suffix.startsWith('.')) return false
    // Must include at least two labels after wildcard (`*.m1.fastly-masque.net`, never `*.com`)
    if (!suffix.contains('.')) return false
    val expectedTail = ".$suffix"
    if (!cleanHost.endsWith(expectedTail)) return false
    val firstLabel = cleanHost.removeSuffix(expectedTail)
    return firstLabel.isNotEmpty() && !firstLabel.contains('.')
}

internal fun verifySessionPeerHostname(expectedHost: String, session: SSLSession?): Boolean {
    if (session == null) return false
    val leaf = runCatching { session.peerCertificates.firstOrNull() as? X509Certificate }.getOrNull()
    return verifyPeerCertificateHostname(expectedHost, leaf)
}

internal inline fun verifyServerChainWithE46Bridge(
    chain: Array<out X509Certificate>,
    authType: String,
    host: String,
    platformLabel: String,
    verify: (Array<X509Certificate>) -> Unit
) {
    val typedChain = Array(chain.size) { chain[it] }
    try {
        verify(typedChain)
    } catch (primaryErr: CertificateException) {
        val bridgedChain = if (isMissingTrustAnchorFailure(primaryErr)) {
            buildGlobalSignE46ViaR5CrossChain(chain)
        } else {
            null
        }
        if (bridgedChain != null) {
            try {
                verify(bridgedChain)
                LogRepository.i(
                    "[FirefoxVpn] $platformLabel verified $host using official GlobalSign Root E46-by-R5 cross-signed intermediate",
                    "FirefoxVpn"
                )
                return
            } catch (bridgeErr: CertificateException) {
                LogRepository.e(
                    "[FirefoxVpn] $platformLabel rejected server chain for host=$host (authType=$authType) even via R5->E46 intermediate: " +
                        "${formatCertChainSummary(bridgedChain)}; cause=${bridgeErr.message}",
                    "FirefoxVpn"
                )
                throw bridgeErr
            }
        }
        LogRepository.e(
            "[FirefoxVpn] $platformLabel rejected server chain for host=$host (authType=$authType): " +
                "${formatCertChainSummary(chain)}; cause=${primaryErr.message}",
            "FirefoxVpn"
        )
        throw primaryErr
    }
}
