package io.github.immaghzbad.aetherst.shared.net

import android.net.http.X509TrustManagerExtensions
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

private fun buildAndroidTrustManager(expectedHost: String?): X509ExtendedTrustManager {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val delegate = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        ?: throw IllegalStateException("Android system X509TrustManager is unavailable")
    val extensions = X509TrustManagerExtensions(delegate)
    val extendedDelegate = delegate as? X509ExtendedTrustManager

    return object : X509ExtendedTrustManager() {
        private fun verifyServerChainWithHost(chain: Array<out X509Certificate>?, authType: String?, host: String) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            verifyServerChainWithE46Bridge(
                chain = chain,
                authType = authType,
                host = host,
                platformLabel = "Android system CA"
            ) { candidateChain ->
                extensions.checkServerTrusted(candidateChain, authType, host)
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            val sslSocket = socket as? SSLSocket
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLSocket")
            val session = sslSocket.handshakeSession ?: sslSocket.session
            val host = if (expectedHost != null) {
                resolveVerifiedSessionHost(session, expectedHost)
                    ?: throw CertificateException("Missing or mismatched TLS handshake hostname on Socket (expected=$expectedHost)")
            } else {
                session?.peerHost?.takeIf { it.isNotBlank() }
                    ?: throw CertificateException("Missing TLS peerHost on Socket")
            }
            verifyServerChainWithHost(chain, authType, host)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            val sslEngine = engine
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLEngine")
            val session = sslEngine.handshakeSession ?: sslEngine.session
            val host = if (expectedHost != null) {
                resolveVerifiedSessionHost(session, expectedHost)
                    ?: throw CertificateException("Missing or mismatched TLS handshake hostname on SSLEngine (expected=$expectedHost)")
            } else {
                session?.peerHost?.takeIf { it.isNotBlank() }
                    ?: throw CertificateException("Missing TLS peerHost on SSLEngine")
            }
            verifyServerChainWithHost(chain, authType, host)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            if (expectedHost != null) {
                throw CertificateException("Hostname-aware TLS verification required; 2-argument checkServerTrusted is disallowed")
            }
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            verifyServerChainWithE46Bridge(
                chain = chain,
                authType = authType,
                host = "https-client",
                platformLabel = "Android system CA"
            ) { candidateChain ->
                delegate.checkServerTrusted(candidateChain, authType)
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            if (extendedDelegate != null) {
                extendedDelegate.checkClientTrusted(chain, authType, socket)
            } else {
                throw CertificateException("Hostname-aware client TrustManager unavailable")
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            if (extendedDelegate != null) {
                extendedDelegate.checkClientTrusted(chain, authType, engine)
            } else {
                throw CertificateException("Hostname-aware client TrustManager unavailable")
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("2-argument checkClientTrusted is disallowed")
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    }
}

internal actual fun createFirefoxPlatformTrustManager(): X509ExtendedTrustManager =
    buildAndroidTrustManager(expectedHost = null)

internal actual fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager> =
    arrayOf(buildAndroidTrustManager(expectedHost = expectedHost))
