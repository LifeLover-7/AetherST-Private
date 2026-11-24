package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

internal actual fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager> {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val delegate = tmf.trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
        ?: throw IllegalStateException("System X509ExtendedTrustManager is unavailable")

    val trustManager = object : X509ExtendedTrustManager() {
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            val sslSocket = socket as? SSLSocket
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLSocket")
            val session = sslSocket.handshakeSession ?: sslSocket.session
            val host = resolveVerifiedSessionHost(session, expectedHost)
                ?: throw CertificateException("Missing or mismatched TLS handshake hostname on Socket (expected=$expectedHost)")
            try {
                delegate.checkServerTrusted(chain, authType, socket)
            } catch (e: CertificateException) {
                LogRepository.e(
                    "[FirefoxVpn] System CA rejected server chain for host=$host (authType=$authType): " +
                        "${formatCertChainSummary(chain)}; cause=${e.message}",
                    "FirefoxVpn"
                )
                throw e
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            val sslEngine = engine
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLEngine")
            val session = sslEngine.handshakeSession ?: sslEngine.session
            val host = resolveVerifiedSessionHost(session, expectedHost)
                ?: throw CertificateException("Missing or mismatched TLS handshake hostname on SSLEngine (expected=$expectedHost)")
            try {
                delegate.checkServerTrusted(chain, authType, engine)
            } catch (e: CertificateException) {
                LogRepository.e(
                    "[FirefoxVpn] System CA rejected server chain for host=$host (authType=$authType): " +
                        "${formatCertChainSummary(chain)}; cause=${e.message}",
                    "FirefoxVpn"
                )
                throw e
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("Hostname-aware TLS verification required; 2-argument checkServerTrusted is disallowed")
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            delegate.checkClientTrusted(chain, authType, socket)
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            delegate.checkClientTrusted(chain, authType, engine)
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("2-argument checkClientTrusted is disallowed")
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    }
    return arrayOf(trustManager)
}
