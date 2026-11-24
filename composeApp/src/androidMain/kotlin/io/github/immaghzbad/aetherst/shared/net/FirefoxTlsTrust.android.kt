package io.github.immaghzbad.aetherst.shared.net

import android.net.http.X509TrustManagerExtensions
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
import javax.net.ssl.X509TrustManager

internal actual fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager> {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val delegate = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        ?: throw IllegalStateException("Android system X509TrustManager is unavailable")
    val extensions = X509TrustManagerExtensions(delegate)
    val extendedDelegate = delegate as? X509ExtendedTrustManager

    val trustManager = object : X509ExtendedTrustManager() {
        private fun verifyServerChainWithHost(chain: Array<out X509Certificate>?, authType: String?, host: String) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            val typedChain = Array(chain.size) { chain[it] }
            try {
                extensions.checkServerTrusted(typedChain, authType, host)
            } catch (e: CertificateException) {
                LogRepository.e(
                    "[FirefoxVpn] Android system CA rejected server chain for host=$host (authType=$authType): " +
                        "${formatCertChainSummary(chain)}; cause=${e.message}",
                    "FirefoxVpn"
                )
                throw e
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            val sslSocket = socket as? SSLSocket
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLSocket")
            val session = sslSocket.handshakeSession ?: sslSocket.session
            val host = resolveVerifiedSessionHost(session, expectedHost)
                ?: throw CertificateException("Missing or mismatched TLS handshake hostname on Socket (expected=$expectedHost)")
            verifyServerChainWithHost(chain, authType, host)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            val sslEngine = engine
                ?: throw CertificateException("Hostname-aware TLS verification requires SSLEngine")
            val session = sslEngine.handshakeSession ?: sslEngine.session
            val host = resolveVerifiedSessionHost(session, expectedHost)
                ?: throw CertificateException("Missing or mismatched TLS handshake hostname on SSLEngine (expected=$expectedHost)")
            verifyServerChainWithHost(chain, authType, host)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("Hostname-aware TLS verification required; 2-argument checkServerTrusted is disallowed")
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
    return arrayOf(trustManager)
}
