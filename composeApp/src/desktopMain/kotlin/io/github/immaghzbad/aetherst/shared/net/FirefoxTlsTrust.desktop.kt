package io.github.immaghzbad.aetherst.shared.net

import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

private fun loadWindowsRootTrustManager(): X509ExtendedTrustManager? {
    if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) return null
    return runCatching {
        val ks = KeyStore.getInstance("Windows-ROOT")
        ks.load(null, null)
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(ks)
        tmf.trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
    }.getOrNull()
}

private fun buildDesktopCompositeTrustManager(expectedHost: String?): X509ExtendedTrustManager {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val jvmDelegate = tmf.trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
        ?: throw IllegalStateException("System X509ExtendedTrustManager is unavailable")
    val winRootDelegate = loadWindowsRootTrustManager()

    val mergedAcceptedIssuers: Array<X509Certificate> by lazy {
        val list = ArrayList<X509Certificate>(jvmDelegate.acceptedIssuers.size + 64)
        val seen = HashSet<String>()
        for (cert in jvmDelegate.acceptedIssuers) {
            if (seen.add(cert.encoded.contentHashCode().toString() + ":" + cert.subjectX500Principal.name)) {
                list.add(cert)
            }
        }
        winRootDelegate?.acceptedIssuers?.forEach { cert ->
            if (seen.add(cert.encoded.contentHashCode().toString() + ":" + cert.subjectX500Principal.name)) {
                list.add(cert)
            }
        }
        list.toTypedArray()
    }

    fun resolveHost(socket: Socket?, engine: SSLEngine?): String {
        if (expectedHost != null) {
            val session = when {
                socket is SSLSocket -> socket.handshakeSession ?: socket.session
                engine != null -> engine.handshakeSession ?: engine.session
                else -> throw CertificateException("Hostname-aware TLS verification requires SSLSocket or SSLEngine")
            }
            return resolveVerifiedSessionHost(session, expectedHost)
                ?: throw CertificateException("Missing or mismatched TLS handshake hostname (expected=$expectedHost)")
        }
        val session = when {
            socket is SSLSocket -> socket.handshakeSession ?: socket.session
            engine != null -> engine.handshakeSession ?: engine.session
            else -> null
        }
        return session?.peerHost?.takeIf { it.isNotBlank() } ?: "unknown"
    }

    fun verifyWithDelegate(
        delegate: X509ExtendedTrustManager,
        label: String,
        chain: Array<out X509Certificate>,
        authType: String,
        host: String,
        socket: Socket?,
        engine: SSLEngine?
    ) {
        verifyServerChainWithE46Bridge(
            chain = chain,
            authType = authType,
            host = host,
            platformLabel = label
        ) { candidateChain ->
            when {
                socket != null -> delegate.checkServerTrusted(candidateChain, authType, socket)
                engine != null -> delegate.checkServerTrusted(candidateChain, authType, engine)
                else -> delegate.checkServerTrusted(candidateChain, authType)
            }
        }
    }

    return object : X509ExtendedTrustManager() {
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            if (expectedHost != null && socket !is SSLSocket) {
                throw CertificateException("Hostname-aware TLS verification requires SSLSocket")
            }
            val host = resolveHost(socket, null)
            try {
                verifyWithDelegate(jvmDelegate, "System CA", chain, authType, host, socket, null)
            } catch (primaryErr: CertificateException) {
                if (winRootDelegate != null && isMissingTrustAnchorFailure(primaryErr)) {
                    verifyWithDelegate(winRootDelegate, "Windows-ROOT CA", chain, authType, host, socket, null)
                } else {
                    throw primaryErr
                }
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            val sslEngine = engine ?: throw CertificateException("Hostname-aware TLS verification requires SSLEngine")
            val host = resolveHost(null, sslEngine)
            try {
                verifyWithDelegate(jvmDelegate, "System CA", chain, authType, host, null, sslEngine)
            } catch (primaryErr: CertificateException) {
                if (winRootDelegate != null && isMissingTrustAnchorFailure(primaryErr)) {
                    verifyWithDelegate(winRootDelegate, "Windows-ROOT CA", chain, authType, host, null, sslEngine)
                } else {
                    throw primaryErr
                }
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            if (expectedHost != null) {
                throw CertificateException("Hostname-aware TLS verification required; 2-argument checkServerTrusted is disallowed")
            }
            if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                throw CertificateException("Missing certificate chain or authType for TLS verification")
            }
            val host = "https-client"
            try {
                verifyWithDelegate(jvmDelegate, "System CA", chain, authType, host, null, null)
            } catch (primaryErr: CertificateException) {
                if (winRootDelegate != null && isMissingTrustAnchorFailure(primaryErr)) {
                    verifyWithDelegate(winRootDelegate, "Windows-ROOT CA", chain, authType, host, null, null)
                } else {
                    throw primaryErr
                }
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            jvmDelegate.checkClientTrusted(chain, authType, socket)
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            jvmDelegate.checkClientTrusted(chain, authType, engine)
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("2-argument checkClientTrusted is disallowed")
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = mergedAcceptedIssuers
    }
}

internal actual fun createFirefoxPlatformTrustManager(): X509ExtendedTrustManager =
    buildDesktopCompositeTrustManager(expectedHost = null)

internal actual fun createFirefoxEdgeTrustManagers(expectedHost: String): Array<TrustManager> =
    arrayOf(buildDesktopCompositeTrustManager(expectedHost = expectedHost))
