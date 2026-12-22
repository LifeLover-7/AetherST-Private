package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/**
 * One endpoint that answered a real WireGuard Type-1 handshake initiation with a Type-2 response.
 */
data class WgEndpointResult(
    val host: String,
    val port: Int,
    val rttMs: Long
) {
    val endpoint: String get() = "$host:$port"
}

/**
 * In-app WireGuard / WARP / AmneziaWG endpoint scanner (port of the warpscout idea).
 *
 * It sends a spec-compliant Type-1 handshake initiation built with throw-away keys to each
 * `host:port` candidate and keeps the endpoints whose server answers with a Type-2 handshake
 * response, sorted by RTT. Nothing is installed on the device: the responder only keeps a
 * pending session that expires by itself, and the ephemeral keys are discarded.
 *
 * WARP endpoints accept a plain WireGuard handshake even when the client later speaks
 * AmneziaWG obfuscation, so this probe finds usable AmneziaWG/WARP endpoints as well.
 */
object WgPeerScanner {

    /** Cloudflare WARP static public key used by the stock wgcf / AmneziaWG WARP profiles. */
    const val WARP_PUBLIC_KEY: String = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    val defaultPorts: List<Int> = listOf(2408, 500, 1701, 890, 880, 854)

    val defaultHosts: List<String> = listOf(
        "162.159.192.1", "162.159.193.1", "162.159.195.1", "162.159.204.1",
        "188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1"
    )

    fun defaultTargets(): List<Pair<String, Int>> =
        defaultHosts.flatMap { host -> defaultPorts.map { port -> host to port } }

    /**
     * Parses a user supplied list such as `162.159.192.1:2408, 162.159.193.1` into targets.
     * Hosts without a port use [defaultPort]; a bare port list like `2408,500` applies the ports
     * to the last host seen (or to [fallbackHosts] when no host was given).
     */
    fun parseTargets(
        text: String,
        defaultPort: Int = 2408,
        fallbackHosts: List<String> = defaultHosts
    ): List<Pair<String, Int>> {
        val out = LinkedHashSet<Pair<String, Int>>()
        var lastHost: String? = null
        for (raw in text.split(Regex("[\\s,;]+"))) {
            val token = raw.trim()
            if (token.isEmpty()) continue
            val host: String
            val port: Int
            val colon = token.lastIndexOf(':')
            if (colon > 0) {
                host = token.substring(0, colon).trim()
                port = token.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
            } else {
                val asPort = token.toIntOrNull()
                if (asPort != null && asPort in 1..65535) {
                    val hostForPort = lastHost ?: continue
                    out.add(hostForPort to asPort)
                    continue
                }
                host = token
                port = defaultPort
            }
            if (host.isEmpty()) continue
            lastHost = host
            out.add(host to port)
        }
        if (out.isEmpty()) {
            for (raw in text.split(Regex("[\\s,;]+"))) {
                val port = raw.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: continue
                for (host in fallbackHosts) out.add(host to port)
            }
        }
        return out.toList()
    }

    private fun probe(
        host: String,
        port: Int,
        timeoutMs: Int,
        peerPublicKeyBase64: String,
        socksPort: Int?
    ): WgEndpointResult? {
        val privateKey = WireGuardCrypto.encodeBase64(WireGuardCrypto.X25519.generatePrivateKey())
        val outcome = runCatching {
            WireGuardHandshakeProbe.measureOutcome(
                privateKeyBase64 = privateKey,
                peerPublicKeyBase64 = peerPublicKeyBase64,
                host = host,
                port = port,
                timeoutMs = timeoutMs,
                socksPort = socksPort
            )
        }.getOrNull() ?: return null
        if (outcome.rttMs < 0L) return null
        return WgEndpointResult(host, port, outcome.rttMs)
    }

    /**
     * Scans [targets] in parallel batches of [concurrency] and returns reachable endpoints sorted
     * by RTT. [onProgress] is invoked with the number of finished probes and the total.
     */
    suspend fun scan(
        targets: List<Pair<String, Int>>,
        concurrency: Int = 16,
        timeoutMs: Int = 1500,
        peerPublicKeyBase64: String = WARP_PUBLIC_KEY,
        socksPort: Int? = null,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }
    ): List<WgEndpointResult> = withContext(Dispatchers.IO) {
        val total = targets.size
        if (total == 0) return@withContext emptyList()
        var done = 0
        val found = ArrayList<WgEndpointResult>()
        val batchSize = concurrency.coerceIn(1, 64)
        for (chunk in targets.chunked(batchSize)) {
            coroutineScope {
                chunk.map { (host, port) ->
                    async {
                        val result = probe(host, port, timeoutMs, peerPublicKeyBase64, socksPort)
                        synchronized(found) {
                            done++
                            if (result != null) found.add(result)
                            onProgress(done, total)
                        }
                    }
                }.awaitAll()
            }
        }
        LogRepository.i("[WgScan] scanned $total endpoints, ${found.size} answered")
        found.sortedWith(compareBy<WgEndpointResult> { it.rttMs }.thenBy { it.endpoint })
    }
}
