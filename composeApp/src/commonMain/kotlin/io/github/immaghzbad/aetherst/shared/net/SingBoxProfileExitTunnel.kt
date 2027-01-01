package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyLinks
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyProfile
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Layer-2 exit that runs a sing-box outbound built from a share-link profile (VLESS / VMess /
 * Trojan / Shadowsocks / Hysteria2 / TUIC) behind a local SOCKS5 inbound.
 *
 * TCP-based outbounds are first tried through a `socks` outbound that points at the Layer-1
 * SOCKS5 proxy (secondary tunnel chained behind the primary WARP/Aether tunnel). If that cannot
 * complete exit verification, the same profile is retried dialing its server directly — the way
 * an ordinary Xray/VLESS client connects — so configs whose server is only reachable outside the
 * Layer-1 path (or whose Layer-1 egress is filtered by the server) still work. Either way the
 * exit traffic itself always leaves through the profile's own outbound; the probe's exit IP is
 * accepted as-is because sing-box has no route to the Layer-1 outbound except as a transport.
 *
 * Profiles are tried in the supplied order (selected profile first, then the rest) as a simple
 * failover group.
 */
class SingBoxProfileExitTunnel(
    private val profiles: List<SingBoxProxyProfile>,
    private val binaryPath: String? = null,
    private val workingDir: String? = null,
    private val primarySocksHost: String = "127.0.0.1",
    private val primarySocksPort: Int = 2020,
    val localListenPort: Int = 10807,
    private val verifyBudgetMs: Long = 12_000L,
    private val directVerifyBudgetMs: Long = 6_000L,
    private val onUnhealthy: ((String) -> Unit)? = null
) {
    private val isRunning = AtomicBoolean(false)
    @Volatile private var process: Process? = null
    @Volatile private var logThread: Thread? = null
    @Volatile private var configFile: File? = null

    @Volatile
    var verifiedExitIp: String? = null
        private set

    @Volatile
    var selectedProfile: SingBoxProxyProfile? = null
        private set

    @Volatile
    var lastErrorMessage: String? = null
        private set

    fun isHealthy(): Boolean = isRunning.get() && isPortListening("127.0.0.1", localListenPort)

    fun start(): Boolean {
        if (isRunning.get() && isHealthy()) return true
        stop()
        isRunning.set(true)
        verifiedExitIp = null
        selectedProfile = null
        lastErrorMessage = null

        val workDirStr = workingDir ?: runCatching {
            val home = System.getProperty("user.home") ?: "."
            File(home, ".aether").apply { mkdirs() }.absolutePath
        }.getOrDefault(".")
        val workDir = File(workDirStr).apply { mkdirs() }
        val singBoxBin = binaryPath?.takeIf { File(it).exists() }
        if (singBoxBin == null) {
            lastErrorMessage = "sing-box binary not found"
            LogRepository.e("[ProxyExit] $lastErrorMessage", "ProxyExit")
            isRunning.set(false)
            return false
        }
        val candidates = profiles.filter { it.isValid() }
        if (candidates.isEmpty()) {
            lastErrorMessage = "No valid proxy profile saved"
            LogRepository.e("[ProxyExit] $lastErrorMessage", "ProxyExit")
            isRunning.set(false)
            return false
        }
        val layer1Ready = isPortListening(primarySocksHost, primarySocksPort)
        if (!layer1Ready) {
            // A direct fallback does not need Layer-1 at all; keep going instead of failing fast.
            LogRepository.w(
                "[ProxyExit] Layer-1 Aether proxy ($primarySocksHost:$primarySocksPort) is not listening; proxy profiles will be dialed directly",
                "ProxyExit"
            )
        }

        LogRepository.i(
            "[ProxyExit] Layer-2 proxy startup started (profiles=${candidates.size}, first=${candidates.first().name}, Layer-1=$primarySocksHost:$primarySocksPort ready=$layer1Ready)",
            "ProxyExit"
        )
        var lastFailure = "No proxy profile could be verified"
        for (candidate in candidates) {
            if (!isRunning.get()) break
            // Transport order: chained through Layer-1 first when possible (the proxy server never
            // sees the real client IP), then direct as a fallback. QUIC-based protocols (Hysteria2,
            // TUIC) cannot use the TCP SOCKS chain and always dial directly.
            val transports = transportPlan(candidate, layer1Ready)
            val outbound = candidate.outboundObject()
            val configuredSni = outbound?.let { SingBoxProxyLinks.tlsServerName(it) }
            val sniVariants = sniVariantsFor(outbound?.let { SingBoxProxyLinks.suggestedAltSni(it) })
            LogRepository.i(
                "[ProxyExit] Profile '${candidate.name}' outbound=${outbound?.let { SingBoxProxyLinks.describeOutboundForLog(it) } ?: "(invalid)"}",
                "ProxyExit"
            )
            for (chainViaLayer1 in transports) {
                for (sniVariant in sniVariants) {
                    if (!isRunning.get()) break
                    val transportLabel = if (chainViaLayer1) "layer1" else "direct"
                    val sniLabel = sniVariant.label
                    val cfgJson = SingBoxProxyLinks.buildSingBoxConfig(
                        localListenPort, primarySocksHost, primarySocksPort, candidate, chainViaLayer1,
                        sniOverride = sniVariant.serverName
                    )
                    if (cfgJson == null) {
                        lastFailure = "Profile '${candidate.name}' has invalid outbound configuration"
                        continue
                    }
                    // Stop any previous attempt first: stopChildProcessOnly() deletes the last config
                    // file, so it must run BEFORE the new config is written (otherwise sing-box is
                    // launched with a path that no longer exists).
                    stopChildProcessOnly()
                    val file = File(workDir, "singbox-proxy-${candidate.id}-$transportLabel-$sniLabel.json")
                    try {
                        file.writeText(cfgJson)
                    } catch (e: Exception) {
                        lastFailure = "Could not write sing-box config (${e.javaClass.simpleName}): ${e.message}"
                        LogRepository.e("[ProxyExit] $lastFailure", "ProxyExit")
                        continue
                    }
                    configFile = file
                    LogRepository.i(
                        "[ProxyExit] Trying profile '${candidate.name}' (${candidate.protocol} ${candidate.host}:${candidate.port}) " +
                            "transport=$transportLabel sni=$sniLabel (${sniVariant.serverName ?: configuredSni ?: candidate.host}) " +
                            "config=${file.absolutePath}",
                        "ProxyExit"
                    )
                    val startedNs = System.nanoTime()
                    val budgetMs = if (chainViaLayer1) verifyBudgetMs else directVerifyBudgetMs
                    if (launchAndVerify(singBoxBin, file, workDir, candidate, "$transportLabel/$sniLabel", budgetMs)) {
                        LogRepository.i(
                            "[ProxyExit] Layer-2 proxy connected via '${candidate.name}' (transport=$transportLabel, sni=$sniLabel) " +
                                "-> Exit IP: $verifiedExitIp in ${(System.nanoTime() - startedNs) / 1_000_000}ms",
                            "ProxyExit"
                        )
                        return true
                    }
                    lastFailure = (lastErrorMessage ?: "Profile '${candidate.name}' failed") +
                        " (transport=$transportLabel, sni=$sniLabel)"
                    LogRepository.w("[ProxyExit] Profile '${candidate.name}' failed: $lastFailure", "ProxyExit")
                    stopChildProcessOnly()
                }
            }
        }
        lastErrorMessage = lastFailure
        isRunning.set(false)
        return false
    }

    private fun launchAndVerify(
        singBoxBin: String,
        cfgFile: File,
        workDir: File,
        profile: SingBoxProxyProfile,
        transportLabel: String,
        budgetMs: Long
    ): Boolean {
        return try {
            if (!isRunning.get()) return false
            if (!cfgFile.exists()) {
                lastErrorMessage = "sing-box config file is missing: ${cfgFile.absolutePath}"
                return false
            }
            val pb = ProcessBuilder(listOf(singBoxBin, "run", "-c", cfgFile.absolutePath))
            pb.directory(workDir)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            process = proc
            val recentLines = java.util.Collections.synchronizedList(mutableListOf<String>())
            logThread = Thread({
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            synchronized(recentLines) {
                                if (recentLines.size >= 15) recentLines.removeAt(0)
                                recentLines.add(line)
                            }
                            if (line.contains("ERROR", ignoreCase = true) || line.contains("FATAL", ignoreCase = true)) {
                                LogRepository.e("[ProxyExitCore] $line", "ProxyExit")
                            } else {
                                LogRepository.i("[ProxyExitCore] $line", "ProxyExit")
                            }
                        }
                    }
                } catch (_: Exception) {}
            }, "ProxyExit-Logger").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + budgetMs
            var nextProbeAt = 0L
            var probeCount = 0
            var lastProbeSummary = "local SOCKS listener did not become ready"
            while (isRunning.get() && System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) {
                    runCatching { logThread?.join(400) }
                    val exitCode = runCatching { proc.exitValue() }.getOrNull()
                    val tail = synchronized(recentLines) { recentLines.takeLast(4).joinToString(" | ") }
                    lastErrorMessage = "sing-box exited early (exitCode=$exitCode)${if (tail.isNotEmpty()) ": $tail" else ""}"
                    return false
                }
                val now = System.currentTimeMillis()
                if (now >= nextProbeAt && isPortListening("127.0.0.1", localListenPort)) {
                    nextProbeAt = now + 350L
                    probeCount++
                    val remaining = (deadline - now).coerceAtLeast(1_500L).toInt()
                    val probe = probeExitViaSocks(localListenPort, minOf(3_500, remaining))
                    // Any exit IP returned through the local sing-box SOCKS inbound proves the
                    // profile outbound carries traffic. It must NOT be filtered by IP range or
                    // country: an ordinary VLESS/VMess server behind Cloudflare WARP (or an
                    // Iranian relay with a foreign exit) legitimately reports 104.28.x.x or IR,
                    // and sing-box's route has no path to the Layer-1 outbound except as transport.
                    if (probe.ip != null) {
                        verifiedExitIp = probe.ip
                        selectedProfile = profile
                        LogRepository.i(
                            "[ProxyExit] Exit verification passed via '${profile.name}' (transport=$transportLabel, " +
                                "probe #$probeCount): ${probe.ip} (${probe.country.ifBlank { "?" }})",
                            "ProxyExit"
                        )
                        return true
                    }
                    lastProbeSummary = probe.failure ?: "exit probe returned no IP"
                    LogRepository.w(
                        "[ProxyExit] Probe #$probeCount failed via '${profile.name}' (transport=$transportLabel): $lastProbeSummary",
                        "ProxyExit"
                    )
                }
                Thread.sleep(120)
            }
            if (proc.isAlive) {
                lastErrorMessage = "sing-box stayed alive on port $localListenPort but exit verification timed out " +
                    "(probes=$probeCount, last=$lastProbeSummary)"
                LogRepository.e("[ProxyExit] $lastErrorMessage", "ProxyExit")
            }
            false
        } catch (e: Exception) {
            lastErrorMessage = "Proxy exit launch failed (${e.javaClass.simpleName}): ${e.message}"
            false
        }
    }

    private data class ExitProbe(val ip: String? = null, val country: String = "", val failure: String? = null)

    private fun probeExitViaSocks(socksPort: Int, timeoutMs: Int): ExitProbe {
        if (!isRunning.get()) return ExitProbe(failure = "tunnel stopped")
        val host = "www.cloudflare.com"
        return try {
            Socket().use { proxySocket ->
                proxySocket.soTimeout = timeoutMs
                proxySocket.tcpNoDelay = true
                proxySocket.connect(InetSocketAddress("127.0.0.1", socksPort), timeoutMs.coerceAtMost(2500))
                val input = DataInputStream(proxySocket.getInputStream())
                val output = proxySocket.getOutputStream()
                output.write(byteArrayOf(0x05, 0x01, 0x00))
                output.flush()
                if (input.readUnsignedByte() != 0x05 || input.readUnsignedByte() != 0x00) {
                    return ExitProbe(failure = "SOCKS greeting rejected")
                }
                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                val request = byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) +
                    hostBytes + byteArrayOf(0x01, 0xBB.toByte())
                output.write(request)
                output.flush()
                val response = ByteArray(4)
                readFully(input, response)
                if (response[0].toInt() != 0x05 || response[1].toInt() != 0x00) {
                    return ExitProbe(failure = "SOCKS CONNECT rejected (rep=${response[1].toInt() and 0xFF})")
                }
                when (response[3].toInt() and 0xFF) {
                    0x01 -> readFully(input, ByteArray(6))
                    0x03 -> {
                        val len = input.read()
                        if (len < 0) return ExitProbe(failure = "SOCKS reply truncated")
                        readFully(input, ByteArray(len + 2))
                    }
                    0x04 -> readFully(input, ByteArray(18))
                    else -> return ExitProbe(failure = "SOCKS reply has invalid address type")
                }
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSocket = factory.createSocket(proxySocket, host, 443, true) as SSLSocket
                sslSocket.use { ssl ->
                    ssl.soTimeout = timeoutMs.coerceAtMost(3500)
                    val parameters = ssl.sslParameters
                    parameters.serverNames = listOf(SNIHostName(host))
                    parameters.endpointIdentificationAlgorithm = "HTTPS"
                    ssl.sslParameters = parameters
                    ssl.startHandshake()
                    val requestText = "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                        "Host: $host\r\n" +
                        "User-Agent: AetherST/2.5.2 (proxy-exit-check)\r\n" +
                        "Connection: close\r\n\r\n"
                    ssl.outputStream.write(requestText.toByteArray(Charsets.US_ASCII))
                    ssl.outputStream.flush()
                    val reader = BufferedReader(InputStreamReader(ssl.inputStream, Charsets.US_ASCII))
                    val statusLine = reader.readLine() ?: return ExitProbe(failure = "empty HTTPS response")
                    if (!statusLine.contains(" 200")) {
                        return ExitProbe(failure = "HTTPS trace status: ${statusLine.take(60)}")
                    }
                    var ip = ""
                    var loc = ""
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.startsWith("ip=")) ip = line.substringAfter("ip=").trim()
                        if (line.startsWith("loc=")) loc = line.substringAfter("loc=").trim()
                    }
                    if (ip.isBlank()) ExitProbe(failure = "trace response has no ip=")
                    else ExitProbe(ip = ip, country = loc)
                }
            }
        } catch (e: Exception) {
            ExitProbe(failure = "${e.javaClass.simpleName}: ${e.message ?: "no message"}")
        }
    }

    private fun readFully(input: DataInputStream, buf: ByteArray) {
        var offset = 0
        while (offset < buf.size) {
            val read = input.read(buf, offset, buf.size - offset)
            if (read < 0) throw java.io.EOFException("EOF")
            offset += read
        }
    }

    private fun stopChildProcessOnly() {
        runCatching { logThread?.interrupt() }
        logThread = null
        runCatching { process?.destroy() }
        process = null
        runCatching { configFile?.delete() }
        configFile = null
    }

    /** Stops the tunnel process. Safe to call from any thread and from Android's main thread. */
    fun stop() {
        isRunning.set(false)
        stopChildProcessOnly()
    }

    private fun isPortListening(host: String, port: Int): Boolean = runCatching {
        Socket().use { it.connect(InetSocketAddress(host, port), 250); true }
    }.getOrDefault(false)

    companion object {
        /**
         * Transport attempts for one profile: chained through Layer-1 first when the protocol and
         * Layer-1 support it, then direct as a fallback. QUIC-based protocols always dial directly.
         */
        internal fun transportPlan(profile: SingBoxProxyProfile, layer1Ready: Boolean): List<Boolean> = when {
            !profile.supportsLayer1Detour() -> listOf(false)
            layer1Ready -> listOf(true, false)
            else -> listOf(false)
        }

        /**
         * SNI attempts for a profile: the TLS server name stored in the outbound first (the
         * server address when the link has no explicit `sni`), then the WS/HTTP `Host` value as
         * an alternate. Some servers close the TLS handshake when SNI is an unknown CDN host,
         * while CDN-fronted ones close it when SNI is the bare server address — trying both
         * covers either kind of link.
         */
        internal fun sniVariantsFor(altSni: String?): List<SniVariant> {
            val variants = ArrayList<SniVariant>(2)
            variants.add(SniVariant("default", null))
            altSni?.takeIf { it.isNotBlank() }?.let { variants.add(SniVariant("host", it)) }
            return variants
        }
    }

    internal data class SniVariant(val label: String, val serverName: String?)
}
