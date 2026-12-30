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
 * Trojan / Shadowsocks / Hysteria2 / TUIC) behind a local SOCKS5/HTTP inbound.
 *
 * TCP-based outbounds dial through a `socks` outbound that points at the Layer-1 SOCKS5 proxy,
 * so the secondary tunnel is always chained behind the primary WARP/Aether tunnel. Profiles are
 * tried in the supplied order (selected profile first, then the rest) as a simple failover group.
 */
class SingBoxProfileExitTunnel(
    private val profiles: List<SingBoxProxyProfile>,
    private val binaryPath: String? = null,
    private val workingDir: String? = null,
    private val primarySocksHost: String = "127.0.0.1",
    private val primarySocksPort: Int = 2020,
    val localListenPort: Int = 10807,
    private val verifyBudgetMs: Long = 12_000L,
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
        if (!isPortListening(primarySocksHost, primarySocksPort)) {
            lastErrorMessage = "Layer-1 Aether proxy ($primarySocksHost:$primarySocksPort) is not ready; chained proxy requires an active Layer-1 tunnel"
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

        LogRepository.i(
            "[ProxyExit] Layer-2 proxy startup started (profiles=${candidates.size}, first=${candidates.first().name}, Layer-1=$primarySocksHost:$primarySocksPort)",
            "ProxyExit"
        )
        var lastFailure = "No proxy profile could be verified"
        for (candidate in candidates) {
            if (!isRunning.get()) break
            val cfgJson = SingBoxProxyLinks.buildSingBoxConfig(localListenPort, primarySocksHost, primarySocksPort, candidate)
            if (cfgJson == null) {
                lastFailure = "Profile '${candidate.name}' has invalid outbound configuration"
                continue
            }
            // Stop any previous attempt first: stopChildProcessOnly() deletes the last config
            // file, so it must run BEFORE the new config is written (otherwise sing-box is
            // launched with a path that no longer exists).
            stopChildProcessOnly()
            val file = File(workDir, "singbox-proxy-${candidate.id}.json")
            try {
                file.writeText(cfgJson)
            } catch (e: Exception) {
                lastFailure = "Could not write sing-box config (${e.javaClass.simpleName}): ${e.message}"
                LogRepository.e("[ProxyExit] $lastFailure", "ProxyExit")
                continue
            }
            configFile = file
            LogRepository.i("[ProxyExit] Trying profile '${candidate.name}' (${candidate.protocol} ${candidate.host}:${candidate.port}) config=${file.absolutePath}", "ProxyExit")
            val startedNs = System.nanoTime()
            if (launchAndVerify(singBoxBin, file, workDir, candidate)) {
                LogRepository.i(
                    "[ProxyExit] Layer-2 proxy connected via '${candidate.name}' -> Exit IP: $verifiedExitIp in ${(System.nanoTime() - startedNs) / 1_000_000}ms",
                    "ProxyExit"
                )
                return true
            }
            lastFailure = lastErrorMessage ?: "Profile '${candidate.name}' failed"
            LogRepository.w("[ProxyExit] Profile '${candidate.name}' failed: $lastFailure", "ProxyExit")
            stopChildProcessOnly()
        }
        lastErrorMessage = lastFailure
        isRunning.set(false)
        return false
    }

    private fun launchAndVerify(singBoxBin: String, cfgFile: File, workDir: File, profile: SingBoxProxyProfile): Boolean {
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

            val deadline = System.currentTimeMillis() + verifyBudgetMs
            var nextProbeAt = 0L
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
                    val probe = probeExitViaSocks(localListenPort, 3500)
                    if (probe != null && probe.first.isNotBlank() && !probe.first.startsWith("104.28.") &&
                        !probe.second.equals("IR", ignoreCase = true)
                    ) {
                        verifiedExitIp = probe.first
                        selectedProfile = profile
                        return true
                    }
                    lastProbeSummary = "exit probe returned no valid non-primary exit IP"
                }
                Thread.sleep(120)
            }
            if (proc.isAlive) {
                lastErrorMessage = "sing-box stayed alive on port $localListenPort but exit verification timed out ($lastProbeSummary)"
            }
            false
        } catch (e: Exception) {
            lastErrorMessage = "Proxy exit launch failed (${e.javaClass.simpleName}): ${e.message}"
            false
        }
    }

    private fun probeExitViaSocks(socksPort: Int, timeoutMs: Int): Pair<String, String>? {
        if (!isRunning.get()) return null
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
                if (input.readUnsignedByte() != 0x05 || input.readUnsignedByte() != 0x00) return null
                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                val request = byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) +
                    hostBytes + byteArrayOf(0x01, 0xBB.toByte())
                output.write(request)
                output.flush()
                val response = ByteArray(4)
                readFully(input, response)
                if (response[0].toInt() != 0x05 || response[1].toInt() != 0x00) return null
                when (response[3].toInt() and 0xFF) {
                    0x01 -> readFully(input, ByteArray(6))
                    0x03 -> {
                        val len = input.read()
                        if (len < 0) return null
                        readFully(input, ByteArray(len + 2))
                    }
                    0x04 -> readFully(input, ByteArray(18))
                    else -> return null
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
                    val statusLine = reader.readLine() ?: return null
                    if (!statusLine.contains(" 200")) return null
                    var ip = ""
                    var loc = ""
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.startsWith("ip=")) ip = line.substringAfter("ip=").trim()
                        if (line.startsWith("loc=")) loc = line.substringAfter("loc=").trim()
                    }
                    if (ip.isBlank()) null else ip to loc
                }
            }
        } catch (_: Exception) {
            null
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
}
