package io.github.immaghzbad.aetherst.core

import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.platform.getSystemUtils
import io.github.immaghzbad.aetherst.shared.core.getBinaryManager
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.data.PsiphonEgressRegistry
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.ChainProvider
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import kotlinx.coroutines.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream

object PsiphonController {
    @Volatile private var psiphonPort: Int = 3080
    @Volatile private var psiphonHttpPort: Int = 3082
    @Volatile private var running = false
    @Volatile private var connected = false
    @Volatile private var tunnelCount = 0
    @Volatile private var lastErrorNotice: String? = null
    private val isStarting = AtomicBoolean(false)
    private val lastEventTime = AtomicLong(0L)
    private val jsonParser = Json { ignoreUnknownKeys = true }

    private var process: Process? = null
    private var monitorJob: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun isSupported(config: AetherConfig): Boolean {
        return config.exitNodeMode == ExitNodeMode.PSIPHON_POOL
    }

    fun getPort(): Int = psiphonPort

    fun getLastError(): String? = lastErrorNotice

    internal fun currentTunnelCount(): Int = tunnelCount

    internal fun isTunnelStateConnected(): Boolean = connected

    internal fun resetNoticeStateForTest() {
        connected = false
        tunnelCount = 0
        lastErrorNotice = null
        psiphonPort = 3080
        psiphonHttpPort = 3082
    }

    fun getUpstreamProxy(): String = "socks5://127.0.0.1:$psiphonPort"

    private fun isPortFree(port: Int): Boolean {
        if (port !in 1024..65534) return false
        return runCatching {
            ServerSocket().use { s ->
                s.reuseAddress = true
                s.bind(InetSocketAddress("127.0.0.1", port))
            }
            true
        }.getOrDefault(false)
    }

    private fun resolveFreePortPair(preferredSocks: Int, preferredHttp: Int): Pair<Int, Int> {
        val socks = if (isPortFree(preferredSocks)) {
            preferredSocks
        } else {
            runCatching { ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort } }.getOrDefault(preferredSocks)
        }
        val httpCandidate = if (preferredHttp != socks && isPortFree(preferredHttp)) preferredHttp else -1
        val http = if (httpCandidate > 0) {
            httpCandidate
        } else {
            runCatching { ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort } }.getOrDefault(socks + 2)
        }
        return socks to http
    }

    fun start(context: PlatformContext, config: AetherConfig, upstream: String? = null): Boolean {
        if (!isSupported(config)) return false
        if (running && process?.isAlive == true) return true
        if (isStarting.getAndSet(true)) return false

        var resolvedBinaryPath = ""
        return try {
            val baseDir = File(getSystemUtils(context).getFilesDir())
            val psiphonDir = File(baseDir, "psiphon")
            if (!psiphonDir.exists()) psiphonDir.mkdirs()

            val preferredSocks = config.psiphonSocksPort.toIntOrNull() ?: 3080
            // Avoid colliding with default Tor bind port (3081) or busy local ports
            val (socksPort, httpPort) = resolveFreePortPair(preferredSocks, preferredSocks + 2)
            psiphonPort = socksPort
            psiphonHttpPort = httpPort
            lastErrorNotice = null
            tunnelCount = 0

            val binManager = getBinaryManager(context)
            val binaryPath = binManager.prepareBinary("psiphon-tunnel-core.exe")
            resolvedBinaryPath = binaryPath

            val serverListFile = File(psiphonDir, "server_entries.txt")
            copyServerEntries(psiphonDir)

            val configFile = File(psiphonDir, "psiphon.config")
            val configJson = buildPsiphonConfig(psiphonDir, socksPort, httpPort, config.psiphonEgressRegion, upstream)
            configFile.writeText(configJson, StandardCharsets.UTF_8)

            LogRepository.i("[Psiphon] Launching core (SOCKS=$socksPort HTTP=$httpPort upstream=${upstream ?: "direct"} egress=${config.psiphonEgressRegion.ifBlank { "Auto" }})...", "Psiphon")

            val command = mutableListOf(binaryPath, "-config", configFile.absolutePath)
            if (serverListFile.exists() && serverListFile.length() > 0) {
                command.add("-serverList")
                command.add(serverListFile.absolutePath)
            }

            val logFile = File(psiphonDir, "psiphon.log")
            val pb = ProcessBuilder(command)
            pb.directory(psiphonDir)
            pb.environment()["GOMEMLIMIT"] = "96MiB"
            pb.environment()["GOGC"] = "75"
            pb.redirectErrorStream(true)

            val proc = pb.start()
            process = proc
            running = true
            connected = false

            monitorJob?.cancel()
            monitorJob = scope.launch {
                try {
                    BufferedWriter(OutputStreamWriter(FileOutputStream(logFile, false), StandardCharsets.UTF_8)).use { logWriter ->
                        var linesSinceFlush = 0
                        proc.inputStream.bufferedReader().use { reader ->
                            while (isActive) {
                                val line = reader.readLine() ?: break
                                logWriter.write(line)
                                logWriter.newLine()
                                linesSinceFlush++
                                if (linesSinceFlush >= 8 || line.contains("Alert", true) || line.contains("Error", true)) {
                                    logWriter.flush()
                                    linesSinceFlush = 0
                                }
                                parsePsiphonOutput(context, line)
                            }
                        }
                        runCatching { logWriter.flush() }
                    }
                    val exitCode = runCatching { proc.waitFor() }.getOrDefault(-1)
                    if (running) {
                        LogRepository.e("[Psiphon] Process terminated unexpectedly (exitCode=$exitCode, exe=$binaryPath)", "Psiphon")
                    }
                } catch (_: Exception) {
                } finally {
                    connected = false
                }
            }

            isStarting.set(false)
            true
        } catch (e: Exception) {
            isStarting.set(false)
            running = false
            connected = false
            val f = File(resolvedBinaryPath)
            LogRepository.e(
                "[Psiphon] Launch error: ${e.message} | exe=$resolvedBinaryPath exists=${f.exists()} size=${if (f.isFile) f.length() else -1} arch=${System.getProperty("os.arch")}\n${e.stackTraceToString().take(2000)}",
                "Psiphon"
            )
            false
        }
    }

    internal fun parsePsiphonOutput(context: PlatformContext?, line: String) {
        val trimmed = line.trim()
        if (trimmed.startsWith("{")) {
            val parsed = runCatching { jsonParser.parseToJsonElement(trimmed).jsonObject }.getOrNull()
            if (parsed != null) {
                val noticeType = parsed["noticeType"]?.jsonPrimitive?.content.orEmpty()
                val data = runCatching { parsed["data"]?.jsonObject }.getOrNull()
                when (noticeType) {
                    "ListeningSocksProxyPort" -> {
                        val p = data?.get("port")?.jsonPrimitive?.intOrNull ?: psiphonPort
                        if (p > 0) psiphonPort = p
                        LogRepository.i("[Psiphon] SOCKS5 listening on 127.0.0.1:$psiphonPort", "Psiphon")
                    }
                    "ListeningHttpProxyPort" -> {
                        val p = data?.get("port")?.jsonPrimitive?.intOrNull ?: psiphonHttpPort
                        if (p > 0) psiphonHttpPort = p
                    }
                    "Tunnels" -> {
                        val count = data?.get("count")?.jsonPrimitive?.intOrNull ?: 0
                        tunnelCount = count
                        if (count > 0) {
                            if (!connected) {
                                LogRepository.i("[Psiphon] Tunnel connected ($count active tunnel(s)). Egress hop established.", "Psiphon")
                            }
                            connected = true
                            lastEventTime.set(System.currentTimeMillis())
                        } else {
                            if (connected) {
                                LogRepository.w("[Psiphon] Active tunnel count dropped to 0", "Psiphon")
                            }
                            connected = false
                        }
                    }
                    "AvailableEgressRegions" -> {
                        val regions = runCatching {
                            data?.get("regions")?.jsonArray?.mapNotNull { it.jsonPrimitive.content.trim().uppercase() }
                                ?.filter { it.matches(Regex("^[A-Z]{2}$")) }
                                ?.distinct()
                        }.getOrNull().orEmpty()
                        if (regions.isNotEmpty()) {
                            PsiphonEgressRegistry.setAvailableRegions(regions)
                            if (context != null) {
                                runCatching { AetherConfigRepository.getInstance(getSettings(context)).cacheEgressRegions(regions) }
                            }
                            LogRepository.i("[Psiphon] Available egress regions: ${regions.joinToString()}", "Psiphon")
                        }
                    }
                    "Alert", "UpstreamProxyError", "EstablishingTunnelTimeout", "Error" -> {
                        val msg = data?.get("message")?.jsonPrimitive?.content
                            ?: data?.toString()
                            ?: noticeType
                        lastErrorNotice = "$noticeType: $msg"
                        LogRepository.w("[Psiphon] $noticeType: $msg", "Psiphon")
                    }
                }
                return
            }
        }

        if (trimmed.contains("tunnel connected", ignoreCase = true) ||
            trimmed.contains("ActiveTunnel", ignoreCase = true)) {
            connected = true
            lastEventTime.set(System.currentTimeMillis())
            LogRepository.i("[Psiphon] Tunnel connected! Egress hop established.", "Psiphon")
        }
    }

    private fun buildPsiphonConfig(dir: File, socksPort: Int, httpPort: Int, egressRegion: String, upstream: String?): String {
        val safeDir = dir.absolutePath.replace("\\", "\\\\")
        val safeEgress = if (egressRegion.isNotBlank()) ""","EgressRegion":"$egressRegion"""" else ""
        val safeUpstream = if (!upstream.isNullOrEmpty()) ""","UpstreamProxyURL":"${upstream.replace("\"", "\\\"")}"""" else ""

        return """
        {
          "PropagationChannelId": "FFFFFFFFFFFFFFFF",
          "SponsorId": "1111111111111111",
          "EstablishTunnelTimeoutSeconds": 300,
          "DataRootDirectory": "$safeDir",
          "ClientVersion": "1",
          "TunnelProtocol": "",
          "RemoteServerListURL": "",
          "LocalSocksProxyPort": $socksPort,
          "LocalHttpProxyPort": $httpPort,
          "RemoteServerListSignaturePublicKey": "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
          "ServerEntrySignaturePublicKey": "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=",
          "ExchangeObfuscationKey": "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=",
          "EmitBytesTransferred": true,
          "ConnectionWorkerPoolSize": 12$safeEgress$safeUpstream
        }
        """.trimIndent()
    }

    private fun copyServerEntries(psiphonDir: File) {
        val target = File(psiphonDir, "server_entries.txt")
        if (target.exists() && target.length() > 10) return
        try {
            val resDir = System.getProperty("compose.application.resources.dir")?.takeIf { it.isNotBlank() }
            if (resDir != null) {
                val packagedGz = listOf(
                    File(resDir, "server_entries.txt.gz"),
                    File(resDir, "bin/server_entries.txt.gz"),
                    File(resDir, "windows/bin/server_entries.txt.gz")
                ).firstOrNull { it.isFile && it.length() > 10 }
                if (packagedGz != null) {
                    GZIPInputStream(packagedGz.inputStream()).use { input ->
                        target.outputStream().use { output -> input.copyTo(output) }
                    }
                    return
                }
                val packaged = listOf(
                    File(resDir, "bin/server_entries.txt"),
                    File(resDir, "server_entries.txt"),
                    File(resDir, "windows/bin/server_entries.txt")
                ).firstOrNull { it.isFile && it.length() > 10 }
                if (packaged != null) {
                    packaged.copyTo(target, overwrite = true)
                    return
                }
            }
            val gzStream = javaClass.getResourceAsStream("/server_entries.txt.gz")
                ?: javaClass.getResourceAsStream("/bin/server_entries.txt.gz")
                ?: javaClass.classLoader.getResourceAsStream("server_entries.txt.gz")
                ?: javaClass.classLoader.getResourceAsStream("bin/server_entries.txt.gz")
            if (gzStream != null) {
                GZIPInputStream(gzStream).use { input -> target.outputStream().use { output -> input.copyTo(output) } }
                return
            }
            val stream = javaClass.getResourceAsStream("/server_entries.txt")
                ?: javaClass.getResourceAsStream("/bin/server_entries.txt")
                ?: javaClass.classLoader.getResourceAsStream("server_entries.txt")
                ?: javaClass.classLoader.getResourceAsStream("bin/server_entries.txt")
            stream?.use { input -> target.outputStream().use { output -> input.copyTo(output) } }
        } catch (_: Exception) {}
    }

    fun stop() {
        if (!running && process == null) return
        running = false
        connected = false
        monitorJob?.cancel()
        monitorJob = null

        Thread {
            try {
                process?.destroy()
                process = null
                if (System.getProperty("os.name").lowercase().contains("win")) {
                    ProcessBuilder("taskkill", "/F", "/T", "/IM", "psiphon-tunnel-core.exe")
                        .redirectErrorStream(true).start()
                }
            } catch (_: Exception) {}
        }.apply { isDaemon = true; start() }

        LogRepository.i("[Psiphon] Stopped", "Psiphon")
    }

    fun isRunning(): Boolean = running && (process?.isAlive == true)

    fun isConnected(): Boolean = connected && tunnelCount > 0 && isRunning()

    fun stableFor(graceMs: Long): Boolean = connected && isRunning() &&
            (System.currentTimeMillis() - lastEventTime.get()) >= graceMs

    suspend fun probeListening(): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            Socket().use {
                it.connect(InetSocketAddress("127.0.0.1", psiphonPort), 1000)
                true
            }
        }.getOrDefault(false)
    }
}
