package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.platform.getSystemUtils
import io.github.immaghzbad.aetherst.platform.PlatformContext
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

object TunHelper {

    const val TUN_NAME = "AetherST"
    const val TUN_IPV4 = "198.18.0.1"
    const val DEFAULT_TUN_MTU = 1280
    const val DNS_FAKE = "198.18.0.2"

    private const val STOP_FLAG = "tun-stop.flag"
    private const val PARAMS_FILE = "tun-params.json"
    private const val STATE_FILE = "tun-state.json"
    private const val HELPER_LOG = "tun-helper.log"
    private const val HEV_OUT = "hev-out.log"
    private const val HEV_ERR = "hev-err.log"
    private const val HEV_YAML = "hev-socks5-tunnel.yml"

    enum class TunStage {
        IDLE,
        PREPARING,
        LAUNCHING_HELPER,
        HEV_STARTED,
        AWAITING_ADAPTER,
        CONFIGURING_ADAPTER,
        APPLYING_ROUTES,
        VERIFYING_ROUTES,
        READY,
        FAILED,
        STOPPING
    }

    data class TunStateSnapshot(
        val ready: Boolean,
        val stage: TunStage,
        val hevPid: Long,
        val rawStage: String,
        val error: String? = null
    )

    internal fun parseTunStateSnapshot(jsonText: String): TunStateSnapshot? {
        if (jsonText.isBlank()) return null
        val rawStage = Regex(""""stage"\s*:\s*"([^"]+)"""").find(jsonText)?.groupValues?.get(1).orEmpty()
        val hevPid = Regex(""""hevPid"\s*:\s*(\d+)""").find(jsonText)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
        val error = Regex(""""error"\s*:\s*"([^"]+)"""").find(jsonText)?.groupValues?.get(1)?.takeIf { it.isNotBlank() }
        val ready = Regex(""""ready"\s*:\s*true\b""").containsMatchIn(jsonText)
        val stage = when (rawStage.lowercase()) {
            "preparing" -> TunStage.PREPARING
            "launching_helper" -> TunStage.LAUNCHING_HELPER
            "hev_started" -> TunStage.HEV_STARTED
            "awaiting_adapter" -> TunStage.AWAITING_ADAPTER
            "configuring_adapter" -> TunStage.CONFIGURING_ADAPTER
            "applying_routes" -> TunStage.APPLYING_ROUTES
            "verifying_routes" -> TunStage.VERIFYING_ROUTES
            "ready" -> TunStage.READY
            "adapter_missing", "routes_failed", "failed" -> TunStage.FAILED
            else -> if (ready) TunStage.READY else TunStage.IDLE
        }
        return TunStateSnapshot(ready = ready, stage = stage, hevPid = hevPid, rawStage = rawStage, error = error)
    }

    private val isRunning = AtomicBoolean(false)
    private val tunReadyFlag = AtomicBoolean(false)
    private val launchGeneration = java.util.concurrent.atomic.AtomicLong(0L)
    private val lifecycleLock = Any()
    private var tailThread: Thread? = null
    @Volatile private var currentHelperProc: Process? = null
    @Volatile private var activeHevPid: Long = 0L
    @Volatile private var currentStage: String = "idle"
    @Volatile private var currentTunStage: TunStage = TunStage.IDLE
    @Volatile private var targetSocksPort = 2020
    @Volatile var lastErrorMessage: String? = null
        private set

    fun currentStageState(): TunStage = currentTunStage

    fun start(
        socksTargetPort: Int,
        configuredMtu: Int = DEFAULT_TUN_MTU,
        bypassExes: Set<String> = emptySet(),
        blockedExes: Set<String> = emptySet(),
        tunneledExes: Set<String> = emptySet(),
        tunnelAllApps: Boolean = true,
        directIps: List<String> = emptyList(),
        udpMode: String = "udp",
        coreExes: Set<String> = emptySet(),
        extraEndpointIps: List<String> = emptyList(),
        blockIpv6: Boolean = true,
        awaitReadyMs: Long = 35_000L
    ): Boolean {
        synchronized(lifecycleLock) {
            if (isRunning.get()) return true
            val myGen = launchGeneration.incrementAndGet()
            lastErrorMessage = null
            activeHevPid = 0L
            currentStage = "preparing"
            currentTunStage = TunStage.PREPARING
            targetSocksPort = socksTargetPort
            val safeMtu = if (configuredMtu in 1120..1460) configuredMtu else DEFAULT_TUN_MTU

            return try {
                val context = PlatformContext()
                val hevExePath = getBinaryManager(context).prepareBinary("hev-socks5-tunnel.exe")

                val dataDir = getSystemUtils(context).getFilesDir()
                val dataDirFile = File(dataDir).apply { mkdirs() }
                val helperLogFile = File(dataDirFile, HELPER_LOG)
                val stateFile = File(dataDirFile, STATE_FILE)

                // Clear stale helper artifacts from previous run so readiness checks only match this launch
                runCatching { helperLogFile.delete() }
                runCatching { stateFile.delete() }
                runCatching { File(dataDirFile, STOP_FLAG).delete() }

                File(dataDir, HEV_YAML).writeText(buildHevConfig(socksTargetPort, safeMtu, udpMode), Charsets.UTF_8)
                writeParams(
                    socksTargetPort = socksTargetPort,
                    dataDir = dataDirFile,
                    mtu = safeMtu,
                    bypassExes = bypassExes,
                    blockedExes = blockedExes,
                    tunnelAllApps = tunnelAllApps,
                    directIps = directIps,
                    hevExePath = hevExePath,
                    coreExes = coreExes,
                    tunneledExes = tunneledExes,
                    extraEndpointIps = extraEndpointIps,
                    blockIpv6 = blockIpv6
                )
                writeHelperScript(dataDirFile)

                val helperScript = File(dataDirFile, "tun-helper.ps1")
                val appPid = ProcessHandle.current().pid()
                val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
                val command = if (!isWin || Elevation.isElevated()) {
                    arrayOf(
                        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                        "-File", helperScript.absolutePath, "-AppPid", "$appPid"
                    )
                } else {
                    val escapedHelper = helperScript.absolutePath.replace("'", "''")
                    val elevateScript = "Start-Process -FilePath 'powershell' -WindowStyle Hidden -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$escapedHelper','-AppPid','$appPid'"
                    val encoded = java.util.Base64.getEncoder().encodeToString(elevateScript.toByteArray(Charsets.UTF_16LE))
                    arrayOf(
                        "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                        "-EncodedCommand", encoded
                    )
                }
                currentStage = "launching_helper"
                currentTunStage = TunStage.LAUNCHING_HELPER
                val helperProc = ProcessBuilder(*command).redirectErrorStream(true).start()
                currentHelperProc = helperProc
                tunReadyFlag.set(false)
                isRunning.set(true)
                LogRepository.i("[Tun] Starting Wintun helper -> 127.0.0.1:$socksTargetPort (mtu=$safeMtu, udp=udp, ipv6Block=$blockIpv6, tunnelAll=$tunnelAllApps, coreExes=${coreExes.size}, directCidrs=${directIps.size})")
                startTailing(dataDirFile)

                if (awaitReadyMs <= 0L) {
                    tunReadyFlag.set(true)
                    return true
                }

                val startMs = System.currentTimeMillis()
                val hardCapMs = maxOf(awaitReadyMs, 60_000L)
                var deadline = startMs + maxOf(awaitReadyMs, 25_000L)
                var lastObservedStage = currentStage
                var tunReady = false
                while (isRunning.get() && launchGeneration.get() == myGen) {
                    val now = System.currentTimeMillis()
                    if (now >= deadline) break
                    if (stateFile.isFile) {
                        val txt = runCatching { stateFile.readText(Charsets.UTF_8) }.getOrDefault("")
                        val snap = parseTunStateSnapshot(txt)
                        if (snap != null) {
                            if (snap.rawStage.isNotBlank() && snap.rawStage != lastObservedStage) {
                                lastObservedStage = snap.rawStage
                                // Reset per-stage progress budget up to hardCapMs so configuring_adapter
                                // after route add doesn't get aborted by earlier firewall/route work.
                                deadline = minOf(startMs + hardCapMs, now + 30_000L)
                            }
                            if (snap.rawStage.isNotBlank()) currentStage = snap.rawStage
                            currentTunStage = snap.stage
                            if (snap.hevPid > 0L) activeHevPid = snap.hevPid
                            if (snap.ready && snap.stage == TunStage.READY) {
                                tunReady = true
                                currentStage = "ready"
                                currentTunStage = TunStage.READY
                                break
                            }
                            if (snap.stage == TunStage.FAILED) {
                                lastErrorMessage = snap.error ?: "Wintun setup failed at stage=$currentStage"
                                break
                            }
                        }
                    }
                    if (!helperProc.isAlive && helperProc.exitValue() != 0 && !tunReady) {
                        val logTail = runCatching { helperLogFile.readText(Charsets.UTF_8).takeLast(400) }.getOrDefault("")
                        lastErrorMessage = "Wintun helper exited early (code=${helperProc.exitValue()}, stage=$currentStage)${if (logTail.isNotBlank()) ": $logTail" else ""}"
                        currentTunStage = TunStage.FAILED
                        break
                    }
                    Thread.sleep(40)
                }

                if (!tunReady) {
                    if (lastErrorMessage == null) {
                        val waitedMs = System.currentTimeMillis() - startMs
                        val logTail = runCatching { helperLogFile.readText(Charsets.UTF_8).takeLast(300) }.getOrDefault("")
                        lastErrorMessage = "Wintun TUN setup timed out after ${waitedMs}ms at stage=$currentStage${if (logTail.isNotBlank()) " ($logTail)" else ""}"
                    }
                    LogRepository.e("[Tun] ${lastErrorMessage}")
                    stopInternalLocked(waitMs = 6_000L)
                    return false
                }
                tunReadyFlag.set(true)
                true
            } catch (e: Exception) {
                tunReadyFlag.set(false)
                isRunning.set(false)
                lastErrorMessage = e.localizedMessage ?: e.javaClass.simpleName
                LogRepository.e("[Tun] Helper start failed: $lastErrorMessage")
                false
            }
        }
    }

    fun stop(waitMs: Long = 6_000L): Boolean {
        synchronized(lifecycleLock) {
            return stopInternalLocked(waitMs)
        }
    }

    private fun stopInternalLocked(waitMs: Long): Boolean {
        launchGeneration.incrementAndGet()
        tunReadyFlag.set(false)
        currentStage = "stopping"
        currentTunStage = TunStage.STOPPING
        runCatching { currentHelperProc?.destroyForcibly() }
        currentHelperProc = null
        activeHevPid = 0L
        val wasRunning = isRunning.getAndSet(false)
        val context = PlatformContext()
        val dataDir = File(getSystemUtils(context).getFilesDir())
        val stateFile = File(dataDir, STATE_FILE)
        val cleanupNeeded = wasRunning || stateFile.exists()
        if (!cleanupNeeded) {
            currentStage = "idle"
            currentTunStage = TunStage.IDLE
            return true
        }

        try {
            File(dataDir, STOP_FLAG).writeText("stop")
            LogRepository.i("[Tun] Stop flag written; executing ordered Wintun cleanup")
        } catch (_: Exception) {}

        var cleanupCompletedOk = true
        try {
            writeCleanupScript(dataDir)
            val cleanupScript = File(dataDir, "tun-cleanup.ps1")
            if (cleanupScript.exists() && System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
                val command = if (Elevation.isElevated()) {
                    arrayOf(
                        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                        "-File", cleanupScript.absolutePath
                    )
                } else {
                    val escapedCleanup = cleanupScript.absolutePath.replace("'", "''")
                    val elevateCleanup = "Start-Process -FilePath 'powershell' -WindowStyle Hidden -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$escapedCleanup' -Wait"
                    val encodedCleanup = java.util.Base64.getEncoder().encodeToString(elevateCleanup.toByteArray(Charsets.UTF_16LE))
                    arrayOf(
                        "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                        "-EncodedCommand", encodedCleanup
                    )
                }
                val proc = ProcessBuilder(*command).redirectErrorStream(true).start()
                val boundedWait = waitMs.coerceAtLeast(1_500L)
                if (!proc.waitFor(boundedWait, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    cleanupCompletedOk = false
                    LogRepository.w("[Tun] Wintun cleanup helper timed out after ${boundedWait}ms")
                    proc.destroyForcibly()
                } else if (proc.exitValue() != 0) {
                    cleanupCompletedOk = false
                }
            }
            if (System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
                val hevStillAlive = ProcessHandle.allProcesses().anyMatch {
                    it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                }
                if (hevStillAlive) {
                    ProcessBuilder("taskkill", "/F", "/T", "/IM", "hev-socks5-tunnel.exe")
                        .redirectErrorStream(true).start().waitFor(3, java.util.concurrent.TimeUnit.SECONDS)
                }
            }
        } catch (_: Exception) {
            cleanupCompletedOk = false
        }
        runCatching { tailThread?.interrupt() }
        tailThread = null
        currentStage = "idle"
        currentTunStage = TunStage.IDLE
        return cleanupCompletedOk && !stateFile.exists()
    }

    fun isActive(): Boolean {
        if (!isRunning.get() || !tunReadyFlag.get()) return false
        val pid = activeHevPid
        if (pid > 0L) {
            return ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
        }
        return true
    }

    internal fun buildHevConfig(targetPort: Int, mtu: Int, @Suppress("UNUSED_PARAMETER") udpMode: String = "udp"): String {
        val logFile = runCatching {
            val context = PlatformContext()
            val dataDir = getSystemUtils(context).getFilesDir()
            File(dataDir, "hev.log").absolutePath.replace('\\', '/')
        }.getOrDefault("hev.log")
        // Desktop hev-socks5-tunnel always connects to sing-box (DesktopRoutingManager), which supports RFC 1928 UDP ASSOCIATE (cmd=3)
        // and rejects hev's non-standard cmd=5 (sent whenever `udp:` is omitted). sing-box handles DNS hijack & UDP filtering internally.
        val safeUdp = "  udp: udp"
        return """
        |tunnel:
        |  name: $TUN_NAME
        |  mtu: $mtu
        |  ipv4: $TUN_IPV4
        |socks5:
        |  address: 127.0.0.1
        |  port: $targetPort
        |$safeUdp
        |mapdns:
        |  address: $DNS_FAKE
        |  port: 53
        |  network: 100.64.0.0
        |  netmask: 255.192.0.0
        |  cache-size: 10000
        |misc:
        |  log-file: '$logFile'
        |  log-level: warn
        |  connect-timeout: 10000
        |  read-write-timeout: 120000
        |""".trimMargin()
    }

    fun writeParams(
        socksTargetPort: Int,
        dataDir: File,
        mtu: Int,
        bypassExes: Set<String> = emptySet(),
        blockedExes: Set<String> = emptySet(),
        tunnelAllApps: Boolean = true,
        directIps: List<String> = emptyList(),
        hevExePath: String,
        coreExes: Set<String> = emptySet(),
        tunneledExes: Set<String> = emptySet(),
        extraEndpointIps: List<String> = emptyList(),
        blockIpv6: Boolean = true
    ) {
        val endpointIps = collectEndpointIps(dataDir, extraEndpointIps).joinToString(",") { "\"$it\"" }
        val validBypass = bypassExes.filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
        val validBlocked = blockedExes.filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
        val validCore = coreExes.filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
        val validTunneled = tunneledExes.filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
        val bypassJson = validBypass.joinToString(",") { "\"${it.replace("\\", "\\\\").replace("\"", "\\\"")}\"" }
        val blockedJson = validBlocked.joinToString(",") { "\"${it.replace("\\", "\\\\").replace("\"", "\\\"")}\"" }
        val coreJson = validCore.joinToString(",") { "\"${it.replace("\\", "\\\\").replace("\"", "\\\"")}\"" }
        val tunneledJson = validTunneled.joinToString(",") { "\"${it.replace("\\", "\\\\").replace("\"", "\\\"")}\"" }
        val directIpsJson = directIps.filter { it.isNotBlank() }.joinToString(",") { "\"${it.replace("\\", "\\\\").replace("\"", "\\\"")}\"" }
        val hevExeEscaped = hevExePath.replace("\\", "\\\\").replace("\"", "\\\"")
        val json = """
        {"tunName":"$TUN_NAME","tunIp":"$TUN_IPV4","dnsFake":"$DNS_FAKE","socksPort":$socksTargetPort,"targetSocksPort":$socksTargetPort,"mtu":$mtu,"blockIpv6":$blockIpv6,"hevExe":"$hevExeEscaped","endpointIps":[$endpointIps],"bypassExes":[$bypassJson],"blockedExes":[$blockedJson],"tunneledExes":[$tunneledJson],"coreExes":[$coreJson],"tunnelAllApps":$tunnelAllApps,"directIps":[$directIpsJson]}
        """.trimIndent()
        File(dataDir, PARAMS_FILE).writeText(json, Charsets.UTF_8)
    }

    internal fun collectEndpointIps(dataDir: File? = null, extraEndpoints: List<String> = emptyList()): List<String> {
        val result = LinkedHashSet<String>()
        val ipv4Regex = Regex("""\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b""")
        val excludedResolvers = setOf("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
        fun addIpv4IfValid(raw: String) {
            val clean = raw.trim().substringBefore(':').substringBefore('/')
            val parts = clean.split('.')
            if (parts.size == 4 && parts.all { p -> p.toIntOrNull() in 0..255 }) {
                if (!clean.startsWith("127.") && !clean.startsWith("0.") && !clean.startsWith("198.18.") && clean !in excludedResolvers) {
                    result.add(clean)
                }
            }
        }
        extraEndpoints.forEach { entry ->
            ipv4Regex.findAll(entry).forEach { m -> addIpv4IfValid(m.groupValues[1]) }
        }
        val baseDir = dataDir ?: runCatching {
            File(getSystemUtils(PlatformContext()).getFilesDir())
        }.getOrNull() ?: return result.toList()

        val activeEpFile = File(baseDir, "aether-active-endpoint.txt")
        if (activeEpFile.isFile) {
            runCatching {
                ipv4Regex.findAll(activeEpFile.readText()).forEach { m -> addIpv4IfValid(m.groupValues[1]) }
            }
        }
        val candidates = mutableListOf<File>()
        baseDir.listFiles()?.forEach { candidates.add(it) }
        File(baseDir, "bin").listFiles()?.forEach { candidates.add(it) }
        val pattern = Regex("""(?i)(?:peer|assigned_endpoint|endpoint)\s*=\s*"?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)""")
        for (file in candidates) {
            if (!file.isFile || !file.extension.equals("toml", ignoreCase = true)) continue
            runCatching {
                val text = file.readText()
                pattern.findAll(text).forEach { addIpv4IfValid(it.groupValues[1]) }
            }
        }
        return result.toList()
    }

    fun writeHelperScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val binPath = File(dataDir, "bin").absolutePath
        val escapedData = dataPath.replace("'", "''")
        val escapedBin = binPath.replace("'", "''")
        val script = """
        |param([int]${'$'}AppPid = 0)
        |${'$'}ErrorActionPreference = 'Continue'
        |${'$'}data = '$escapedData'
        |${'$'}bin = '$escapedBin'
        |if (-not (Test-Path ${'$'}data)) { New-Item -ItemType Directory -Path ${'$'}data -Force | Out-Null }
        |if (-not (Test-Path ${'$'}bin)) { New-Item -ItemType Directory -Path ${'$'}bin -Force | Out-Null }
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |function Convert-CidrToMask([int]${'$'}prefix) {
        |  if (${'$'}prefix -le 0) { return "0.0.0.0" }
        |  if (${'$'}prefix -ge 32) { return "255.255.255.255" }
        |  ${'$'}maskInt = ([uint32]::MaxValue) -shl (32 - ${'$'}prefix)
        |  return "${'$'}(${'$'}maskInt -shr 24 -band 255).${'$'}(${'$'}maskInt -shr 16 -band 255).${'$'}(${'$'}maskInt -shr 8 -band 255).${'$'}(${'$'}maskInt -band 255)"
        |}
        |${'$'}dnsBackups = @()
        |${'$'}stateFilePath = Join-Path ${'$'}data '$STATE_FILE'
        |function Write-TunState([hashtable]${'$'}st) {
        |  try {
        |    ${'$'}tmpPath = "${'$'}stateFilePath.tmp"
        |    [System.IO.File]::WriteAllText(${'$'}tmpPath, (${'$'}st | ConvertTo-Json -Depth 5 -Compress), ${'$'}utf8NoBom)
        |    Move-Item -Path ${'$'}tmpPath -Destination ${'$'}stateFilePath -Force -ErrorAction SilentlyContinue
        |  } catch {}
        |}
        |function Add-BatchRoutes([string[]]${'$'}cmds) {
        |  if (-not ${'$'}cmds -or ${'$'}cmds.Count -eq 0) { return }
        |  ${'$'}procs = @()
        |  for (${'$'}idx = 0; ${'$'}idx -lt ${'$'}cmds.Count; ${'$'}idx += 16) {
        |    ${'$'}end = [Math]::Min(${'$'}idx + 15, ${'$'}cmds.Count - 1)
        |    ${'$'}chunk = (${'$'}cmds[${'$'}idx..${'$'}end]) -join ' & '
        |    try {
        |      ${'$'}p = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ${'$'}chunk) -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
        |      if (${'$'}p) { ${'$'}procs += ${'$'}p }
        |    } catch {
        |      cmd.exe /c ${'$'}chunk 2>&1 | Out-Null
        |    }
        |  }
        |  foreach (${'$'}p in ${'$'}procs) {
        |    try { [void]${'$'}p.WaitForExit(3500) } catch {}
        |  }
        |}
        |function Add-TunRoutes(${'$'}ifIndex) {
        |  try {
        |    netsh interface ipv4 set interface ${'$'}ifIndex metric=1 mtu=${'$'}params.mtu store=active 2>&1 | Out-Null
        |  } catch {}
        |  ${'$'}upAdapters = @()
        |  try {
        |    ${'$'}nis = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
        |    foreach (${'$'}ni in ${'$'}nis) {
        |      if (${'$'}ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        |      if (${'$'}ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        |      if (${'$'}ni.Description -like '*Loopback*') { continue }
        |      ${'$'}ipProps = ${'$'}ni.GetIPProperties()
        |      ${'$'}v4Props = try { ${'$'}ipProps.GetIPv4Properties() } catch { ${'$'}null }
        |      if (-not ${'$'}v4Props) { continue }
        |      ${'$'}idx = [int]${'$'}v4Props.Index
        |      if (${'$'}idx -eq [int]${'$'}ifIndex) { continue }
        |      ${'$'}upAdapters += [pscustomobject]@{
        |        Index = ${'$'}idx
        |        Id = "${'$'}(${'$'}ni.Id)"
        |        Props = ${'$'}ipProps
        |      }
        |    }
        |  } catch {}
        |  try {
        |    Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null
        |    foreach (${'$'}ad in ${'$'}upAdapters) {
        |      ${'$'}idx = [int]${'$'}ad.Index
        |      ${'$'}guid = "${'$'}(${'$'}ad.Id)"
        |      ${'$'}ns4 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\${'$'}guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        |      ${'$'}ns6 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\${'$'}guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        |      ${'$'}isDhcpV4 = [string]::IsNullOrWhiteSpace("${'$'}ns4")
        |      ${'$'}isDhcpV6 = [string]::IsNullOrWhiteSpace("${'$'}ns6")
        |      ${'$'}cur4 = @(${'$'}ad.Props.DnsAddresses | Where-Object { ${'$'}_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { ${'$'}_.ToString() } | Where-Object { ${'$'}_ -and ${'$'}_ -ne ${'$'}params.dnsFake })
        |      ${'$'}cur6 = @(${'$'}ad.Props.DnsAddresses | Where-Object { ${'$'}_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 } | ForEach-Object { ${'$'}_.ToString() })
        |      ${'$'}script:dnsBackups += @{ ifIndex = ${'$'}idx; isDhcpV4 = ${'$'}isDhcpV4; isDhcpV6 = ${'$'}isDhcpV6; v4 = ${'$'}cur4; v6 = ${'$'}cur6 }
        |      if (${'$'}params.blockIpv6 -ne ${'$'}false) {
        |        netsh interface ipv6 delete dnsservers ${'$'}idx all 2>&1 | Out-Null
        |      }
        |      netsh interface ipv4 set dnsservers name=${'$'}idx static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |      if (${'$'}LASTEXITCODE -ne 0) {
        |        Set-DnsClientServerAddress -InterfaceIndex ${'$'}idx -ServerAddresses ${'$'}params.dnsFake -ErrorAction SilentlyContinue
        |      }
        |    }
        |    L "DNS cache cleared & physical adapter DNS bound to TUN (${'$'}(${'$'}params.dnsFake), backed up=${'$'}(${'$'}script:dnsBackups.Count))"
        |  } catch {}
        |  ${'$'}r1 = route add 0.0.0.0 mask 128.0.0.0 ${'$'}params.tunIp metric 1 if ${'$'}ifIndex 2>&1
        |  ${'$'}r2 = route add 128.0.0.0 mask 128.0.0.0 ${'$'}params.tunIp metric 1 if ${'$'}ifIndex 2>&1
        |  L "route add: ${'$'}r1"
        |  L "route add: ${'$'}r2"
        |}
        |function Test-TunRoutes(${'$'}ifIndex) {
        |  for (${'$'}tryIdx = 0; ${'$'}tryIdx -lt 3; ${'$'}tryIdx++) {
        |    ${'$'}t = route print -4 | Select-String "128\.0\.0\.0"
        |    if ((${'$'}t | Measure-Object).Count -ge 2) { return ${'$'}true }
        |    Start-Sleep -Milliseconds 60
        |  }
        |  return ${'$'}false
        |}
        |function Apply-SplitTunnelingRules(${'$'}tunAlias) {
        |  ${'$'}comUsed = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |    } else {
        |      Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |    }
        |    try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    ${'$'}addedRules = New-Object 'System.Collections.Generic.List[string]'
        |    function Add-FastTunFwRule([string]${'$'}name, [string]${'$'}exePath = ${'$'}null, [string]${'$'}iface = ${'$'}null, [string]${'$'}remote = ${'$'}null) {
        |      try { ${'$'}fw.Rules.Remove(${'$'}name) } catch {}
        |      ${'$'}r = New-Object -ComObject HNetCfg.FWRule
        |      ${'$'}r.Name = ${'$'}name
        |      ${'$'}r.Direction = 2
        |      ${'$'}r.Action = 0
        |      ${'$'}r.Profiles = 0x7FFFFFFF
        |      ${'$'}r.Enabled = ${'$'}true
        |      if (${'$'}exePath) { ${'$'}r.ApplicationName = ${'$'}exePath }
        |      if (${'$'}iface) { ${'$'}r.Interfaces = [object[]]@(${'$'}iface) }
        |      if (${'$'}remote) { ${'$'}r.RemoteAddresses = ${'$'}remote }
        |      ${'$'}fw.Rules.Add(${'$'}r)
        |      [void]${'$'}addedRules.Add(${'$'}name)
        |    }
        |    if (${'$'}params.blockIpv6 -ne ${'$'}false) {
        |      try {
        |        Add-FastTunFwRule 'AetherST_Block_IPv6' ${'$'}null ${'$'}null '2000::/3'
        |        L "Global IPv6 leak protection activated (LAN/link-local preserved)"
        |      } catch {}
        |    }
        |    foreach (${'$'}exe in ${'$'}params.coreExes) {
        |      if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |        ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |        try { Add-FastTunFwRule "AetherST_CoreBypass_${'$'}hash" ${'$'}exe ${'$'}tunAlias ${'$'}null } catch {}
        |        L "Firewall CORE BYPASS rule for: ${'$'}exe"
        |      }
        |    }
        |    foreach (${'$'}exe in ${'$'}params.blockedExes) {
        |      if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |        ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |        try { Add-FastTunFwRule "AetherST_Split_Block_${'$'}hash" ${'$'}exe ${'$'}null ${'$'}null } catch {}
        |        L "Firewall BLOCK rule for: ${'$'}exe"
        |      }
        |    }
        |    if (${'$'}params.tunnelAllApps) {
        |      ${'$'}bypassCount = 0
        |      foreach (${'$'}exe in ${'$'}params.bypassExes) {
        |        if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |          ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |          try { Add-FastTunFwRule "AetherST_Split_Bypass_${'$'}hash" ${'$'}exe ${'$'}tunAlias ${'$'}null; ${'$'}bypassCount++ } catch {}
        |          L "Firewall BYPASS rule for: ${'$'}exe"
        |        }
        |      }
        |      L "Split tunneling mode=ALL_EXCEPT_BYPASSED bypassed=${'$'}bypassCount"
        |    } else {
        |      ${'$'}keepTun = @{}
        |      foreach (${'$'}exe in ${'$'}params.tunneledExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |      foreach (${'$'}exe in ${'$'}params.coreExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |      foreach (${'$'}exe in ${'$'}params.blockedExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |      ${'$'}candidates = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        |      foreach (${'$'}exe in ${'$'}params.bypassExes) { if (${'$'}exe) { [void]${'$'}candidates.Add(${'$'}exe) } }
        |      ${'$'}winRoot = if (${'$'}env:SystemRoot) { ${'$'}env:SystemRoot.ToLowerInvariant() } else { "c:\windows" }
        |      try {
        |        Get-Process | ForEach-Object {
        |          ${'$'}p = ${'$'}_.Path
        |          if (${'$'}p -and ${'$'}p.ToLowerInvariant().EndsWith('.exe') -and -not ${'$'}p.ToLowerInvariant().StartsWith(${'$'}winRoot)) {
        |            [void]${'$'}candidates.Add(${'$'}p)
        |          }
        |        }
        |      } catch {}
        |      ${'$'}bypassCount = 0
        |      foreach (${'$'}exe in ${'$'}candidates) {
        |        if (${'$'}exe -and -not ${'$'}keepTun.ContainsKey(${'$'}exe.ToLowerInvariant()) -and (Test-Path ${'$'}exe)) {
        |          ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |          try { Add-FastTunFwRule "AetherST_Split_Bypass_${'$'}hash" ${'$'}exe ${'$'}tunAlias ${'$'}null; ${'$'}bypassCount++ } catch {}
        |        }
        |      }
        |      L "Split tunneling mode=ONLY_SELECTED tunneled=${'$'}((@(${'$'}params.tunneledExes)).Count) bypassed=${'$'}bypassCount"
        |    }
        |    try { [System.IO.File]::WriteAllLines(${'$'}fwManifest, ${'$'}addedRules, ${'$'}utf8NoBom) } catch {}
        |    ${'$'}comUsed = ${'$'}true
        |  } catch {
        |    ${'$'}comUsed = ${'$'}false
        |  }
        |  if (${'$'}comUsed) { return }
        |  Get-NetFirewallRule -DisplayName "AetherST_Split_*","AetherST_CoreBypass_*","AetherST_Block_IPv6" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        |  if (${'$'}params.blockIpv6 -ne ${'$'}false) {
        |    try {
        |      New-NetFirewallRule -DisplayName 'AetherST_Block_IPv6' -Direction Outbound -Action Block -Profile Any -RemoteAddress '2000::/3' -ErrorAction SilentlyContinue | Out-Null
        |      L "Global IPv6 leak protection activated (LAN/link-local preserved)"
        |    } catch {}
        |  }
        |  foreach (${'$'}exe in ${'$'}params.coreExes) {
        |    if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |      ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |      New-NetFirewallRule -DisplayName "AetherST_CoreBypass_${'$'}hash" -Direction Outbound -Profile Any -Program ${'$'}exe -InterfaceAlias ${'$'}tunAlias -Action Block -ErrorAction SilentlyContinue | Out-Null
        |      L "Firewall CORE BYPASS rule for: ${'$'}exe"
        |    }
        |  }
        |  foreach (${'$'}exe in ${'$'}params.blockedExes) {
        |    if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |      ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |      New-NetFirewallRule -DisplayName "AetherST_Split_Block_${'$'}hash" -Direction Outbound -Profile Any -Program ${'$'}exe -Action Block -ErrorAction SilentlyContinue | Out-Null
        |      L "Firewall BLOCK rule for: ${'$'}exe"
        |    }
        |  }
        |  if (${'$'}params.tunnelAllApps) {
        |    ${'$'}bypassCount = 0
        |    foreach (${'$'}exe in ${'$'}params.bypassExes) {
        |      if (${'$'}exe -and (Test-Path ${'$'}exe)) {
        |        ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |        New-NetFirewallRule -DisplayName "AetherST_Split_Bypass_${'$'}hash" -Direction Outbound -Profile Any -Program ${'$'}exe -InterfaceAlias ${'$'}tunAlias -Action Block -ErrorAction SilentlyContinue | Out-Null
        |        ${'$'}bypassCount++
        |        L "Firewall BYPASS rule for: ${'$'}exe"
        |      }
        |    }
        |    L "Split tunneling mode=ALL_EXCEPT_BYPASSED bypassed=${'$'}bypassCount"
        |  } else {
        |    ${'$'}keepTun = @{}
        |    foreach (${'$'}exe in ${'$'}params.tunneledExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |    foreach (${'$'}exe in ${'$'}params.coreExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |    foreach (${'$'}exe in ${'$'}params.blockedExes) { if (${'$'}exe) { ${'$'}keepTun[${'$'}exe.ToLowerInvariant()] = ${'$'}true } }
        |    ${'$'}candidates = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        |    foreach (${'$'}exe in ${'$'}params.bypassExes) { if (${'$'}exe) { [void]${'$'}candidates.Add(${'$'}exe) } }
        |    ${'$'}winRoot = if (${'$'}env:SystemRoot) { ${'$'}env:SystemRoot.ToLowerInvariant() } else { "c:\windows" }
        |    try {
        |      Get-Process | ForEach-Object {
        |        ${'$'}p = ${'$'}_.Path
        |        if (${'$'}p -and ${'$'}p.ToLowerInvariant().EndsWith('.exe') -and -not ${'$'}p.ToLowerInvariant().StartsWith(${'$'}winRoot)) {
        |          [void]${'$'}candidates.Add(${'$'}p)
        |        }
        |      }
        |    } catch {}
        |    ${'$'}bypassCount = 0
        |    foreach (${'$'}exe in ${'$'}candidates) {
        |      if (${'$'}exe -and -not ${'$'}keepTun.ContainsKey(${'$'}exe.ToLowerInvariant()) -and (Test-Path ${'$'}exe)) {
        |        ${'$'}hash = [Math]::Abs(${'$'}exe.GetHashCode())
        |        New-NetFirewallRule -DisplayName "AetherST_Split_Bypass_${'$'}hash" -Direction Outbound -Profile Any -Program ${'$'}exe -InterfaceAlias ${'$'}tunAlias -Action Block -ErrorAction SilentlyContinue | Out-Null
        |        ${'$'}bypassCount++
        |      }
        |    }
        |    L "Split tunneling mode=ONLY_SELECTED tunneled=${'$'}((@(${'$'}params.tunneledExes)).Count) bypassed=${'$'}bypassCount"
        |  }
        |}
        |L "helper started (app pid ${'$'}AppPid) data=${'$'}data bin=${'$'}bin"
        |${'$'}params = Get-Content (Join-Path ${'$'}data '$PARAMS_FILE') -Raw -Encoding UTF8 | ConvertFrom-Json
        |Write-TunState @{ ready = ${'$'}false; stage = "starting"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = ""; hevPid = 0; ifIndex = ""; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(); dnsBackups = @() }
        |${'$'}exe = if (${'$'}params.hevExe) { ${'$'}params.hevExe } else { Join-Path ${'$'}bin 'hev-socks5-tunnel.exe' }
        |${'$'}yml = Join-Path ${'$'}data '$HEV_YAML'
        |if (-not (Test-Path ${'$'}exe)) {
        |  ${'$'}alt = Join-Path ${'$'}bin 'hev-socks5-tunnel.exe'
        |  if (Test-Path ${'$'}alt) { ${'$'}exe = ${'$'}alt }
        |}
        |if (-not (Test-Path ${'$'}exe)) { L "ERROR: hev binary missing at ${'$'}exe"; Write-TunState @{ ready = ${'$'}false; stage = "hev_missing"; helperPid = ${'$'}PID }; exit 1 }
        |if (-not (Test-Path ${'$'}yml)) { L "ERROR: yml missing at ${'$'}yml"; Write-TunState @{ ready = ${'$'}false; stage = "yml_missing"; helperPid = ${'$'}PID }; exit 1 }
        |${'$'}gw = ${'$'}null
        |try {
        |  ${'$'}nis = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
        |  foreach (${'$'}ni in ${'$'}nis) {
        |    if (${'$'}ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        |    if (${'$'}ni.Name -eq ${'$'}params.tunName -or ${'$'}ni.Description -like '*Loopback*' -or ${'$'}ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        |    foreach (${'$'}g in ${'$'}ni.GetIPProperties().GatewayAddresses) {
        |      if (${'$'}g.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and ${'$'}g.Address.ToString() -ne '0.0.0.0') {
        |        ${'$'}gw = ${'$'}g.Address.ToString(); break
        |      }
        |    }
        |    if (${'$'}gw) { break }
        |  }
        |} catch {}
        |if (-not ${'$'}gw) {
        |  ${'$'}gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { ${'$'}_.InterfaceAlias -ne ${'$'}params.tunName -and ${'$'}_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1).NextHop
        |}
        |L "physical gateway ${'$'}gw"
        |${'$'}exeDir = Split-Path ${'$'}exe -Parent
        |${'$'}hev = Start-Process -FilePath ${'$'}exe -ArgumentList "`"${'$'}yml`"" -WorkingDirectory ${'$'}exeDir -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path ${'$'}data '$HEV_OUT') -RedirectStandardError (Join-Path ${'$'}data '$HEV_ERR')
        |L "hev started pid ${'$'}(${'$'}hev.Id) exe=${'$'}exe yml=${'$'}yml"
        |Write-TunState @{ ready = ${'$'}false; stage = "hev_started"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = ""; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(); dnsBackups = @() }
        |${'$'}routeCmds = @()
        |foreach (${'$'}ip in ${'$'}params.endpointIps) {
        |  if (${'$'}ip -and ${'$'}gw) { ${'$'}routeCmds += "route add ${'$'}ip mask 255.255.255.255 ${'$'}gw metric 1" }
        |}
        |${'$'}appliedDirect = @()
        |foreach (${'$'}entry in ${'$'}params.directIps) {
        |  if (${'$'}entry -and ${'$'}gw) {
        |    if (${'$'}entry -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)${'$'}') {
        |      ${'$'}netIp = ${'$'}Matches[1]
        |      ${'$'}mask = Convert-CidrToMask ([int]${'$'}Matches[2])
        |      ${'$'}routeCmds += "route add ${'$'}netIp mask ${'$'}mask ${'$'}gw metric 1"
        |      ${'$'}appliedDirect += @{ ip = ${'$'}netIp; mask = ${'$'}mask }
        |    } elseif (${'$'}entry -match '^\d+\.\d+\.\d+\.\d+${'$'}') {
        |      ${'$'}routeCmds += "route add ${'$'}entry mask 255.255.255.255 ${'$'}gw metric 1"
        |      ${'$'}appliedDirect += @{ ip = ${'$'}entry; mask = '255.255.255.255' }
        |    }
        |  }
        |}
        |Add-BatchRoutes ${'$'}routeCmds
        |L "Applied direct routes count: ${'$'}(${'$'}appliedDirect.Count)"
        |Write-TunState @{ ready = ${'$'}false; stage = "awaiting_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = ""; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}ifIndex = ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}null
        |for (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}i = 0; ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}i -lt 160; ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}i++) {
        |  # Enumerating all Windows interfaces is expensive; check .NET every 150ms, not every 30ms.
        |  if (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}i % 5 -eq 0) {
        |    try {
        |      ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}tunNi = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}_.Name -eq ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}params.tunName } | Select-Object -First 1
        |      if (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}tunNi) {
        |        ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}idxVal = ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}tunNi.GetIPProperties().GetIPv4Properties().Index
        |        if (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}idxVal -gt 0) { ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}ifIndex = [string]${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}idxVal; break }
        |      }
        |    } catch {}
        |  }
        |  if (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}i % 20 -eq 19) {
        |    ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}adp = Get-NetAdapter -Name ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}params.tunName -ErrorAction SilentlyContinue | Select-Object -First 1
        |    if ($adp) { ${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}ifIndex = [string]${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}adp.ifIndex; break }
        |  }
        |  if (${'
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
}hev.HasExited) { break }
        |  Start-Sleep -Milliseconds 30
        |}
        |if (-not ${'$'}ifIndex) {
        |  L "ERROR: tun adapter not found (hevExited=${'$'}(${'$'}hev.HasExited))"
        |  if (Get-Process -Id ${'$'}hev.Id -ErrorAction SilentlyContinue) { Stop-Process -Id ${'$'}hev.Id -Force }
        |  Write-TunState @{ ready = ${'$'}false; stage = "adapter_missing"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; gw = "${'$'}gw" }
        |  exit 1
        |}
        |L "adapter found index ${'$'}ifIndex"
        |Write-TunState @{ ready = ${'$'}false; stage = "configuring_adapter"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Apply-SplitTunnelingRules ${'$'}params.tunName
        |netsh interface ipv4 set dnsservers name=${'$'}ifIndex static ${'$'}params.dnsFake primary validate=no 2>&1 | Out-Null
        |if (${'$'}LASTEXITCODE -ne 0) {
        |  try { Set-DnsClientServerAddress -InterfaceIndex ${'$'}ifIndex -ServerAddresses ${'$'}params.dnsFake -ErrorAction Stop | Out-Null } catch {}
        |}
        |Write-TunState @{ ready = ${'$'}false; stage = "applying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |Add-TunRoutes ${'$'}ifIndex
        |Write-TunState @{ ready = ${'$'}false; stage = "verifying_routes"; helperPid = ${'$'}PID; tunName = "${'$'}(${'$'}params.tunName)"; tunIp = "${'$'}(${'$'}params.tunIp)"; gw = "${'$'}gw"; hevPid = ${'$'}(${'$'}hev.Id); ifIndex = "${'$'}ifIndex"; endpointIps = @(${'$'}params.endpointIps); directRoutes = @(${'$'}appliedDirect); dnsBackups = @() }
        |${'$'}routesOk = Test-TunRoutes ${'$'}ifIndex
        |L "routes present: ${'$'}routesOk"
        |${'$'}finalStage = if (${'$'}routesOk) { "ready" } else { "routes_failed" }
        |${'$'}state = @{
        |  ready = ${'$'}routesOk
        |  stage = ${'$'}finalStage
        |  helperPid = ${'$'}PID
        |  tunName = "${'$'}(${'$'}params.tunName)"
        |  ifIndex = "${'$'}ifIndex"
        |  tunIp = "${'$'}(${'$'}params.tunIp)"
        |  gw = "${'$'}gw"
        |  hevPid = ${'$'}hev.Id
        |  endpointIps = @(${'$'}params.endpointIps)
        |  directRoutes = @(${'$'}appliedDirect)
        |  dnsBackups = @(${'$'}dnsBackups)
        |}
        |Write-TunState ${'$'}state
        |L "TUN setup complete. PowerShell exiting to save RAM."
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-helper.ps1").writeText(script, Charsets.UTF_8)
    }

    fun writeCleanupScript(dataDir: File) {
        val dataPath = dataDir.absolutePath
        val escapedData = dataPath.replace("'", "''")
        val script = """
        |${'$'}ErrorActionPreference = 'SilentlyContinue'
        |${'$'}data = '$escapedData'
        |${'$'}logFile = Join-Path ${'$'}data '$HELPER_LOG'
        |${'$'}utf8NoBom = [System.Text.UTF8Encoding]::new(${'$'}false)
        |function L(${'$'}m) { [System.IO.File]::AppendAllText(${'$'}logFile, "${'$'}(Get-Date -Format 'HH:mm:ss') ${'$'}m" + [Environment]::NewLine, ${'$'}utf8NoBom) }
        |L "helper cleanup started"
        |try {
        |  Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue |
        |    Where-Object { ${'$'}_.ProcessId -ne ${'$'}PID -and ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
        |    ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
        |} catch {}
        |try {
        |  ${'$'}comCleaned = ${'$'}false
        |  ${'$'}fwManifest = Join-Path ${'$'}data 'aetherst-fw-rules.txt'
        |  try {
        |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
        |    if (Test-Path ${'$'}fwManifest) {
        |      ${'$'}prevRules = Get-Content ${'$'}fwManifest -ErrorAction SilentlyContinue
        |      foreach (${'$'}rn in ${'$'}prevRules) {
        |        if (${'$'}rn) { try { ${'$'}fw.Rules.Remove(${'$'}rn.Trim()) } catch {} }
        |      }
        |      try { Remove-Item ${'$'}fwManifest -Force -ErrorAction SilentlyContinue } catch {}
        |      ${'$'}comCleaned = ${'$'}true
        |    } else {
        |      try { ${'$'}fw.Rules.Remove('AetherST_Block_IPv6') } catch {}
        |    }
        |  } catch {}
        |  if (-not ${'$'}comCleaned) {
        |    Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6','AetherST_Split_*','AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Out-Null
        |  }
        |} catch {}
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |${'$'}stateFile = Join-Path ${'$'}data '$STATE_FILE'
        |if (Test-Path ${'$'}stateFile) {
        |  try {
        |    ${'$'}state = Get-Content ${'$'}stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        |    if (${'$'}state.ifIndex -and ${'$'}state.tunIp) {
        |      route delete 0.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |      route delete 128.0.0.0 mask 128.0.0.0 ${'$'}state.tunIp metric 1 if ${'$'}state.ifIndex 2>&1 | Out-Null
        |    }
        |    if (${'$'}state.endpointIps -and ${'$'}state.gw) {
        |      foreach (${'$'}ip in ${'$'}state.endpointIps) {
        |        if (${'$'}ip) { route delete ${'$'}ip mask 255.255.255.255 ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.directRoutes -and ${'$'}state.gw) {
        |      foreach (${'$'}dr in ${'$'}state.directRoutes) {
        |        if (${'$'}dr.ip -and ${'$'}dr.mask) { route delete ${'$'}dr.ip mask ${'$'}dr.mask ${'$'}state.gw 2>&1 | Out-Null }
        |      }
        |    }
        |    if (${'$'}state.dnsBackups) {
        |      foreach (${'$'}bk in ${'$'}state.dnsBackups) {
        |        if (${'$'}bk.ifIndex) {
        |          ${'$'}bkIdx = [int]${'$'}bk.ifIndex
        |          if (${'$'}bk.isDhcpV4 -eq ${'$'}true) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v4 -and (${'$'}(@(${'$'}bk.v4)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v4) -ErrorAction SilentlyContinue
        |          } else {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ResetServerAddresses -ErrorAction SilentlyContinue
        |            netsh interface ipv4 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          }
        |          if (${'$'}bk.isDhcpV6 -eq ${'$'}true) {
        |            netsh interface ipv6 set dnsservers ${'$'}bkIdx dhcp 2>&1 | Out-Null
        |          } elseif (${'$'}bk.v6 -and (${'$'}(@(${'$'}bk.v6)).Count -gt 0)) {
        |            Set-DnsClientServerAddress -InterfaceIndex ${'$'}bkIdx -ServerAddresses @(${'$'}bk.v6) -ErrorAction SilentlyContinue
        |          }
        |        }
        |      }
        |    }
        |    if (${'$'}state.hevPid) {
        |      Stop-Process -Id ${'$'}state.hevPid -Force -ErrorAction SilentlyContinue
        |    }
        |  } catch {}
        |}
        |try {
        |  Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
        |    ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        |    if (${'$'}cur -contains '$DNS_FAKE') {
        |      Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        |    }
        |  }
        |} catch {}
        |${'$'}staleCf = @(
        |  @{ ip = '162.159.192.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.193.0'; mask = '255.255.255.0' },
        |  @{ ip = '162.159.195.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.96.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.97.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.98.0'; mask = '255.255.255.0' },
        |  @{ ip = '188.114.99.0'; mask = '255.255.255.0' },
        |  @{ ip = '172.64.0.0'; mask = '255.248.0.0' }
        |)
        |foreach (${'$'}r in ${'$'}staleCf) {
        |  route delete ${'$'}r.ip mask ${'$'}r.mask 2>&1 | Out-Null
        |}
        |route delete 0.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |route delete 128.0.0.0 mask 128.0.0.0 $TUN_IPV4 2>&1 | Out-Null
        |Get-Process -Name 'hev-socks5-tunnel' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        |try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch {}
        |Remove-Item ${'$'}stateFile -ErrorAction SilentlyContinue
        |Remove-Item (Join-Path ${'$'}data '$STOP_FLAG') -ErrorAction SilentlyContinue
        |L "helper cleanup done"
        |exit 0
        |""".trimMargin()
        File(dataDir, "tun-cleanup.ps1").writeText(script, Charsets.UTF_8)
    }

    private fun startTailing(dataDir: File) {
        runCatching { tailThread?.interrupt() }
        tailThread = Thread {
            val helperFile = File(dataDir, HELPER_LOG)
            var helperOffset = 0L
            var checkCounter = 0
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                try {
                    if (helperFile.exists()) {
                        val len = helperFile.length()
                        if (len < helperOffset) helperOffset = 0L
                        if (len > helperOffset) {
                            java.io.RandomAccessFile(helperFile, "r").use { raf ->
                                raf.seek(helperOffset)
                                val bytes = ByteArray((len - helperOffset).toInt())
                                raf.readFully(bytes)
                                helperOffset = len
                                String(bytes, Charsets.UTF_8).replace("\u0000", "").lineSequence().filter { it.isNotBlank() }.forEach {
                                    LogRepository.i("[Tun] $it")
                                }
                            }
                        }
                    }
                    checkCounter++
                    if (checkCounter % 10 == 0) {
                        val pid = activeHevPid
                        val isHevAlive = if (pid > 0L) {
                            ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
                        } else {
                            ProcessHandle.allProcesses().anyMatch {
                                it.info().command().map { c -> c.contains("hev-socks5-tunnel", ignoreCase = true) }.orElse(false)
                            }
                        }
                        if (!isHevAlive && isRunning.get()) {
                            LogRepository.w("[Tun] hev-socks5-tunnel process exited unexpectedly")
                        }
                    }
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
        }
        tailThread?.isDaemon = true
        tailThread?.start()
    }
}
