package io.github.immaghzbad.aetherst.shared.core

import kotlin.concurrent.withLock

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.ConnectionMode
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Unified Desktop Routing Manager (Sing-box v1.14.10 `.srs` rule_set router).
 *
 * Ensures identical routing policy across BOTH `SYSTEM_PROXY` and `TUNNEL` modes regardless
 * of which upstream exit node is selected (Direct Aether, Psiphon, Proton WireGuard,
 * Custom SOCKS5, or Firefox VPN):
 *  - Sniffs TLS SNI / HTTP Host / QUIC / DNS on incoming connections
 *  - Evaluates User custom BLOCK -> TUNNEL -> DIRECT rules first
 *  - Keeps LAN / loopback / CGNAT / link-local IPv4 + IPv6 directly reachable
 *  - Uses modern compiled `.srs` binary rule-sets (`geoip-ir.srs`, `geosite-ir.srs`,
 *    and bundled `iran-direct-custom.srs`) for Iran direct traffic when Bypass Iran is enabled
 *  - Binds `direct-wan` outbound to the physical default NIC in TUN mode to prevent routing loops
 *  - Safely verifies background `.srs` updates with `sing-box check` before swapping, retaining
 *    bundled offline `.srs` files whenever offline or validation fails
 */
object DesktopRoutingManager {

    private const val TAG = "Routing"
    private const val META_FILE = "srs-update.meta"
    private const val SRS_UPDATE_INTERVAL_MS = 7L * 24L * 60L * 60L * 1000L

    private const val GEOIP_IR_URL = "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs"
    private const val GEOSITE_IR_URL = "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs"

    private val MIN_SRS_BYTES = mapOf(
        "geoip-ir.srs" to 2_048L,
        "geosite-ir.srs" to 50_000L,
        "iran-direct-custom.srs" to 100_000L
    )

    data class PhysicalInterfaceInfo(
        val interfaceAlias: String = "",
        val gateway: String = "",
        val primaryDns: String = "",
        val hasIpv6DefaultRoute: Boolean = false,
        val localSubnets: List<String> = emptyList(),
        val localGateways: List<String> = emptyList()
    )

    data class SrsBundlePaths(
        val geoipIr: File,
        val geositeIr: File,
        val iranCustom: File
    )

    @Volatile private var routerProcess: PlatformProcess? = null
    @Volatile private var routerLogThread: Thread? = null
    @Volatile private var activeRouterSocksPort: Int = -1
    @Volatile private var activeRouterHttpPort: Int = -1
    @Volatile private var activeClashApiPort: Int = -1
    @Volatile private var activeRouterPid: Long = -1L
    @Volatile private var activeOwnerAttemptId: Long = -1L
    @Volatile var lastErrorMessage: String? = null
        private set
    private val updateInFlight = AtomicBoolean(false)
    private val routerLifecycleLock = java.util.concurrent.locks.ReentrantLock()
    @Volatile private var stopRequested = false

    data class RouterOwnership(
        val pid: Long,
        val attemptId: Long,
        val socksPort: Int,
        val httpPort: Int,
        val clashPort: Int
    )

    fun currentOwnership(): RouterOwnership? {
        val proc = routerProcess ?: return null
        if (!proc.isProcessAlive() || activeRouterSocksPort <= 0) return null
        return RouterOwnership(
            pid = activeRouterPid,
            attemptId = activeOwnerAttemptId,
            socksPort = activeRouterSocksPort,
            httpPort = activeRouterHttpPort,
            clashPort = activeClashApiPort
        )
    }

    fun isActive(): Boolean = routerProcess?.isProcessAlive() == true && activeRouterSocksPort > 0

    fun getActiveClashApiPort(): Int = activeClashApiPort

    fun findFreeLoopbackPort(vararg exclude: Int): Int {
        val excluded = exclude.toSet()
        for (attempt in 0 until 20) {
            val port = ServerSocket(0).use { it.localPort }
            if (port !in excluded) return port
        }
        return ServerSocket(0).use { it.localPort }
    }

    private fun isValidIpv4(ip: String): Boolean {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return false
        return parts.all { part ->
            val num = part.toIntOrNull() ?: return@all false
            num in 0..255 && part == num.toString()
        }
    }

    private fun isSaneInterfaceAlias(alias: String): Boolean {
        val trimmed = alias.trim()
        if (trimmed.isEmpty() || trimmed.length > 128) return false
        // Reject PowerShell error lines or script expressions that leaked into stdout/stderr
        if (trimmed.startsWith("+") || trimmed.contains("$(") || trimmed.contains("Write-Output") ||
            trimmed.contains("CategoryInfo") || trimmed.contains("FullyQualifiedErrorId") ||
            trimmed.contains("|")
        ) {
            return false
        }
        return true
    }

    internal fun parseIpv4Cidr(cidr: String): Pair<Long, Int>? {
        val raw = cidr.trim()
        val slash = raw.indexOf('/')
        val ipStr = if (slash >= 0) raw.substring(0, slash).trim() else raw
        val prefix = if (slash >= 0) raw.substring(slash + 1).trim().toIntOrNull() ?: return null else 32
        if (prefix !in 0..32) return null
        val parts = ipStr.split('.')
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            value = (value shl 8) or octet.toLong()
        }
        val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
        return (value and mask) to prefix
    }

    internal fun cidrOverlaps(cidrA: String, cidrB: String): Boolean {
        val (netA, pA) = parseIpv4Cidr(cidrA) ?: return false
        val (netB, pB) = parseIpv4Cidr(cidrB) ?: return false
        val minPrefix = minOf(pA, pB)
        val mask = if (minPrefix == 0) 0L else (-1L shl (32 - minPrefix)) and 0xFFFFFFFFL
        return (netA and mask) == (netB and mask)
    }

    internal fun isIpInCidr(ip: String, cidr: String): Boolean {
        val cleanIp = ip.trim().substringBefore('/')
        if (!isValidIpv4(cleanIp)) return false
        return cidrOverlaps("$cleanIp/32", cidr)
    }

    internal fun shouldRejectSinkholeRange(
        sinkholeCidr: String,
        localSubnets: List<String>,
        localGateways: List<String>
    ): Boolean {
        val normalizedLocal = localSubnets.filter { it.isNotBlank() }
        val normalizedGws = localGateways.filter { isValidIpv4(it) }
        if (normalizedLocal.any { cidrOverlaps(sinkholeCidr, it) }) return false
        if (normalizedGws.any { isIpInCidr(it, sinkholeCidr) }) return false
        return true
    }

    internal fun detectLocalIpv4SubnetsFromJvm(): List<String> {
        return runCatching {
            val cidrs = LinkedHashSet<String>()
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            while (ifaces.hasMoreElements()) {
                val ni = ifaces.nextElement()
                val name = ni.name.orEmpty()
                val disp = ni.displayName.orEmpty()
                if (!runCatching { ni.isUp }.getOrDefault(false)) continue
                if (runCatching { ni.isLoopback }.getOrDefault(false)) continue
                if (name.equals(TunHelper.TUN_NAME, ignoreCase = true) ||
                    disp.contains("Wintun", ignoreCase = true) ||
                    disp.contains("Loopback", ignoreCase = true)
                ) {
                    continue
                }
                for (ifAddr in ni.interfaceAddresses) {
                    val v4 = ifAddr.address as? java.net.Inet4Address ?: continue
                    val prefix = ifAddr.networkPrefixLength.toInt().coerceIn(0, 32)
                    val host = v4.hostAddress ?: continue
                    if (host.startsWith("127.") || host.startsWith("198.18.")) continue
                    val parsed = parseIpv4Cidr("$host/$prefix") ?: continue
                    val net = parsed.first
                    val netStr = "${(net ushr 24) and 255}.${(net ushr 16) and 255}.${(net ushr 8) and 255}.${net and 255}/$prefix"
                    cidrs.add(netStr)
                }
            }
            cidrs.toList()
        }.getOrDefault(emptyList())
    }

    internal fun parsePhysicalInterfaceLines(lines: List<String>): PhysicalInterfaceInfo {
        val subnets = LinkedHashSet<String>()
        val gateways = LinkedHashSet<String>()
        var chosen: PhysicalInterfaceInfo? = null
        lines.asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("+") && !it.contains("Write-Output") }
            .forEach { line ->
                when {
                    line.startsWith("SUBNET|") -> {
                        val rawCidr = line.removePrefix("SUBNET|").trim()
                        val parsed = parseIpv4Cidr(rawCidr)
                        if (parsed != null) {
                            val net = parsed.first
                            val p = parsed.second
                            val norm = "${(net ushr 24) and 255}.${(net ushr 16) and 255}.${(net ushr 8) and 255}.${net and 255}/$p"
                            if (!norm.startsWith("127.") && !norm.startsWith("198.18.")) {
                                subnets.add(norm)
                            }
                        }
                    }
                    line.startsWith("GW|") -> {
                        val gw = line.removePrefix("GW|").trim()
                        if (isValidIpv4(gw) && gw != "0.0.0.0" && !gw.startsWith("127.")) {
                            gateways.add(gw)
                        }
                    }
                    chosen == null -> {
                        val parts = line.split("|", limit = 4)
                        if (parts.size >= 4) {
                            val alias = parts[0].trim()
                            val gw = parts[1].trim()
                            val dnsRaw = parts[2].trim()
                            val has6 = parts[3].trim() == "1"
                            if (isSaneInterfaceAlias(alias) && (gw.isEmpty() || isValidIpv4(gw))) {
                                if (isValidIpv4(gw) && gw != "0.0.0.0") gateways.add(gw)
                                val validDns = if (isValidIpv4(dnsRaw)) dnsRaw else ""
                                chosen = PhysicalInterfaceInfo(
                                    interfaceAlias = alias,
                                    gateway = gw,
                                    primaryDns = validDns,
                                    hasIpv6DefaultRoute = has6
                                )
                            }
                        }
                    }
                }
            }
        subnets.addAll(detectLocalIpv4SubnetsFromJvm())
        return (chosen ?: PhysicalInterfaceInfo()).copy(
            localSubnets = subnets.toList(),
            localGateways = gateways.toList()
        )
    }

    data class HotspotEndpointCandidate(
        val interfaceAlias: String,
        val gatewayIp: String,
        val autoDiscovered: Boolean
    )

    enum class SocksProbeOutcome {
        OK,
        UNREACHABLE,
        NOT_SOCKS5
    }

    internal fun isPrivateHotspotGatewayIpv4(ip: String): Boolean {
        val clean = ip.trim()
        if (!isValidIpv4(clean)) return false
        return isIpInCidr(clean, "192.168.0.0/16") ||
            isIpInCidr(clean, "172.16.0.0/12") ||
            isIpInCidr(clean, "10.0.0.0/8") ||
            isIpInCidr(clean, "100.64.0.0/10")
    }

    /**
     * Resolves ordered Android hotspot gateway candidates without ever hardcoding a single IP.
     * If [manualHost] is provided, validates and uses it first; otherwise inspects the active
     * Wi-Fi/physical adapter's default gateway, additional discovered gateways, and active /24
     * subnet `.1` gateways from JVM NetworkInterfaces.
     */
    fun discoverHotspotGatewayCandidates(
        manualHost: String,
        physicalInfo: PhysicalInterfaceInfo = detectPhysicalInterface()
    ): List<HotspotEndpointCandidate> {
        val out = ArrayList<HotspotEndpointCandidate>()
        val seen = HashSet<String>()
        val manual = manualHost.trim()
        val ifaceLabel = physicalInfo.interfaceAlias.ifBlank { "Wi-Fi / LAN" }
        if (manual.isNotEmpty() && isValidIpv4(manual)) {
            seen.add(manual)
            out.add(HotspotEndpointCandidate(ifaceLabel, manual, autoDiscovered = false))
        }
        if (isPrivateHotspotGatewayIpv4(physicalInfo.gateway) && seen.add(physicalInfo.gateway)) {
            out.add(HotspotEndpointCandidate(ifaceLabel, physicalInfo.gateway, autoDiscovered = true))
        }
        for (gw in physicalInfo.localGateways) {
            if (isPrivateHotspotGatewayIpv4(gw) && seen.add(gw)) {
                out.add(HotspotEndpointCandidate(ifaceLabel, gw, autoDiscovered = true))
            }
        }
        for (cidr in physicalInfo.localSubnets) {
            val slash = cidr.indexOf('/')
            val netIp = if (slash > 0) cidr.substring(0, slash) else cidr
            val parts = netIp.split('.')
            if (parts.size == 4 && parts[3] == "0") {
                val inferredGw = "${parts[0]}.${parts[1]}.${parts[2]}.1"
                if (isPrivateHotspotGatewayIpv4(inferredGw) && seen.add(inferredGw)) {
                    out.add(HotspotEndpointCandidate(ifaceLabel, inferredGw, autoDiscovered = true))
                }
            }
        }
        return out
    }

    /**
     * Performs a real RFC 1928 SOCKS5 greeting (`0x05 0x01 0x00` -> `0x05 0x00`) against
     * `<host>:<port>` so Windows verifies an active SOCKS5 listener on the phone before
     * modifying system routes or starting Wintun.
     */
    fun probeSocks5Greeting(host: String, port: Int, timeoutMs: Int = 2_200): SocksProbeOutcome {
        if (host.isBlank() || port !in 1..65535) return SocksProbeOutcome.UNREACHABLE
        return try {
            Socket().use { sock ->
                sock.tcpNoDelay = true
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress(host, port), timeoutMs)
                val out = sock.getOutputStream()
                val ins = sock.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val b0 = ins.read()
                val b1 = ins.read()
                if (b0 == 0x05 && b1 == 0x00) {
                    SocksProbeOutcome.OK
                } else {
                    SocksProbeOutcome.NOT_SOCKS5
                }
            }
        } catch (_: Exception) {
            SocksProbeOutcome.UNREACHABLE
        }
    }

    fun detectPhysicalInterface(): PhysicalInterfaceInfo {
        val jvmSubnets = detectLocalIpv4SubnetsFromJvm()
        if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
            return PhysicalInterfaceInfo(localSubnets = jvmSubnets)
        }
        runCatching {
            val nativeRoute = io.github.immaghzbad.aetherst.shared.net.WindowsWin32Net.detectPhysicalDefaultRoute()
            if (nativeRoute != null && isSaneInterfaceAlias(nativeRoute.interfaceAlias) && isValidIpv4(nativeRoute.gatewayIp)) {
                val hasIpv6 = runCatching {
                    java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().any { ni ->
                        ni.isUp && !ni.isLoopback && !ni.displayName.contains("Loopback", ignoreCase = true) &&
                            ni.interfaceAddresses.any { ia ->
                                val addr = ia.address
                                addr is java.net.Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress
                            }
                    }
                }.getOrDefault(false)
                val validDns = if (isValidIpv4(nativeRoute.primaryDns)) nativeRoute.primaryDns else ""
                return PhysicalInterfaceInfo(
                    interfaceAlias = nativeRoute.interfaceAlias,
                    gateway = nativeRoute.gatewayIp,
                    primaryDns = validDns,
                    hasIpv6DefaultRoute = hasIpv6,
                    localSubnets = jvmSubnets,
                    localGateways = listOf(nativeRoute.gatewayIp)
                )
            }
        }
        return runCatching {
            // Pure in-process .NET NetworkInterface query (<100ms, never invokes CIM Get-NetRoute which
            // can exit 1 or stall under restricted/initializing Windows network stacks).
            val ps = """
                ${'$'}best = ${'$'}null
                ${'$'}bestMetric = [int]::MaxValue
                ${'$'}has6 = '0'
                ${'$'}subnets = New-Object 'System.Collections.Generic.HashSet[string]'
                ${'$'}gateways = New-Object 'System.Collections.Generic.HashSet[string]'
                try {
                  ${'$'}nis = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
                  foreach (${'$'}ni in ${'$'}nis) {
                    if (${'$'}ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
                    if (${'$'}ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
                    if (${'$'}ni.Name -eq 'AetherST' -or ${'$'}ni.Name -like '*Loopback*' -or ${'$'}ni.Description -like '*Loopback*' -or ${'$'}ni.Description -like '*VMware*' -or ${'$'}ni.Description -like '*VirtualBox*' -or ${'$'}ni.Name -like '*vEthernet*' -or ${'$'}ni.Name -like '*WSL*') { continue }
                    ${'$'}ipProps = ${'$'}ni.GetIPProperties()
                    foreach (${'$'}u4 in ${'$'}ipProps.UnicastAddresses) {
                      if (${'$'}u4.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        ${'$'}ip4 = ${'$'}u4.Address.ToString()
                        ${'$'}plen = [int]${'$'}u4.PrefixLength
                        if (${'$'}ip4 -and ${'$'}plen -ge 0 -and ${'$'}plen -le 32) { [void]${'$'}subnets.Add("${'$'}ip4/${'$'}plen") }
                      }
                    }
                    foreach (${'$'}g6 in ${'$'}ipProps.GatewayAddresses) {
                      if (${'$'}g6.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                        ${'$'}g6s = ${'$'}g6.Address.ToString()
                        if (${'$'}g6s -and ${'$'}g6s -ne '::' -and -not ${'$'}g6.Address.IsIPv6LinkLocal) { ${'$'}has6 = '1' }
                      }
                    }
                    ${'$'}gw4 = ${'$'}null
                    foreach (${'$'}g4 in ${'$'}ipProps.GatewayAddresses) {
                      if (${'$'}g4.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        ${'$'}g4s = ${'$'}g4.Address.ToString()
                        if (${'$'}g4s -and ${'$'}g4s -ne '0.0.0.0') {
                          [void]${'$'}gateways.Add(${'$'}g4s)
                          if (-not ${'$'}gw4) { ${'$'}gw4 = ${'$'}g4s }
                        }
                      }
                    }
                    if (-not ${'$'}gw4) { continue }
                    ${'$'}metric = 999999
                    try {
                      ${'$'}v4Props = ${'$'}ipProps.GetIPv4Properties()
                      if (${'$'}v4Props) { ${'$'}metric = [int]${'$'}v4Props.Index }
                    } catch {}
                    if (${'$'}ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Wireless80211) {
                      ${'$'}metric = ${'$'}metric - 200000
                    } elseif (${'$'}ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Ethernet) {
                      ${'$'}metric = ${'$'}metric - 100000
                    }
                    if (${'$'}metric -lt ${'$'}bestMetric) {
                      ${'$'}dns = ''
                      foreach (${'$'}d in ${'$'}ipProps.DnsAddresses) {
                        if (${'$'}d.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                          ${'$'}ds = ${'$'}d.ToString()
                          if (${'$'}ds -and ${'$'}ds -ne '198.18.0.2' -and -not ${'$'}ds.StartsWith('127.')) { ${'$'}dns = ${'$'}ds; break }
                        }
                      }
                      ${'$'}bestMetric = ${'$'}metric
                      ${'$'}best = "${'$'}(${'$'}ni.Name)|${'$'}gw4|${'$'}dns"
                    }
                  }
                } catch {}
                if (${'$'}best) {
                  Write-Output "${'$'}best|${'$'}has6"
                }
                foreach (${'$'}s in ${'$'}subnets) { Write-Output "SUBNET|${'$'}s" }
                foreach (${'$'}g in ${'$'}gateways) { Write-Output "GW|${'$'}g" }
                exit 0
            """.trimIndent()
            val encoded = java.util.Base64.getEncoder().encodeToString(ps.toByteArray(Charsets.UTF_16LE))
            val proc = ProcessBuilder(
                "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-EncodedCommand", encoded
            )
                .redirectErrorStream(true)
                .start()
            if (!proc.waitFor(6, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                return@runCatching PhysicalInterfaceInfo(localSubnets = jvmSubnets)
            }
            val lines = proc.inputStream.bufferedReader().use { it.readLines() }
            if (proc.exitValue() != 0) {
                LogRepository.w("[$TAG] detectPhysicalInterface PS exited ${proc.exitValue()}: ${lines.take(3).joinToString(" ")}", TAG)
                return@runCatching PhysicalInterfaceInfo(localSubnets = jvmSubnets)
            }
            parsePhysicalInterfaceLines(lines)
        }.getOrDefault(PhysicalInterfaceInfo(localSubnets = jvmSubnets))
    }

    fun resolveSrsBundle(dataDir: File): SrsBundlePaths {
        val cacheDir = File(dataDir, "routing").apply { mkdirs() }
        return SrsBundlePaths(
            geoipIr = resolveSingleSrs("geoip-ir.srs", cacheDir),
            geositeIr = resolveSingleSrs("geosite-ir.srs", cacheDir),
            iranCustom = resolveSingleSrs("iran-direct-custom.srs", cacheDir)
        )
    }

    private fun resolveSingleSrs(fileName: String, cacheDir: File): File {
        val minSize = MIN_SRS_BYTES[fileName] ?: 128L

        // 1. Prefer verified runtime-updated file in cacheDir if marked verified (or already extracted there and newer than bundled)
        val cachedFile = File(cacheDir, fileName)
        val verifiedMarker = File(cacheDir, "$fileName.verified")
        if (verifiedMarker.isFile && cachedFile.isFile && cachedFile.length() >= minSize) {
            return cachedFile
        }

        // 2. Packaged app resources / dev workspace routing dir
        val bundledCandidate = findBundledSrsFile(fileName, minSize)
        if (bundledCandidate != null) {
            return bundledCandidate
        }

        // 3. Extract bundled resource stream into cacheDir cleanly
        val stream = DesktopRoutingManager::class.java.getResourceAsStream("/routing/$fileName")
            ?: DesktopRoutingManager::class.java.classLoader.getResourceAsStream("routing/$fileName")
        if (stream != null) {
            val tmp = File(cacheDir, "$fileName.tmp")
            runCatching {
                stream.use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                if (tmp.length() >= minSize) {
                    if (!cachedFile.isFile || cachedFile.length() != tmp.length()) {
                        Files.move(tmp.toPath(), cachedFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    } else {
                        tmp.delete()
                    }
                    return cachedFile
                }
            }.onFailure {
                tmp.delete()
            }
        }

        if (cachedFile.isFile && cachedFile.length() >= minSize) {
            return cachedFile
        }
        throw IllegalStateException("Required Sing-box rule-set '$fileName' is missing or corrupt")
    }

    private fun findBundledSrsFile(fileName: String, minSize: Long): File? {
        val candidates = mutableListOf<File>()
        System.getProperty("compose.application.resources.dir")?.takeIf { it.isNotBlank() }?.let { dir ->
            candidates.add(File(dir, "routing/$fileName"))
            candidates.add(File(dir, "windows/routing/$fileName"))
            candidates.add(File(dir, "app/resources/routing/$fileName"))
        }
        System.getProperty("jpackage.app-path")?.takeIf { it.isNotBlank() }?.let { exe ->
            val parent = File(exe).parentFile
            if (parent != null) {
                candidates.add(File(parent, "app/resources/routing/$fileName"))
                candidates.add(File(parent, "resources/routing/$fileName"))
            }
        }
        System.getProperty("user.dir")?.takeIf { it.isNotBlank() }?.let { cwd ->
            candidates.add(File(cwd, "composeApp/src/desktopMain/resources/routing/$fileName"))
            candidates.add(File(cwd, "src/desktopMain/resources/routing/$fileName"))
        }
        return candidates.firstOrNull { it.isFile && it.length() >= minSize }
    }

    internal fun shouldRejectQuicUdp443(config: AetherConfig): Boolean {
        val tcpOnlyUpstream = config.exitNodeMode == io.github.immaghzbad.aetherst.shared.model.ExitNodeMode.PSIPHON_POOL ||
            config.exitNodeMode == io.github.immaghzbad.aetherst.shared.model.ExitNodeMode.FIREFOX_VPN
        val lowMtuInnerTunnel = config.exitNodeMode == io.github.immaghzbad.aetherst.shared.model.ExitNodeMode.CUSTOM_WG ||
            config.mtu < 1200
        val tcpOnlyPrimary = config.protocol == io.github.immaghzbad.aetherst.shared.model.AetherProtocol.MIM ||
            config.mimEnabled ||
            ((config.protocol == io.github.immaghzbad.aetherst.shared.model.AetherProtocol.MASQUE ||
                (config.protocol == io.github.immaghzbad.aetherst.shared.model.AetherProtocol.GOOL && !config.goolClassic)) &&
                (config.httpVersion == io.github.immaghzbad.aetherst.shared.model.MasqueHttpVersion.H2 ||
                    config.httpVersion == io.github.immaghzbad.aetherst.shared.model.MasqueHttpVersion.H1)) ||
            config.cloakEnabled
        return tcpOnlyUpstream || tcpOnlyPrimary || lowMtuInnerTunnel
    }

    suspend fun start(
        singBoxPath: String,
        dataDir: File,
        config: AetherConfig,
        routerSocksPort: Int,
        routerHttpPort: Int,
        upstreamSocksPort: Int,
        physicalInfo: PhysicalInterfaceInfo,
        attemptId: Long = -1L,
        upstreamSocksHost: String = "127.0.0.1",
        bypassProcesses: List<String> = emptyList()
    ): Boolean = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        routerLifecycleLock.withLock {
            stopRequested = false
            stopLocked()
            lastErrorMessage = null
            if (!ensureRouterPortsFreeLocked(routerSocksPort, routerHttpPort)) {
                return@withLock false
            }

            try {
                val srsBundle = resolveSrsBundle(dataDir)
                val routerDir = File(dataDir, "routing").apply { mkdirs() }
                val cfgFile = File(routerDir, "desktop-router.json")

                val isFullTun = config.connectionMode.isFullSystemTun()
                val bindIface = if (isFullTun) {
                    physicalInfo.interfaceAlias.ifBlank { null }
                } else {
                    null
                }

                val clashPort = runCatching { findFreeLoopbackPort(routerSocksPort, routerHttpPort, upstreamSocksPort) }.getOrNull()
                val tcpOnlyUpstream = config.connectionMode != ConnectionMode.HOTSPOT_TUNNEL && (
                    config.exitNodeMode == io.github.immaghzbad.aetherst.shared.model.ExitNodeMode.PSIPHON_POOL ||
                        config.exitNodeMode == io.github.immaghzbad.aetherst.shared.model.ExitNodeMode.FIREFOX_VPN
                    )
                val ipv4OnlyStack = isFullTun ||
                    config.ipv6Leak ||
                    config.effectiveIpMode() == io.github.immaghzbad.aetherst.shared.model.AetherIpMode.IPV4 ||
                    !physicalInfo.hasIpv6DefaultRoute
                val routerListenAddr = if (config.shareHotspot && config.connectionMode != ConnectionMode.HOTSPOT_TUNNEL) "0.0.0.0" else "127.0.0.1"

                val configJson = buildRouterConfig(
                    routerSocksPort = routerSocksPort,
                    routerHttpPort = routerHttpPort,
                    upstreamSocksPort = upstreamSocksPort,
                    srsBundle = srsBundle,
                    bypassIran = config.bypassIran,
                    userRules = config.routingRules,
                    bindInterface = bindIface,
                    logLevel = if (config.coreLogLevel.name == "DEBUG" || config.coreLogLevel.name == "TRACE") "debug" else "warn",
                    clashApiPort = clashPort,
                    preferIpv4OnlyDirect = ipv4OnlyStack,
                    forceIpv4TunnelDns = ipv4OnlyStack,
                    // In HOTSPOT_TUNNEL mode without bypassIran, never send direct UDP DNS to the hotspot gateway
                    directDnsServer = physicalInfo.primaryDns.takeIf {
                        it.isNotBlank() && (config.connectionMode == ConnectionMode.TUNNEL || (config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL && config.bypassIran))
                    },
                    rejectQuicUdp443 = if (config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) false else shouldRejectQuicUdp443(config),
                    rejectAllNonDnsUdp = tcpOnlyUpstream,
                    listenAddress = routerListenAddr,
                    localLanCidrs = physicalInfo.localSubnets,
                    localGateways = physicalInfo.localGateways,
                    upstreamSocksHost = upstreamSocksHost,
                    bypassProcesses = bypassProcesses
                )
                cfgFile.writeText(configJson, Charsets.UTF_8)

                // Launch sing-box run directly; sing-box validates the configuration on startup and
                // emits FATAL errors to stderr/routerLogThread, saving ~300ms vs spawning a separate check process.
                val proc = PlatformProcess()
                val started = kotlinx.coroutines.runBlocking {
                    proc.start(
                        command = listOf(singBoxPath, "run", "-c", cfgFile.absolutePath),
                        directory = routerDir.absolutePath,
                        env = emptyMap()
                    )
                }
                if (!started) {
                    lastErrorMessage = PlatformProcess.lastFailureSummary ?: "Failed to launch Unified Sing-box Router"
                    LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                    return@withLock false
                }

                val launchedPid = proc.processId() ?: -1L
                val fatalLine = java.util.concurrent.atomic.AtomicReference<String?>(null)
                routerProcess = proc
                activeRouterPid = launchedPid
                activeOwnerAttemptId = attemptId
                activeRouterSocksPort = routerSocksPort
                activeRouterHttpPort = routerHttpPort
                activeClashApiPort = clashPort ?: -1

                routerLogThread = Thread({
                    try {
                        while (proc.isProcessAlive()) {
                            val line = kotlinx.coroutines.runBlocking { proc.readLine() } ?: break
                            if (line.contains("FATAL", ignoreCase = true)) {
                                fatalLine.compareAndSet(null, line)
                            }
                            if (line.contains("ERROR", ignoreCase = true) || line.contains("FATAL", ignoreCase = true)) {
                                LogRepository.e("[$TAG-Core] $line", TAG)
                            } else if (config.coreLogLevel.name == "DEBUG" || config.coreLogLevel.name == "TRACE") {
                                LogRepository.d("[$TAG-Core] $line", TAG)
                            }
                        }
                    } catch (_: Exception) {}
                }, "DesktopRouter-Log").apply {
                    isDaemon = true
                    start()
                }

                val deadline = System.currentTimeMillis() + 12_000L
                val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
                var ready = false
                while (System.currentTimeMillis() < deadline) {
                    if (stopRequested) {
                        lastErrorMessage = "Router start cancelled by stop request"
                        LogRepository.i("[$TAG] $lastErrorMessage", TAG)
                        stopLocked()
                        return@withLock false
                    }
                    val fErr = fatalLine.get()
                    if (fErr != null) {
                        lastErrorMessage = "Unified Sing-box Router fatal error: $fErr"
                        LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                        stopLocked()
                        return@withLock false
                    }
                    if (!proc.isProcessAlive()) {
                        val code = runCatching { proc.waitFor() }.getOrNull()
                        lastErrorMessage = PlatformProcess.lastFailureSummary
                            ?: "Unified Sing-box Router exited early (exitCode=$code)"
                        LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                        stopLocked()
                        return@withLock false
                    }
                    val socksOpen = isPortListening("127.0.0.1", routerSocksPort)
                    val httpOpen = routerHttpPort <= 0 || routerHttpPort == routerSocksPort || isPortListening("127.0.0.1", routerHttpPort)
                    if (socksOpen && httpOpen && proc.isProcessAlive()) {
                        val ownerOk = if (!isWin || launchedPid <= 0L) {
                            true
                        } else {
                            val listenerPid = findListeningPidOnLoopbackPort(routerSocksPort)
                            listenerPid == null || listenerPid == launchedPid
                        }
                        if (!ownerOk) {
                            val intruderPid = findListeningPidOnLoopbackPort(routerSocksPort)
                            lastErrorMessage = "Port 127.0.0.1:$routerSocksPort owned by another PID ($intruderPid != router PID $launchedPid)"
                            LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                            stopLocked()
                            return@withLock false
                        }
                        ready = true
                        break
                    }
                    Thread.sleep(30)
                }

                if (!ready) {
                    lastErrorMessage = "Unified Sing-box Router timed out waiting for ports $routerSocksPort/$routerHttpPort"
                    LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                    stopLocked()
                    return@withLock false
                }

                // Confirm router survived immediate bind without delayed FATAL exit
                Thread.sleep(60)
                val postErr = fatalLine.get()
                if (postErr != null || !proc.isProcessAlive()) {
                    lastErrorMessage = postErr ?: "Unified Sing-box Router died immediately after binding ports"
                    LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                    stopLocked()
                    return@withLock false
                }

                if (config.shareHotspot) {
                    applyHotspotFirewallRuleLocked(routerSocksPort, routerHttpPort)
                }

                LogRepository.i(
                    "[$TAG] Unified Sing-box Router active (pid=$launchedPid, attempt=$attemptId, SOCKS=$routerListenAddr:$routerSocksPort HTTP=$routerListenAddr:$routerHttpPort -> upstream $upstreamSocksHost:$upstreamSocksPort, bypassIran=${config.bypassIran}, customRules=${config.routingRules.size}, bindIface=${bindIface ?: "auto"})",
                    TAG
                )
                true
            } catch (e: Exception) {
                lastErrorMessage = "Unified router startup error: ${e.javaClass.simpleName}: ${e.message}"
                LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                stopLocked()
                false
            }
        }
    }

    fun stop() {
        stopRequested = true
        if (routerLifecycleLock.tryLock(250, java.util.concurrent.TimeUnit.MILLISECONDS)) {
            try {
                stopLocked()
            } finally {
                routerLifecycleLock.unlock()
            }
            return
        }
        // start() still owns the lifecycle lock (e.g. blocked waiting for the router to bind).
        // Kill what it launched so its wait loop aborts instead of stalling disconnect.
        LogRepository.w("[$TAG] Router stop requested while start is in progress; forcing termination", TAG)
        runCatching { routerProcess?.destroy() }
        runCatching {
            val pid = activeRouterPid
            if (pid > 0L) ProcessHandle.of(pid).ifPresent { it.destroyForcibly() }
        }
        if (routerLifecycleLock.tryLock(1_500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
            try {
                stopLocked()
            } finally {
                routerLifecycleLock.unlock()
            }
        } else {
            LogRepository.w("[$TAG] Router start did not release lifecycle lock within 1.5s", TAG)
        }
    }

    @Volatile private var hotspotFirewallApplied = false

    private fun applyHotspotFirewallRuleLocked(socksPort: Int, httpPort: Int) {
        if (!System.getProperty("os.name").orEmpty().lowercase(Locale.ROOT).contains("win")) return
        val ports = listOf(socksPort, httpPort).filter { it in 1..65535 }.distinct()
        if (ports.isEmpty()) return
        val portArray = ports.joinToString(",") { it.toString() }
        val script = """
            if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
              Get-NetFirewallRule -DisplayName 'AetherST_Hotspot_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
              New-NetFirewallRule -DisplayName 'AetherST_Hotspot_In_TCP' -Direction Inbound -Action Allow -Profile Any -Protocol TCP -LocalPort @($portArray) -RemoteAddress @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16') -ErrorAction Stop | Out-Null
              New-NetFirewallRule -DisplayName 'AetherST_Hotspot_In_UDP' -Direction Inbound -Action Allow -Profile Any -Protocol UDP -LocalPort @($portArray) -RemoteAddress @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16') -ErrorAction Stop | Out-Null
              Write-Output 'HOTSPOT_FW_OK'
            }
        """.trimIndent()
        runCatching {
            val proc = ProcessBuilder("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script)
                .redirectErrorStream(true).start()
            val out = proc.inputStream.bufferedReader().readText()
            proc.waitFor(4, TimeUnit.SECONDS)
            if (out.contains("HOTSPOT_FW_OK")) {
                hotspotFirewallApplied = true
                LogRepository.i("[$TAG] Opened Windows Firewall LAN inbound rules for Hotspot ports ($portArray)", TAG)
            }
        }
    }

    private fun removeHotspotFirewallRuleLocked() {
        if (!hotspotFirewallApplied) return
        hotspotFirewallApplied = false
        if (!System.getProperty("os.name").orEmpty().lowercase(Locale.ROOT).contains("win")) return
        runCatching {
            val proc = ProcessBuilder(
                "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                "Get-NetFirewallRule -DisplayName 'AetherST_Hotspot_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
            ).redirectErrorStream(true).start()
            proc.waitFor(4, TimeUnit.SECONDS)
        }
    }

    private fun stopLocked() {
        removeHotspotFirewallRuleLocked()
        val proc = routerProcess
        val prevSocks = activeRouterSocksPort
        val prevHttp = activeRouterHttpPort
        val prevPid = activeRouterPid
        routerProcess = null
        activeRouterSocksPort = -1
        activeRouterHttpPort = -1
        activeClashApiPort = -1
        activeRouterPid = -1L
        activeOwnerAttemptId = -1L
        runCatching { proc?.destroy() }
        runCatching { routerLogThread?.interrupt() }
        runCatching { routerLogThread?.join(400) }
        routerLogThread = null
        if (prevPid > 0L) {
            val deadline = System.currentTimeMillis() + 2_500L
            while (System.currentTimeMillis() < deadline) {
                val alive = runCatching { ProcessHandle.of(prevPid).map { it.isAlive }.orElse(false) }.getOrDefault(false)
                val portBusy = (prevSocks > 0 && isPortListening("127.0.0.1", prevSocks)) ||
                    (prevHttp > 0 && isPortListening("127.0.0.1", prevHttp))
                if (!alive && !portBusy) break
                Thread.sleep(60)
            }
        }
    }

    internal fun ensureRouterPortsFreeLocked(routerSocksPort: Int, routerHttpPort: Int): Boolean {
        val ports = listOf(routerSocksPort, routerHttpPort).filter { it > 0 }.distinct()
        for (port in ports) {
            if (!isPortListening("127.0.0.1", port)) continue
            val owner = inspectLoopbackListener(port)
            if (owner != null && isOwnedAetherRouterProcess(owner)) {
                LogRepository.w(
                    "[$TAG] Terminating orphaned Aether router process pid=${owner.pid} (${owner.processName}) still holding 127.0.0.1:$port",
                    TAG
                )
                terminatePidAndWait(owner.pid, waitMs = 3_000L)
            }
            if (isPortListening("127.0.0.1", port)) {
                val stillOwner = inspectLoopbackListener(port)
                lastErrorMessage = if (stillOwner != null) {
                    "Local port 127.0.0.1:$port is already in use by pid=${stillOwner.pid} (${stillOwner.processName})"
                } else {
                    "Local port 127.0.0.1:$port is already in use by another process"
                }
                LogRepository.e("[$TAG] $lastErrorMessage", TAG)
                return false
            }
        }
        return true
    }

    internal data class PortListenerInfo(
        val pid: Long,
        val processName: String,
        val commandLine: String
    )

    internal fun findListeningPidOnLoopbackPort(port: Int): Long? = inspectLoopbackListener(port)?.pid

    internal fun inspectLoopbackListener(port: Int): PortListenerInfo? {
        if (port <= 0) return null
        val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        if (!isWin) return null
        val pid = io.github.immaghzbad.aetherst.shared.net.WindowsWin32Net.findTcpListeningPid(port, loopbackOnly = true)
            ?: runCatching {
                val proc = ProcessBuilder("netstat", "-ano", "-p", "tcp").redirectErrorStream(true).start()
                val lines = proc.inputStream.bufferedReader().use { it.readLines() }
                proc.waitFor(3, TimeUnit.SECONDS)
                parseNetstatListeningPid(lines, port)
            }.getOrNull()
            ?: return null
        val handle = ProcessHandle.of(pid).orElse(null)
        val cmd = handle?.info()?.command()?.orElse("") ?: ""
        val args = handle?.info()?.arguments()?.orElse(emptyArray())?.joinToString(" ") ?: ""
        val name = cmd.substringAfterLast('\\').substringAfterLast('/').ifBlank { "pid-$pid" }
        return PortListenerInfo(pid = pid, processName = name, commandLine = "$cmd $args".trim())
    }

    internal fun parseNetstatListeningPid(lines: List<String>, port: Int): Long? {
        val targetSuffix = ":$port"
        for (raw in lines) {
            val trimmed = raw.trim()
            if (!trimmed.startsWith("TCP", ignoreCase = true)) continue
            val cols = trimmed.split(Regex("\\s+"))
            if (cols.size < 5) continue
            val localAddr = cols[1]
            val state = cols[3]
            val pid = cols[4].toLongOrNull() ?: continue
            if (!state.equals("LISTENING", ignoreCase = true)) continue
            if (localAddr.endsWith(targetSuffix) &&
                (localAddr.startsWith("127.0.0.1:") || localAddr.startsWith("0.0.0.0:") || localAddr.startsWith("[::1]:") || localAddr.startsWith("[::]:"))
            ) {
                return pid
            }
        }
        return null
    }

    internal fun isOwnedAetherRouterProcess(info: PortListenerInfo): Boolean {
        val nameLower = info.processName.lowercase(Locale.ROOT)
        val cmdLower = info.commandLine.lowercase(Locale.ROOT)
        if (nameLower.contains("sing-box")) {
            return cmdLower.isBlank() || cmdLower.contains("aetherst") || cmdLower.contains("desktop-router.json")
        }
        return false
    }

    private fun terminatePidAndWait(pid: Long, waitMs: Long = 3_000L) {
        if (pid <= 0L) return
        val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        if (isWin) {
            runCatching {
                ProcessBuilder("taskkill", "/F", "/T", "/PID", pid.toString())
                    .redirectErrorStream(true).start().waitFor(4, TimeUnit.SECONDS)
            }
        }
        runCatching { ProcessHandle.of(pid).ifPresent { it.destroyForcibly() } }
        val deadline = System.currentTimeMillis() + waitMs
        while (System.currentTimeMillis() < deadline) {
            val alive = runCatching { ProcessHandle.of(pid).map { it.isAlive }.orElse(false) }.getOrDefault(false)
            if (!alive) break
            Thread.sleep(60)
        }
    }

    fun buildRouterConfig(
        routerSocksPort: Int,
        routerHttpPort: Int,
        upstreamSocksPort: Int,
        srsBundle: SrsBundlePaths,
        bypassIran: Boolean,
        userRules: List<RoutingRule>,
        bindInterface: String? = null,
        logLevel: String = "warn",
        clashApiPort: Int? = null,
        preferIpv4OnlyDirect: Boolean = false,
        forceIpv4TunnelDns: Boolean = false,
        directDnsServer: String? = null,
        rejectQuicUdp443: Boolean = false,
        rejectAllNonDnsUdp: Boolean = false,
        listenAddress: String = "127.0.0.1",
        localLanCidrs: List<String> = emptyList(),
        localGateways: List<String> = emptyList(),
        upstreamSocksHost: String = "127.0.0.1",
        bypassProcesses: List<String> = emptyList()
    ): String {
        val blockRules = userRules.filter { it.mode == RoutingMode.BLOCK }
        val tunnelRules = userRules.filter { it.mode == RoutingMode.TUNNEL }
        val directRules = userRules.filter { it.mode == RoutingMode.DIRECT }

        // Split-tunnel bypass for Windows applications (e.g. Eitaa.exe). Traffic from these
        // processes still enters the TUN device (so the default route is never bypassed and the
        // kill switch stays intact) but is routed straight out of the physical NIC via direct-wan.
        // This replaces the old per-app firewall interface blocks, which Windows surfaced to the
        // app as WSAEACCES ("forbidden by its access permissions") and which broke DNS in Electron
        // apps instead of rerouting them around the TUN adapter.
        val bypassProcessNames = bypassProcesses
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.endsWith(".exe", ignoreCase = true) }
            .map { it.substringAfterLast('\\').substringAfterLast('/') }
            .distinctBy { it.lowercase(Locale.ROOT) }
            .take(512)
        // sing-box matches process_name/process_path case-sensitively (plain map lookup) against
        // the full image path reported by Windows. A single case-insensitive regex keeps "Eitaa.exe"
        // matching regardless of on-disk casing without emitting every casing permutation.
        val bypassProcessRegex = bypassProcessNames.takeIf { it.isNotEmpty() }?.let { names ->
            "(?i)(^|[\\\\/])(" + names.joinToString("|") { Regex.escape(it) } + ")$"
        }

        val inbounds = buildJsonArray {
            add(buildJsonObject {
                put("type", "socks")
                put("tag", "socks-in")
                put("listen", listenAddress)
                put("listen_port", routerSocksPort)
            })
            if (routerHttpPort > 0 && routerHttpPort != routerSocksPort) {
                add(buildJsonObject {
                    put("type", "http")
                    put("tag", "http-in")
                    put("listen", listenAddress)
                    put("listen_port", routerHttpPort)
                })
            }
        }

        val cleanDirectDns = directDnsServer?.trim()?.takeIf { it.isNotEmpty() && !it.startsWith("198.18.") && !it.startsWith("127.") }
        val dnsServers = buildJsonArray {
            add(buildJsonObject {
                put("type", "tcp")
                put("tag", "dns-tunnel")
                put("server", "1.1.1.1")
                put("server_port", 53)
                put("detour", "tunnel-out")
            })
            if (cleanDirectDns != null) {
                // Direct physical-NIC UDP DNS avoids looping back through 198.18.0.2 on Windows TUN
                add(buildJsonObject {
                    put("type", "udp")
                    put("tag", "dns-direct")
                    put("server", cleanDirectDns)
                    put("server_port", 53)
                    put("detour", "direct-wan")
                })
            } else if (!bindInterface.isNullOrBlank()) {
                // In TUN mode with no physical IPv4 DNS discovered, never use local resolver (would loop into 198.18.0.2 mapdns)
                add(buildJsonObject {
                    put("type", "tcp")
                    put("tag", "dns-direct")
                    put("server", "1.1.1.1")
                    put("server_port", 53)
                    put("detour", "tunnel-out")
                })
            } else {
                add(buildJsonObject {
                    put("type", "local")
                    put("tag", "dns-direct")
                })
            }
        }

        val dnsRules = buildJsonArray {
            toDnsRuleObject(blockRules, rcode = "NXDOMAIN", server = null)?.let { add(it) }
            toDnsRuleObject(tunnelRules, rcode = null, server = "dns-tunnel")?.let { add(it) }
            toDnsRuleObject(directRules, rcode = null, server = "dns-direct")?.let { add(it) }
            if (bypassIran) {
                add(buildJsonObject {
                    put("rule_set", buildJsonArray {
                        add(JsonPrimitive("geosite-ir"))
                        add(JsonPrimitive("iran-custom"))
                    })
                    put("server", "dns-direct")
                })
            }
        }

        val cleanUpstreamHost = upstreamSocksHost.trim().ifBlank { "127.0.0.1" }
        val isRemoteHotspotUpstream = cleanUpstreamHost != "127.0.0.1" &&
            !cleanUpstreamHost.equals("localhost", ignoreCase = true) &&
            cleanUpstreamHost != "::1"
        val outbounds = buildJsonArray {
            add(buildJsonObject {
                put("type", "socks")
                put("tag", "tunnel-out")
                put("server", cleanUpstreamHost)
                put("server_port", upstreamSocksPort)
                // When upstreamSocksHost is the Android hotspot gateway (e.g. 192.168.43.1:2028),
                // bind tunnel-out directly to the physical Wi-Fi NIC so upstream SOCKS5 packets
                // never loop back into the Wintun adapter.
                if (isRemoteHotspotUpstream && !bindInterface.isNullOrBlank()) {
                    put("bind_interface", bindInterface)
                }
            })
            add(buildJsonObject {
                put("type", "direct")
                put("tag", "direct-wan")
                if (!bindInterface.isNullOrBlank()) {
                    put("bind_interface", bindInterface)
                }
                put("domain_resolver", buildJsonObject {
                    put("server", "dns-direct")
                    put("strategy", if (preferIpv4OnlyDirect) "ipv4_only" else "prefer_ipv4")
                })
            })
            add(buildJsonObject {
                put("type", "direct")
                put("tag", "direct-lan")
                // Without an explicit bind the OS would send LAN/private destinations back into
                // the TUN default route, where the core's own TUN-bypass firewall rule rejects
                // them with WSAEACCES (seen as "forbidden by its access permissions").
                if (!bindInterface.isNullOrBlank()) {
                    put("bind_interface", bindInterface)
                }
            })
        }

        val ruleSets = buildJsonArray {
            if (bypassIran) {
                add(localBinaryRuleSet("geosite-ir", srsBundle.geositeIr))
                add(localBinaryRuleSet("geoip-ir", srsBundle.geoipIr))
                add(localBinaryRuleSet("iran-custom", srsBundle.iranCustom))
            }
        }

        val routeRules = buildJsonArray {
            add(buildJsonObject { put("action", "sniff") })
            add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            toRouteRuleObjects(blockRules).forEach { spec ->
                add(buildJsonObject {
                    spec.forEach { (k, v) -> put(k, v) }
                    put("action", "reject")
                })
            }
            if (bypassProcessRegex != null) {
                // Place before QUIC/UDP rejects so bypassed apps keep full direct-connection
                // behaviour (HTTP/3, UDP) exactly as if the VPN were not running.
                add(buildJsonObject {
                    put("process_path_regex", buildJsonArray { add(JsonPrimitive(bypassProcessRegex)) })
                    put("outbound", "direct-wan")
                })
            }
            if (rejectQuicUdp443) {
                // Reject QUIC/HTTP3 UDP:443 so browsers fail over cleanly to TCP HTTP/2 without blackholing behind low-MTU/TCP exits
                add(buildJsonObject {
                    put("protocol", "quic")
                    put("action", "reject")
                })
                add(buildJsonObject {
                    put("network", "udp")
                    put("port", buildJsonArray { add(JsonPrimitive(443)) })
                    put("action", "reject")
                })
            }
            if (rejectAllNonDnsUdp) {
                // Tcp-only upstream exits (e.g. Psiphon / Firefox H2 CONNECT) cannot relay generic UDP
                add(buildJsonObject {
                    put("network", "udp")
                    put("action", "reject")
                })
            }
            toRouteRuleObjects(tunnelRules).forEach { spec ->
                add(buildJsonObject {
                    spec.forEach { (k, v) -> put(k, v) }
                    put("outbound", "tunnel-out")
                })
            }
            toRouteRuleObjects(directRules).forEach { spec ->
                add(buildJsonObject {
                    spec.forEach { (k, v) -> put(k, v) }
                    put("outbound", "direct-wan")
                })
            }
            // Only reject ISP DNS-poison sinkhole 10.10.34.0/24 when it does NOT overlap any active
            // local LAN subnet/gateway/route; otherwise legitimate LAN hosts stay directly reachable.
            if (shouldRejectSinkholeRange("10.10.34.0/24", localLanCidrs, localGateways)) {
                add(buildJsonObject {
                    put("ip_cidr", buildJsonArray {
                        add(JsonPrimitive("10.10.34.0/24"))
                    })
                    put("action", "reject")
                })
            }
            // Built-in private, loopback, CGNAT, and IPv6 link-local / ULA space always direct
            add(buildJsonObject {
                put("ip_is_private", true)
                put("outbound", "direct-lan")
            })
            add(buildJsonObject {
                put("ip_cidr", buildJsonArray {
                    listOf(
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "100.64.0.0/10",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10"
                    ).forEach { add(JsonPrimitive(it)) }
                })
                put("outbound", "direct-lan")
            })
            if (bypassIran) {
                add(buildJsonObject {
                    put("rule_set", buildJsonArray {
                        add(JsonPrimitive("geosite-ir"))
                        add(JsonPrimitive("geoip-ir"))
                        add(JsonPrimitive("iran-custom"))
                    })
                    put("outbound", "direct-wan")
                })
            }
        }

        val root = buildJsonObject {
            put("log", buildJsonObject {
                put("level", logLevel)
                put("timestamp", true)
            })
            if (clashApiPort != null && clashApiPort > 0) {
                put("experimental", buildJsonObject {
                    put("clash_api", buildJsonObject {
                        put("external_controller", "127.0.0.1:$clashApiPort")
                    })
                })
            }
            put("dns", buildJsonObject {
                put("servers", dnsServers)
                put("rules", dnsRules)
                if (forceIpv4TunnelDns || preferIpv4OnlyDirect) {
                    put("strategy", "ipv4_only")
                }
                put("final", "dns-tunnel")
            })
            put("inbounds", inbounds)
            put("outbounds", outbounds)
            put("route", buildJsonObject {
                if (ruleSets.isNotEmpty()) {
                    put("rule_set", ruleSets)
                }
                put("rules", routeRules)
                put("default_domain_resolver", "dns-tunnel")
                put("final", "tunnel-out")
            })
        }
        return root.toString()
    }

    private fun localBinaryRuleSet(tag: String, file: File): JsonObject = buildJsonObject {
        put("type", "local")
        put("tag", tag)
        put("format", "binary")
        put("path", file.absolutePath)
    }

    private fun toDnsRuleObject(
        rules: List<RoutingRule>,
        rcode: String?,
        server: String?
    ): JsonObject? {
        if (rules.isEmpty()) return null
        val exactDomains = mutableListOf<String>()
        val suffixes = mutableListOf<String>()
        val keywords = mutableListOf<String>()
        val regexes = mutableListOf<String>()
        for (rule in rules) {
            val raw = rule.pattern.trim()
            if (raw.isEmpty() || raw.equals("private", ignoreCase = true) || raw.startsWith("port:", ignoreCase = true)) continue
            when {
                raw.startsWith("full:", ignoreCase = true) -> {
                    val v = raw.substring(5).trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) exactDomains.add(v)
                }
                raw.startsWith("keyword:", ignoreCase = true) -> {
                    val v = raw.substring(8).trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) keywords.add(v)
                }
                raw.startsWith("regexp:", ignoreCase = true) -> {
                    val v = raw.substring(7).trim()
                    if (v.isNotEmpty()) regexes.add(v)
                }
                raw.startsWith("ip:", ignoreCase = true) || isIpOrCidr(raw) -> Unit
                else -> {
                    val v = raw.removePrefix("domain:").removePrefix("*.").trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) suffixes.add(v)
                }
            }
        }
        if (exactDomains.isEmpty() && suffixes.isEmpty() && keywords.isEmpty() && regexes.isEmpty()) return null
        return buildJsonObject {
            if (exactDomains.isNotEmpty()) put("domain", JsonArray(exactDomains.distinct().map { JsonPrimitive(it) }))
            if (suffixes.isNotEmpty()) put("domain_suffix", JsonArray(suffixes.distinct().map { JsonPrimitive(it) }))
            if (keywords.isNotEmpty()) put("domain_keyword", JsonArray(keywords.distinct().map { JsonPrimitive(it) }))
            if (regexes.isNotEmpty()) put("domain_regex", JsonArray(regexes.distinct().map { JsonPrimitive(it) }))
            if (rcode != null) {
                put("action", "predefined")
                put("rcode", rcode)
            } else if (server != null) {
                put("server", server)
            }
        }
    }

    private fun toRouteRuleObjects(rules: List<RoutingRule>): List<Map<String, JsonArray>> {
        if (rules.isEmpty()) return emptyList()
        val exactDomains = mutableListOf<String>()
        val suffixes = mutableListOf<String>()
        val keywords = mutableListOf<String>()
        val regexes = mutableListOf<String>()
        val cidrs = mutableListOf<String>()
        val ports = mutableListOf<Int>()
        val portRanges = mutableListOf<String>()
        var hasPrivate = false

        for (rule in rules) {
            val raw = rule.pattern.trim()
            if (raw.isEmpty()) continue
            when {
                raw.equals("private", ignoreCase = true) -> hasPrivate = true
                raw.startsWith("port:", ignoreCase = true) -> {
                    val spec = raw.substring(5).trim()
                    if (spec.contains("-")) {
                        val parts = spec.split("-", limit = 2)
                        val a = parts[0].toIntOrNull()
                        val b = parts.getOrNull(1)?.toIntOrNull()
                        if (a != null && b != null && a in 1..65535 && b in a..65535) {
                            portRanges.add("$a:$b")
                        }
                    } else {
                        spec.toIntOrNull()?.takeIf { it in 1..65535 }?.let { ports.add(it) }
                    }
                }
                raw.startsWith("full:", ignoreCase = true) -> {
                    val v = raw.substring(5).trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) exactDomains.add(v)
                }
                raw.startsWith("keyword:", ignoreCase = true) -> {
                    val v = raw.substring(8).trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) keywords.add(v)
                }
                raw.startsWith("regexp:", ignoreCase = true) -> {
                    val v = raw.substring(7).trim()
                    if (v.isNotEmpty()) regexes.add(v)
                }
                raw.startsWith("ip:", ignoreCase = true) || isIpOrCidr(raw) -> {
                    normalizeCidr(raw.removePrefix("ip:").trim())?.let { cidrs.add(it) }
                }
                else -> {
                    val v = raw.removePrefix("domain:").removePrefix("*.").trim().lowercase(Locale.ROOT)
                    if (v.isNotEmpty()) suffixes.add(v)
                }
            }
        }

        val out = mutableListOf<Map<String, JsonArray>>()
        if (exactDomains.isNotEmpty() || suffixes.isNotEmpty() || keywords.isNotEmpty() || regexes.isNotEmpty()) {
            val map = linkedMapOf<String, JsonArray>()
            if (exactDomains.isNotEmpty()) map["domain"] = JsonArray(exactDomains.distinct().map { JsonPrimitive(it) })
            if (suffixes.isNotEmpty()) map["domain_suffix"] = JsonArray(suffixes.distinct().map { JsonPrimitive(it) })
            if (keywords.isNotEmpty()) map["domain_keyword"] = JsonArray(keywords.distinct().map { JsonPrimitive(it) })
            if (regexes.isNotEmpty()) map["domain_regex"] = JsonArray(regexes.distinct().map { JsonPrimitive(it) })
            out.add(map)
        }
        if (cidrs.isNotEmpty()) {
            out.add(mapOf("ip_cidr" to JsonArray(cidrs.distinct().map { JsonPrimitive(it) })))
        }
        if (ports.isNotEmpty()) {
            out.add(mapOf("port" to JsonArray(ports.distinct().map { JsonPrimitive(it) })))
        }
        if (portRanges.isNotEmpty()) {
            out.add(mapOf("port_range" to JsonArray(portRanges.distinct().map { JsonPrimitive(it) })))
        }
        if (hasPrivate) {
            out.add(
                mapOf(
                    "ip_cidr" to JsonArray(
                        listOf("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")
                            .map { JsonPrimitive(it) }
                    )
                )
            )
        }
        return out
    }

    private fun isIpOrCidr(value: String): Boolean {
        val clean = value.substringBefore('/').trim()
        if (clean.contains(':')) return clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' }
        val parts = clean.split('.')
        return parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }
    }

    private fun normalizeCidr(raw: String): String? {
        if (raw.isEmpty()) return null
        if (raw.contains('/')) return raw
        return if (raw.contains(':')) "$raw/128" else "$raw/32"
    }

    fun runSingBoxCheck(singBoxBin: String, configFile: File, workDir: File): String? {
        return runCatching {
            val checkProc = ProcessBuilder(singBoxBin, "check", "-c", configFile.absolutePath)
                .directory(workDir)
                .redirectErrorStream(true)
                .start()
            val finished = checkProc.waitFor(12, TimeUnit.SECONDS)
            if (!finished) {
                checkProc.destroyForcibly()
                return "sing-box check timed out after 12s"
            }
            val output = checkProc.inputStream.bufferedReader().use { it.readText().trim() }
            if (checkProc.exitValue() == 0) null else "exit=${checkProc.exitValue()}${if (output.isNotEmpty()) ": $output" else ""}"
        }.getOrElse { e -> "${e.javaClass.simpleName}: ${e.message}" }
    }

    /**
     * Safely validates a downloaded `.srs` candidate against `sing-box check` and swaps it into `targetFile`.
     * Always fails gracefully and leaves any existing/bundled `.srs` untouched if validation fails.
     */
    fun verifyAndPromoteSrsFile(
        singBoxBin: String,
        candidateBytes: ByteArray,
        fileName: String,
        routingDir: File
    ): Boolean {
        val minSize = MIN_SRS_BYTES[fileName] ?: 128L
        if (candidateBytes.size < minSize || candidateBytes.size > 5 * 1024 * 1024) {
            return false
        }
        routingDir.mkdirs()
        val tmpSrs = File(routingDir, "$fileName.candidate.tmp")
        val probeCfg = File(routingDir, "$fileName.probe.json")
        return try {
            tmpSrs.writeBytes(candidateBytes)
            val probeJson = buildJsonObject {
                put("outbounds", buildJsonArray {
                    add(buildJsonObject { put("type", "direct"); put("tag", "direct") })
                })
                put("route", buildJsonObject {
                    put("rule_set", buildJsonArray { add(localBinaryRuleSet("test-srs", tmpSrs)) })
                    put("rules", buildJsonArray {
                        add(buildJsonObject {
                            put("rule_set", buildJsonArray { add(JsonPrimitive("test-srs")) })
                            put("outbound", "direct")
                        })
                    })
                    put("final", "direct")
                })
            }.toString()
            probeCfg.writeText(probeJson, Charsets.UTF_8)
            val err = runSingBoxCheck(singBoxBin, probeCfg, routingDir)
            if (err != null) {
                LogRepository.w("[$TAG] Rejected candidate SRS '$fileName' (sing-box check failed: $err)", TAG)
                return false
            }
            val dest = File(routingDir, fileName)
            Files.move(tmpSrs.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
            File(routingDir, "$fileName.verified").writeText(System.currentTimeMillis().toString())
            true
        } catch (e: Exception) {
            LogRepository.w("[$TAG] Failed SRS verification for '$fileName': ${e.message}", TAG)
            false
        } finally {
            tmpSrs.delete()
            probeCfg.delete()
        }
    }

    fun scheduleSafeSrsUpdateIfNeeded(singBoxBin: String, dataDir: File, activeSocksPort: Int) {
        if (!updateInFlight.compareAndSet(false, true)) return
        Thread({
            try {
                val routingDir = File(dataDir, "routing").apply { mkdirs() }
                val metaFile = File(routingDir, META_FILE)
                val lastAt = runCatching { metaFile.readText().trim().toLong() }.getOrDefault(0L)
                val now = System.currentTimeMillis()
                if (now - lastAt < SRS_UPDATE_INTERVAL_MS &&
                    File(routingDir, "geoip-ir.srs.verified").isFile &&
                    File(routingDir, "geosite-ir.srs.verified").isFile
                ) {
                    return@Thread
                }

                val proxy = if (activeSocksPort > 0 && isPortListening("127.0.0.1", activeSocksPort)) {
                    java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", activeSocksPort))
                } else {
                    java.net.Proxy.NO_PROXY
                }

                val targets = listOf(
                    "geoip-ir.srs" to GEOIP_IR_URL,
                    "geosite-ir.srs" to GEOSITE_IR_URL
                )
                var allOk = true
                for ((name, url) in targets) {
                    val bytes = runCatching {
                        val conn = (URI(url).toURL().openConnection(proxy) as java.net.HttpURLConnection).apply {
                            connectTimeout = 8_000
                            readTimeout = 20_000
                            instanceFollowRedirects = true
                        }
                        try {
                            if (conn.responseCode !in 200..299) null else conn.inputStream.readBytes()
                        } finally {
                            conn.disconnect()
                        }
                    }.getOrNull()

                    if (bytes == null || !verifyAndPromoteSrsFile(singBoxBin, bytes, name, routingDir)) {
                        allOk = false
                    }
                }
                if (allOk) {
                    metaFile.writeText(now.toString())
                    LogRepository.i("[$TAG] Background Iran SRS rule-sets verified and updated.", TAG)
                }
            } catch (_: Throwable) {
            } finally {
                updateInFlight.set(false)
            }
        }, "DesktopSrsUpdater").apply {
            isDaemon = true
            start()
        }
    }

    private fun isPortListening(host: String, port: Int): Boolean {
        if (port <= 0) return false
        return runCatching {
            Socket().use {
                it.connect(InetSocketAddress(host, port), 350)
                true
            }
        }.getOrDefault(false)
    }
}
