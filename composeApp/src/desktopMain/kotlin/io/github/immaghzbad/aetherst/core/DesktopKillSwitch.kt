package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.ConnectionMode
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Windows Firewall-based Kill Switch manager for AetherST Desktop.
 *
 * Enforces Windows Filtering Platform (WFP) profile default outbound policy
 * (`DefaultOutboundAction = Block`) combined with explicit `Allow` rules (`-ErrorAction Stop`)
 * with automatic rollback on any rule-creation failure:
 *  - Loopback (`127.0.0.0/8`, `::1/128`), RFC1918 / link-local LAN & DHCP (`68->67`)
 *  - Verified AetherST core executables (`aether.exe`, `sing-box.exe`, `hev-socks5-tunnel.exe`,
 *    `psiphon-tunnel-core.exe`, `cloak.exe`)
 *  - Explicit non-strict Split Tunneling bypass executables when allowed
 *  - The `AetherST` Wintun adapter (`allowTunInterface` invoked both if already up and immediately
 *    after `TunHelper.start()` creates Wintun)
 *
 * Uses OS-level Mutex (`AetherST_Firewall_Lock`) + JVM FileChannel lock (`killswitch.lock`) so
 * concurrent instances/threads cannot corrupt `killswitch-state.json` or race firewall restore.
 */
object DesktopKillSwitch {

    private const val TAG = "KillSwitch"
    const val STATE_FILE = "killswitch-state.json"
    const val RULE_PREFIX = "AetherST_KS_"
    private const val ENABLE_SCRIPT = "killswitch-enable.ps1"
    private const val DISABLE_SCRIPT = "killswitch-disable.ps1"
    private const val ALLOW_TUN_SCRIPT = "killswitch-allow-tun.ps1"
    private const val LOCK_FILE = "killswitch.lock"
    private val lifecycleLock = Any()
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = false }
    private val allowedRestoreValues = setOf("Allow", "NotConfigured", "Block")

    @Volatile
    private var active: Boolean = false

    @Serializable
    data class KillSwitchState(
        val active: Boolean = true,
        val strict: Boolean = false,
        val mode: String = ConnectionMode.TUNNEL.name,
        val tunName: String = TunHelper.TUN_NAME,
        val createdAtMs: Long = System.currentTimeMillis(),
        val domainDefault: String = "NotConfigured",
        val privateDefault: String = "NotConfigured",
        val publicDefault: String = "NotConfigured",
        val domainPreExistingBlock: Boolean = false,
        val privatePreExistingBlock: Boolean = false,
        val publicPreExistingBlock: Boolean = false
    )

    fun isActive(): Boolean = active

    fun hasPersistedState(dataDir: File): Boolean =
        File(dataDir, STATE_FILE).isFile || File(dataDir, "$STATE_FILE.tmp").isFile

    internal fun parsePersistedState(dataDir: File): KillSwitchState? {
        val stateFile = File(dataDir, STATE_FILE)
        if (!stateFile.isFile) return null
        return runCatching {
            val parsed = json.decodeFromString<KillSwitchState>(stateFile.readText(Charsets.UTF_8))
            fun safeDefault(raw: String, allowBlock: Boolean): String =
                if (raw == "Allow" || raw == "NotConfigured" || (allowBlock && raw == "Block")) raw else "NotConfigured"
            parsed.copy(
                domainDefault = safeDefault(parsed.domainDefault, parsed.domainPreExistingBlock),
                privateDefault = safeDefault(parsed.privateDefault, parsed.privatePreExistingBlock),
                publicDefault = safeDefault(parsed.publicDefault, parsed.publicPreExistingBlock)
            )
        }.getOrNull()
    }

    private fun shortPathHash(path: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(path.lowercase().toByteArray(Charsets.UTF_8))
        return digest.take(5).joinToString("") { "%02x".format(it) }
    }

    private inline fun <T> withCrossProcessLock(dataDir: File, block: () -> T): T {
        synchronized(lifecycleLock) {
            dataDir.mkdirs()
            val lockFile = File(dataDir, LOCK_FILE)
            return runCatching {
                RandomAccessFile(lockFile, "rw").use { raf ->
                    raf.channel.lock().use { _ -> block() }
                }
            }.getOrElse { block() }
        }
    }

    private fun wrapWithNamedPsMutex(body: String): String = """
        |${'$'}mtx = ${'$'}null
        |${'$'}hasMtx = ${'$'}false
        |try {
        |  try {
        |    ${'$'}mtx = New-Object System.Threading.Mutex(${'$'}false, 'Global\AetherST_Firewall_Lock')
        |  } catch {
        |    ${'$'}mtx = New-Object System.Threading.Mutex(${'$'}false, 'Local\AetherST_Firewall_Lock')
        |  }
        |  try {
        |    ${'$'}hasMtx = ${'$'}mtx.WaitOne(10000)
        |  } catch [System.Threading.AbandonedMutexException] {
        |    ${'$'}hasMtx = ${'$'}true
        |  }
        |${body.prependIndent("  ")}
        |} finally {
        |  if (${'$'}mtx) {
        |    if (${'$'}hasMtx) { try { ${'$'}mtx.ReleaseMutex() } catch {} }
        |    try { ${'$'}mtx.Dispose() } catch {}
        |  }
        |}
    """.trimMargin()

    /**
     * Generates the PowerShell script that atomically backs up prior profile defaults (clamping any
     * corrupted/Block state safely to `NotConfigured`), creates required `Allow` rules with
     * rollback protection, and activates `DefaultOutboundAction = Block`.
     */
    fun buildEnableScript(
        dataDir: File,
        mode: ConnectionMode,
        tunName: String,
        coreExes: Set<String>,
        bypassExes: Set<String>,
        strict: Boolean,
        hotspotGatewayIp: String = "",
        hotspotSocksPort: Int = 2028
    ): String {
        val statePath = File(dataDir, STATE_FILE).absolutePath.replace("'", "''")
        val validCores = coreExes
            .filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
            .distinctBy { it.lowercase() }
        val validBypass = if (mode.isFullSystemTun() && !strict) {
            bypassExes
                .filter { it.isNotBlank() && it.endsWith(".exe", ignoreCase = true) }
                .distinctBy { it.lowercase() }
        } else {
            emptySet()
        }
        val coreEntries = validCores.joinToString(",") { exe ->
            val escapedExe = exe.replace("'", "''")
            val h = shortPathHash(exe)
            "@{ path='$escapedExe'; rule='${RULE_PREFIX}Allow_Core_$h' }"
        }
        val bypassEntries = validBypass.joinToString(",") { exe ->
            val escapedExe = exe.replace("'", "''")
            val h = shortPathHash(exe)
            "@{ path='$escapedExe'; rule='${RULE_PREFIX}Allow_Bypass_$h' }"
        }
        val safeTun = tunName.ifBlank { TunHelper.TUN_NAME }.replace("'", "''")
        val modeStr = mode.name
        val strictLit = if (strict) "\$true" else "\$false"
        val safeHotspotGw = hotspotGatewayIp.trim().replace("'", "''")
        val safeHotspotPort = hotspotSocksPort.coerceIn(1, 65535)

        val inner = """
            |${'$'}ErrorActionPreference = 'Stop'
            |${'$'}statePath = '$statePath'
            |${'$'}tmpStatePath = "$statePath.tmp"
            |${'$'}validNoBlock = @('Allow', 'NotConfigured')
            |${'$'}validWithBlock = @('Allow', 'NotConfigured', 'Block')
            |${'$'}hadPriorState = Test-Path ${'$'}statePath
            |${'$'}hadPriorRules = ${'$'}false
            |try {
            |  ${'$'}fwCheck = New-Object -ComObject HNetCfg.FwPolicy2
            |  foreach (${'$'}r in ${'$'}fwCheck.Rules) {
            |    if (${'$'}r.Name -and ${'$'}r.Name.StartsWith('${RULE_PREFIX}')) { ${'$'}hadPriorRules = ${'$'}true; break }
            |  }
            |} catch {
            |  try {
            |    if (Get-NetFirewallRule -DisplayName '${RULE_PREFIX}*' -ErrorAction SilentlyContinue) { ${'$'}hadPriorRules = ${'$'}true }
            |  } catch {}
            |}
            |${'$'}canTrustPreExistingBlock = (-not ${'$'}hadPriorState) -and (-not ${'$'}hadPriorRules)
            |${'$'}existing = @{}
            |${'$'}preBlock = @{ 'Domain' = ${'$'}false; 'Private' = ${'$'}false; 'Public' = ${'$'}false }
            |if (${'$'}hadPriorState) {
            |  try {
            |    ${'$'}prev = Get-Content ${'$'}statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            |    foreach (${'$'}pair in @(
            |      @{ n = 'Domain'; v = ${'$'}prev.domainDefault; b = [bool]${'$'}prev.domainPreExistingBlock },
            |      @{ n = 'Private'; v = ${'$'}prev.privateDefault; b = [bool]${'$'}prev.privatePreExistingBlock },
            |      @{ n = 'Public'; v = ${'$'}prev.publicDefault; b = [bool]${'$'}prev.publicPreExistingBlock }
            |    )) {
            |      ${'$'}allowed = if (${'$'}pair.b) { ${'$'}validWithBlock } else { ${'$'}validNoBlock }
            |      if (${'$'}pair.v -and (${'$'}allowed -contains "${'$'}(${'$'}pair.v)")) {
            |        ${'$'}existing[${'$'}pair.n] = "${'$'}(${'$'}pair.v)"
            |        ${'$'}preBlock[${'$'}pair.n] = ${'$'}pair.b
            |      }
            |    }
            |  } catch {}
            |}
            |${'$'}profiles = Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction SilentlyContinue
            |if (-not ${'$'}profiles) { ${'$'}profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue }
            |foreach (${'$'}p in ${'$'}profiles) {
            |  if (-not ${'$'}existing.ContainsKey(${'$'}p.Name)) {
            |    ${'$'}curAct = "${'$'}(${'$'}p.DefaultOutboundAction)"
            |    if (${'$'}curAct -eq 'Block' -and ${'$'}canTrustPreExistingBlock) {
            |      ${'$'}existing[${'$'}p.Name] = 'Block'
            |      ${'$'}preBlock[${'$'}p.Name] = ${'$'}true
            |    } elseif (${'$'}validNoBlock -contains ${'$'}curAct) {
            |      ${'$'}existing[${'$'}p.Name] = ${'$'}curAct
            |      ${'$'}preBlock[${'$'}p.Name] = ${'$'}false
            |    } else {
            |      ${'$'}existing[${'$'}p.Name] = 'NotConfigured'
            |      ${'$'}preBlock[${'$'}p.Name] = ${'$'}false
            |    }
            |  }
            |}
            |foreach (${'$'}n in @('Domain','Private','Public')) {
            |  ${'$'}allowed = if (${'$'}preBlock[${'$'}n]) { ${'$'}validWithBlock } else { ${'$'}validNoBlock }
            |  if (-not ${'$'}existing.ContainsKey(${'$'}n) -or (${'$'}allowed -notcontains ${'$'}existing[${'$'}n])) {
            |    ${'$'}existing[${'$'}n] = 'NotConfigured'
            |    ${'$'}preBlock[${'$'}n] = ${'$'}false
            |  }
            |}
            |${'$'}stateObj = @{
            |  active = ${'$'}true
            |  strict = $strictLit
            |  mode = '$modeStr'
            |  tunName = '$safeTun'
            |  createdAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            |  domainDefault = ${'$'}existing['Domain']
            |  privateDefault = ${'$'}existing['Private']
            |  publicDefault = ${'$'}existing['Public']
            |  domainPreExistingBlock = ${'$'}preBlock['Domain']
            |  privatePreExistingBlock = ${'$'}preBlock['Private']
            |  publicPreExistingBlock = ${'$'}preBlock['Public']
            |}
            |[System.IO.File]::WriteAllText(${'$'}tmpStatePath, (${'$'}stateObj | ConvertTo-Json -Compress), [System.Text.UTF8Encoding]::new(${'$'}false))
            |Move-Item -Path ${'$'}tmpStatePath -Destination ${'$'}statePath -Force
            |
            |try {
            |  ${'$'}comOk = ${'$'}false
            |  try {
            |    ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
            |    ${'$'}toRemove = @()
            |    foreach (${'$'}rule in ${'$'}fw.Rules) {
            |      if (${'$'}rule.Name -and ${'$'}rule.Name.StartsWith('${RULE_PREFIX}')) { ${'$'}toRemove += ${'$'}rule.Name }
            |    }
            |    foreach (${'$'}rn in ${'$'}toRemove) { try { ${'$'}fw.Rules.Remove(${'$'}rn) } catch {} }
            |    function Add-FastKsRule([string]${'$'}name, [string]${'$'}remote = ${'$'}null, [string]${'$'}app = ${'$'}null, [string]${'$'}iface = ${'$'}null, [int]${'$'}proto = 256, [string]${'$'}lport = ${'$'}null, [string]${'$'}rport = ${'$'}null) {
            |      ${'$'}r = New-Object -ComObject HNetCfg.FWRule
            |      ${'$'}r.Name = ${'$'}name
            |      ${'$'}r.Direction = 2
            |      ${'$'}r.Action = 1
            |      ${'$'}r.Profiles = 0x7FFFFFFF
            |      ${'$'}r.Enabled = ${'$'}true
            |      if (${'$'}proto -ne 256) { ${'$'}r.Protocol = ${'$'}proto }
            |      if (${'$'}lport) { ${'$'}r.LocalPorts = ${'$'}lport }
            |      if (${'$'}rport) { ${'$'}r.RemotePorts = ${'$'}rport }
            |      if (${'$'}remote) { ${'$'}r.RemoteAddresses = ${'$'}remote }
            |      if (${'$'}app) { ${'$'}r.ApplicationName = ${'$'}app }
            |      if (${'$'}iface) { ${'$'}r.Interfaces = [object[]]@(${'$'}iface) }
            |      ${'$'}fw.Rules.Add(${'$'}r)
            |    }
            |    Add-FastKsRule '${RULE_PREFIX}Allow_Loopback4' '127.0.0.0/8'
            |    Add-FastKsRule '${RULE_PREFIX}Allow_Loopback6' '::1/128'
            |    Add-FastKsRule '${RULE_PREFIX}Allow_LAN4' '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16'
            |    try { Add-FastKsRule '${RULE_PREFIX}Allow_LAN6' 'fe80::/10,fc00::/7' } catch {}
            |    Add-FastKsRule '${RULE_PREFIX}Allow_DHCP' ${'$'}null ${'$'}null ${'$'}null 17 '68' '67'
            |    if ('$modeStr' -eq 'TUNNEL' -or '$modeStr' -eq 'HOTSPOT_TUNNEL') {
            |      ${'$'}tunExists = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { ${'$'}_.Name -eq '$safeTun' } | Select-Object -First 1
            |      if (${'$'}tunExists) { Add-FastKsRule '${RULE_PREFIX}Allow_TUN' ${'$'}null ${'$'}null '$safeTun' }
            |    }
            |    if ('$modeStr' -eq 'HOTSPOT_TUNNEL' -and '$safeHotspotGw' -ne '') {
            |      Add-FastKsRule '${RULE_PREFIX}Allow_HotspotGateway_SOCKS' '$safeHotspotGw/32' ${'$'}null ${'$'}null 6 ${'$'}null '$safeHotspotPort'
            |      ${'$'}blkDnsU = New-Object -ComObject HNetCfg.FWRule
            |      ${'$'}blkDnsU.Name = '${RULE_PREFIX}Block_HotspotGateway_DNS_UDP'
            |      ${'$'}blkDnsU.Direction = 2; ${'$'}blkDnsU.Action = 0; ${'$'}blkDnsU.Profiles = 0x7FFFFFFF; ${'$'}blkDnsU.Enabled = ${'$'}true
            |      ${'$'}blkDnsU.Protocol = 17; ${'$'}blkDnsU.RemoteAddresses = '$safeHotspotGw/32'; ${'$'}blkDnsU.RemotePorts = '53'
            |      ${'$'}fw.Rules.Add(${'$'}blkDnsU)
            |    }
            |    ${'$'}cores = @($coreEntries)
            |    foreach (${'$'}c in ${'$'}cores) {
            |      if (${'$'}c.path -and (Test-Path ${'$'}c.path)) { Add-FastKsRule ${'$'}c.rule ${'$'}null ${'$'}c.path }
            |    }
            |    ${'$'}bypasses = @($bypassEntries)
            |    foreach (${'$'}b in ${'$'}bypasses) {
            |      if (${'$'}b.path -and (Test-Path ${'$'}b.path)) { try { Add-FastKsRule ${'$'}b.rule ${'$'}null ${'$'}b.path } catch {} }
            |    }
            |    ${'$'}comOk = ${'$'}true
            |  } catch { ${'$'}comOk = ${'$'}false }
            |  if (-not ${'$'}comOk) {
            |    Get-NetFirewallRule -DisplayName '${RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |    New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_Loopback4' -Direction Outbound -Action Allow -Profile Any -RemoteAddress '127.0.0.0/8' -ErrorAction Stop | Out-Null
            |    New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_Loopback6' -Direction Outbound -Action Allow -Profile Any -RemoteAddress '::1/128' -ErrorAction Stop | Out-Null
            |    New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_LAN4' -Direction Outbound -Action Allow -Profile Any -RemoteAddress @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16') -ErrorAction Stop | Out-Null
            |    New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_LAN6' -Direction Outbound -Action Allow -Profile Any -RemoteAddress @('fe80::/10','fc00::/7') -ErrorAction SilentlyContinue | Out-Null
            |    New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_DHCP' -Direction Outbound -Action Allow -Profile Any -Protocol UDP -LocalPort 68 -RemotePort 67 -ErrorAction Stop | Out-Null
            |    if ('$modeStr' -eq 'TUNNEL' -or '$modeStr' -eq 'HOTSPOT_TUNNEL') {
            |      if (Get-NetAdapter -Name '$safeTun' -ErrorAction SilentlyContinue) {
            |        New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_TUN' -Direction Outbound -Action Allow -Profile Any -InterfaceAlias '$safeTun' -ErrorAction Stop | Out-Null
            |      }
            |    }
            |    if ('$modeStr' -eq 'HOTSPOT_TUNNEL' -and '$safeHotspotGw' -ne '') {
            |      New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_HotspotGateway_SOCKS' -Direction Outbound -Action Allow -Profile Any -Protocol TCP -RemoteAddress '$safeHotspotGw' -RemotePort $safeHotspotPort -ErrorAction Stop | Out-Null
            |      New-NetFirewallRule -DisplayName '${RULE_PREFIX}Block_HotspotGateway_DNS_UDP' -Direction Outbound -Action Block -Profile Any -Protocol UDP -RemoteAddress '$safeHotspotGw' -RemotePort 53 -ErrorAction SilentlyContinue | Out-Null
            |    }
            |    ${'$'}cores = @($coreEntries)
            |    foreach (${'$'}c in ${'$'}cores) {
            |      if (${'$'}c.path -and (Test-Path ${'$'}c.path)) {
            |        New-NetFirewallRule -DisplayName ${'$'}c.rule -Direction Outbound -Action Allow -Profile Any -Program ${'$'}c.path -ErrorAction Stop | Out-Null
            |      }
            |    }
            |    ${'$'}bypasses = @($bypassEntries)
            |    foreach (${'$'}b in ${'$'}bypasses) {
            |      if (${'$'}b.path -and (Test-Path ${'$'}b.path)) {
            |        New-NetFirewallRule -DisplayName ${'$'}b.rule -Direction Outbound -Action Allow -Profile Any -Program ${'$'}b.path -ErrorAction SilentlyContinue | Out-Null
            |      }
            |    }
            |  }
            |
            |  try {
            |    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -DefaultOutboundAction Block -ErrorAction Stop
            |  } catch {
            |    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block -ErrorAction Stop
            |  }
            |  Write-Output 'KILLSWITCH_ENABLED'
            |} catch {
            |  ${'$'}errMsg = ${'$'}_.Exception.Message
            |  foreach (${'$'}n in @('Domain','Private','Public')) {
            |    ${'$'}allowed = if (${'$'}preBlock[${'$'}n]) { ${'$'}validWithBlock } else { ${'$'}validNoBlock }
            |    ${'$'}act = ${'$'}existing[${'$'}n]
            |    if (${'$'}allowed -notcontains ${'$'}act) { ${'$'}act = 'NotConfigured' }
            |    try {
            |      Set-NetFirewallProfile -PolicyStore PersistentStore -Profile ${'$'}n -DefaultOutboundAction ${'$'}act -ErrorAction Stop
            |    } catch {
            |      Set-NetFirewallProfile -Profile ${'$'}n -DefaultOutboundAction ${'$'}act -ErrorAction SilentlyContinue
            |    }
            |  }
            |  Get-NetFirewallRule -DisplayName '${RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |  if (Test-Path ${'$'}statePath) { Remove-Item ${'$'}statePath -Force -ErrorAction SilentlyContinue }
            |  Write-Error "KILLSWITCH_ROLLBACK: ${'$'}errMsg"
            |  exit 1
            |}
        """.trimMargin()

        return wrapWithNamedPsMutex(inner)
    }

    /**
     * Generates the post-TUN firewall update script run immediately after `hev-socks5-tunnel.exe`
     * creates the `AetherST` Wintun adapter, ensuring `-InterfaceAlias 'AetherST'` exists and is
     * strictly verified in WFP (fixes the pre-TUN ObjectNotFound silent failure).
     */
    fun buildAllowTunScript(tunName: String): String {
        val safeTun = tunName.ifBlank { TunHelper.TUN_NAME }.replace("'", "''")
        val inner = """
            |${'$'}ErrorActionPreference = 'Stop'
            |${'$'}tunReady = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { ${'$'}_.Name -eq '$safeTun' } | Select-Object -First 1
            |if (-not ${'$'}tunReady) {
            |  ${'$'}adapter = Get-NetAdapter -Name '$safeTun' -ErrorAction Stop
            |  ${'$'}tunAliasOut = ${'$'}adapter.Name
            |} else {
            |  ${'$'}tunAliasOut = ${'$'}tunReady.Name
            |}
            |${'$'}comDone = ${'$'}false
            |try {
            |  ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
            |  try { ${'$'}fw.Rules.Remove('${RULE_PREFIX}Allow_TUN') } catch {}
            |  ${'$'}r = New-Object -ComObject HNetCfg.FWRule
            |  ${'$'}r.Name = '${RULE_PREFIX}Allow_TUN'
            |  ${'$'}r.Direction = 2
            |  ${'$'}r.Action = 1
            |  ${'$'}r.Profiles = 0x7FFFFFFF
            |  ${'$'}r.Enabled = ${'$'}true
            |  ${'$'}r.Interfaces = [object[]]@(${'$'}tunAliasOut)
            |  ${'$'}fw.Rules.Add(${'$'}r)
            |  ${'$'}comDone = ${'$'}true
            |} catch { ${'$'}comDone = ${'$'}false }
            |if (-not ${'$'}comDone) {
            |  Get-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_TUN' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |  New-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_TUN' -Direction Outbound -Action Allow -Profile Any -InterfaceAlias ${'$'}tunAliasOut -ErrorAction Stop | Out-Null
            |  ${'$'}check = Get-NetFirewallRule -DisplayName '${RULE_PREFIX}Allow_TUN' -ErrorAction Stop
            |  if (-not ${'$'}check) { throw "Allow_TUN verification returned empty" }
            |}
            |Write-Output 'KILLSWITCH_TUN_ALLOWED'
        """.trimMargin()
        return wrapWithNamedPsMutex(inner)
    }

    /**
     * Generates the PowerShell script that removes all [RULE_PREFIX] rules and restores prior
     * profile `DefaultOutboundAction` settings stored in [STATE_FILE], safely defaulting corrupted,
     * empty, or `Block` values back to `NotConfigured`.
     */
    fun buildDisableScript(dataDir: File): String {
        val statePath = File(dataDir, STATE_FILE).absolutePath.replace("'", "''")
        val inner = """
            |${'$'}ErrorActionPreference = 'SilentlyContinue'
            |${'$'}statePath = '$statePath'
            |${'$'}tmpStatePath = "$statePath.tmp"
            |${'$'}validNoBlock = @('Allow', 'NotConfigured')
            |${'$'}validWithBlock = @('Allow', 'NotConfigured', 'Block')
            |${'$'}defaults = @{ 'Domain' = 'NotConfigured'; 'Private' = 'NotConfigured'; 'Public' = 'NotConfigured' }
            |${'$'}preBlock = @{ 'Domain' = ${'$'}false; 'Private' = ${'$'}false; 'Public' = ${'$'}false }
            |if (Test-Path ${'$'}statePath) {
            |  try {
            |    ${'$'}st = Get-Content ${'$'}statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            |    foreach (${'$'}pair in @(
            |      @{ n = 'Domain'; v = ${'$'}st.domainDefault; b = [bool]${'$'}st.domainPreExistingBlock },
            |      @{ n = 'Private'; v = ${'$'}st.privateDefault; b = [bool]${'$'}st.privatePreExistingBlock },
            |      @{ n = 'Public'; v = ${'$'}st.publicDefault; b = [bool]${'$'}st.publicPreExistingBlock }
            |    )) {
            |      ${'$'}allowed = if (${'$'}pair.b) { ${'$'}validWithBlock } else { ${'$'}validNoBlock }
            |      if (${'$'}pair.v -and (${'$'}allowed -contains "${'$'}(${'$'}pair.v)")) {
            |        ${'$'}defaults[${'$'}pair.n] = "${'$'}(${'$'}pair.v)"
            |        ${'$'}preBlock[${'$'}pair.n] = ${'$'}pair.b
            |      }
            |    }
            |  } catch {}
            |}
            |foreach (${'$'}name in @('Domain','Private','Public')) {
            |  ${'$'}allowed = if (${'$'}preBlock[${'$'}name]) { ${'$'}validWithBlock } else { ${'$'}validNoBlock }
            |  ${'$'}act = ${'$'}defaults[${'$'}name]
            |  if (${'$'}allowed -notcontains ${'$'}act) { ${'$'}act = 'NotConfigured' }
            |  try {
            |    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile ${'$'}name -DefaultOutboundAction ${'$'}act -ErrorAction Stop
            |  } catch {
            |    Set-NetFirewallProfile -Profile ${'$'}name -DefaultOutboundAction ${'$'}act -ErrorAction SilentlyContinue
            |  }
            |}
            |${'$'}comRemoved = ${'$'}false
            |try {
            |  ${'$'}fw = New-Object -ComObject HNetCfg.FwPolicy2
            |  ${'$'}toRemove = @()
            |  foreach (${'$'}rule in ${'$'}fw.Rules) {
            |    if (${'$'}rule.Name -and ${'$'}rule.Name.StartsWith('${RULE_PREFIX}')) { ${'$'}toRemove += ${'$'}rule.Name }
            |  }
            |  foreach (${'$'}rn in ${'$'}toRemove) { try { ${'$'}fw.Rules.Remove(${'$'}rn) } catch {} }
            |  ${'$'}comRemoved = ${'$'}true
            |} catch {}
            |if (-not ${'$'}comRemoved) {
            |  Get-NetFirewallRule -DisplayName '${RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |}
            |if (Test-Path ${'$'}statePath) { Remove-Item ${'$'}statePath -Force -ErrorAction SilentlyContinue }
            |if (Test-Path ${'$'}tmpStatePath) { Remove-Item ${'$'}tmpStatePath -Force -ErrorAction SilentlyContinue }
            |Write-Output 'KILLSWITCH_DISABLED'
        """.trimMargin()
        return wrapWithNamedPsMutex(inner)
    }

    fun writeDisableScript(dataDir: File): File {
        dataDir.mkdirs()
        return File(dataDir, DISABLE_SCRIPT).apply {
            writeText(buildDisableScript(dataDir), Charsets.UTF_8)
        }
    }

    fun enable(
        dataDir: File,
        mode: ConnectionMode,
        coreExes: Set<String>,
        bypassExes: Set<String> = emptySet(),
        strict: Boolean = false,
        tunName: String = TunHelper.TUN_NAME,
        hotspotGatewayIp: String = "",
        hotspotSocksPort: Int = 2028
    ): Boolean {
        if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) return false
        if (!Elevation.isElevated()) {
            LogRepository.e("[$TAG] Kill Switch requires Administrator privileges on Windows.", TAG)
            return false
        }
        return withCrossProcessLock(dataDir) {
            try {
                dataDir.mkdirs()
                val scriptFile = File(dataDir, ENABLE_SCRIPT)
                scriptFile.writeText(buildEnableScript(dataDir, mode, tunName, coreExes, bypassExes, strict, hotspotGatewayIp, hotspotSocksPort), Charsets.UTF_8)
                val proc = ProcessBuilder(
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                    "-File", scriptFile.absolutePath
                ).redirectErrorStream(true).start()
                val finished = proc.waitFor(14, TimeUnit.SECONDS)
                val out = runCatching { proc.inputStream.bufferedReader().use { it.readText().trim() } }.getOrDefault("")
                if (!finished) {
                    proc.destroyForcibly()
                    LogRepository.e("[$TAG] Timed out enabling Kill Switch", TAG)
                    disableInternalLocked(dataDir)
                    return@withCrossProcessLock false
                }
                if (proc.exitValue() == 0 && out.contains("KILLSWITCH_ENABLED")) {
                    active = true
                    LogRepository.i("[$TAG] Windows Firewall Kill Switch active (mode=${mode.name}, strict=$strict, cores=${coreExes.size}, bypass=${bypassExes.size})", TAG)
                    true
                } else {
                    LogRepository.e("[$TAG] Failed to activate Kill Switch (exit=${proc.exitValue()}): $out", TAG)
                    disableInternalLocked(dataDir)
                    false
                }
            } catch (e: Exception) {
                LogRepository.e("[$TAG] Kill Switch activation exception: ${e.message}", TAG)
                disableInternalLocked(dataDir)
                false
            }
        }
    }

    /**
     * Installs and verifies `AetherST_KS_Allow_TUN` once the Wintun interface is active.
     */
    fun allowTunInterface(dataDir: File, tunName: String = TunHelper.TUN_NAME): Boolean {
        if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) return true
        if (!Elevation.isElevated()) return false
        return withCrossProcessLock(dataDir) {
            runCatching {
                val scriptFile = File(dataDir, ALLOW_TUN_SCRIPT)
                scriptFile.writeText(buildAllowTunScript(tunName), Charsets.UTF_8)
                val proc = ProcessBuilder(
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                    "-File", scriptFile.absolutePath
                ).redirectErrorStream(true).start()
                val finished = proc.waitFor(10, TimeUnit.SECONDS)
                val out = runCatching { proc.inputStream.bufferedReader().use { it.readText().trim() } }.getOrDefault("")
                if (!finished) {
                    proc.destroyForcibly()
                    LogRepository.e("[$TAG] Timed out registering Allow_TUN firewall rule for '$tunName'", TAG)
                    return@withCrossProcessLock false
                }
                val ok = proc.exitValue() == 0 && out.contains("KILLSWITCH_TUN_ALLOWED")
                if (!ok) {
                    LogRepository.e("[$TAG] Failed to verify Allow_TUN rule for '$tunName': $out", TAG)
                } else {
                    LogRepository.i("[$TAG] Verified Windows Firewall Allow_TUN rule on interface '$tunName'.", TAG)
                }
                ok
            }.getOrDefault(false)
        }
    }

    fun disable(dataDir: File): Boolean {
        return withCrossProcessLock(dataDir) {
            disableInternalLocked(dataDir)
        }
    }

    private fun disableInternalLocked(dataDir: File): Boolean {
        active = false
        if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) return true
        val stateFile = File(dataDir, STATE_FILE)
        val tmpFile = File(dataDir, "$STATE_FILE.tmp")
        if (!Elevation.isElevated()) {
            if (stateFile.exists() || tmpFile.exists()) {
                LogRepository.w("[$TAG] Cannot restore Windows Firewall Kill Switch without Administrator privileges.", TAG)
            }
            return false
        }
        return runCatching {
            val scriptFile = writeDisableScript(dataDir)
            val proc = ProcessBuilder(
                "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                "-File", scriptFile.absolutePath
            ).redirectErrorStream(true).start()
            val finished = proc.waitFor(12, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                LogRepository.w("[$TAG] Kill Switch disable timed out", TAG)
                return@runCatching false
            }
            val ok = proc.exitValue() == 0
            if (ok) {
                LogRepository.i("[$TAG] Windows Firewall Kill Switch cleaned up & prior profile defaults restored.", TAG)
            }
            ok
        }.getOrDefault(false)
    }

    fun recoverIfNeeded(dataDir: File) {
        if (!System.getProperty("os.name").orEmpty().lowercase().contains("win")) return
        if (!Elevation.isElevated()) return
        val hasState = hasPersistedState(dataDir)
        if (hasState) {
            val prev = parsePersistedState(dataDir)
            LogRepository.w("[$TAG] Found stale Kill Switch state from previous session (strict=${prev?.strict == true}); restoring network access.", TAG)
            disable(dataDir)
            return
        }
        // Defensive sweep only if orphaned AetherST_KS_* rules remain without state file
        runCatching {
            val probeScript = "if (Get-NetFirewallRule -DisplayName '${RULE_PREFIX}*' -ErrorAction SilentlyContinue) { Write-Output 'ORPHAN_KS' }"
            val encodedProbe = java.util.Base64.getEncoder().encodeToString(probeScript.toByteArray(Charsets.UTF_16LE))
            val probe = ProcessBuilder(
                "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-EncodedCommand", encodedProbe
            ).redirectErrorStream(true).start()
            if (probe.waitFor(5, TimeUnit.SECONDS)) {
                val out = probe.inputStream.bufferedReader().use { it.readText() }
                if (out.contains("ORPHAN_KS")) {
                    LogRepository.w("[$TAG] Found orphaned AetherST_KS_* firewall rules without state file; cleaning up.", TAG)
                    disable(dataDir)
                }
            } else {
                probe.destroyForcibly()
            }
        }
    }
}
