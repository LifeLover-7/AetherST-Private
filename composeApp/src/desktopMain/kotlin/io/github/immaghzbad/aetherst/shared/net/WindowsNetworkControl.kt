package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

@Serializable
private data class BlockedFirewallRecord(
    val executablePath: String,
    val ruleBaseName: String,
    val addedAtMs: Long
)

@Serializable
private data class DeliveryOptimizationBackup(
    val keyExisted: Boolean = false,
    val doDownloadModePresent: Boolean = false,
    val doDownloadMode: Int? = null,
    val doMaxBgBwPresent: Boolean = false,
    val doMaxBgBw: Int? = null,
    val doPctMaxBgPresent: Boolean = false,
    val doPctMaxBg: Int? = null
)

internal object WindowsNetworkControl {
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = false }
    private const val DO_POLICY_PATH = """HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"""

    fun ruleBaseNameForExecutable(executablePath: String): String {
        val normalized = executablePath.trim().lowercase().replace('/', '\\')
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(normalized.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(12)
        return "AetherST_NetMon_Block_$digest"
    }

    fun getBlockedExecutables(dataDir: File): Set<String> {
        val records = loadBlockedRecords(dataDir)
        return records.map { it.executablePath.lowercase().replace('/', '\\') }.toSet()
    }

    fun endUserProcess(entry: NetworkActivityEntry): NetworkControlResult {
        val pid = entry.pid
        val currentPid = runCatching { ProcessHandle.current().pid() }.getOrDefault(-1L)
        if (NetworkMonitorPolicies.isProtectedFromProcessKill(
                pid = pid,
                currentAppPid = currentPid,
                imageNameOrPath = entry.executablePath ?: entry.displayName,
                category = entry.category,
                isSharedServiceHost = entry.isSharedServiceHost
            )
        ) {
            return NetworkControlResult.DeniedOrProtected(
                "Protected system process, shared service host, or AetherST tunnel process cannot be ended."
            )
        }
        val targetPid = pid ?: return NetworkControlResult.Unsupported("No active PID for this entry.")
        val handle = runCatching { ProcessHandle.of(targetPid).orElse(null) }.getOrNull()
            ?: return NetworkControlResult.Failure("Process $targetPid is no longer running.")

        val terminated = runCatching { handle.destroy() || handle.destroyForcibly() }.getOrDefault(false)
        if (terminated) {
            LogRepository.i("[NetMon] Ended user process '${entry.displayName}' (PID $targetPid)", "NetMon")
            return NetworkControlResult.Success("Ended '${entry.displayName}' (PID $targetPid).")
        }

        // Fallback to taskkill /PID cleanly using argument vector (no shell interpolation)
        val tk = runCommand(listOf("taskkill", "/PID", targetPid.toString(), "/T"), timeoutSec = 5)
        return if (tk.first == 0) {
            LogRepository.i("[NetMon] Ended user process tree '${entry.displayName}' (PID $targetPid)", "NetMon")
            NetworkControlResult.Success("Ended '${entry.displayName}' (PID $targetPid).")
        } else if (!WindowsWin32Net.isProcessElevated() && tk.second.contains("Access is denied", ignoreCase = true)) {
            NetworkControlResult.RequiresElevation("Administrator privileges required to end elevated process (PID $targetPid).")
        } else {
            NetworkControlResult.Failure("Could not terminate PID $targetPid: ${tk.second.ifBlank { "access denied" }}")
        }
    }

    fun terminateProcessConnections(entry: NetworkActivityEntry): NetworkControlResult {
        val pid = entry.pid
        val currentPid = runCatching { ProcessHandle.current().pid() }.getOrDefault(-1L)
        if (NetworkMonitorPolicies.isProtectedFromProcessKill(
                pid = pid,
                currentAppPid = currentPid,
                imageNameOrPath = entry.executablePath ?: entry.displayName,
                category = entry.category,
                isSharedServiceHost = entry.isSharedServiceHost
            )
        ) {
            return NetworkControlResult.DeniedOrProtected(
                "Protected system process, shared service host, or AetherST tunnel connections cannot be dropped."
            )
        }
        val targetPid = pid ?: return NetworkControlResult.Unsupported("No active PID for '${entry.displayName}'.")
        val res = WindowsWin32Net.closeProcessTcpConnections(targetPid)
        return when {
            res.closed > 0 -> {
                val ipv6Note = if (res.ipv6Skipped > 0) " (${res.ipv6Skipped} IPv6 sockets skipped by Win32 SetTcpEntry)" else ""
                LogRepository.i("[NetMon] Force-closed ${res.closed}/${res.attempted} TCP connections for '${entry.displayName}' (PID $targetPid)", "NetMon")
                NetworkControlResult.Success("Dropped ${res.closed} active IPv4 TCP connection(s) for '${entry.displayName}'$ipv6Note.")
            }
            !WindowsWin32Net.isProcessElevated() && (res.lastError == 5 || res.lastError == 740 || res.lastError == 317) -> {
                NetworkControlResult.RequiresElevation(
                    "Administrator privileges are required to close active Windows TCP connections (use Relaunch as Admin)."
                )
            }
            res.attempted == 0 && res.ipv6Skipped > 0 -> {
                NetworkControlResult.Unsupported(
                    "Only ${res.ipv6Skipped} IPv6 TCP connection(s) active; Win32 SetTcpEntry only closes IPv4 sockets. Use Block Network to cut all IPv4/IPv6 traffic."
                )
            }
            res.attempted == 0 -> {
                NetworkControlResult.Success("No active non-loopback IPv4 TCP connections open for '${entry.displayName}' (UDP sockets are stateless; use Block Network to drop UDP).")
            }
            else -> {
                NetworkControlResult.Failure(
                    "Could not drop TCP connections for PID $targetPid (Win32 error=${res.lastError})."
                )
            }
        }
    }

    fun setAppNetworkBlocked(dataDir: File, entry: NetworkActivityEntry, block: Boolean): NetworkControlResult {
        val exePath = entry.executablePath?.takeIf { it.isNotBlank() && File(it).isFile }
            ?: return NetworkControlResult.Unsupported("Cannot create firewall rule: executable path is unavailable for '${entry.displayName}'.")

        val leaf = exePath.replace('/', '\\').substringAfterLast('\\').lowercase()
        if (entry.category == NetworkConsumerCategory.VPN_ENGINE ||
            entry.category == NetworkConsumerCategory.SYSTEM_SERVICE ||
            entry.isSharedServiceHost ||
            leaf == "svchost.exe"
        ) {
            return NetworkControlResult.DeniedOrProtected(
                "Refusing blanket firewall block on system service host or AetherST core executable ($leaf)."
            )
        }

        if (!WindowsWin32Net.isProcessElevated()) {
            return NetworkControlResult.RequiresElevation(
                "Administrator rights are required to create or remove Windows Firewall application rules."
            )
        }

        val ruleBase = ruleBaseNameForExecutable(exePath)
        val outRule = "${ruleBase}_Out"
        val inRule = "${ruleBase}_In"

        return if (block) {
            runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$outRule"), 5)
            runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$inRule"), 5)
            val addOut = runCommand(
                listOf(
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    "name=$outRule",
                    "dir=out",
                    "action=block",
                    "program=$exePath",
                    "enable=yes",
                    "profile=any"
                ),
                timeoutSec = 8
            )
            val addIn = runCommand(
                listOf(
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    "name=$inRule",
                    "dir=in",
                    "action=block",
                    "program=$exePath",
                    "enable=yes",
                    "profile=any"
                ),
                timeoutSec = 8
            )
            if (addOut.first != 0 || addIn.first != 0) {
                runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$outRule"), 5)
                runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$inRule"), 5)
                NetworkControlResult.Failure("Failed applying Windows Firewall rule: ${addOut.second.ifBlank { addIn.second }}")
            } else {
                val records = loadBlockedRecords(dataDir)
                    .filterNot { it.ruleBaseName == ruleBase } + BlockedFirewallRecord(
                    executablePath = exePath,
                    ruleBaseName = ruleBase,
                    addedAtMs = System.currentTimeMillis()
                )
                saveBlockedRecords(dataDir, records)
                LogRepository.i("[NetMon] Blocked network via Windows Firewall for $exePath (rules=$ruleBase)", "NetMon")
                NetworkControlResult.Success("Blocked inbound/outbound network access for '${entry.displayName}'.")
            }
        } else {
            val delOut = runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$outRule"), 6)
            val delIn = runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=$inRule"), 6)
            val updated = loadBlockedRecords(dataDir).filterNot { it.ruleBaseName == ruleBase }
            saveBlockedRecords(dataDir, updated)
            LogRepository.i("[NetMon] Unblocked network for $exePath (out=${delOut.first}, in=${delIn.first})", "NetMon")
            NetworkControlResult.Success("Removed Windows Firewall block for '${entry.displayName}'.")
        }
    }

    fun restoreAllFirewallBlocks(dataDir: File): NetworkControlResult {
        val records = loadBlockedRecords(dataDir)
        if (records.isEmpty()) return NetworkControlResult.Success("No active AetherST firewall blocks.")
        if (!WindowsWin32Net.isProcessElevated()) {
            return NetworkControlResult.RequiresElevation("Administrator rights are required to remove Windows Firewall block rules.")
        }
        for (rec in records) {
            runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=${rec.ruleBaseName}_Out"), 5)
            runCommand(listOf("netsh", "advfirewall", "firewall", "delete", "rule", "name=${rec.ruleBaseName}_In"), 5)
        }
        saveBlockedRecords(dataDir, emptyList())
        return NetworkControlResult.Success("Restored network access for ${records.size} application(s).")
    }

    fun getDeliveryOptimizationLimitState(dataDir: File): DeliveryOptimizationLimitState {
        val backupFile = File(dataDir, "netmon-do-policy-backup.json")
        if (backupFile.isFile) return DeliveryOptimizationLimitState.LIMITED_BY_AETHER
        return try {
            val script = """
                ${'$'}p = '$DO_POLICY_PATH'
                if (-not (Test-Path ${'$'}p)) { 'NONE'; exit 0 }
                ${'$'}item = Get-ItemProperty -Path ${'$'}p -ErrorAction SilentlyContinue
                Write-Output "PCT=${'$'}(${'$'}item.DOPercentageMaxBackgroundBandwidth);BW=${'$'}(${'$'}item.DOMaxBackgroundDownloadBandwidth)"
            """.trimIndent()
            val (code, out) = runEncodedPowerShell(script, 5)
            if (code != 0) return DeliveryOptimizationLimitState.UNKNOWN
            val pct = Regex("""PCT=(\d+)""").find(out)?.groupValues?.getOrNull(1)?.toIntOrNull()
            val bw = Regex("""BW=(\d+)""").find(out)?.groupValues?.getOrNull(1)?.toIntOrNull()
            if ((pct != null && pct <= 10) || (bw != null && bw in 1..100)) {
                DeliveryOptimizationLimitState.LIMITED_BY_AETHER
            } else {
                DeliveryOptimizationLimitState.UNLIMITED_OR_DEFAULT
            }
        } catch (_: Throwable) {
            DeliveryOptimizationLimitState.UNKNOWN
        }
    }

    fun setDeliveryOptimizationLimited(dataDir: File, limited: Boolean): NetworkControlResult {
        if (!WindowsWin32Net.isProcessElevated()) {
            return NetworkControlResult.RequiresElevation(
                "Administrator rights are required to safely configure or restore Windows Delivery Optimization bandwidth policies."
            )
        }
        val backupFile = File(dataDir, "netmon-do-policy-backup.json")
        return if (limited) {
            val readScript = """
                ${'$'}p = '$DO_POLICY_PATH'
                ${'$'}ex = Test-Path ${'$'}p
                if (-not ${'$'}ex) { 'EX=0'; exit 0 }
                ${'$'}obj = Get-ItemProperty -Path ${'$'}p -ErrorAction SilentlyContinue
                ${'$'}hasM = ${'$'}null -ne ${'$'}obj.PSObject.Properties['DODownloadMode']
                ${'$'}m = if (${'$'}hasM) { ${'$'}obj.DODownloadMode } else { '' }
                ${'$'}hasBw = ${'$'}null -ne ${'$'}obj.PSObject.Properties['DOMaxBackgroundDownloadBandwidth']
                ${'$'}bw = if (${'$'}hasBw) { ${'$'}obj.DOMaxBackgroundDownloadBandwidth } else { '' }
                ${'$'}hasPct = ${'$'}null -ne ${'$'}obj.PSObject.Properties['DOPercentageMaxBackgroundBandwidth']
                ${'$'}pct = if (${'$'}hasPct) { ${'$'}obj.DOPercentageMaxBackgroundBandwidth } else { '' }
                Write-Output "EX=1|M=${'$'}hasM:${'$'}m|BW=${'$'}hasBw:${'$'}bw|PCT=${'$'}hasPct:${'$'}pct"
            """.trimIndent()
            val (_, readOut) = runEncodedPowerShell(readScript, 5)
            if (!backupFile.isFile) {
                val backup = parseBackupString(readOut)
                backupFile.parentFile?.mkdirs()
                backupFile.writeText(json.encodeToString(backup))
            }
            // Conservative cap (5% background link & 50 KB/s max background) without disabling Windows Update or killing svchost
            val applyScript = """
                ${'$'}p = '$DO_POLICY_PATH'
                if (-not (Test-Path ${'$'}p)) { New-Item -Path ${'$'}p -Force | Out-Null }
                New-ItemProperty -Path ${'$'}p -Name 'DOPercentageMaxBackgroundBandwidth' -Value 5 -PropertyType DWord -Force | Out-Null
                New-ItemProperty -Path ${'$'}p -Name 'DOMaxBackgroundDownloadBandwidth' -Value 50 -PropertyType DWord -Force | Out-Null
                Write-Output 'OK'
            """.trimIndent()
            val (code, out) = runEncodedPowerShell(applyScript, 6)
            if (code == 0 && out.contains("OK")) {
                LogRepository.i("[NetMon] Applied reversible Delivery Optimization bandwidth cap (5%, 50 KB/s)", "NetMon")
                NetworkControlResult.Success("Delivery Optimization background bandwidth limited safely (reversible).")
            } else {
                NetworkControlResult.Failure("Failed to apply Delivery Optimization limit: $out")
            }
        } else {
            val backup = if (backupFile.isFile) {
                runCatching { json.decodeFromString<DeliveryOptimizationBackup>(backupFile.readText()) }.getOrNull()
            } else {
                DeliveryOptimizationBackup(keyExisted = true)
            } ?: DeliveryOptimizationBackup(keyExisted = true)

            val restoreScript = buildString {
                appendLine("\$p = '$DO_POLICY_PATH'")
                appendLine("if (Test-Path \$p) {")
                if (backup.doPctMaxBgPresent && backup.doPctMaxBg != null) {
                    appendLine("  New-ItemProperty -Path \$p -Name 'DOPercentageMaxBackgroundBandwidth' -Value ${backup.doPctMaxBg} -PropertyType DWord -Force | Out-Null")
                } else {
                    appendLine("  Remove-ItemProperty -Path \$p -Name 'DOPercentageMaxBackgroundBandwidth' -ErrorAction SilentlyContinue")
                }
                if (backup.doMaxBgBwPresent && backup.doMaxBgBw != null) {
                    appendLine("  New-ItemProperty -Path \$p -Name 'DOMaxBackgroundDownloadBandwidth' -Value ${backup.doMaxBgBw} -PropertyType DWord -Force | Out-Null")
                } else {
                    appendLine("  Remove-ItemProperty -Path \$p -Name 'DOMaxBackgroundDownloadBandwidth' -ErrorAction SilentlyContinue")
                }
                appendLine("}")
                appendLine("Write-Output 'OK'")
            }
            val (code, out) = runEncodedPowerShell(restoreScript, 6)
            if (code == 0 && out.contains("OK")) {
                backupFile.delete()
                LogRepository.i("[NetMon] Restored previous Delivery Optimization bandwidth policy", "NetMon")
                NetworkControlResult.Success("Restored previous Delivery Optimization settings.")
            } else {
                NetworkControlResult.Failure("Failed to restore Delivery Optimization settings: $out")
            }
        }
    }

    private fun parseBackupString(raw: String): DeliveryOptimizationBackup {
        if (!raw.contains("EX=1")) return DeliveryOptimizationBackup(keyExisted = false)
        fun extract(tag: String): Pair<Boolean, Int?> {
            val m = Regex("""$tag=(True|False):(\d*)""", RegexOption.IGNORE_CASE).find(raw)
                ?: return false to null
            val present = m.groupValues[1].equals("true", ignoreCase = true)
            val valInt = m.groupValues[2].toIntOrNull()
            return present to valInt
        }
        val (hasM, mVal) = extract("M")
        val (hasBw, bwVal) = extract("BW")
        val (hasPct, pctVal) = extract("PCT")
        return DeliveryOptimizationBackup(
            keyExisted = true,
            doDownloadModePresent = hasM,
            doDownloadMode = mVal,
            doMaxBgBwPresent = hasBw,
            doMaxBgBw = bwVal,
            doPctMaxBgPresent = hasPct,
            doPctMaxBg = pctVal
        )
    }

    private fun loadBlockedRecords(dataDir: File): List<BlockedFirewallRecord> {
        val file = File(dataDir, "netmon-blocked-apps.json")
        if (!file.isFile) return emptyList()
        return runCatching { json.decodeFromString<List<BlockedFirewallRecord>>(file.readText()) }.getOrDefault(emptyList())
    }

    private fun saveBlockedRecords(dataDir: File, records: List<BlockedFirewallRecord>) {
        dataDir.mkdirs()
        val file = File(dataDir, "netmon-blocked-apps.json")
        if (records.isEmpty()) {
            file.delete()
            return
        }
        val tmp = File(dataDir, "netmon-blocked-apps.json.tmp")
        tmp.writeText(json.encodeToString(records))
        if (file.exists()) file.delete()
        if (!tmp.renameTo(file)) {
            tmp.copyTo(file, overwrite = true)
            tmp.delete()
        }
    }

    private fun runCommand(args: List<String>, timeoutSec: Long): Pair<Int, String> {
        return try {
            val proc = ProcessBuilder(args).redirectErrorStream(true).start()
            val out = proc.inputStream.bufferedReader().use { it.readText() }.trim()
            if (!proc.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                return -1 to "Timed out"
            }
            proc.exitValue() to out
        } catch (t: Throwable) {
            -1 to (t.message ?: t::class.simpleName.orEmpty())
        }
    }

    private fun runEncodedPowerShell(script: String, timeoutSec: Long): Pair<Int, String> {
        val encoded = java.util.Base64.getEncoder().encodeToString(script.toByteArray(Charsets.UTF_16LE))
        return runCommand(
            listOf("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded),
            timeoutSec
        )
    }
}
