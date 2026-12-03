package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.platform.getSystemUtils
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.io.File
import java.util.concurrent.TimeUnit

object NetworkHealer {

    private const val TAG = "Heal"
    private val virtualGatewayPrefixes = listOf("198.18.", "10.98.")

    fun heal(): Boolean {
        val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        if (!isWin) return true
        val dataDir = runCatching {
            File(getSystemUtils(PlatformContext()).getFilesDir())
        }.getOrNull()

        val hasStaleKs = dataDir != null && DesktopKillSwitch.hasPersistedState(dataDir)
        val hasStaleTun = dataDir != null && File(dataDir, "tun-state.json").isFile
        val hasOrphanedDaemons = hasOrphanedAetherDaemons()
        val hasStaleVirtualNic = hasActiveVirtualInterface()

        if (!hasStaleKs && !hasStaleTun && !hasOrphanedDaemons && !hasStaleVirtualNic) {
            // Fast path: previous session shut down cleanly, so avoid spawning PowerShell/route/ipconfig on cold boot.
            return true
        }

        if (!Elevation.isElevated()) {
            if (hasStaleKs || hasStaleTun) {
                val strictActive = runCatching {
                    AetherConfigRepository.getInstance(getSettings(PlatformContext())).config.value.let { it.killSwitch && it.strictKillSwitch }
                }.getOrDefault(false)
                LogRepository.w("[$TAG] Stale network/firewall state found while non-elevated (ks=$hasStaleKs, tun=$hasStaleTun, strict=$strictActive); requesting elevated recovery.")
                requestElevatedCrashRecovery(dataDir!!, recoverKs = hasStaleKs, recoverTun = hasStaleTun)
            }
            return dataDir == null ||
                (!DesktopKillSwitch.hasPersistedState(dataDir) && !File(dataDir, "tun-state.json").isFile)
        }

        if (dataDir != null) {
            runCatching { DesktopKillSwitch.recoverIfNeeded(dataDir) }.onFailure {
                LogRepository.w("[$TAG] kill switch recovery failed: ${it.localizedMessage}")
            }
            if (hasStaleTun) {
                runCatching {
                    LogRepository.w("[$TAG] Found stale tun-state.json from unclean exit; executing TunHelper.stop()")
                    TunHelper.stop(waitMs = 6_000L)
                }
            }
        }
        runCatching { removeStaleVirtualRoutes() }.onFailure {
            LogRepository.w("[$TAG] route sweep failed: ${it.localizedMessage}")
        }
        runCatching { sweepOrphanedAetherDaemons() }.onFailure {
            LogRepository.w("[$TAG] daemon sweep failed: ${it.localizedMessage}")
        }
        runCatching { runSinglePassWindowsRecovery(TunHelper.TUN_NAME) }.onFailure {
            LogRepository.w("[$TAG] windows recovery sweep failed: ${it.localizedMessage}")
        }
        runCatching {
            val proc = ProcessBuilder("ipconfig", "/flushdns").redirectErrorStream(true).start()
            if (!proc.waitFor(4, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
        return dataDir == null ||
            (!DesktopKillSwitch.hasPersistedState(dataDir) && !File(dataDir, "tun-state.json").isFile)
    }

    private fun requestElevatedCrashRecovery(dataDir: File, recoverKs: Boolean, recoverTun: Boolean) {
        runCatching {
            val scripts = mutableListOf<String>()
            if (recoverTun) {
                TunHelper.writeCleanupScript(dataDir)
                val cleanPath = File(dataDir, "tun-cleanup.ps1").absolutePath.replace("'", "''")
                scripts.add("& '$cleanPath'")
            }
            if (recoverKs) {
                val ksScript = DesktopKillSwitch.writeDisableScript(dataDir)
                val ksPath = ksScript.absolutePath.replace("'", "''")
                scripts.add("& '$ksPath'")
            }
            if (scripts.isEmpty()) return
            val wrapper = File(dataDir, "recover-elevated.ps1").apply {
                writeText(scripts.joinToString("\n") + "\nipconfig /flushdns | Out-Null\n", Charsets.UTF_8)
            }
            val escaped = wrapper.absolutePath.replace("'", "''")
            val launchCmd = "Start-Process -FilePath 'powershell' -WindowStyle Hidden -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$escaped' -Wait"
            val encodedLaunch = java.util.Base64.getEncoder().encodeToString(launchCmd.toByteArray(Charsets.UTF_16LE))
            val proc = ProcessBuilder(
                "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-EncodedCommand", encodedLaunch
            ).redirectErrorStream(true).start()
            if (!proc.waitFor(18, TimeUnit.SECONDS)) proc.destroyForcibly()
        }.onFailure {
            LogRepository.w("[$TAG] Elevated crash recovery skipped/denied: ${it.message}")
        }
    }

    fun removeStaleVirtualRoutes(): Int {
        val proc = ProcessBuilder("route", "print", "-4").redirectErrorStream(true).start()
        val lines = proc.inputStream.bufferedReader().use { it.readLines() }
        if (!proc.waitFor(4, TimeUnit.SECONDS)) proc.destroyForcibly()

        var removed = 0
        for (line in lines) {
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size < 3) continue
            val destination = cols[0]
            val netmask = cols[1]
            val gateway = cols[2]
            val isStale =
                ((destination == "0.0.0.0" || destination == "128.0.0.0") && netmask == "128.0.0.0") ||
                    (destination == "0.0.0.0" && netmask == "0.0.0.0")
            if (!isStale) continue
            if (virtualGatewayPrefixes.none { gateway.startsWith(it) }) continue
            runCatching {
                val del = ProcessBuilder("route", "delete", destination, "mask", netmask, gateway)
                    .redirectErrorStream(true).start()
                if (!del.waitFor(3, TimeUnit.SECONDS)) del.destroyForcibly()
                removed++
                LogRepository.i("[$TAG] removed stale route $destination mask $netmask via $gateway")
            }
        }
        return removed
    }

    private fun runSinglePassWindowsRecovery(alias: String) {
        val script = """
            |${'$'}ErrorActionPreference = 'SilentlyContinue'
            |Get-CimInstance Win32_Process -Filter "Name='pwsh.exe' OR Name='powershell.exe'" |
            |  Where-Object { ${'$'}_.CommandLine -like '*tun-helper.ps1*' } |
            |  ForEach-Object { Stop-Process -Id ${'$'}_.ProcessId -Force -ErrorAction SilentlyContinue }
            |Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            |  Where-Object { (${'$'}_.InterfaceDescription -like '*TAP-*' -or ${'$'}_.InterfaceDescription -like '*Wintun*') -and (${'$'}_.IPAddress -like '10.98.*' -or ${'$'}_.IPAddress -like '198.18.*') } |
            |  Remove-NetIPAddress -Confirm:${'$'}false -ErrorAction SilentlyContinue
            |Get-NetFirewallRule -DisplayName 'AetherST_Split_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |Get-NetFirewallRule -DisplayName 'AetherST_CoreBypass_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            |Remove-NetFirewallRule -DisplayName 'AetherST_Block_IPv6' -ErrorAction SilentlyContinue
            |if (Get-NetAdapter -Name '$alias' -ErrorAction SilentlyContinue) {
            |  Set-DnsClientServerAddress -InterfaceAlias '$alias' -ResetServerAddresses -ErrorAction SilentlyContinue
            |}
            |Get-NetAdapter | Where-Object { ${'$'}_.Status -eq 'Up' } | ForEach-Object {
            |  ${'$'}cur = @((Get-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
            |  if (${'$'}cur -contains '198.18.0.2') {
            |    Set-DnsClientServerAddress -InterfaceIndex ${'$'}_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
            |  }
            |}
        """.trimMargin()
        val encoded = java.util.Base64.getEncoder().encodeToString(script.toByteArray(Charsets.UTF_16LE))
        val proc = ProcessBuilder(
            "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
            "-EncodedCommand", encoded
        ).redirectErrorStream(true).start()
        if (!proc.waitFor(8, TimeUnit.SECONDS)) proc.destroyForcibly()
    }

    private fun hasActiveVirtualInterface(): Boolean {
        return runCatching {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return false
            while (ifaces.hasMoreElements()) {
                val ni = ifaces.nextElement()
                val name = ni.name.orEmpty()
                val disp = ni.displayName.orEmpty()
                if (name.equals(TunHelper.TUN_NAME, ignoreCase = true) ||
                    disp.contains("Wintun", ignoreCase = true)
                ) {
                    val addrs = ni.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val host = addrs.nextElement().hostAddress.orEmpty()
                        if (virtualGatewayPrefixes.any { host.startsWith(it) }) return true
                    }
                }
            }
            false
        }.getOrDefault(false)
    }

    private fun hasOrphanedAetherDaemons(): Boolean {
        val targetNames = setOf("aether.exe", "sing-box.exe", "hev-socks5-tunnel.exe", "psiphon-tunnel-core.exe", "cloak.exe")
        return ProcessHandle.allProcesses().anyMatch { handle ->
            runCatching {
                val cmd = handle.info().command().orElse("").lowercase()
                val args = handle.info().arguments().orElse(emptyArray()).joinToString(" ").lowercase()
                val exe = cmd.substringAfterLast('\\').substringAfterLast('/')
                exe in targetNames && (cmd.contains("aetherst") || args.contains("aetherst") || args.contains("desktop-router.json") || args.contains("tun-helper"))
            }.getOrDefault(false)
        }
    }

    private fun sweepOrphanedAetherDaemons() {
        // Only terminate lingering Aether core binaries owned by previous unclean AetherST exits
        val targetNames = setOf("aether.exe", "sing-box.exe", "hev-socks5-tunnel.exe", "psiphon-tunnel-core.exe", "cloak.exe")
        ProcessHandle.allProcesses().forEach { handle ->
            runCatching {
                val cmd = handle.info().command().orElse("").lowercase()
                val args = handle.info().arguments().orElse(emptyArray()).joinToString(" ").lowercase()
                val exe = cmd.substringAfterLast('\\').substringAfterLast('/')
                if (exe in targetNames && (cmd.contains("aetherst") || args.contains("aetherst") || args.contains("desktop-router.json") || args.contains("tun-helper"))) {
                    handle.destroyForcibly()
                }
            }
        }
    }
}
