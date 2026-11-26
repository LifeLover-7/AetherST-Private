package io.github.immaghzbad.aetherst.platform

import java.io.File

object UninstallCleanup {

    private val appDataDir: File by lazy {
        val isWindows = System.getProperty("os.name")?.lowercase()?.contains("win") == true
        val baseDir = if (isWindows) {
            System.getenv("AppData") ?: System.getProperty("user.home")
        } else {
            System.getProperty("user.home") + "/.config"
        }
        File(baseDir, "AetherST-Tunnel")
    }

    private val markerFile: File by lazy { File(appDataDir, ".installed") }

    fun getInstallDir(): File? {
        val isWindows = System.getProperty("os.name")?.lowercase()?.contains("win") == true
        if (!isWindows) return null

        val javaPath = System.getProperty("java.home") ?: return null
        val installDir = File(javaPath).parentFile ?: return null

        return if (File(installDir, "AetherST-Tunnel.exe").exists() ||
            File(installDir, "lib").exists()
        ) installDir else null
    }

    fun markInstalled() {
        try {
            if (!appDataDir.exists()) appDataDir.mkdirs()
            markerFile.writeText(System.currentTimeMillis().toString())
        } catch (_: Exception) {}
    }

    fun isInstalled(): Boolean = markerFile.exists()

    fun needsCleanup(): Boolean {
        val installDir = getInstallDir()
        return installDir == null && appDataDir.exists() && appDataDir.listFiles()?.isNotEmpty() == true
    }

    internal fun cleanAllData(targetDir: File = appDataDir): Boolean {
        return try {
            if (targetDir.exists()) {
                val protectedRecoveryNames = setOf(
                    "killswitch-state.json",
                    "killswitch-state.json.tmp",
                    "tun-state.json",
                    "tun-state.json.tmp",
                    "killswitch-disable.ps1",
                    "tun-cleanup.ps1",
                    "recover-elevated.ps1"
                )
                val hasUnhealedState =
                    io.github.immaghzbad.aetherst.shared.core.DesktopKillSwitch.hasPersistedState(targetDir) ||
                        File(targetDir, "tun-state.json").isFile ||
                        File(targetDir, "tun-state.json.tmp").isFile
                if (hasUnhealedState) {
                    targetDir.walkBottomUp().forEach { f ->
                        if (f != targetDir && f.name !in protectedRecoveryNames && f.isFile) {
                            runCatching { f.delete() }
                        }
                    }
                    return false
                }
                targetDir.walkBottomUp().forEach { it.delete() }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun handleStartupCleanup() {
        val isWindows = System.getProperty("os.name")?.lowercase()?.contains("win") == true
        if (!isWindows) return

        if (needsCleanup()) {
            cleanAllData()
        } else if (!isInstalled()) {
            markInstalled()
        }
    }

    fun performManualCleanup(): Boolean {
        val stopped = try {
            val ctrl = io.github.immaghzbad.aetherst.shared.core.ConnectionController.getImpl(PlatformContext())
            ctrl.stopBlocking(6000L)
            true
        } catch (_: Exception) { false }

        val healed = runCatching { io.github.immaghzbad.aetherst.shared.core.NetworkHealer.heal() }.getOrDefault(false)
        if (!healed) {
            return false
        }
        val cleaned = cleanAllData()

        if (cleaned && stopped) {
            val tempDir = File(System.getProperty("java.io.tmpdir"), "AetherST")
            if (tempDir.exists()) {
                tempDir.walkBottomUp().forEach { it.delete() }
            }
        }

        return cleaned
    }
}
