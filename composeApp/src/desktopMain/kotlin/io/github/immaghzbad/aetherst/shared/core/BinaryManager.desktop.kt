package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.platform.PlatformContext
import java.io.File

class DesktopBinaryManager : BinaryManager {

    fun prepareBinary(): String = prepareBinary("aether")

    override fun prepareBinary(name: String): String {
        val binName = if (System.getProperty("os.name").lowercase().contains("win")) {
            if (name.endsWith(".exe")) name else "$name.exe"
        } else {
            name
        }

        System.getProperty("compose.application.resources.dir")?.let { resourcesDir ->
            val candidates = listOf(
                File(resourcesDir, binName),
                File(resourcesDir, "bin/$binName"),
                File(File(resourcesDir, "app/resources"), binName),
                File(File(resourcesDir, "app/resources/bin"), binName)
            )
            for (file in candidates) {
                if (file.exists()) return file.absolutePath
            }
            val binSub = File(resourcesDir, "bin")
            if (binSub.exists()) {
                val fileInBin = File(binSub, binName)
                if (fileInBin.exists()) return fileInBin.absolutePath
            }
        }

        val userDir = File(System.getProperty("user.dir"))
        val devDirs = listOf(userDir, File(userDir, "bin"), File(userDir, "src/desktopMain/resources/bin"))
        for (dir in devDirs) {
            val file = File(dir, binName)
            if (file.exists()) return file.absolutePath
            val fileInBin = File(File(dir, "bin"), binName)
            if (fileInBin.exists()) return fileInBin.absolutePath
        }

        val appData = System.getenv("AppData") ?: System.getProperty("user.home")
        val targetDir = File(appData, "AetherST-Tunnel/bin")
        if (!targetDir.exists()) targetDir.mkdirs()

        val isAether = binName.startsWith("aether", ignoreCase = true)
        val aetherVersionMarker = File(targetDir, "aether_version.marker")
        val requiredVersion = "2.4.0"

        val targetFile = if (isAether) {
            val vFile = File(targetDir, "aether-2.4.0.exe")
            if (vFile.exists() && vFile.length() > 1_000_000L && aetherVersionMarker.exists() && aetherVersionMarker.readText().trim() == requiredVersion) {
                return vFile.absolutePath
            }
            vFile
        } else {
            File(targetDir, binName)
        }

        val needsLibs = binName.contains("hev-socks5-tunnel") || binName.contains("sing-box")
        if (!isAether && targetFile.exists() && targetFile.length() > 100_000L) {
            if (!needsLibs) return targetFile.absolutePath
            val dllCheck = File(targetDir, "wintun.dll")
            if (dllCheck.exists() && dllCheck.length() > 0L) {
                return targetFile.absolutePath
            }
        }

        val classLoader = Thread.currentThread().contextClassLoader ?: DesktopBinaryManager::class.java.classLoader
        val stream = classLoader.getResourceAsStream("bin/$binName")
            ?: classLoader.getResourceAsStream(binName)
            ?: DesktopBinaryManager::class.java.getResourceAsStream("/bin/$binName")
            ?: DesktopBinaryManager::class.java.getResourceAsStream("/$binName")

        if (stream != null) {
            val tempExtract = File(targetDir, "${targetFile.name}.tmp")
            try {
                stream.use { input ->
                    tempExtract.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                if (targetFile.exists()) targetFile.delete()
                val finalFile = if (tempExtract.renameTo(targetFile)) {
                    targetFile
                } else {
                    try {
                        tempExtract.copyTo(targetFile, overwrite = true)
                        tempExtract.delete()
                        targetFile
                    } catch (_: Exception) {
                        val altFile = File(targetDir, "aether-$requiredVersion-${System.currentTimeMillis()}.exe")
                        tempExtract.copyTo(altFile, overwrite = true)
                        tempExtract.delete()
                        altFile
                    }
                }
                finalFile.setExecutable(true)
                if (isAether) {
                    try { aetherVersionMarker.writeText(requiredVersion) } catch (_: Exception) {}
                }
                if (needsLibs) {
                    val libs = listOf(
                        "wintun.dll",
                        "libgcc_s_seh-1.dll",
                        "libwinpthread-1.dll",
                        "msvcp140.dll",
                        "vcruntime140.dll",
                        "vcruntime140_1.dll"
                    )
                    for (lib in libs) {
                        val libFile = File(targetDir, lib)
                        if (!libFile.exists() || libFile.length() == 0L) {
                            val libStream = classLoader.getResourceAsStream("bin/$lib")
                                ?: classLoader.getResourceAsStream(lib)
                                ?: DesktopBinaryManager::class.java.getResourceAsStream("/bin/$lib")
                                ?: DesktopBinaryManager::class.java.getResourceAsStream("/$lib")
                            libStream?.use { inp ->
                                libFile.outputStream().use { out -> inp.copyTo(out) }
                            }
                        }
                    }
                }
                return finalFile.absolutePath
            } catch (_: Exception) {
                try { tempExtract.delete() } catch (_: Exception) {}
                if (targetFile.exists()) return targetFile.absolutePath
            }
        }

        if (isAether) {
            val legacyFile = File(targetDir, "aether.exe")
            if (legacyFile.exists() && legacyFile.length() > 1_000_000L) return legacyFile.absolutePath
        }

        return targetFile.absolutePath
    }
}

actual fun getBinaryManager(context: PlatformContext): BinaryManager = DesktopBinaryManager()
