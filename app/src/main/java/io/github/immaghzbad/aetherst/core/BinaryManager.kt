package io.github.immaghzbad.aetherst.core

import android.content.Context
import android.os.Build
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.io.File
import java.io.IOException

object BinaryManager {

    data class ArchInfo(
        val abi: String,
        val targetName: String
    )

    fun detectArchitecture(): ArchInfo {
        val supportedAbis = Build.SUPPORTED_ABIS
        if (supportedAbis == null || supportedAbis.isEmpty()) {
            throw IOException("Device reports no supported ABIs.")
        }

        for (abi in supportedAbis) {
            when {
                abi.contains("x86_64", ignoreCase = true) -> return ArchInfo(abi, "x86_64")
                abi.contains("x86", ignoreCase = true) || abi.contains("i686", ignoreCase = true) || abi.contains("i386", ignoreCase = true) -> return ArchInfo(abi, "x86")
                abi.contains("arm64", ignoreCase = true) || abi.contains("aarch64", ignoreCase = true) -> return ArchInfo(abi, "arm64")
                abi.contains("v7", ignoreCase = true) || abi.contains("arm", ignoreCase = true) -> return ArchInfo(abi, "armv7")
            }
        }

        throw IOException("No compatible core binary found for device ABIs: ${supportedAbis.joinToString(", ")}")
    }

    /**
     * Resolves the Layer-1 Aether core binary (`libaether.so` primary with `libaether_api29.so`
     * fallback) for anti-DPI Cloudflare WARP/MASQUE/GOOL/MIM scanning and local proxy.
     */
    @Synchronized
    fun prepareBinary(context: Context): File {
        val archInfo = detectArchitecture()
        val nativeLibDir = context.applicationInfo.nativeLibraryDir
        val allowApi29Fallback = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
        val candidateNames = if (allowApi29Fallback) {
            listOf("libaether.so", "libaether_api29.so")
        } else {
            listOf("libaether.so")
        }

        for (soName in candidateNames) {
            val bundledBinary = File(nativeLibDir, soName)
            if (bundledBinary.exists() && bundledBinary.isFile && bundledBinary.length() > 512 * 1024L) {
                if (bundledBinary.canExecute()) {
                    return bundledBinary
                }
                try {
                    makeExecutable(bundledBinary)
                    if (bundledBinary.canExecute()) return bundledBinary
                } catch (e: Exception) {
                    LogRepository.w("makeExecutable bundled ($soName) failed: ${e.message}")
                }
            }
        }

        val binDir = File(context.filesDir, "bin")
        if (!binDir.exists() && !binDir.mkdirs()) {
            throw IOException("Failed to create binary directory: ${binDir.absolutePath}")
        }

        val targetFile = File(binDir, "aether_core")
        val sourceFile = File(binDir, "aether-${archInfo.targetName}")

        try {
            val apkFile = File(context.applicationInfo.sourceDir)
            if (apkFile.exists() && apkFile.isFile) {
                java.util.zip.ZipFile(apkFile).use { zip ->
                    for (soName in candidateNames) {
                        val entry = zip.getEntry("lib/${archInfo.abi}/$soName")?.takeIf { it.size > 512 * 1024L } ?: continue
                        val tempFile = File(binDir, "aether_core.tmp")
                        zip.getInputStream(entry).use { input ->
                            tempFile.outputStream().use { output -> input.copyTo(output) }
                        }
                        makeExecutable(tempFile)
                        if (tempFile.renameTo(targetFile) || (targetFile.delete() && tempFile.renameTo(targetFile))) {
                            makeExecutable(targetFile)
                            if (targetFile.canExecute()) return targetFile
                        }
                    }
                }
            }
        } catch (e: Exception) {
            LogRepository.w("APK zip extraction fallback failed: ${e.message}")
        }

        if (sourceFile.exists() && sourceFile.isFile && sourceFile.length() > 0) {
            val tempFile = File(binDir, "aether_core.tmp")
            try {
                sourceFile.copyTo(tempFile, overwrite = true)
                makeExecutable(tempFile)
                if (!tempFile.renameTo(targetFile)) {
                    throw IOException("Failed to rename temporary binary to final destination.")
                }
            } finally {
                if (tempFile.exists()) tempFile.delete()
            }
        }

        if (targetFile.exists() && targetFile.isFile && targetFile.length() > 0) {
            if (targetFile.canExecute()) return targetFile
            makeExecutable(targetFile)
            if (targetFile.canExecute()) return targetFile
        }

        throw IOException("Aether core binary (${candidateNames.joinToString("/")}) is missing or not executable for architecture: ${archInfo.abi}")
    }

    /**
     * Stages the ABI-split Pluggable Transport binary (`liblyrebird.so` in `nativeLibraryDir`)
     * into `filesDir/bin/pt/lyrebird` via symlink (or executable copy fallback) so `aether` Tor/PT
     * modes can invoke `lyrebird` without bundling multi-ABI duplicates inside unsplit APK `assets/`.
     */
    @Synchronized
    fun prepareAetherPtDir(context: Context): File? {
        return runCatching {
            val archInfo = detectArchitecture()
            val outDir = File(context.filesDir, "bin/pt")
            if (!outDir.exists() && !outDir.mkdirs()) return@runCatching null
            val lyrebirdOut = File(outDir, "lyrebird")
            val nativeLibDir = context.applicationInfo.nativeLibraryDir
            val bundledSo = File(nativeLibDir, "liblyrebird.so")

            if (bundledSo.exists() && bundledSo.isFile && bundledSo.length() > 512 * 1024L) {
                runCatching { makeExecutable(bundledSo) }
                if (lyrebirdOut.exists()) {
                    val sameTarget = runCatching {
                        lyrebirdOut.canonicalFile == bundledSo.canonicalFile || lyrebirdOut.length() == bundledSo.length()
                    }.getOrDefault(false)
                    if (sameTarget && lyrebirdOut.canExecute()) return@runCatching outDir
                    runCatching { lyrebirdOut.delete() }
                }
                val symlinked = runCatching {
                    android.system.Os.symlink(bundledSo.absolutePath, lyrebirdOut.absolutePath)
                    true
                }.getOrDefault(false)
                if (!symlinked || !lyrebirdOut.canExecute()) {
                    runCatching { lyrebirdOut.delete() }
                    val temp = File(outDir, "lyrebird.tmp")
                    bundledSo.inputStream().use { input ->
                        temp.outputStream().use { output -> input.copyTo(output) }
                    }
                    if (!temp.renameTo(lyrebirdOut)) {
                        temp.copyTo(lyrebirdOut, overwrite = true)
                        temp.delete()
                    }
                    makeExecutable(lyrebirdOut)
                }
                return@runCatching outDir
            }

            // Fallback: extract lib/<abi>/liblyrebird.so from APK zip if not extracted to nativeLibraryDir
            val apkFile = File(context.applicationInfo.sourceDir)
            if (apkFile.exists() && apkFile.isFile) {
                java.util.zip.ZipFile(apkFile).use { zip ->
                    val entry = zip.getEntry("lib/${archInfo.abi}/liblyrebird.so")
                    if (entry != null) {
                        val temp = File(outDir, "lyrebird.tmp")
                        zip.getInputStream(entry).use { input ->
                            temp.outputStream().use { output -> input.copyTo(output) }
                        }
                        if (!temp.renameTo(lyrebirdOut)) {
                            temp.copyTo(lyrebirdOut, overwrite = true)
                            temp.delete()
                        }
                        makeExecutable(lyrebirdOut)
                        return@runCatching outDir
                    }
                }
            }

            // Legacy asset fallback if present
            val assetDir = "aether/pt/${archInfo.abi}"
            val names = context.assets.list(assetDir)?.filter { it.isNotBlank() }.orEmpty()
            if (names.isEmpty()) return@runCatching null
            for (name in names) {
                val outFile = File(outDir, name)
                val temp = File(outDir, "$name.tmp")
                context.assets.open("$assetDir/$name").use { input ->
                    temp.outputStream().use { output -> input.copyTo(output) }
                }
                if (!outFile.exists() || outFile.length() != temp.length()) {
                    if (!temp.renameTo(outFile)) {
                        temp.copyTo(outFile, overwrite = true)
                        temp.delete()
                    }
                } else {
                    temp.delete()
                }
                makeExecutable(outFile)
            }
            outDir
        }.getOrNull()
    }

    /**
     * Resolves the Layer-2 Sing-box core binary (`libsing-box.so` / `sing-box` v1.14.10)
     * for chained WireGuard (ProtonVPN) and Firefox VPN exit tunnels.
     */
    @Synchronized
    fun prepareSingBoxBinary(context: Context): File? {
        val archInfo = runCatching { detectArchitecture() }.getOrNull()
        val nativeLibDir = context.applicationInfo.nativeLibraryDir

        for (soName in listOf("libsing-box.so", "libsingbox.so")) {
            val bundledBinary = File(nativeLibDir, soName)
            if (bundledBinary.exists() && bundledBinary.isFile && bundledBinary.length() > 0) {
                if (bundledBinary.canExecute()) return bundledBinary
                try {
                    makeExecutable(bundledBinary)
                    if (bundledBinary.canExecute()) return bundledBinary
                } catch (_: Exception) {}
            }
        }

        val binDir = File(context.filesDir, "bin")
        if (!binDir.exists()) binDir.mkdirs()

        val targetFile = File(binDir, "sing-box")
        if (targetFile.exists() && targetFile.length() > 0) {
            if (targetFile.canExecute()) return targetFile
            try {
                makeExecutable(targetFile)
                if (targetFile.canExecute()) return targetFile
            } catch (_: Exception) {}
        }

        runCatching {
            context.assets.open("bin/sing-box").use { input ->
                val tempFile = File(binDir, "sing-box.tmp")
                tempFile.outputStream().use { output -> input.copyTo(output) }
                makeExecutable(tempFile)
                if (tempFile.renameTo(targetFile) || (targetFile.delete() && tempFile.renameTo(targetFile))) {
                    makeExecutable(targetFile)
                }
            }
        }
        if (targetFile.exists() && targetFile.canExecute()) return targetFile

        if (archInfo != null) {
            try {
                val apkFile = File(context.applicationInfo.sourceDir)
                if (apkFile.exists() && apkFile.isFile) {
                    java.util.zip.ZipFile(apkFile).use { zip ->
                        val entry = zip.getEntry("lib/${archInfo.abi}/libsing-box.so")
                            ?: zip.getEntry("lib/${archInfo.abi}/libsingbox.so")
                        if (entry != null) {
                            val tempFile = File(binDir, "sing-box.tmp")
                            zip.getInputStream(entry).use { input ->
                                tempFile.outputStream().use { output -> input.copyTo(output) }
                            }
                            makeExecutable(tempFile)
                            if (tempFile.renameTo(targetFile) || (targetFile.delete() && tempFile.renameTo(targetFile))) {
                                makeExecutable(targetFile)
                                if (targetFile.canExecute()) return targetFile
                            }
                        }
                    }
                }
            } catch (_: Exception) {}
        }

        return null
    }

    private fun makeExecutable(file: File) {
        file.setReadable(true, false)
        file.setExecutable(true, false)

        if (!file.canExecute()) {
            try {
                val process = Runtime.getRuntime().exec(arrayOf("chmod", "755", file.absolutePath))
                process.waitFor()
            } catch (e: Exception) {
                throw IOException("Failed to set executable permissions on ${file.absolutePath}", e)
            }
        }
    }
}
