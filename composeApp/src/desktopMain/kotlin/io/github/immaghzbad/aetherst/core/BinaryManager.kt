package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.io.File
import java.io.FileNotFoundException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption

class DesktopBinaryManager : BinaryManager {

    fun prepareBinary(): String = prepareBinary("aether")

    override fun prepareBinary(name: String): String {
        val requestedName = name.trim().ifEmpty { "aether" }
        val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        val binName = if (isWin) {
            if (requestedName.endsWith(".exe", ignoreCase = true) ||
                requestedName.endsWith(".dll", ignoreCase = true)
            ) {
                requestedName
            } else {
                "$requestedName.exe"
            }
        } else {
            requestedName
        }

        val searchedPaths = mutableListOf<String>()
        val requiresTunnelDlls = binName.equals("hev-socks5-tunnel.exe", ignoreCase = true) ||
            binName.equals("hev-socks5-tunnel", ignoreCase = true)

        // 1. Resolve strictly from the installed/packaged Compose Desktop application resources directory.
        for (resourcesDir in packagedResourceDirectories()) {
            val candidates = listOf(
                File(resourcesDir, "bin/$binName"),
                File(resourcesDir, binName),
                File(resourcesDir, "windows/bin/$binName"),
                File(resourcesDir, "app/resources/bin/$binName"),
                File(resourcesDir, "app/resources/$binName")
            )
            for (candidate in candidates) {
                searchedPaths.add(formatProbe(candidate))
                if (isValidBinaryFile(candidate, isWin)) {
                    ensureExecutablePermission(candidate, isWin)
                    if (!requiresTunnelDlls || verifyCompanionLibsInDir(candidate.parentFile, isWin, searchedPaths)) {
                        return candidate.absolutePath
                    }
                }
            }
        }

        // 2. When launched un-packaged from the Gradle source workspace, resolve only from the known resource tree
        //    (never from arbitrary CWD root or PATH).
        val workspaceDir = locateGradleWorkspaceDir()
        if (workspaceDir != null) {
            val devCandidates = listOf(
                File(workspaceDir, "composeApp/src/desktopMain/resources/bin/$binName"),
                File(workspaceDir, "src/desktopMain/resources/bin/$binName")
            )
            for (candidate in devCandidates) {
                searchedPaths.add(formatProbe(candidate))
                if (isValidBinaryFile(candidate, isWin)) {
                    ensureExecutablePermission(candidate, isWin)
                    if (!requiresTunnelDlls || verifyCompanionLibsInDir(candidate.parentFile, isWin, searchedPaths)) {
                        return candidate.absolutePath
                    }
                }
            }
        }

        // 3. Fallback: extract atomically from classpath resource stream (when present) into %AppData%/AetherST-Tunnel/bin.
        val appData = System.getenv("AppData")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        val targetDir = File(appData, "AetherST-Tunnel/bin")
        if (!targetDir.exists()) targetDir.mkdirs()

        val targetFile = File(targetDir, binName)
        extractFromStreamVerified(binName, targetFile, isWin)
        searchedPaths.add("${formatProbe(targetFile)} [extracted]")

        if (isValidBinaryFile(targetFile, isWin)) {
            if (!requiresTunnelDlls) {
                return targetFile.absolutePath
            }
            val companionsOk = listOf("wintun.dll", "msys-2.0.dll").all { lib ->
                val libTarget = File(targetDir, lib)
                extractFromStreamVerified(lib, libTarget, isWin)
                searchedPaths.add("${formatProbe(libTarget)} [companion]")
                isValidBinaryFile(libTarget, isWin)
            }
            if (companionsOk) {
                return targetFile.absolutePath
            }
        }

        val errMsg = buildString {
            append("Required desktop binary '$binName' (requested='$name') is missing or invalid. ")
            append("os=${System.getProperty("os.name")} arch=${System.getProperty("os.arch")}, ")
            append("compose.application.resources.dir=${System.getProperty("compose.application.resources.dir")}, ")
            append("user.dir=${System.getProperty("user.dir")}, ")
            append("searched=[${searchedPaths.joinToString("; ")}]")
        }
        LogRepository.e("[BinaryManager] $errMsg", "AetherSystem")
        throw FileNotFoundException(errMsg)
    }

    private fun packagedResourceDirectories(): List<File> {
        val dirs = LinkedHashSet<File>()
        System.getProperty("compose.application.resources.dir")
            ?.takeIf { it.isNotBlank() }
            ?.let { dirs.add(File(it)) }
        System.getProperty("jpackage.app-path")
            ?.takeIf { it.isNotBlank() }
            ?.let { appExe ->
                val root = File(appExe).parentFile
                if (root != null) {
                    dirs.add(File(root, "app/resources"))
                    dirs.add(File(root, "resources"))
                }
            }
        System.getProperty("java.home")
            ?.takeIf { it.isNotBlank() }
            ?.let { javaHome ->
                val runtimeParent = File(javaHome).parentFile
                if (runtimeParent != null) {
                    dirs.add(File(runtimeParent, "app/resources"))
                    dirs.add(File(runtimeParent, "resources"))
                }
            }
        return dirs.filter { it.exists() && it.isDirectory }
    }

    private fun locateGradleWorkspaceDir(): File? {
        val userDir = File(System.getProperty("user.dir") ?: return null)
        val hasRepoMarker = File(userDir, "composeApp/build.gradle.kts").isFile ||
            (File(userDir, "build.gradle.kts").isFile && File(userDir, "src/desktopMain").isDirectory)
        return if (hasRepoMarker) userDir else null
    }

    private fun verifyCompanionLibsInDir(
        dir: File?,
        isWin: Boolean,
        searchedPaths: MutableList<String>
    ): Boolean {
        if (!isWin || dir == null) return true
        return listOf("wintun.dll", "msys-2.0.dll").all { dll ->
            val libFile = File(dir, dll)
            searchedPaths.add("${formatProbe(libFile)} [companion]")
            isValidBinaryFile(libFile, isWin = true)
        }
    }

    private fun isValidBinaryFile(file: File, isWin: Boolean): Boolean {
        if (!file.isAbsolute || !file.exists() || !file.isFile || file.length() <= 0L) return false
        if (isWin && (file.name.endsWith(".exe", true) || file.name.endsWith(".dll", true))) {
            return hasPeHeader(file)
        }
        return true
    }

    private fun hasPeHeader(file: File): Boolean {
        return runCatching {
            if (file.length() < 64L) return@runCatching false
            RandomAccessFile(file, "r").use { raf ->
                val magic = ByteArray(2)
                raf.readFully(magic)
                magic[0] == 0x4D.toByte() && magic[1] == 0x5A.toByte()
            }
        }.getOrDefault(false)
    }

    private fun ensureExecutablePermission(file: File, isWin: Boolean) {
        if (!isWin && !file.canExecute()) {
            runCatching { file.setExecutable(true) }
        }
    }

    private fun formatProbe(file: File): String =
        "${file.absolutePath} (exists=${file.exists()}, size=${if (file.isFile) file.length() else -1})"

    private fun getResourceStream(path: String): java.io.InputStream? {
        val clean = path.removePrefix("/")
        return javaClass.getResourceAsStream("/$clean")
            ?: javaClass.getResourceAsStream("/bin/$clean")
            ?: javaClass.classLoader.getResourceAsStream(clean)
            ?: javaClass.classLoader.getResourceAsStream("bin/$clean")
    }

    private fun extractFromStreamVerified(name: String, targetFile: File, isWin: Boolean) {
        if (isValidBinaryFile(targetFile, isWin)) return
        val stream = getResourceStream(name) ?: getResourceStream("bin/$name") ?: return
        val tempFile = File(targetFile.parentFile, "$name.tmp")
        try {
            var written = 0L
            stream.use { input ->
                tempFile.outputStream().use { output ->
                    val buffer = ByteArray(32768)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        output.write(buffer, 0, read)
                        written += read
                    }
                    output.flush()
                    output.fd.sync()
                }
            }
            if (written <= 0L || tempFile.length() != written || !isValidBinaryFile(tempFile, isWin)) {
                tempFile.delete()
                LogRepository.e("[BinaryManager] Incomplete or corrupt extraction for $name (written=$written actual=${tempFile.length()})", "AetherSystem")
                return
            }
            ensureExecutablePermission(tempFile, isWin)
            Files.move(tempFile.toPath(), targetFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            if (!isValidBinaryFile(targetFile, isWin)) {
                LogRepository.e("[BinaryManager] Post-move verification failed for ${targetFile.absolutePath}", "AetherSystem")
            }
        } catch (e: Exception) {
            tempFile.delete()
            LogRepository.e("[BinaryManager] Extraction failed for ${targetFile.absolutePath}: ${e.javaClass.name}: ${e.message}", "AetherSystem")
        }
    }
}

actual fun getBinaryManager(context: PlatformContext): BinaryManager = DesktopBinaryManager()
