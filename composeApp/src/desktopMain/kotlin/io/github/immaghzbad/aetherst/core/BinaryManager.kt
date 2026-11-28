package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.io.File
import java.io.FileNotFoundException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.ConcurrentHashMap

class DesktopBinaryManager : BinaryManager {

    data class ResolutionDiagnostic(
        val requestedName: String,
        val resolvedBinaryName: String,
        val tier: String,
        val resolvedPath: String,
        val resourcesDirProp: String,
        val companionLibsOk: Boolean,
        val extractionDetail: String,
        val timestampMs: Long = System.currentTimeMillis()
    ) {
        fun format(): String =
            "tier=$tier, requested=$requestedName, bin=$resolvedBinaryName, path=$resolvedPath, companionsOk=$companionLibsOk, extraction=$extractionDetail, resourcesProp=$resourcesDirProp"
    }

    companion object {
        private val diagnostics = ConcurrentHashMap<String, ResolutionDiagnostic>()
        private val extractionStates = ConcurrentHashMap<String, String>()

        fun getDiagnosticReport(executablePathOrName: String): String {
            val trimmed = executablePathOrName.trim()
            val fileName = runCatching { File(trimmed).name }.getOrDefault(trimmed)
            val baseName = fileName.removeSuffix(".exe").lowercase()
            val rec = diagnostics[trimmed]
                ?: diagnostics[fileName.lowercase()]
                ?: diagnostics[baseName]
                ?: diagnostics.values.maxByOrNull { it.timestampMs }
            val extractState = extractionStates[fileName.lowercase()]
                ?: extractionStates[baseName]
                ?: "not_triggered"
            val resourcesProp = System.getProperty("compose.application.resources.dir") ?: "<unset>"
            return if (rec != null) {
                "${rec.format()}, extractState=$extractState"
            } else {
                "no_record(for=$fileName), extractState=$extractState, resourcesProp=$resourcesProp"
            }
        }
    }

    private fun recordDiagnostic(diag: ResolutionDiagnostic) {
        diagnostics[diag.requestedName.lowercase()] = diag
        diagnostics[diag.resolvedBinaryName.lowercase()] = diag
        if (diag.resolvedPath.isNotBlank()) {
            diagnostics[diag.resolvedPath] = diag
        }
    }

    fun prepareBinary(): String = prepareBinary("aether")

    fun verifyBinaryAvailable(name: String): Boolean =
        runCatching { prepareBinary(name) }.isSuccess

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
        val resourcesProp = System.getProperty("compose.application.resources.dir") ?: "<unset>"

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
                    val companionsOk = !requiresTunnelDlls || verifyCompanionLibsInDir(candidate.parentFile, isWin, searchedPaths)
                    if (companionsOk) {
                        recordDiagnostic(
                            ResolutionDiagnostic(
                                requestedName = requestedName,
                                resolvedBinaryName = binName,
                                tier = "packaged_dir",
                                resolvedPath = candidate.absolutePath,
                                resourcesDirProp = resourcesProp,
                                companionLibsOk = true,
                                extractionDetail = "not_needed_packaged"
                            )
                        )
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
                    val companionsOk = !requiresTunnelDlls || verifyCompanionLibsInDir(candidate.parentFile, isWin, searchedPaths)
                    if (companionsOk) {
                        recordDiagnostic(
                            ResolutionDiagnostic(
                                requestedName = requestedName,
                                resolvedBinaryName = binName,
                                tier = "dev_workspace",
                                resolvedPath = candidate.absolutePath,
                                resourcesDirProp = resourcesProp,
                                companionLibsOk = true,
                                extractionDetail = "not_needed_workspace"
                            )
                        )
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
        val mainExtractState = extractionStates[binName.lowercase()] ?: "unknown"
        searchedPaths.add("${formatProbe(targetFile)} [extracted:$mainExtractState]")

        if (isValidBinaryFile(targetFile, isWin)) {
            if (!requiresTunnelDlls) {
                recordDiagnostic(
                    ResolutionDiagnostic(
                        requestedName = requestedName,
                        resolvedBinaryName = binName,
                        tier = "extracted_stream",
                        resolvedPath = targetFile.absolutePath,
                        resourcesDirProp = resourcesProp,
                        companionLibsOk = true,
                        extractionDetail = mainExtractState
                    )
                )
                return targetFile.absolutePath
            }
            val companionsOk = listOf("wintun.dll", "msys-2.0.dll").all { lib ->
                val libTarget = File(targetDir, lib)
                extractFromStreamVerified(lib, libTarget, isWin)
                searchedPaths.add("${formatProbe(libTarget)} [companion:${extractionStates[lib.lowercase()] ?: "unknown"}]")
                isValidBinaryFile(libTarget, isWin)
            }
            if (companionsOk) {
                recordDiagnostic(
                    ResolutionDiagnostic(
                        requestedName = requestedName,
                        resolvedBinaryName = binName,
                        tier = "extracted_stream",
                        resolvedPath = targetFile.absolutePath,
                        resourcesDirProp = resourcesProp,
                        companionLibsOk = true,
                        extractionDetail = mainExtractState
                    )
                )
                return targetFile.absolutePath
            }
        }

        recordDiagnostic(
            ResolutionDiagnostic(
                requestedName = requestedName,
                resolvedBinaryName = binName,
                tier = "missing",
                resolvedPath = targetFile.absolutePath,
                resourcesDirProp = resourcesProp,
                companionLibsOk = !requiresTunnelDlls,
                extractionDetail = mainExtractState
            )
        )

        val errMsg = buildString {
            append("Required desktop binary '$binName' (requested='$name') is missing or invalid. ")
            append("os=${System.getProperty("os.name")} arch=${System.getProperty("os.arch")}, ")
            append("compose.application.resources.dir=${System.getProperty("compose.application.resources.dir")}, ")
            append("user.dir=${System.getProperty("user.dir")}, ")
            append("extraction=${mainExtractState}, ")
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
        if (isValidBinaryFile(targetFile, isWin)) {
            extractionStates[name.lowercase()] = "already_valid(size=${targetFile.length()})"
            return
        }
        val stream = getResourceStream(name) ?: getResourceStream("bin/$name") ?: run {
            extractionStates[name.lowercase()] = "stream_not_found"
            return
        }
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
                val actualLen = tempFile.length()
                tempFile.delete()
                extractionStates[name.lowercase()] = "corrupt_or_incomplete(written=$written,actual=$actualLen)"
                LogRepository.e("[BinaryManager] Incomplete or corrupt extraction for $name (written=$written actual=$actualLen)", "AetherSystem")
                return
            }
            ensureExecutablePermission(tempFile, isWin)
            Files.move(tempFile.toPath(), targetFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            if (!isValidBinaryFile(targetFile, isWin)) {
                extractionStates[name.lowercase()] = "post_move_validation_failed"
                LogRepository.e("[BinaryManager] Post-move verification failed for ${targetFile.absolutePath}", "AetherSystem")
            } else {
                extractionStates[name.lowercase()] = "extracted_ok(bytes=$written)"
            }
        } catch (e: Exception) {
            tempFile.delete()
            extractionStates[name.lowercase()] = "exception(${e.javaClass.simpleName}:${e.message})"
            LogRepository.e("[BinaryManager] Extraction failed for ${targetFile.absolutePath}: ${e.javaClass.name}: ${e.message}", "AetherSystem")
        }
    }
}

actual fun getBinaryManager(context: PlatformContext): BinaryManager = DesktopBinaryManager()
