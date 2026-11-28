package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

actual class PlatformProcess actual constructor() {
    private var process: Process? = null
    private var writer: BufferedWriter? = null
    private var outputQueue: LinkedBlockingQueue<String>? = null
    private var stdoutThread: Thread? = null
    private var stderrThread: Thread? = null
    private val recentStdout = Collections.synchronizedList(mutableListOf<String>())
    private val recentStderr = Collections.synchronizedList(mutableListOf<String>())
    private val activeStreams = AtomicInteger(0)
    private val destroyedByCaller = AtomicBoolean(false)

    @Volatile private var launchContext: LaunchContext? = null

    private data class LaunchContext(
        val command: List<String>,
        val exeFile: File,
        val absPath: String,
        val workingDir: File,
        val startedAtMs: Long
    )

    actual suspend fun start(command: List<String>, directory: String, env: Map<String, String>): Boolean = withContext(Dispatchers.IO) {
        val rawExe = command.firstOrNull().orEmpty()
        val exeFile = File(rawExe)
        val absPath = runCatching { exeFile.canonicalPath }.getOrElse { exeFile.absolutePath }
        val workDir = File(directory)
        if (!workDir.exists()) runCatching { workDir.mkdirs() }

        val ctx = LaunchContext(
            command = command,
            exeFile = exeFile,
            absPath = absPath,
            workingDir = workDir,
            startedAtMs = System.currentTimeMillis()
        )
        launchContext = ctx
        destroyedByCaller.set(false)
        lastFailureSummary = null
        recentStdout.clear()
        recentStderr.clear()

        if (rawExe.isBlank() || !exeFile.isAbsolute || !exeFile.exists() || !exeFile.isFile) {
            val reason = when {
                rawExe.isBlank() -> "Executable command path is blank"
                !exeFile.isAbsolute -> "Refusing to launch relative executable via CWD/PATH: '$rawExe'"
                !exeFile.exists() -> "Executable does not exist on disk"
                else -> "Executable path is not a regular file"
            }
            val report = formatProcessFailureReport(
                title = "Process launch aborted before creation",
                ctx = ctx,
                reason = reason,
                error = IllegalStateException(reason)
            )
            lastFailureSummary = "${exeFile.name}: $reason"
            LogRepository.e(report, "AetherSystem")
            return@withContext false
        }

        return@withContext try {
            val pb = ProcessBuilder(command)
            pb.directory(workDir)
            pb.environment().putAll(env)
            val isSingBox = exeFile.name.contains("sing-box", ignoreCase = true)
            pb.environment().putIfAbsent("GOMEMLIMIT", if (isSingBox) "128MiB" else "64MiB")
            pb.environment().putIfAbsent("GOGC", if (isSingBox) "100" else "75")
            pb.redirectErrorStream(false)

            val proc = pb.start()
            process = proc
            writer = BufferedWriter(OutputStreamWriter(proc.outputStream))

            val queue = LinkedBlockingQueue<String>(2048)
            outputQueue = queue
            activeStreams.set(2)

            stdoutThread = spawnReaderThread(proc.inputStream, "Aether-Stdout", queue, recentStdout)
            stderrThread = spawnReaderThread(proc.errorStream, "Aether-Stderr", queue, recentStderr)

            // Detect immediate crash right after process creation (e.g. bad flags, missing DLL, OS rejection)
            val exitedImmediately = proc.waitFor(120, TimeUnit.MILLISECONDS)
            if (exitedImmediately) {
                runCatching { stdoutThread?.join(500) }
                runCatching { stderrThread?.join(500) }
                val exitCode = runCatching { proc.exitValue() }.getOrDefault(-1)
                val stderrTail = snapshotBuffer(recentStderr)
                val tailHint = stderrTail.lastOrNull()?.take(140) ?: snapshotBuffer(recentStdout).lastOrNull()?.take(140).orEmpty()
                lastFailureSummary = "${exeFile.name} exited immediately (code=$exitCode)${if (tailHint.isNotBlank()) ": $tailHint" else ""}"
                LogRepository.e(
                    formatProcessFailureReport(
                        title = "Process exited immediately after creation",
                        ctx = ctx,
                        reason = "Immediate exit within startup window (exitCode=$exitCode)",
                        exitCode = exitCode,
                        stdoutTail = snapshotBuffer(recentStdout),
                        stderrTail = stderrTail
                    ),
                    "AetherSystem"
                )
                return@withContext false
            }

            true
        } catch (e: Throwable) {
            val winErr = extractWindowsErrorCode(e)
            lastFailureSummary = "${exeFile.name} launch failed (${e.javaClass.simpleName}${if (winErr != null) ", $winErr" else ""}): ${e.message}"
            LogRepository.e(
                formatProcessFailureReport(
                    title = "ProcessBuilder.start() failed",
                    ctx = ctx,
                    reason = e.message ?: e::class.java.simpleName,
                    error = e
                ),
                "AetherSystem"
            )
            false
        }
    }

    actual suspend fun readLine(): String? = withContext(Dispatchers.IO) {
        val queue = outputQueue ?: return@withContext null
        pollNextLine(queue)
    }

    private fun pollNextLine(queue: LinkedBlockingQueue<String>): String? {
        return try {
            while (true) {
                val item = queue.poll(250, TimeUnit.MILLISECONDS)
                if (item != null) {
                    if (item == EOF_SENTINEL) {
                        if (activeStreams.get() <= 0 && queue.isEmpty()) return null
                        continue
                    }
                    return item
                }
                if (activeStreams.get() <= 0 && queue.isEmpty()) {
                    return null
                }
            }
            @Suppress("UNREACHABLE_CODE")
            null
        } catch (_: InterruptedException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    actual suspend fun writeLine(line: String): Unit = withContext(Dispatchers.IO) {
        try {
            writer?.write(line)
            writer?.newLine()
            writer?.flush()
        } catch (_: Exception) {}
    }

    actual fun waitFor(): Int {
        val proc = process ?: return -1
        val code = runCatching { proc.waitFor() }.getOrDefault(-1)
        runCatching { stdoutThread?.join(500) }
        runCatching { stderrThread?.join(500) }
        val ctx = launchContext
        if (ctx != null && !destroyedByCaller.get()) {
            val elapsedMs = (System.currentTimeMillis() - ctx.startedAtMs).coerceAtLeast(0L)
            if (code != 0 || elapsedMs < 5000L) {
                val stderrTail = snapshotBuffer(recentStderr)
                val stdoutTail = snapshotBuffer(recentStdout)
                val tailHint = stderrTail.lastOrNull()?.take(140) ?: stdoutTail.lastOrNull()?.take(140).orEmpty()
                lastFailureSummary = "${ctx.exeFile.name} exited after ${elapsedMs}ms (code=$code)${if (tailHint.isNotBlank()) ": $tailHint" else ""}"
                LogRepository.e(
                    formatProcessFailureReport(
                        title = if (elapsedMs < 5000L) "Process exited rapidly" else "Process terminated with non-zero exit code",
                        ctx = ctx,
                        reason = "Process terminated after ${elapsedMs}ms (exitCode=$code)",
                        exitCode = code,
                        stdoutTail = stdoutTail,
                        stderrTail = stderrTail
                    ),
                    "AetherSystem"
                )
            }
        }
        return code
    }

    fun isProcessAlive(): Boolean = process?.isAlive == true

    fun processId(): Long? = runCatching { process?.pid() }.getOrNull()

    actual fun destroy() {
        destroyedByCaller.set(true)
        val proc = process ?: return
        process = null
        val pid = runCatching { proc.pid() }.getOrElse { -1L }
        val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        if (isWindows && pid > 0L) {
            runCatching {
                ProcessBuilder("taskkill", "/F", "/T", "/PID", pid.toString())
                    .redirectErrorStream(true)
                    .start()
                    .waitFor(5, TimeUnit.SECONDS)
            }
        }
        runCatching {
            if (proc.isAlive) {
                proc.destroyForcibly()
                proc.waitFor(1500, TimeUnit.MILLISECONDS)
            }
        }
        runCatching { writer?.close() }
        writer = null
        stdoutThread?.interrupt()
        stderrThread?.interrupt()
        outputQueue?.offer(EOF_SENTINEL)
    }

    private fun spawnReaderThread(
        stream: java.io.InputStream,
        threadName: String,
        queue: LinkedBlockingQueue<String>,
        ringBuffer: MutableList<String>
    ): Thread {
        return Thread({
            try {
                BufferedReader(InputStreamReader(stream)).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        synchronized(ringBuffer) {
                            if (ringBuffer.size >= MAX_CAPTURE_LINES) {
                                ringBuffer.removeAt(0)
                            }
                            ringBuffer.add(line)
                        }
                        queue.offer(line)
                    }
                }
            } catch (_: Exception) {
            } finally {
                if (activeStreams.decrementAndGet() <= 0) {
                    queue.offer(EOF_SENTINEL)
                }
            }
        }, threadName).apply {
            isDaemon = true
            start()
        }
    }

    private fun snapshotBuffer(buf: MutableList<String>): List<String> = synchronized(buf) { buf.toList() }

    private fun formatProcessFailureReport(
        title: String,
        ctx: LaunchContext,
        reason: String,
        error: Throwable? = null,
        exitCode: Int? = null,
        stdoutTail: List<String> = emptyList(),
        stderrTail: List<String> = emptyList()
    ): String {
        val exists = ctx.exeFile.exists()
        val isFile = ctx.exeFile.isFile
        val size = if (isFile) ctx.exeFile.length() else -1L
        val sha256 = if (isFile && size in 1..(150L * 1024L * 1024L)) computeSha256(ctx.exeFile) else "n/a"
        val errClass = error?.let { it::class.java.name } ?: "n/a"
        val winErrCode = extractWindowsErrorCode(error)
        val extractionStatus = runCatching {
            DesktopBinaryManager.getDiagnosticReport(ctx.absPath)
        }.getOrElse { "unavailable:${it.message}" }
        val singBoxProbe = if (ctx.absPath.contains("sing-box", ignoreCase = true) && exists && isFile) {
            probeSingBoxVersion(ctx.absPath)
        } else null
        val sanitizedCommand = redactCommandArgs(ctx.command)
        val archInfo = buildString {
            append("os.name=").append(System.getProperty("os.name"))
            append(", os.version=").append(System.getProperty("os.version"))
            append(", os.arch=").append(System.getProperty("os.arch"))
            append(", PROCESSOR_ARCHITECTURE=").append(System.getenv("PROCESSOR_ARCHITECTURE") ?: "n/a")
            append(", PROCESSOR_ARCHITEW6432=").append(System.getenv("PROCESSOR_ARCHITEW6432") ?: "n/a")
            append(", dataModel=").append(System.getProperty("sun.arch.data.model"))
        }
        return buildString {
            appendLine("[ProcessFailure] $title")
            appendLine("  reason: $reason")
            appendLine("  exceptionClass: $errClass")
            appendLine("  windowsErrorCode: ${winErrCode ?: "n/a"}")
            appendLine("  osMessage: ${error?.message ?: "n/a"}")
            appendLine("  command: ${sanitizedCommand.joinToString(" ")}")
            appendLine("  executableRaw: ${ctx.exeFile.path}")
            appendLine("  executableAbsolutePath: ${ctx.absPath}")
            appendLine("  fileExists: $exists, isFile: $isFile, canExecute: ${runCatching { ctx.exeFile.canExecute() }.getOrDefault(false)}, fileSizeBytes: $size")
            appendLine("  sha256: $sha256")
            appendLine("  resourceExtractionStatus: $extractionStatus")
            appendLine("  workingDirectory: ${ctx.workingDir.absolutePath} (exists=${ctx.workingDir.exists()}, isDir=${ctx.workingDir.isDirectory}, canWrite=${runCatching { ctx.workingDir.canWrite() }.getOrDefault(false)})")
            appendLine("  systemArchitecture: $archInfo")
            if (singBoxProbe != null) {
                appendLine("  singBoxVersionProbe: $singBoxProbe")
            }
            if (exitCode != null) {
                appendLine("  exitCode: $exitCode")
            }
            if (stderrTail.isNotEmpty()) {
                appendLine("  stderr (${stderrTail.size} lines): ${stderrTail.joinToString(" | ")}")
            }
            if (stdoutTail.isNotEmpty()) {
                appendLine("  stdout (${stdoutTail.size} lines): ${stdoutTail.joinToString(" | ")}")
            }
            if (error != null) {
                appendLine("  exception: ${error.stackTraceToString().take(3500)}")
            }
        }.trimEnd()
    }

    private fun extractWindowsErrorCode(error: Throwable?): String? {
        if (error == null) return null
        val messages = sequenceOf(error.message, error.cause?.message).filterNotNull()
        val codeRegex = Regex("""(?i)(?:CreateProcess\s+)?error\s*=\s*(\d+)""")
        for (msg in messages) {
            val m = codeRegex.find(msg)
            if (m != null) {
                val code = m.groupValues[1]
                val hint = when (code) {
                    "2" -> "ERROR_FILE_NOT_FOUND"
                    "3" -> "ERROR_PATH_NOT_FOUND"
                    "5" -> "ERROR_ACCESS_DENIED"
                    "193" -> "ERROR_BAD_EXE_FORMAT"
                    "225" -> "ERROR_VIRUS_INFECTED"
                    "740" -> "ERROR_ELEVATION_REQUIRED"
                    else -> "WIN32_$code"
                }
                return "$code ($hint)"
            }
        }
        return null
    }

    private fun probeSingBoxVersion(absPath: String): String {
        return runCatching {
            val proc = ProcessBuilder(absPath, "version")
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(2, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return@runCatching "timeout(>2s)"
            }
            val output = proc.inputStream.bufferedReader().use { it.readLines() }
                .take(4)
                .joinToString(" | ")
                .ifBlank { "<empty>" }
            "exit=${proc.exitValue()}, output=[$output]"
        }.getOrElse { e ->
            "probe_failed(${e::class.java.simpleName}: ${e.message})"
        }
    }

    private fun redactCommandArgs(command: List<String>): List<String> {
        val sensitiveFlags = setOf("--access-token", "--access-secret", "--password")
        val out = ArrayList<String>(command.size)
        var maskNext = false
        for (arg in command) {
            if (maskNext) {
                out.add("[REDACTED]")
                maskNext = false
                continue
            }
            out.add(arg)
            if (arg.lowercase() in sensitiveFlags) {
                maskNext = true
            }
        }
        return out
    }

    private fun computeSha256(file: File): String {
        return runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buf = ByteArray(65536)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        }.getOrElse { "hash_error:${it.message}" }
    }

    companion object {
        private const val MAX_CAPTURE_LINES = 40
        private const val EOF_SENTINEL = "\u0000__AETHER_STREAM_EOF__"
        @Volatile var lastFailureSummary: String? = null
    }
}
