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
        recentStdout.clear()
        recentStderr.clear()

        if (rawExe.isBlank() || !exeFile.isAbsolute || !exeFile.exists() || !exeFile.isFile) {
            val reason = when {
                rawExe.isBlank() -> "Executable command path is blank"
                !exeFile.isAbsolute -> "Refusing to launch relative executable via CWD/PATH: '$rawExe'"
                !exeFile.exists() -> "Executable does not exist on disk"
                else -> "Executable path is not a regular file"
            }
            LogRepository.e(
                formatProcessFailureReport(
                    title = "Process launch aborted before creation",
                    ctx = ctx,
                    reason = reason,
                    error = IllegalStateException(reason)
                ),
                "AetherSystem"
            )
            return@withContext false
        }

        return@withContext try {
            val pb = ProcessBuilder(command)
            pb.directory(workDir)
            pb.environment().putAll(env)
            pb.environment()["GOMEMLIMIT"] = "32MiB"
            pb.environment()["GOGC"] = "50"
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
                LogRepository.e(
                    formatProcessFailureReport(
                        title = "Process exited immediately after creation",
                        ctx = ctx,
                        reason = "Immediate exit within startup window (exitCode=$exitCode)",
                        exitCode = exitCode,
                        stdoutTail = snapshotBuffer(recentStdout),
                        stderrTail = snapshotBuffer(recentStderr)
                    ),
                    "AetherSystem"
                )
                return@withContext false
            }

            true
        } catch (e: Throwable) {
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
                LogRepository.e(
                    formatProcessFailureReport(
                        title = if (elapsedMs < 5000L) "Process exited rapidly" else "Process terminated with non-zero exit code",
                        ctx = ctx,
                        reason = "Process terminated after ${elapsedMs}ms (exitCode=$code)",
                        exitCode = code,
                        stdoutTail = snapshotBuffer(recentStdout),
                        stderrTail = snapshotBuffer(recentStderr)
                    ),
                    "AetherSystem"
                )
            }
        }
        return code
    }

    actual fun destroy() {
        destroyedByCaller.set(true)
        val proc = process ?: return
        process = null
        val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        if (isWindows) {
            runCatching {
                val pid = proc.pid()
                if (pid > 0) {
                    ProcessBuilder("taskkill", "/F", "/T", "/PID", pid.toString())
                        .redirectErrorStream(true)
                        .start()
                        .waitFor(10, TimeUnit.SECONDS)
                }
            }
        }
        runCatching { if (proc.isAlive) proc.destroyForcibly() }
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
            appendLine("  osMessage: ${error?.message ?: "n/a"}")
            appendLine("  command: ${ctx.command.joinToString(" ")}")
            appendLine("  executableRaw: ${ctx.exeFile.path}")
            appendLine("  executableAbsolutePath: ${ctx.absPath}")
            appendLine("  fileExists: $exists, isFile: $isFile, canExecute: ${runCatching { ctx.exeFile.canExecute() }.getOrDefault(false)}, fileSizeBytes: $size")
            appendLine("  sha256: $sha256")
            appendLine("  workingDirectory: ${ctx.workingDir.absolutePath} (exists=${ctx.workingDir.exists()}, isDir=${ctx.workingDir.isDirectory})")
            appendLine("  systemArchitecture: $archInfo")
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

    private companion object {
        private const val MAX_CAPTURE_LINES = 40
        private const val EOF_SENTINEL = "\u0000__AETHER_STREAM_EOF__"
    }
}
