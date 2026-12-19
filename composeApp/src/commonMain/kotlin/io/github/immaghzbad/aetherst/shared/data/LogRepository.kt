package io.github.immaghzbad.aetherst.shared.data

import io.github.immaghzbad.aetherst.shared.model.LogEntry
import io.github.immaghzbad.aetherst.shared.model.LogLevel
import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.platform.getCurrentTimestamp
import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.shared.model.AetherLogLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

object LogRepository {
    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

    @Volatile
    var currentAppLogLevel: AetherLogLevel = AetherLogLevel.INFO
    @Volatile
    var currentCoreLogLevel: AetherLogLevel = AetherLogLevel.INFO

    private val scope = CoroutineScope(Dispatchers.Default)
    private var settings: Settings? = null
    private val lock = Any()
    private val buffer = ArrayDeque<LogEntry>()
    private var logIdCounter = 1L
    private var persistenceJob: Job? = null
    private var persistenceLoopActive = false
    @Volatile private var diskDirty = false
    @Volatile private var logGeneration = 0L
    @Volatile private var lastLogAtMs = 0L
    var fileLogWriter: ((LogLevel, String, String) -> Unit)? = null

    private const val MAX_BUFFER_ENTRIES = 1000
    // Persisting is only for crash/restart diagnostics: flush once the log goes quiet for a
    // moment, or at most every 20s during a continuous burst. The old 1.5s cadence serialised
    // hundreds of entries to JSON and wrote SharedPreferences continuously while browsing.
    private const val DISK_IDLE_FLUSH_MS = 3_000L
    private const val DISK_MAX_FLUSH_INTERVAL_MS = 20_000L

    private val sensitivePatterns = listOf(
        "access_token", "cert_pem", "key_pem", "private_key",
        "wg_private_key", "wg_peer_public_key", "client_id",
        "authorization", "proxy-authorization", "bearer", "proxypass",
        "fxa_token", "proxy_pass"
    )
    private val sensitiveRegexes = sensitivePatterns.associateWith { pattern ->
        Regex("$pattern[:\\s=]+(?:Bearer\\s+|ProxyPass\\s+)?[^\\s,;\"']+", RegexOption.IGNORE_CASE)
    }
    private val jwtRegex = Regex("""\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b""")

    fun initialize(settings: Settings) {
        if (this.settings != null) return
        this.settings = settings

        val savedLogsJson = settings.getString("saved_logs", "")
        if (savedLogsJson.isNotEmpty()) {
            try {
                val loadedLogs = Json.decodeFromString<List<LogEntry>>(savedLogsJson)
                synchronized(lock) {
                    buffer.clear()
                    loadedLogs.forEach { buffer.addLast(it) }
                    while (buffer.size > MAX_BUFFER_ENTRIES) buffer.removeFirst()
                    logIdCounter = (loadedLogs.maxOfOrNull { it.id } ?: 0) + 1
                }
                _logs.value = synchronized(lock) { buffer.toList() }
            } catch (_: Exception) {}
        }
    }

    fun log(level: LogLevel, message: String, tag: String = "AetherSystem") {
        val isCore = tag == "AetherCore" || tag == "AetherRegistration"
        val configLevel = if (isCore) currentCoreLogLevel else currentAppLogLevel

        val shouldLog = when (configLevel) {
            AetherLogLevel.OFF -> false
            AetherLogLevel.ERROR -> level == LogLevel.ERROR
            AetherLogLevel.WARN -> level == LogLevel.WARN || level == LogLevel.ERROR
            AetherLogLevel.INFO -> level == LogLevel.INFO || level == LogLevel.WARN || level == LogLevel.ERROR
            AetherLogLevel.DEBUG -> true
        }

        // Nothing consumes the line when the level filters it out and no file sink is
        // installed (Android), so skip sanitisation entirely for dropped burst lines.
        if (!shouldLog && fileLogWriter == null) return

        val sanitizedMessage = sanitize(message)
        runCatching { fileLogWriter?.invoke(level, tag, sanitizedMessage) }
        if (!shouldLog) return

        val entry = LogEntry(
            id = synchronized(lock) { logIdCounter++ },
            timestamp = getCurrentTimestamp(),
            level = level,
            tag = tag,
            message = sanitizedMessage
        )

        // Append to a ring buffer and publish one immutable snapshot per line. The old code
        // additionally launched a save coroutine per line, which serialised the whole log
        // list to JSON and wrote prefs on every single tunnel log line - the real battery
        // and GC drain during bursts. Disk persistence is now debounced in one background
        // loop (see ensurePersistenceLoop); the in-memory snapshot stays synchronous so
        // callers that read logs.value right after logging still observe the line.
        synchronized(lock) {
            buffer.addLast(entry)
            while (buffer.size > MAX_BUFFER_ENTRIES) buffer.removeFirst()
            _logs.value = buffer.toList()
            diskDirty = true
            lastLogAtMs = System.currentTimeMillis()
        }
        ensurePersistenceLoop()
    }

    private fun ensurePersistenceLoop() {
        synchronized(lock) {
            if (persistenceLoopActive) return
            persistenceLoopActive = true
            persistenceJob = scope.launch {
                var lastDiskAt = 0L
                while (true) {
                    delay(500)
                    var shouldExit = false
                    var diskSnapshot: List<LogEntry>? = null
                    var generationAtSnapshot = 0L
                    synchronized(lock) {
                        val now = System.currentTimeMillis()
                        val idleFor = now - lastLogAtMs
                        val sinceLastFlush = now - lastDiskAt
                        if (diskDirty && (idleFor >= DISK_IDLE_FLUSH_MS || sinceLastFlush >= DISK_MAX_FLUSH_INTERVAL_MS)) {
                            diskDirty = false
                            lastDiskAt = now
                            diskSnapshot = buffer.toList()
                            generationAtSnapshot = logGeneration
                        }
                        if (!diskDirty) {
                            // Clear the flag under the same lock that log() uses to mark
                            // dirty, so a line appended right now cannot be orphaned.
                            persistenceLoopActive = false
                            shouldExit = true
                        }
                    }
                    diskSnapshot?.let { snapshot ->
                        withContext(Dispatchers.IO) { writeLogsToDisk(snapshot, generationAtSnapshot) }
                    }
                    if (shouldExit) return@launch
                }
            }
        }
    }

    private fun sanitize(input: String): String {
        var output = input
        if (output.contains("eyJ")) {
            output = output.replace(jwtRegex, "[REDACTED_JWT]")
        }
        // Fast path: most tunnel log lines contain none of the sensitive markers, so avoid
        // running 15 case-insensitive regex replacements per line.
        val lower = if (output.length <= 2048) output.lowercase() else output.take(2048).lowercase()
        for (pattern in sensitivePatterns) {
            if (lower.contains(pattern)) {
                output = sensitiveRegexes.getValue(pattern).replace(output, "$pattern: [REDACTED]")
            }
        }
        return output
    }

    private suspend fun writeLogsToDisk(list: List<LogEntry>, generation: Long) {
        // A clear() while this snapshot was being serialised must not resurrect old logs.
        if (generation != logGeneration) return
        // Log bursts are common while native tunnel engines start/reconnect. Keep the
        // in-memory/UI list unchanged, but persist only the newest bounded diagnostic window.
        val persistLimit = if (isDesktop) 200 else 300
        val snapshot = if (list.size > persistLimit) list.takeLast(persistLimit) else list
        try {
            val json = Json.encodeToString(snapshot)
            if (generation != logGeneration) return
            settings?.putString("saved_logs", json)
        } catch (_: Exception) {}
    }

    fun i(message: String, tag: String = "AetherSystem") = log(LogLevel.INFO, message, tag)
    fun w(message: String, tag: String = "AetherSystem") = log(LogLevel.WARN, message, tag)
    fun e(message: String, tag: String = "AetherSystem") = log(LogLevel.ERROR, message, tag)
    fun d(message: String, tag: String = "AetherSystem") = log(LogLevel.DEBUG, message, tag)

    fun clear() {
        synchronized(lock) {
            persistenceJob?.cancel()
            persistenceJob = null
            persistenceLoopActive = false
            diskDirty = false
            logGeneration++
            buffer.clear()
            _logs.value = emptyList()
        }
        runCatching { settings?.putString("saved_logs", "[]") }
    }
}
