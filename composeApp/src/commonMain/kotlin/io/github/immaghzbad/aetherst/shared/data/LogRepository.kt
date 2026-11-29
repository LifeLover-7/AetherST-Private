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
    private var logIdCounter = 1L
    private var pendingSaveJob: Job? = null
    var fileLogWriter: ((LogLevel, String, String) -> Unit)? = null

    private val sensitivePatterns = listOf(
        "access_token", "cert_pem", "key_pem", "private_key",
        "wg_private_key", "wg_peer_public_key", "client_id",
        "Authorization", "Proxy-Authorization", "Bearer", "ProxyPass",
        "fxa_token", "proxy_pass"
    )
    private val jwtRegex = Regex("""\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b""")

    fun initialize(settings: Settings) {
        if (this.settings != null) return
        this.settings = settings

        val savedLogsJson = settings.getString("saved_logs", "")
        if (savedLogsJson.isNotEmpty()) {
            try {
                val loadedLogs = Json.decodeFromString<List<LogEntry>>(savedLogsJson)
                _logs.value = loadedLogs
                logIdCounter = (loadedLogs.maxOfOrNull { it.id } ?: 0) + 1
            } catch (_: Exception) {}
        }
    }

    fun log(level: LogLevel, message: String, tag: String = "AetherSystem") {
        val sanitizedMessage = sanitize(message)
        runCatching { fileLogWriter?.invoke(level, tag, sanitizedMessage) }

        val isCore = tag == "AetherCore" || tag == "AetherRegistration"
        val configLevel = if (isCore) currentCoreLogLevel else currentAppLogLevel

        val shouldLog = when (configLevel) {
            AetherLogLevel.OFF -> false
            AetherLogLevel.ERROR -> level == LogLevel.ERROR
            AetherLogLevel.WARN -> level == LogLevel.WARN || level == LogLevel.ERROR
            AetherLogLevel.INFO -> level == LogLevel.INFO || level == LogLevel.WARN || level == LogLevel.ERROR
            AetherLogLevel.DEBUG -> true
        }

        if (!shouldLog) return

        val timestamp = getCurrentTimestamp()

        val entry = LogEntry(
            id = logIdCounter++,
            timestamp = timestamp,
            level = level,
            tag = tag,
            message = sanitizedMessage
        )

        synchronized(this) {
            val current = _logs.value.toMutableList()
            if (current.size >= 1000) {
                current.removeAt(0)
            }
            current.add(entry)
            _logs.value = current
            saveLogs(current)
        }
    }

    private fun sanitize(input: String): String {
        var output = input.replace(jwtRegex, "[REDACTED_JWT]")
        for (pattern in sensitivePatterns) {
            if (output.contains(pattern, ignoreCase = true)) {
                output = output.replace(Regex("$pattern[:\\s=]+(?:Bearer\\s+|ProxyPass\\s+)?[^\\s,;\"']+", RegexOption.IGNORE_CASE), "$pattern: [REDACTED]")
            }
        }
        return output
    }

    private fun saveLogs(list: List<LogEntry>) {
        // Log bursts are common while native tunnel engines start/reconnect. Persisting the
        // entire JSON log list for every line creates avoidable serialization, coroutine and
        // flash-write work on Android. Keep the in-memory/UI list unchanged, but coalesce disk
        // persistence and write only the newest bounded diagnostic window.
        pendingSaveJob?.cancel()
        val persistLimit = if (isDesktop) 200 else 500
        val snapshot = if (list.size > persistLimit) list.takeLast(persistLimit) else list.toList()
        pendingSaveJob = scope.launch(Dispatchers.IO) {
            delay(1200)
            try {
                val json = Json.encodeToString(snapshot)
                settings?.putString("saved_logs", json)
            } catch (_: Exception) {}
        }
    }

    fun i(message: String, tag: String = "AetherSystem") = log(LogLevel.INFO, message, tag)
    fun w(message: String, tag: String = "AetherSystem") = log(LogLevel.WARN, message, tag)
    fun e(message: String, tag: String = "AetherSystem") = log(LogLevel.ERROR, message, tag)
    fun d(message: String, tag: String = "AetherSystem") = log(LogLevel.DEBUG, message, tag)

    fun clear() {
        synchronized(this) {
            pendingSaveJob?.cancel()
            pendingSaveJob = null
            _logs.value = emptyList()
            runCatching { settings?.putString("saved_logs", "[]") }
        }
    }
}
