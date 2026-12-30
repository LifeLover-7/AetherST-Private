package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit
import kotlin.random.Random

/**
 * Host hooks for the real warpscout engine (https://github.com/vernette/warpscout).
 *
 * On desktop the pinned `warpscout` binary is shipped with the app and does the whole job:
 * WARP account registration, userspace AmneziaWG / AmneziaWG 3.1 tunnel, in-tunnel ICMP ping,
 * packet loss, exit colo location and speed test. On Android no external binary can be
 * executed, so [engineBinaryPath] returns null and the in-app probe in this file is used
 * instead (it still registers a real WARP account and sends real WireGuard handshakes).
 */
expect object WarpScoutPlatform {
    fun engineBinaryPath(): String?
    fun workDir(): String
}

/** A real Cloudflare WARP device account (same JSON shape warpscout uses). */
data class WarpAccount(
    val id: String,
    val token: String,
    val privateKey: String,
    val peerPublicKey: String,
    val ipv4: String = "",
    val ipv6: String = ""
) {
    fun isUsable(): Boolean = privateKey.isNotBlank() && peerPublicKey.isNotBlank()

    fun toJson(): String = buildJsonObject {
        put("id", id)
        put("token", token)
        put("private_key", privateKey)
        put("peer_public_key", peerPublicKey)
        if (ipv4.isNotBlank()) put("ipv4", ipv4)
        if (ipv6.isNotBlank()) put("ipv6", ipv6)
    }.toString()

    companion object {
        fun parse(raw: String?): WarpAccount? {
            if (raw.isNullOrBlank()) return null
            return runCatching {
                val o = Json.parseToJsonElement(raw).jsonObject
                val acc = WarpAccount(
                    id = o.str("id"),
                    token = o.str("token"),
                    privateKey = o.str("private_key"),
                    peerPublicKey = o.str("peer_public_key"),
                    ipv4 = o.str("ipv4"),
                    ipv6 = o.str("ipv6")
                )
                if (acc.isUsable()) acc else null
            }.getOrNull()
        }
    }
}

/** One endpoint found by the scanner. */
data class WarpScoutEndpoint(
    val endpoint: String,
    val ip: String = "",
    val port: Int = 0,
    val seenAs: String = "",
    val node: String = "",
    val nodeCity: String = "",
    val nodeCountry: String = "",
    val pingMs: Double? = null,
    val tunPingMs: Double? = null,
    val lossPct: Double? = null,
    val speedMbps: Double? = null,
    val torn: Boolean = false,
    val measured: Boolean = false,
    val nativeEngine: Boolean = true
) {
    /** Latency used for ranking/display: in-tunnel ping first, then handshake RTT. */
    val latencyMs: Double? get() = tunPingMs ?: pingMs

    val locationLabel: String
        get() = listOf(nodeCountry, nodeCity.ifBlank { seenAs }, node)
            .filter { it.isNotBlank() }
            .joinToString(" · ")
}

data class WarpScoutOptions(
    /** wg, awg or awg31 (AmneziaWG 3.1). */
    val proto: String = "awg31",
    val tunPing: Boolean = true,
    val speedTest: Boolean = false,
    val samplePerSubnet: Int = 5,
    val timeoutSec: Int = 3,
    val excludeNodes: String = "",
    val extraFlags: String = ""
)

data class WarpScoutProgress(
    /** Empty for an informational message, otherwise "ports", "tunnels" or "speed". */
    val phase: String = "",
    val done: Int = 0,
    val total: Int = 0,
    val message: String = ""
)

data class WarpScoutSummary(
    val working: List<WarpScoutEndpoint>,
    val best: String?,
    val proto: String,
    val total: Int,
    val usedNativeEngine: Boolean
)

/** Registers / rotates a WARP device account directly against the Cloudflare API. */
object WarpAccountApi {
    private const val REG_URL = "https://api.devices.cloudflare.com/v0a4005/reg"
    private const val USER_AGENT = "okhttp/3.12.1"
    private const val CF_CLIENT_VERSION = "a-6.11-2223"

    fun registerOrRotate(existing: WarpAccount?): WarpAccount {
        val keys = WireGuardCrypto.generateKeyPair()
        if (existing != null && existing.id.isNotBlank() && existing.token.isNotBlank()) {
            val rotated = runCatching { rotate(existing, keys.publicKey, keys.privateKey) }.getOrNull()
            if (rotated != null) return rotated
        }
        return register(keys.publicKey, keys.privateKey)
    }

    private fun register(publicKey: String, privateKey: String): WarpAccount {
        val body = request("POST", REG_URL, null, buildJsonObject { put("key", publicKey) }.toString())
        return parseRegistration(body, privateKey, null)
    }

    private fun rotate(existing: WarpAccount, publicKey: String, privateKey: String): WarpAccount {
        val body = request("PATCH", "$REG_URL/${existing.id}", existing.token, buildJsonObject { put("key", publicKey) }.toString())
        return parseRegistration(body, privateKey, existing)
    }

    private fun parseRegistration(body: String, privateKey: String, existing: WarpAccount?): WarpAccount {
        val root = Json.parseToJsonElement(body).jsonObject
        val config = root["config"]?.jsonObject
        val peer = config?.get("peers")?.let { (it as? JsonArray)?.firstOrNull()?.jsonObject }
            ?: throw IllegalStateException("WARP registration response has no peer")
        val addresses = config["interface"]?.jsonObject?.get("addresses")?.jsonObject
        return WarpAccount(
            id = root.str("id").ifBlank { existing?.id.orEmpty() },
            token = root.str("token").ifBlank { existing?.token.orEmpty() },
            privateKey = privateKey,
            peerPublicKey = peer.str("public_key"),
            ipv4 = addresses?.str("v4").orEmpty(),
            ipv6 = addresses?.str("v6").orEmpty()
        )
    }

    private fun request(method: String, urlStr: String, token: String?, body: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15_000
            readTimeout = 20_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("User-Agent", USER_AGENT)
            setRequestProperty("CF-Client-Version", CF_CLIENT_VERSION)
            setRequestProperty("Accept", "application/json")
            if (!token.isNullOrBlank()) setRequestProperty("Authorization", "Bearer $token")
        }
        try {
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val text = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) throw IllegalStateException("Cloudflare WARP API HTTP $code: ${text.take(160)}")
            return text
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * WARP / AmneziaWG endpoint scanning service.
 *
 * With the bundled warpscout engine it runs `warpscout scan -stream-json` and turns the event
 * stream into [WarpScoutEndpoint]s (same data as the warpscout GUI: endpoint, node, city,
 * country, in-tunnel ping, loss, speed). Without the engine it falls back to an in-app
 * handshake probe over warpscout's endpoint pools and port list using the registered account.
 */
object WarpScoutService {

    const val ENGINE_VERSION = "0.19.0"

    /** IPv4 endpoint pools from warpscout's pools.go. */
    val POOLS_V4: List<String> = listOf(
        "8.6.112.0/24", "8.34.70.0/24", "8.34.146.0/24", "8.35.211.0/24",
        "8.39.125.0/24", "8.39.204.0/24", "8.39.214.0/24", "8.47.69.0/24",
        "162.159.192.0/24", "162.159.195.0/24",
        "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24"
    )

    /** Ports warpscout always probes, then the extended Cloudflare WARP port list. */
    val PRIMARY_PORTS: List<Int> = listOf(2408, 500, 1701, 4500)

    val EXTENDED_PORTS: List<Int> = listOf(
        854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946,
        955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
        3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
        8319, 8854, 8886
    )

    val ALL_PORTS: List<Int> = PRIMARY_PORTS + EXTENDED_PORTS

    val PROTO_CHOICES: List<String> = listOf("awg31", "awg", "wg")

    @Volatile
    private var activeProcess: Process? = null

    @Volatile
    private var cancelRequested: Boolean = false

    fun hasNativeEngine(): Boolean = WarpScoutPlatform.engineBinaryPath() != null

    /** Stops the running warpscout scan (the UI "Stop" button). */
    fun cancelActive() {
        cancelRequested = true
        runCatching { activeProcess?.destroy() }
        activeProcess = null
    }

    private fun workDir(): File {
        val base = WarpScoutPlatform.workDir().ifBlank { System.getProperty("java.io.tmpdir").orEmpty() }
        return File(base, "warpscout").apply { mkdirs() }
    }

    private fun accountFile(): File = File(workDir(), "warpscout-account.json")

    /**
     * Makes sure a real WARP account exists. With the native engine the official `warpscout
     * register` command creates (or rotates) the account; otherwise the in-app API client does it.
     */
    suspend fun ensureAccount(
        existing: WarpAccount?,
        fresh: Boolean = false,
        onLog: (String) -> Unit = {}
    ): WarpAccount = withContext(Dispatchers.IO) {
        val bin = WarpScoutPlatform.engineBinaryPath()
        if (bin != null) {
            val file = accountFile()
            if (fresh) {
                file.delete()
            } else {
                if (file.isFile) {
                    WarpAccount.parse(file.readText())?.let { return@withContext it }
                }
                if (existing != null && existing.isUsable()) {
                    // Account created earlier by the in-app client; hand it to the engine.
                    file.writeText(existing.toJson())
                    return@withContext existing
                }
            }
            val args = mutableListOf("register", "-a", file.absolutePath, "-plain")
            if (fresh) args.add("-fresh")
            onLog("$ $bin ${args.joinToString(" ")}")
            val code = runTool(bin, args, onLog)
            val acc = WarpAccount.parse(if (file.isFile) file.readText() else null)
            if (acc != null) return@withContext acc
            if (existing != null && existing.isUsable() && !fresh) return@withContext existing
            throw IllegalStateException("warpscout register failed (exit=$code)")
        }
        onLog("Registering a WARP account with the Cloudflare API ...")
        val acc = WarpAccountApi.registerOrRotate(if (fresh) null else existing)
        LogRepository.i("[WarpScout] WARP account ready ipv4=${acc.ipv4}")
        acc
    }

    private fun runTool(bin: String, args: List<String>, onLog: (String) -> Unit): Int {
        val process = ProcessBuilder(listOf(bin) + args)
            .directory(workDir())
            .redirectErrorStream(true)
            .start()
        activeProcess = process
        try {
            process.inputStream.bufferedReader().forEachLine { line ->
                val t = line.trim()
                if (t.isNotEmpty()) onLog(t)
            }
            if (!process.waitFor(150, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return -1
            }
            return process.exitValue()
        } finally {
            activeProcess = null
        }
    }

    suspend fun scan(
        account: WarpAccount?,
        options: WarpScoutOptions = WarpScoutOptions(),
        onProgress: (WarpScoutProgress) -> Unit = {},
        onEndpoint: (WarpScoutEndpoint) -> Unit = {},
        onLog: (String) -> Unit = {},
        onAccount: (WarpAccount) -> Unit = {}
    ): WarpScoutSummary = withContext(Dispatchers.IO) {
        cancelRequested = false
        val proto = options.proto.lowercase().let { if (it in PROTO_CHOICES) it else "awg31" }
        val acc = ensureAccount(account, onLog = onLog)
        onAccount(acc)
        val bin = WarpScoutPlatform.engineBinaryPath()
        if (bin != null) {
            scanWithEngine(bin, acc, options.copy(proto = proto), onProgress, onEndpoint, onLog)
        } else {
            scanWithInAppProbe(acc, options.copy(proto = proto), onProgress, onEndpoint, onLog)
        }
    }

    // ---------------------------------------------------------------------------------------
    // Native warpscout engine
    // ---------------------------------------------------------------------------------------

    internal fun engineArgs(accFile: File, options: WarpScoutOptions): List<String> {
        val args = mutableListOf(
            "scan", "-a", accFile.absolutePath, "-stream-json", "--no-report",
            "-p", options.proto,
            "-n", options.samplePerSubnet.coerceIn(1, 256).toString(),
            "-t", options.timeoutSec.coerceIn(1, 15).toString()
        )
        if (options.tunPing) args.add("-P")
        if (options.speedTest) args.add("-speed")
        val nodes = options.excludeNodes.split(',', ' ', ';')
            .map { it.trim().uppercase() }
            .filter { it.isNotEmpty() }
        if (nodes.isNotEmpty()) {
            args.add("-exclude-node")
            args.add(nodes.joinToString(","))
        }
        args.addAll(splitFlags(options.extraFlags))
        return args
    }

    internal fun splitFlags(raw: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var hasToken = false
        for (ch in raw) {
            when {
                quote != null && ch == quote -> quote = null
                quote != null -> cur.append(ch)
                ch == '"' || ch == '\'' -> { quote = ch; hasToken = true }
                ch.isWhitespace() -> {
                    if (cur.isNotEmpty() || hasToken) { out.add(cur.toString()); cur.clear(); hasToken = false }
                }
                else -> { cur.append(ch); hasToken = true }
            }
        }
        if (cur.isNotEmpty() || hasToken) out.add(cur.toString())
        return out
    }

    private fun scanWithEngine(
        bin: String,
        acc: WarpAccount,
        options: WarpScoutOptions,
        onProgress: (WarpScoutProgress) -> Unit,
        onEndpoint: (WarpScoutEndpoint) -> Unit,
        onLog: (String) -> Unit
    ): WarpScoutSummary {
        val accFile = accountFile()
        accFile.writeText(acc.toJson())
        val args = engineArgs(accFile, options)
        onLog("$ $bin ${args.joinToString(" ")}")
        val process = ProcessBuilder(listOf(bin) + args)
            .directory(workDir())
            .redirectErrorStream(false)
            .start()
        activeProcess = process

        val stderrThread = Thread {
            runCatching {
                process.errorStream.bufferedReader().forEachLine { line ->
                    val t = line.trim()
                    if (t.isNotEmpty()) onLog(t)
                }
            }
        }.apply { isDaemon = true; start() }

        val json = Json { ignoreUnknownKeys = true; isLenient = true }
        val found = LinkedHashMap<String, WarpScoutEndpoint>()
        var best: String? = null
        var resultProto = options.proto
        var total = 0
        try {
            runCatching {
            process.inputStream.bufferedReader().forEachLine { line ->
                val t = line.trim()
                if (t.isEmpty()) return@forEachLine
                if (!t.startsWith("{")) { onLog(t); return@forEachLine }
                val ev = runCatching { json.parseToJsonElement(t).jsonObject }.getOrNull()
                if (ev == null) { onLog(t); return@forEachLine }
                when (ev.str("event")) {
                    "progress" -> onProgress(
                        WarpScoutProgress(
                            phase = ev.str("phase"),
                            done = ev["done"]?.jsonPrimitive?.intOrNull ?: 0,
                            total = ev["total"]?.jsonPrimitive?.intOrNull ?: 0
                        )
                    )
                    "endpoint" -> {
                        val ep = ev["endpoint"]?.jsonObject?.let(::parseJsonEndpoint) ?: return@forEachLine
                        if (ep.endpoint.isBlank()) return@forEachLine
                        if (ep.torn) {
                            onLog("torn: ${ep.endpoint}${if (ep.node.isNotBlank()) " (${ep.node})" else ""}")
                            return@forEachLine
                        }
                        found[ep.endpoint] = ep
                        onEndpoint(ep)
                    }
                    "done" -> {
                        val res = ev["result"]?.jsonObject
                        if (res != null) {
                            resultProto = res.str("proto").ifBlank { resultProto }
                            total = res["total"]?.jsonPrimitive?.intOrNull ?: total
                            best = res.str("best").ifBlank { null }
                            val working = res["working"] as? JsonArray
                            if (working != null && working.isNotEmpty()) {
                                for (item in working) {
                                    val ep = parseJsonEndpoint(item.jsonObject)
                                    if (!ep.torn && ep.endpoint.isNotBlank()) found[ep.endpoint] = ep
                                }
                            }
                        }
                    }
                    "error" -> onLog("error: ${ev.str("error")}")
                }
            }
            }.onFailure { t ->
                // cancelActive() destroys the process, which closes its stdout; that is expected.
                if (!cancelRequested) onLog("scan stream ended: ${t.javaClass.simpleName}")
            }
            runCatching { process.waitFor() }
            stderrThread.join(1500)
            val exit = runCatching { process.exitValue() }.getOrDefault(-1)
            if (best == null && found.isNotEmpty()) {
                best = found.values.minByOrNull { it.latencyMs ?: Double.MAX_VALUE }?.endpoint
            }
            val working = orderEndpoints(found.values.toList())
            LogRepository.i("[WarpScout] engine ${options.proto}: ${working.size} working, best=$best, exit=$exit")
            return WarpScoutSummary(
                working = working,
                best = if (cancelRequested) working.firstOrNull()?.endpoint else best,
                proto = resultProto,
                total = total,
                usedNativeEngine = true
            )
        } finally {
            activeProcess = null
            if (process.isAlive) runCatching { process.destroy() }
        }
    }

    internal fun parseJsonEndpoint(o: JsonObject): WarpScoutEndpoint = WarpScoutEndpoint(
        endpoint = o.str("endpoint").ifBlank {
            val ip = o.str("ip")
            val port = o["port"]?.jsonPrimitive?.intOrNull ?: 0
            if (ip.isNotBlank() && port > 0) "$ip:$port" else ""
        },
        ip = o.str("ip"),
        port = o["port"]?.jsonPrimitive?.intOrNull ?: 0,
        seenAs = o.str("seen_as"),
        node = o.str("node"),
        nodeCity = o.str("node_city"),
        nodeCountry = o.str("node_country"),
        pingMs = o["ping_ms"]?.jsonPrimitive?.doubleOrNull,
        tunPingMs = o["tun_ping_ms"]?.jsonPrimitive?.doubleOrNull,
        lossPct = o["loss_pct"]?.jsonPrimitive?.doubleOrNull,
        speedMbps = o["speed_mbps"]?.jsonPrimitive?.doubleOrNull,
        torn = o["torn"]?.jsonPrimitive?.contentOrNull == "true",
        measured = o["measured"]?.jsonPrimitive?.contentOrNull == "true",
        nativeEngine = true
    )

    /**
     * Best first: clean endpoints with a working tunnel ping, then packet-loss endpoints, then
     * measured-only ones; within each group by latency.
     */
    internal fun orderEndpoints(list: List<WarpScoutEndpoint>): List<WarpScoutEndpoint> =
        list.sortedWith(
            compareBy<WarpScoutEndpoint> { if (it.torn) 1 else 0 }
                .thenBy { if (it.latencyMs != null) 0 else 1 }
                .thenBy { if (it.nativeEngine) 0 else 1 }
                .thenBy { if ((it.lossPct ?: 0.0) > 0.0) 1 else 0 }
                .thenBy { it.latencyMs ?: Double.MAX_VALUE }
                .thenBy { it.endpoint }
        )

    // ---------------------------------------------------------------------------------------
    // In-app fallback (Android / engine binary missing)
    // ---------------------------------------------------------------------------------------

    /**
     * Candidate IPv4 addresses: every pool's `.1` first (these almost always host a WARP
     * responder), then random hosts from each /24 up to [samplePerSubnet].
     */
    internal fun sampledTargets(samplePerSubnet: Int, random: Random = Random.Default): List<String> {
        val perSubnet = samplePerSubnet.coerceIn(1, 256)
        val nets = POOLS_V4.mapNotNull { prefix ->
            val parts = prefix.substringBefore("/").split(".")
            if (parts.size == 4) "${parts[0]}.${parts[1]}.${parts[2]}" else null
        }
        val out = LinkedHashSet<String>()
        for (net in nets) out.add("$net.1")
        for (net in nets) {
            var attempts = 0
            while (out.count { it.startsWith("$net.") } < perSubnet && attempts < 1000) {
                attempts++
                out.add("$net.${random.nextInt(2, 255)}")
            }
        }
        return out.toList()
    }

    /** Ports tried first on every address; these are the four Cloudflare WARP listens on. */
    private val PRIMARY_FIRST: List<Int> = listOf(2408, 500, 1701, 4500)

    /** Remaining ports in probing order, with 2408/500/1701/4500 removed. */
    private val SECONDARY_PORTS: List<Int> = EXTENDED_PORTS

    private const val PROBE_WORKERS = 24
    private const val SECONDARY_CHUNK = 25
    private const val PRIMARY_TIMEOUT_CAP_MS = 1_500
    private const val SECONDARY_TIMEOUT_CAP_MS = 800
    private const val LOSS_PROBE_TIMEOUT_CAP_MS = 900

    /**
     * In-app scan used on Android (and whenever the warpscout binary is unavailable).
     *
     * Phase 1 probes the four primary WARP ports on every candidate address. Only addresses
     * that did not answer there are swept through the extended port list in phase 2, so hosts
     * are never stalled behind another host's long-tail port scan. The first answering port is
     * measured two more times (in parallel) to estimate packet loss. This is a handshake probe
     * only: no tunnel ping, exit location or speed test (those need the native engine).
     */
    internal suspend fun scanWithInAppProbe(
        acc: WarpAccount,
        options: WarpScoutOptions,
        onProgress: (WarpScoutProgress) -> Unit = {},
        onEndpoint: (WarpScoutEndpoint) -> Unit = {},
        onLog: (String) -> Unit = {}
    ): WarpScoutSummary {
        val hosts = sampledTargets(options.samplePerSubnet)
        val total = hosts.size
        onLog("In-app probe: $total addresses x ${ALL_PORTS.size} ports (handshake only, no tunnel)")
        onProgress(WarpScoutProgress(phase = "ports", done = 0, total = total))
        val requestedTimeoutMs = options.timeoutSec.coerceIn(1, 15) * 1000
        val primaryTimeoutMs = requestedTimeoutMs.coerceAtMost(PRIMARY_TIMEOUT_CAP_MS)
        val secondaryTimeoutMs = requestedTimeoutMs.coerceAtMost(SECONDARY_TIMEOUT_CAP_MS)
        val lock = Any()
        val results = mutableListOf<WarpScoutEndpoint>()
        val primaryMisses = mutableListOf<String>()

        suspend fun runPool(
            batch: List<String>,
            phase: String,
            onMiss: ((String) -> Unit)?,
            probe: suspend (String) -> WarpScoutEndpoint?
        ) {
            if (batch.isEmpty()) return
            val iterator = batch.iterator()
            val phaseTotal = batch.size
            var phaseDone = 0
            coroutineScope {
                List(minOf(PROBE_WORKERS, batch.size)) {
                    async(Dispatchers.IO) {
                        while (true) {
                            val host = synchronized(lock) {
                                if (cancelRequested || !iterator.hasNext()) null else iterator.next().also {
                                    onProgress(
                                        WarpScoutProgress(
                                            phase = phase,
                                            done = phaseDone,
                                            total = phaseTotal,
                                            message = "probing $it"
                                        )
                                    )
                                }
                            } ?: break
                            val found = try {
                                probe(host)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Throwable) {
                                synchronized(lock) { onLog("probe $host failed: ${e.javaClass.simpleName}") }
                                null
                            }
                            synchronized(lock) {
                                phaseDone++
                                if (found != null) {
                                    results.add(found)
                                    onLog("hit ${found.endpoint} rtt=${found.pingMs?.let { "${it.toLong()}ms" } ?: "?"} loss=${found.lossPct}%")
                                    onProgress(WarpScoutProgress(phase = "tunnels", done = phaseDone, total = phaseTotal))
                                } else {
                                    onMiss?.invoke(host)
                                    onProgress(WarpScoutProgress(phase = phase, done = phaseDone, total = phaseTotal))
                                }
                            }
                            if (found != null) onEndpoint(found)
                        }
                    }
                }.awaitAll()
            }
        }

        runPool(hosts, "ports", onMiss = { primaryMisses.add(it) }) { host ->
            probeHostOnPorts(acc, host, PRIMARY_FIRST, primaryTimeoutMs)
        }
        if (primaryMisses.isNotEmpty() && !cancelRequested) {
            runPool(primaryMisses.toList(), "secondary", onMiss = null) { host ->
                probeHostSecondary(acc, host, secondaryTimeoutMs)
            }
        }
        val ordered = orderEndpoints(results.toList())
        LogRepository.i("[WarpScout] in-app probe: ${ordered.size} working of $total")
        return WarpScoutSummary(
            working = ordered,
            best = ordered.firstOrNull()?.endpoint,
            proto = options.proto,
            total = total,
            usedNativeEngine = false
        )
    }

    /** Probes one address on a port batch and measures loss when a port answers. */
    private suspend fun probeHostOnPorts(
        acc: WarpAccount,
        host: String,
        ports: List<Int>,
        timeoutMs: Int
    ): WarpScoutEndpoint? {
        val working = findWorkingPort(acc, host, ports, timeoutMs) ?: return null
        return measureEndpoint(acc, host, working, timeoutMs.coerceAtMost(LOSS_PROBE_TIMEOUT_CAP_MS))
    }

    /** Extended port sweep for hosts that did not answer on a primary WARP port. */
    private suspend fun probeHostSecondary(
        acc: WarpAccount,
        host: String,
        secondaryTimeoutMs: Int
    ): WarpScoutEndpoint? {
        for (chunk in SECONDARY_PORTS.chunked(SECONDARY_CHUNK)) {
            if (cancelRequested) return null
            val working = findWorkingPort(acc, host, chunk, secondaryTimeoutMs) ?: continue
            return measureEndpoint(acc, host, working, secondaryTimeoutMs.coerceAtMost(LOSS_PROBE_TIMEOUT_CAP_MS))
        }
        return null
    }

    private suspend fun findWorkingPort(
        acc: WarpAccount,
        host: String,
        ports: List<Int>,
        timeoutMs: Int
    ): Pair<Int, Long>? {
        if (cancelRequested || ports.isEmpty()) return null
        val outcomes = coroutineScope {
            ports.map { port -> async(Dispatchers.IO) { port to probeOnce(acc, host, port, timeoutMs) } }.awaitAll()
        }
        return outcomes.filter { it.second > 0L }.minByOrNull { it.second }
    }

    private suspend fun measureEndpoint(
        acc: WarpAccount,
        host: String,
        working: Pair<Int, Long>,
        lossTimeoutMs: Int
    ): WarpScoutEndpoint? {
        val workingPort = working.first
        val firstRtt = working.second
        if (workingPort < 0) return null
        // Two more handshakes (in parallel) to estimate packet loss on the endpoint that answered.
        val attempts = 3
        val extraRtts = coroutineScope {
            (1 until attempts).map {
                async(Dispatchers.IO) {
                    if (cancelRequested) -1L else probeOnce(acc, host, workingPort, lossTimeoutMs)
                }
            }.awaitAll()
        }
        var okCount = 1
        var rttSum = firstRtt
        for (rtt in extraRtts) {
            if (rtt > 0L) { okCount++; rttSum += rtt }
        }
        val lossPct = ((attempts - okCount) * 100) / attempts.toDouble()
        LogRepository.i("[WarpScout] probe $host:$workingPort ok=$okCount/$attempts")
        return WarpScoutEndpoint(
            endpoint = "$host:$workingPort",
            ip = host,
            port = workingPort,
            pingMs = rttSum.toDouble() / okCount,
            lossPct = lossPct,
            measured = true,
            nativeEngine = false
        )
    }

    private fun probeOnce(acc: WarpAccount, host: String, port: Int, timeoutMs: Int): Long {
        val outcome = runCatching {
            WireGuardHandshakeProbe.measureOutcome(
                privateKeyBase64 = acc.privateKey,
                peerPublicKeyBase64 = acc.peerPublicKey,
                host = host,
                port = port,
                timeoutMs = timeoutMs
            )
        }.getOrNull() ?: return -1L
        return outcome.rttMs
    }
}

private fun JsonObject.str(key: String): String =
    (this[key] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
