package io.github.immaghzbad.aetherst.shared.data

import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.shared.core.NetworkClient
import io.github.immaghzbad.aetherst.shared.model.IpInfoProvider
import io.github.immaghzbad.aetherst.shared.net.Socks5RemoteDnsClient
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.withLock
import okhttp3.OkHttpClient
import okhttp3.Request
import kotlinx.serialization.json.*
import kotlin.time.Duration.Companion.milliseconds

object IpInfoRepository {
    private val _ipInfo = MutableStateFlow(IpInfo())
    val ipInfo: StateFlow<IpInfo> = _ipInfo.asStateFlow()

    private val _tunnelExitIpInfo = MutableStateFlow(IpInfo())
    val tunnelExitIpInfo: StateFlow<IpInfo> = _tunnelExitIpInfo.asStateFlow()

    private val _directIpInfo = MutableStateFlow(IpInfo())
    val directIpInfo: StateFlow<IpInfo> = _directIpInfo.asStateFlow()

    private val json = Json { ignoreUnknownKeys = true }
    private val jobMutex = kotlinx.coroutines.sync.Mutex()
    @Volatile private var activeFetchJob: kotlinx.coroutines.Job? = null
    @Volatile private var activeFetchKey: String? = null
    private val fetchResetGeneration = java.util.concurrent.atomic.AtomicLong(0)
    @Volatile private var verifiedTunnelExitIp: String? = null
    private val probeTimeoutMs: Long get() = if (isDesktop) 7000L else 8000L

    data class ExitCountry(val ip: String, val countryCode: String, val source: String)

    internal fun matchesVerifiedTunnelExitIp(verifiedIp: String?, observedIp: String): Boolean {
        val expected = verifiedIp?.trim().orEmpty()
        return expected.isEmpty() || expected.equals(observedIp.trim(), ignoreCase = true)
    }

    private val geoProviders = setOf(
        IpInfoProvider.CLOUDFLARE,
        IpInfoProvider.IPSB,
        IpInfoProvider.IPWHOIS,
        IpInfoProvider.FREEIPAPI,
        IpInfoProvider.GEOJS,
        IpInfoProvider.REALLYFREE,
        IpInfoProvider.GEOIPLOOKUP,
        IpInfoProvider.FREE_FREEIPAPI,
        IpInfoProvider.IFCONFIG,
        IpInfoProvider.IPINFO
    )

    private fun directSources(): List<Pair<IpInfoProvider, () -> IpInfo?>> = listOf(
        IpInfoProvider.CLOUDFLARE to ::tryDirectCloudflare,
        IpInfoProvider.IPSB to ::tryDirectIpSb,
        IpInfoProvider.IPWHOIS to ::tryDirectIpWhoIs,
        IpInfoProvider.FREEIPAPI to ::tryDirectFreeIpApi,
        IpInfoProvider.GEOJS to ::tryDirectGeojs,
        IpInfoProvider.REALLYFREE to ::tryDirectReallyFree,
        IpInfoProvider.GEOIPLOOKUP to ::tryDirectGeoIpLookup,
        IpInfoProvider.FREE_FREEIPAPI to ::tryDirectFreeFreeIpApi,
        IpInfoProvider.IPIFY to ::tryDirectIpify,
        IpInfoProvider.IFCONFIG to ::tryDirectIfconfig,
        IpInfoProvider.IPINFO to ::tryDirectIpinfoIo
    )

    private fun proxySources(socksHost: String, socksPort: Int): List<Pair<IpInfoProvider, () -> IpInfo?>> = listOf(
        IpInfoProvider.CLOUDFLARE to { tryViaProxyCloudflare(socksHost, socksPort) },
        IpInfoProvider.IPSB to { tryViaProxyIpSb(socksHost, socksPort) },
        IpInfoProvider.IPWHOIS to { tryViaProxyIpWhoIs(socksHost, socksPort) },
        IpInfoProvider.FREEIPAPI to { tryViaProxyFreeIpApi(socksHost, socksPort) },
        IpInfoProvider.GEOJS to { tryViaProxyGeojs(socksHost, socksPort) },
        IpInfoProvider.REALLYFREE to { tryViaProxyReallyFree(socksHost, socksPort) },
        IpInfoProvider.GEOIPLOOKUP to { tryViaProxyGeoIpLookup(socksHost, socksPort) },
        IpInfoProvider.FREE_FREEIPAPI to { tryViaProxyFreeFreeIpApi(socksHost, socksPort) },
        IpInfoProvider.IPIFY to { tryViaProxyIpify(socksHost, socksPort) },
        IpInfoProvider.IFCONFIG to { tryViaProxyIfconfig(socksHost, socksPort) },
        IpInfoProvider.IPINFO to { tryViaProxyIpinfoIo(socksHost, socksPort) },
        IpInfoProvider.AMAZON to { tryViaProxyAmazon(socksHost, socksPort) }
    )

    private fun proxyHttpClient(socksHost: String, socksPort: Int, timeoutMs: Long = probeTimeoutMs): OkHttpClient {
        return Socks5RemoteDnsClient.buildClient(
            base = NetworkClient.instance,
            socksHost = socksHost,
            socksPort = socksPort,
            timeoutMs = timeoutMs,
            followRedirects = true,
            retryOnConnectionFailure = false
        )
    }

    suspend fun fetchExitCountry(socksHost: String = "127.0.0.1", socksPort: Int = 2020, useProxy: Boolean = true): ExitCountry? {
        val base = if (useProxy) proxySources(socksHost, socksPort) else directSources()
        val ordered = base.filter { geoProviders.contains(it.first) }.shuffled()
        if (ordered.isEmpty()) return null
        return raceExitCountrySources(ordered.map { pair -> pair.first to suspend { pair.second() } })
    }

    internal suspend fun raceExitCountrySources(
        sources: List<Pair<IpInfoProvider, suspend () -> IpInfo?>>,
        timeoutMs: Long = 18_000L
    ): ExitCountry? = coroutineScope {
        if (sources.isEmpty()) return@coroutineScope null
        withTimeoutOrNull(timeoutMs) {
            val channel = Channel<ExitCountry>(Channel.UNLIMITED)
            val jobs = sources.map { pair ->
                launch(Dispatchers.IO) {
                    try {
                        val result = pair.second()
                        val code = result?.countryCode?.trim()?.uppercase() ?: ""
                        val ip = result?.ip?.trim() ?: ""
                        if (ip.isNotEmpty() && code.isNotEmpty()) {
                            channel.send(ExitCountry(ip, code, pair.first.rawValue))
                        }
                    } catch (_: Throwable) {}
                }
            }
            try {
                val winner = channel.receiveCatching().getOrNull()
                if (winner != null) {
                    LogRepository.i("Exit country via ${winner.source}: ${winner.ip} (${winner.countryCode})", "IpWhois")
                }
                winner
            } finally {
                jobs.forEach { it.cancel() }
                channel.close()
            }
        }
    }

    private fun isProxyPortReachable(host: String, port: Int): Boolean {
        if (port <= 0) return false
        return runCatching {
            java.net.Socket().use { sock ->
                sock.connect(java.net.InetSocketAddress(host, port), 350)
                true
            }
        }.getOrDefault(false)
    }

    suspend fun fetchIpInfo(socksHost: String = "127.0.0.1", socksPort: Int = 2020, useProxy: Boolean = true, provider: IpInfoProvider = IpInfoProvider.AUTO) {
        val requestGeneration = fetchResetGeneration.get()
        val fetchKey = socksHost + "|" + socksPort + "|" + useProxy + "|" + provider.name + "|" + requestGeneration

        coroutineScope {
            // Several lifecycle/UI observers can request the same exit-IP refresh at once.
            // Share the in-flight lookup for an identical target instead of cancelling it and
            // launching another parallel wave of public-IP providers.
            val selectedJob = jobMutex.withLock {
                val runningJob = activeFetchJob
                if (runningJob?.isActive == true && activeFetchKey == fetchKey) {
                    runningJob
                } else {
                    runningJob?.cancel()
                    val createdJob = launch(start = CoroutineStart.LAZY) {
                        // Never leave a direct-network IP on the dashboard while a tunnel
                        // egress lookup is running. Keep only the last verified tunnel IP;
                        // otherwise show a neutral loading state until the proxy probe wins.
                        if (useProxy) {
                            val previousExit = _tunnelExitIpInfo.value
                            _ipInfo.value = if (previousExit.ip.isNotBlank()) {
                                previousExit.copy(isLoading = true, error = null)
                            } else {
                                IpInfo(isLoading = true)
                            }
                        } else {
                            _ipInfo.value = _ipInfo.value.copy(isLoading = true, error = null)
                        }
                        withContext(Dispatchers.Default) {
                            if (!useProxy) {
                                LogRepository.i("Querying public IP (direct)...", "IpWhois")
                                val rawResult = fetchParallelDirect(provider)
                                if (fetchResetGeneration.get() != requestGeneration || verifiedTunnelExitIp != null) return@withContext
                                val result = enrichCountryIfMissing(rawResult)
                                if (fetchResetGeneration.get() != requestGeneration || verifiedTunnelExitIp != null) return@withContext
                                if (result != null) {
                                    val cleanDirect = result.copy(isLoading = false, error = null)
                                    _directIpInfo.value = cleanDirect
                                    _ipInfo.value = cleanDirect
                                    LogRepository.i("Direct IP: ${cleanDirect.ip} (${cleanDirect.country})", "IpWhois")
                                    return@withContext
                                }
                            } else {
                                val maxAttempts = if (isDesktop) 2 else 4
                                for (attempt in 1..maxAttempts) {
                                    if (!isActive || fetchResetGeneration.get() != requestGeneration || !isProxyPortReachable(socksHost, socksPort)) {
                                        LogRepository.i("Aborting proxy IP lookup because $socksHost:$socksPort is no longer listening", "IpWhois")
                                        break
                                    }
                                    LogRepository.i("Querying public IP via tunnel ($socksHost:$socksPort) attempt $attempt/$maxAttempts...", "IpWhois")
                                    val rawResult = fetchParallelViaProxy(socksHost, socksPort, provider)
                                    if (fetchResetGeneration.get() != requestGeneration) return@withContext
                                    val result = enrichCountryIfMissing(rawResult, socksHost, socksPort)
                                    if (fetchResetGeneration.get() != requestGeneration) return@withContext
                                    if (result != null && result.ip.isNotEmpty()) {
                                        val verifiedIp = verifiedTunnelExitIp
                                        if (!matchesVerifiedTunnelExitIp(verifiedIp, result.ip)) {
                                            LogRepository.w(
                                                "Ignoring provider IP ${result.ip}; it disagrees with the verified WireGuard exit $verifiedIp",
                                                "IpWhois"
                                            )
                                            if (attempt < maxAttempts) delay(450.milliseconds)
                                            continue
                                        }
                                        val verifiedInfo = _tunnelExitIpInfo.value
                                        val cleanExit = if (!verifiedIp.isNullOrBlank() && verifiedInfo.ip == verifiedIp.trim()) {
                                            verifiedInfo.copy(isLoading = false, error = null)
                                        } else {
                                            result.copy(isLoading = false, error = null)
                                        }
                                        _tunnelExitIpInfo.value = cleanExit
                                        _ipInfo.value = cleanExit
                                        LogRepository.i("Tunnel IP: ${cleanExit.ip} (${cleanExit.country}) [${cleanExit.countryCode}]", "IpWhois")
                                        return@withContext
                                    }
                                    if (attempt < maxAttempts) {
                                        delay(450.milliseconds)
                                    }
                                }
                                LogRepository.w("SOCKS proxy lookup stopped without response.", "IpWhois")
                            }
                            if (fetchResetGeneration.get() != requestGeneration) return@withContext
                            LogRepository.w("${if (useProxy) "SOCKS proxy" else "Direct"} IP lookup failed after all attempts.", "IpWhois")
                            if (useProxy) {
                                // A failed egress lookup must never fall back to _ipInfo's
                                // former direct result: that makes the app report the phone's
                                // real IP as though it were the active VPN exit.
                                val previousExit = _tunnelExitIpInfo.value
                                _ipInfo.value = if (previousExit.ip.isNotBlank()) {
                                    previousExit.copy(isLoading = false, error = "Proxy Lookup Failed")
                                } else {
                                    IpInfo(isLoading = false, error = "Proxy Lookup Failed")
                                }
                            } else {
                                val prev = _ipInfo.value
                                _ipInfo.value = if (prev.ip.isNotEmpty()) {
                                    prev.copy(isLoading = false, error = null)
                                } else {
                                    prev.copy(isLoading = false, error = "Direct Lookup Failed")
                                }
                            }
                        }
                    }
                    activeFetchJob = createdJob
                    activeFetchKey = fetchKey
                    createdJob.start()
                    createdJob
                }
            }

            try {
                selectedJob.join()
            } finally {
                jobMutex.withLock {
                    if (activeFetchJob === selectedJob) {
                        activeFetchJob = null
                        activeFetchKey = null
                    }
                }
            }
        }
    }

    private suspend fun fetchParallelDirect(provider: IpInfoProvider = IpInfoProvider.AUTO): IpInfo? = coroutineScope {
        val all = directSources()
        val ordered = if (provider == IpInfoProvider.AUTO) {
            val fast = all.filter { it.first == IpInfoProvider.CLOUDFLARE || it.first == IpInfoProvider.IPSB || it.first == IpInfoProvider.IPWHOIS }
            val rest = all.filter { geoProviders.contains(it.first) && it.first !in setOf(IpInfoProvider.CLOUDFLARE, IpInfoProvider.IPSB, IpInfoProvider.IPWHOIS) }.shuffled()
            fast + rest
        } else all.filter { it.first == provider }
        if (ordered.isEmpty()) return@coroutineScope null
        fetchInWaves(ordered, provider)
    }

    private suspend fun fetchParallelViaProxy(socksHost: String, socksPort: Int, provider: IpInfoProvider = IpInfoProvider.AUTO): IpInfo? = coroutineScope {
        val all = proxySources(socksHost, socksPort)
        val ordered = if (provider == IpInfoProvider.AUTO) {
            val fast = all.filter { it.first == IpInfoProvider.CLOUDFLARE || it.first == IpInfoProvider.IPSB || it.first == IpInfoProvider.IPWHOIS }
            val rest = all.filter { geoProviders.contains(it.first) && it.first !in setOf(IpInfoProvider.CLOUDFLARE, IpInfoProvider.IPSB, IpInfoProvider.IPWHOIS) }.shuffled()
            fast + rest
        } else all.filter { it.first == provider }
        if (ordered.isEmpty()) return@coroutineScope null
        fetchInWaves(ordered, provider, preWaveCheck = { isProxyPortReachable(socksHost, socksPort) })
    }

    private suspend fun fetchInWaves(
        ordered: List<Pair<IpInfoProvider, () -> IpInfo?>>,
        provider: IpInfoProvider,
        preWaveCheck: () -> Boolean = { true }
    ): IpInfo? = coroutineScope {
        var fallbackResult: IpInfo? = null
        val waves = if (ordered.size > 3) listOf(ordered.take(3), ordered.drop(3)) else listOf(ordered)
        val wave1Budget = if (isDesktop) 3500L else 6000L
        val wave2Budget = if (isDesktop) 4500L else 8000L
        for ((waveIdx, wave) in waves.withIndex()) {
            if (!isActive || !preWaveCheck()) break
            val channel = Channel<IpInfo>(Channel.UNLIMITED)
            val jobs = wave.map { pair ->
                launch {
                    try {
                        val res = pair.second()
                        if (res != null && res.ip.isNotEmpty()) {
                            channel.send(res)
                        }
                    } catch (_: Throwable) {}
                }
            }
            val deadline = System.currentTimeMillis() + if (waveIdx == 0) wave1Budget else wave2Budget
            try {
                while (System.currentTimeMillis() < deadline) {
                    val remaining = (deadline - System.currentTimeMillis()).coerceAtLeast(50L)
                    val candidate = withTimeoutOrNull(remaining) { channel.receiveCatching().getOrNull() } ?: break
                    if (candidate.countryCode.isNotEmpty() || provider != IpInfoProvider.AUTO) {
                        jobs.forEach { it.cancel() }
                        return@coroutineScope candidate
                    }
                    if (fallbackResult == null) fallbackResult = candidate
                }
            } finally {
                jobs.forEach { it.cancel() }
            }
            if (fallbackResult != null) return@coroutineScope fallbackResult
        }
        fallbackResult
    }

    private fun enrichCountryIfMissing(info: IpInfo?, socksHost: String? = null, socksPort: Int? = null): IpInfo? {
        if (info == null || info.ip.isEmpty()) return info
        if (info.countryCode.length == 2 && info.country != "Unknown" && info.country.isNotEmpty()) return info
        return try {
            val client = if (socksHost != null && socksPort != null) {
                proxyHttpClient(socksHost, socksPort, timeoutMs = 3000L)
            } else {
                NetworkClient.instance.newBuilder()
                    .connectTimeout(3000, java.util.concurrent.TimeUnit.MILLISECONDS)
                    .readTimeout(3000, java.util.concurrent.TimeUnit.MILLISECONDS)
                    .build()
            }
            val request = Request.Builder()
                .url("https://freeipapi.com/api/json/${info.ip}")
                .header("User-Agent", "Mozilla/5.0")
                .build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val body = response.body?.string() ?: return info
                    val root = json.parseToJsonElement(body).jsonObject
                    val code = root["countryCode"]?.jsonPrimitive?.content ?: ""
                    val name = root["countryName"]?.jsonPrimitive?.content ?: info.country
                    if (code.length == 2) {
                        info.copy(country = name, countryCode = code, flagEmoji = getFlagEmoji(code))
                    } else info
                } else info
            }
        } catch (_: Throwable) {
            info
        }
    }

    private fun tryViaProxyCloudflare(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 5000L)

            val request = Request.Builder()
                .url("https://www.cloudflare.com/cdn-cgi/trace")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val body = response.body?.string() ?: return null
                    var ip = ""
                    var loc = ""
                    body.lineSequence().forEach { line ->
                        if (line.startsWith("ip=")) ip = line.substringAfter("ip=").trim()
                        if (line.startsWith("loc=")) loc = line.substringAfter("loc=").trim().uppercase()
                    }
                    if (ip.isNotEmpty()) {
                        val countryName = runCatching {
                            java.util.Locale("", loc).displayCountry.takeIf { it.isNotBlank() }
                        }.getOrNull() ?: loc.ifEmpty { "Unknown" }
                        LogRepository.i("Geo-data (Cloudflare): $ip ($countryName) [$loc]", "IpWhois")
                        IpInfo(ip, countryName, loc, getFlagEmoji(loc), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("Cloudflare trace via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryDirectCloudflare(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder()
                .connectTimeout(4000, java.util.concurrent.TimeUnit.MILLISECONDS)
                .readTimeout(4000, java.util.concurrent.TimeUnit.MILLISECONDS)
                .build()

            val request = Request.Builder()
                .url("https://www.cloudflare.com/cdn-cgi/trace")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val body = response.body?.string() ?: return null
                    var ip = ""
                    var loc = ""
                    body.lineSequence().forEach { line ->
                        if (line.startsWith("ip=")) ip = line.substringAfter("ip=").trim()
                        if (line.startsWith("loc=")) loc = line.substringAfter("loc=").trim().uppercase()
                    }
                    if (ip.isNotEmpty()) {
                        val countryName = runCatching {
                            java.util.Locale("", loc).displayCountry.takeIf { it.isNotBlank() }
                        }.getOrNull() ?: loc.ifEmpty { "Unknown" }
                        LogRepository.i("Direct Geo-data (Cloudflare): $ip ($countryName) [$loc]", "IpWhois")
                        IpInfo(ip, countryName, loc, getFlagEmoji(loc), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("Direct Cloudflare trace error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyIpSb(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = probeTimeoutMs)

            val request = Request.Builder()
                .url("https://api.ip.sb/geoip")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""

                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (ip.sb): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("ip.sb via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyIpify(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = probeTimeoutMs)

            val request = Request.Builder()
                .url("https://api.ipify.org?format=json")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""

                    if (ip.isNotEmpty()) {
                        LogRepository.i("IP via ipify: $ip", "IpWhois")
                        IpInfo(ip, "Unknown", "", getFlagEmoji(""), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("ipify via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyIfconfig(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = probeTimeoutMs)

            val request = Request.Builder()
                .url("https://ifconfig.me/all.json")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip_addr"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""

                    if (ip.isNotEmpty()) {
                        LogRepository.i("IP via ifconfig: $ip", "IpWhois")
                        IpInfo(ip, "Unknown", countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("ifconfig.me via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyAmazon(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = probeTimeoutMs)

            val request = Request.Builder()
                .url("https://checkip.amazonaws.com")
                .header("User-Agent", "curl/7.64.1")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val ip = response.body?.string()?.trim() ?: ""
                    if (ip.isNotEmpty()) {
                        LogRepository.i("IP via Amazon: $ip", "IpWhois")
                        IpInfo(ip, "Unknown", "", getFlagEmoji(""), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("Amazon IP check failed: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyIpinfoIo(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = probeTimeoutMs)

            val request = Request.Builder()
                .url("https://ipinfo.io/json")
                .header("User-Agent", "Mozilla/5.0")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country"]?.jsonPrimitive?.content ?: ""

                    if (ip.isNotEmpty()) {
                        LogRepository.i("IP via ipinfo.io: $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("ipinfo.io via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryDirectIpSb(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder()
                .connectTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .readTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .build()
            val request = Request.Builder().url("https://api.ip.sb/geoip").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) {
                        val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                        val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectIpify(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder()
                .connectTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .readTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .build()
            val request = Request.Builder().url("https://api.ipify.org?format=json").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, "Unknown", "", getFlagEmoji(""), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectIpinfoIo(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder()
                .connectTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .readTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .build()
            val request = Request.Builder().url("https://ipinfo.io/json").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectIfconfig(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder()
                .connectTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .readTimeout(probeTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
                .build()
            val request = Request.Builder().url("https://ifconfig.me/all.json").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip_addr"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, "Unknown", countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryViaProxyIpWhoIs(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://ipwho.is/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (ipwho.is): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("ipwho.is via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyFreeIpApi(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://freeipapi.com/api/json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ipAddress"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["countryCode"]?.jsonPrimitive?.content ?: ""
                    val country = root["countryName"]?.jsonPrimitive?.content ?: "Unknown"
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (freeipapi): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("freeipapi via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryDirectIpWhoIs(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://ipwho.is/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectFreeIpApi(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://freeipapi.com/api/json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ipAddress"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["countryCode"]?.jsonPrimitive?.content ?: ""
                    val country = root["countryName"]?.jsonPrimitive?.content ?: "Unknown"
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryViaProxyGeojs(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://get.geojs.io/v1/ip/geo.json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (geojs.io): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("geojs.io via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyReallyFree(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://reallyfreegeoip.org/json/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country_name"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (reallyfreegeoip): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("reallyfreegeoip via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyGeoIpLookup(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://json.geoiplookup.io/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country_name"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (geoiplookup.io): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("geoiplookup.io via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryViaProxyFreeFreeIpApi(socksHost: String, socksPort: Int): IpInfo? {
        return try {
            val client = proxyHttpClient(socksHost, socksPort, timeoutMs = 8000L)
            val request = Request.Builder().url("https://free.freeipapi.com/api/json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ipAddress"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["countryCode"]?.jsonPrimitive?.content ?: ""
                    val country = root["countryName"]?.jsonPrimitive?.content ?: "Unknown"
                    if (ip.isNotEmpty()) {
                        LogRepository.i("Geo-data (free.freeipapi): $ip ($country)", "IpWhois")
                        IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false)
                    } else null
                } else null
            }
        } catch (e: Throwable) {
            LogRepository.w("free.freeipapi via SOCKS error: ${e.message}", "IpWhois")
            null
        }
    }

    private fun tryDirectGeojs(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://get.geojs.io/v1/ip/geo.json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectReallyFree(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://reallyfreegeoip.org/json/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country_name"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectGeoIpLookup(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://json.geoiplookup.io/").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ip"]?.jsonPrimitive?.content ?: ""
                    val country = root["country_name"]?.jsonPrimitive?.content ?: "Unknown"
                    val countryCode = root["country_code"]?.jsonPrimitive?.content ?: ""
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    private fun tryDirectFreeFreeIpApi(): IpInfo? {
        return try {
            val client = NetworkClient.instance.newBuilder().connectTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).readTimeout(8000, java.util.concurrent.TimeUnit.MILLISECONDS).build()
            val request = Request.Builder().url("https://free.freeipapi.com/api/json").header("User-Agent", "Mozilla/5.0").build()
            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val jsonStr = response.body?.string() ?: return null
                    val root = json.parseToJsonElement(jsonStr).jsonObject
                    val ip = root["ipAddress"]?.jsonPrimitive?.content ?: ""
                    val countryCode = root["countryCode"]?.jsonPrimitive?.content ?: ""
                    val country = root["countryName"]?.jsonPrimitive?.content ?: "Unknown"
                    if (ip.isNotEmpty()) IpInfo(ip, country, countryCode, getFlagEmoji(countryCode), false) else null
                } else null
            }
        } catch (_: Throwable) { null }
    }

    fun updateFromExitLine(ip: String, countryCode: String, colo: String = "") {
        verifiedTunnelExitIp = ip.trim().takeIf { it.isNotEmpty() }
        // A refresh started before this verification can only describe an earlier layer or route.
        fetchResetGeneration.incrementAndGet()
        val upperCountry = countryCode.trim().uppercase()
        val flag = getFlagEmoji(upperCountry)
        val current = _ipInfo.value
        val countryName = runCatching {
            java.util.Locale("", upperCountry).displayCountry.takeIf { it.isNotBlank() }
        }.getOrNull() ?: upperCountry
        val displayCountry = if (colo.isNotBlank()) "$countryName ($colo)" else countryName
        val updated = current.copy(
            ip = ip.trim(),
            country = displayCountry,
            countryCode = upperCountry,
            flagEmoji = flag,
            isLoading = false,
            error = null
        )
        _tunnelExitIpInfo.value = updated
        _ipInfo.value = updated
        LogRepository.i("Instant exit location updated: ${ip.trim()} ($upperCountry - $displayCountry)", "IpWhois")
    }

    fun reset() {
        fetchResetGeneration.incrementAndGet()
        verifiedTunnelExitIp = null
        activeFetchJob?.cancel()
        activeFetchJob = null
        activeFetchKey = null
        _tunnelExitIpInfo.value = IpInfo()
        _ipInfo.value = IpInfo()
    }

    private fun getFlagEmoji(countryCode: String): String {
        if (countryCode.length != 2) return "\uD83C\uDF10"
        val firstLetter = countryCode[0].uppercaseChar().code - 'A'.code + 0x1F1E6
        val secondLetter = countryCode[1].uppercaseChar().code - 'A'.code + 0x1F1E6
        return codePointToString(firstLetter) + codePointToString(secondLetter)
    }

    private fun codePointToString(codePoint: Int): String {
        return if (codePoint <= 0xFFFF) {
            codePoint.toChar().toString()
        } else {
            val high = ((codePoint - 0x10000) shr 10) + 0xD800
            val low = ((codePoint - 0x10000) and 0x3FF) + 0xDC00
            high.toChar().toString() + low.toChar().toString()
        }
    }
}
