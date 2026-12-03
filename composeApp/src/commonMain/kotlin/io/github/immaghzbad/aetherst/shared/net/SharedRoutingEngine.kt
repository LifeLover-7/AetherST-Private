package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.Locale
import java.util.zip.GZIPInputStream

enum class RoutingMatchType {
    DOMAIN,
    DOMAIN_SUFFIX,
    KEYWORD,
    REGEX,
    IPV4,
    IPV6,
    CIDR,
    PORT,
    PRIVATE,
    FULL,
    DNS_CACHE,
    SNI,
    HTTP_HOST,
    IRAN_BUILTIN_DOMAIN,
    IRAN_BUILTIN_IP,
    DEFAULT
}

data class SharedRoutingDecision(
    val mode: RoutingMode,
    val matchedRule: RoutingRule?,
    val matchedBy: RoutingMatchType,
    val resolvedDomain: String?
)

/**
 * Shared compact offline database of Iranian domains and IPv4/IPv6 CIDR blocks.
 *
 * Combines:
 *  - `.ir`, IDN `.xn--mgba3a4f16a` / `.xn--mgba3a4fra`, and flagship domestic bank/CDN/download suffixes
 *  - MIT-licensed `bootmortis/iran-hosted-domains` (`iran-domains.txt.gz`, 57,557 non-`.ir` Iran-hosted domains)
 *  - Allocated Iran IPv4 & IPv6 CIDR ranges (`iran-ips.txt`, 2,324+ prefixes)
 */
object BuiltInIranCatalog {

    private val coreDirectSuffixes: Set<String> = hashSetOf(
        "ir",
        "xn--mgba3a4f16a",
        "xn--mgba3a4fra",
        "bankpasargad.com",
        "asanpardakht.com",
        "behpardakht.com",
        "behcard.com",
        "sepehrpay.com",
        "irankish.com",
        "fanava.com",
        "agah.com",
        "emofid.com",
        "rahavard365.com",
        "digikala.com",
        "digistyle.com",
        "okala.com",
        "basalam.com",
        "alibaba.ir",
        "mrbilit.com",
        "flightio.com",
        "eghamat24.com",
        "iranhotelonline.com",
        "jabama.com",
        "otaghak.com",
        "aparat.com",
        "telewebion.com",
        "namasha.com",
        "fidibo.com",
        "varzesh3.com",
        "par30games.net",
        "downloadha.com",
        "sarzamindownload.com",
        "dlfox.com",
        "p30world.com",
        "farsroid.com",
        "soft98.ir",
        "cafebazaar.ir",
        "arvancloud.ir",
        "arvanstorage.ir",
        "arvanvod.ir",
        "abrha.net",
        "parspack.com",
        "iranserver.com",
        "hostiran.net",
        "mihanwebhost.com",
        "eitaa.com",
        "bale.ai",
        "gap.im",
        "igap.net",
        "nobitex.net",
        "ramzinex.com",
        "exir.io",
        "blogfa.com",
        "blogsky.com",
        "loxblog.com",
        "rozblog.com",
        "niniweblog.com",
        "sanjesh.org",
        "quera.org",
        "faradars.org",
        "maktabkhooneh.org",
        "neshan.org",
        "asriran.com",
        "fararu.com",
        "khabarfarsi.com",
        "eghtesadonline.com",
        "donya-e-eqtesad.com",
        "90eghtesadi.com"
    )

    private class Ipv4CidrTable(val nets: IntArray, val masks: IntArray) {
        fun contains(ipInt: Int): Boolean {
            for (i in nets.indices) {
                if ((ipInt and masks[i]) == nets[i]) return true
            }
            return false
        }
    }

    private class Ipv6CidrTable(
        val hiNets: LongArray,
        val hiMasks: LongArray,
        val loNets: LongArray,
        val loMasks: LongArray
    ) {
        fun contains(hi: Long, lo: Long): Boolean {
            for (i in hiNets.indices) {
                if ((hi and hiMasks[i]) == hiNets[i] && (lo and loMasks[i]) == loNets[i]) return true
            }
            return false
        }
    }

    private data class Snapshot(
        val domains: Set<String>,
        val v4: Ipv4CidrTable,
        val v6: Ipv6CidrTable
    )

    private val lock = Any()
    @Volatile
    private var snapshot: Snapshot? = null

    fun ensureLoaded(streamOpener: ((String) -> InputStream?)? = null) {
        if (snapshot != null) return
        synchronized(lock) {
            if (snapshot != null) return
            val domains = HashSet<String>(65536).apply { addAll(coreDirectSuffixes) }
            val v4List = ArrayList<Pair<Int, Int>>(2048)
            val v6List = ArrayList<LongArray>(768)

            openIranDomainsReader(streamOpener)?.use { reader ->
                runCatching {
                    reader.forEachLine { line ->
                        val clean = line.trim().trimEnd('.').lowercase(Locale.ROOT)
                        if (clean.isNotEmpty() && !clean.startsWith("#")) {
                            domains.add(clean)
                        }
                    }
                }
            }

            openAsset("iran-ips.txt", streamOpener)?.let { raw ->
                runCatching {
                    BufferedReader(InputStreamReader(raw, Charsets.UTF_8)).forEachLine { line ->
                        val clean = line.trim()
                        if (clean.isEmpty() || clean.startsWith("#")) return@forEachLine
                        val slash = clean.indexOf('/')
                        if (slash <= 0) return@forEachLine
                        val ipStr = clean.substring(0, slash).trim()
                        val prefix = clean.substring(slash + 1).trim().toIntOrNull() ?: return@forEachLine
                        val addr = runCatching { InetAddress.getByName(ipStr) }.getOrNull() ?: return@forEachLine
                        val bytes = addr.address
                        if (bytes.size == 4 && prefix in 0..32) {
                            val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
                            val net = bytesToInt(bytes) and mask
                            v4List.add(net to mask)
                        } else if (bytes.size == 16 && prefix in 0..128) {
                            val hiMask = prefixMaskHigh(prefix)
                            val loMask = prefixMaskLow(prefix)
                            val hi = bytesToLong(bytes, 0) and hiMask
                            val lo = bytesToLong(bytes, 8) and loMask
                            v6List.add(longArrayOf(hi, hiMask, lo, loMask))
                        }
                    }
                }
            }

            val nets = IntArray(v4List.size)
            val masks = IntArray(v4List.size)
            for (i in v4List.indices) {
                nets[i] = v4List[i].first
                masks[i] = v4List[i].second
            }

            val hiNets = LongArray(v6List.size)
            val hiMasks = LongArray(v6List.size)
            val loNets = LongArray(v6List.size)
            val loMasks = LongArray(v6List.size)
            for (i in v6List.indices) {
                hiNets[i] = v6List[i][0]
                hiMasks[i] = v6List[i][1]
                loNets[i] = v6List[i][2]
                loMasks[i] = v6List[i][3]
            }

            snapshot = Snapshot(
                domains = domains,
                v4 = Ipv4CidrTable(nets, masks),
                v6 = Ipv6CidrTable(hiNets, hiMasks, loNets, loMasks)
            )
            LogRepository.i("[Routing] BuiltInIranCatalog ready: domains=${domains.size}, ipv4Cidrs=${nets.size}, ipv6Cidrs=${hiNets.size}")
        }
    }

    fun domainCount(streamOpener: ((String) -> InputStream?)? = null): Int {
        ensureLoaded(streamOpener)
        return snapshot?.domains?.size ?: coreDirectSuffixes.size
    }

    fun cidrCount(streamOpener: ((String) -> InputStream?)? = null): Int {
        ensureLoaded(streamOpener)
        val s = snapshot ?: return 0
        return s.v4.nets.size + s.v6.hiNets.size
    }

    fun matchesDomain(normalizedDomain: String, streamOpener: ((String) -> InputStream?)? = null): Boolean {
        if (normalizedDomain.isEmpty()) return false
        if (normalizedDomain == "ir" ||
            normalizedDomain.endsWith(".ir") ||
            normalizedDomain.endsWith(".xn--mgba3a4f16a") ||
            normalizedDomain.endsWith(".xn--mgba3a4fra")
        ) {
            return true
        }
        ensureLoaded(streamOpener)
        val set = snapshot?.domains ?: coreDirectSuffixes
        var cur = normalizedDomain
        while (cur.isNotEmpty()) {
            if (set.contains(cur)) return true
            val dot = cur.indexOf('.')
            if (dot < 0 || dot + 1 >= cur.length) break
            cur = cur.substring(dot + 1)
        }
        return false
    }

    fun isCensorshipSinkholeIp(address: InetAddress): Boolean {
        val raw = address.address
        if (raw.size == 4) {
            // 10.10.34.0/24 (Iranian DNS censorship sinkhole: 10.10.34.34, 10.10.34.35, 10.10.34.36)
            return (raw[0].toInt() and 0xFF) == 10 &&
                (raw[1].toInt() and 0xFF) == 10 &&
                (raw[2].toInt() and 0xFF) == 34
        }
        if (raw.size == 16) {
            // 2001:4188:2:600:10:10:34::/112 (e.g. 2001:4188:2:600:10:10:34:35)
            val hi = bytesToLong(raw, 0)
            val lo = bytesToLong(raw, 8)
            return hi == 0x2001418800020600L && ((lo ushr 16) == 0x001000100034L)
        }
        return false
    }

    fun matchesIp(address: InetAddress, streamOpener: ((String) -> InputStream?)? = null): Boolean {
        if (isCensorshipSinkholeIp(address)) return false
        ensureLoaded(streamOpener)
        val snap = snapshot ?: return false
        val raw = address.address
        return when (raw.size) {
            4 -> snap.v4.contains(bytesToInt(raw))
            16 -> snap.v6.contains(bytesToLong(raw, 0), bytesToLong(raw, 8))
            else -> false
        }
    }

    private fun openIranDomainsReader(opener: ((String) -> InputStream?)?): BufferedReader? {
        // Android aapt2 strips `.gz` and decompresses `assets/*.gz` at APK packaging time, while
        // Desktop keeps `iran-domains.txt.gz` compressed on classpath. Sniff gzip magic bytes (0x1F 0x8B)
        // across both filenames so neither platform silently skips the offline catalog.
        val raw = openAsset("iran-domains.txt.gz", opener)
            ?: openAsset("iran-domains.txt", opener)
            ?: return null
        val buffered = java.io.BufferedInputStream(raw, 8192)
        buffered.mark(2)
        val b0 = buffered.read()
        val b1 = buffered.read()
        buffered.reset()
        val stream: InputStream = if (b0 == 0x1F && b1 == 0x8B) {
            GZIPInputStream(buffered)
        } else {
            buffered
        }
        return BufferedReader(InputStreamReader(stream, Charsets.UTF_8))
    }

    private fun openAsset(name: String, opener: ((String) -> InputStream?)?): InputStream? {
        runCatching { opener?.invoke(name) }.getOrNull()?.let { return it }
        val tccl = Thread.currentThread().contextClassLoader
        tccl?.getResourceAsStream(name)?.let { return it }
        BuiltInIranCatalog::class.java.getResourceAsStream("/$name")?.let { return it }
        BuiltInIranCatalog::class.java.classLoader?.getResourceAsStream(name)?.let { return it }
        return null
    }

    private fun bytesToInt(b: ByteArray): Int {
        return ((b[0].toInt() and 0xFF) shl 24) or
            ((b[1].toInt() and 0xFF) shl 16) or
            ((b[2].toInt() and 0xFF) shl 8) or
            (b[3].toInt() and 0xFF)
    }

    private fun bytesToLong(b: ByteArray, off: Int): Long {
        var r = 0L
        for (i in 0 until 8) {
            r = (r shl 8) or (b[off + i].toLong() and 0xFFL)
        }
        return r
    }

    private fun prefixMaskHigh(prefix: Int): Long = when {
        prefix <= 0 -> 0L
        prefix >= 64 -> -1L
        else -> -1L shl (64 - prefix)
    }

    private fun prefixMaskLow(prefix: Int): Long = when {
        prefix <= 64 -> 0L
        prefix >= 128 -> -1L
        else -> -1L shl (128 - prefix)
    }
}

object DirectConnectHelper {
    /**
     * Resolves all A/AAAA addresses for [host] (or parses numeric IP) and tries each endpoint
     * sequentially so unreachable IPv6 / stale mirror records never kill downloads immediately.
     */
    fun dialMultiAddress(
        host: String,
        port: Int,
        connectTimeoutMs: Int = 5_000,
        preferIpv4: Boolean = true,
        socketConfigurator: ((Socket) -> Unit)? = null
    ): Socket {
        val cleanHost = host.trim().trim('[', ']')
        val candidates: List<InetAddress> = try {
            val all = InetAddress.getAllByName(cleanHost).toList()
            if (preferIpv4 && all.size > 1) {
                val v4 = all.filterIsInstance<Inet4Address>()
                val v6 = all.filterIsInstance<Inet6Address>()
                v4 + v6
            } else {
                all
            }
        } catch (e: Exception) {
            throw e
        }
        if (candidates.isEmpty()) {
            throw java.net.UnknownHostException("No addresses resolved for $cleanHost")
        }
        var lastError: Exception? = null
        val perAttemptTimeout = if (candidates.size == 1) {
            connectTimeoutMs
        } else {
            connectTimeoutMs.coerceAtMost(3_500).coerceAtLeast(1_500)
        }
        for (addr in candidates) {
            val sock = Socket()
            try {
                sock.tcpNoDelay = true
                sock.keepAlive = true
                sock.receiveBufferSize = 262_144
                sock.sendBufferSize = 262_144
                socketConfigurator?.invoke(sock)
                sock.connect(InetSocketAddress(addr, port), perAttemptTimeout)
                return sock
            } catch (e: Exception) {
                lastError = e
                runCatching { sock.close() }
            }
        }
        throw lastError ?: java.io.IOException("Direct connect failed for $cleanHost:$port")
    }
}

class SharedRoutingEngine(
    rules: List<RoutingRule>,
    private val bypassIran: Boolean = false,
    private val streamOpener: ((String) -> InputStream?)? = null
) {
    private data class CompiledRule(
        val source: RoutingRule,
        val normalizedPattern: String,
        val regex: Regex?,
        val priority: Int
    )

    private val compiledRules = rules.mapNotNull(::compileRule)
        .sortedWith(compareByDescending<CompiledRule> { it.priority }.thenByDescending { it.normalizedPattern.length })

    private val decisionCache = Collections.synchronizedMap(
        object : LinkedHashMap<String, SharedRoutingDecision>(2048, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SharedRoutingDecision>?): Boolean =
                size > 4096
        }
    )

    private val containsDomainRules = compiledRules.any {
        val p = it.normalizedPattern
        !p.startsWith("ip:") && p != "private" && !p.startsWith("port:")
    }

    init {
        if (bypassIran) {
            BuiltInIranCatalog.ensureLoaded(streamOpener)
        }
    }

    fun hasDomainRules(): Boolean = containsDomainRules || bypassIran

    fun resolve(
        destinationIp: String,
        destinationPort: Int,
        resolvedDomain: String?,
        tlsSni: String?,
        httpHost: String?
    ): SharedRoutingDecision {
        val normalizedIp = destinationIp.trim()
        val normalizedDomain = normalizeDomain(resolvedDomain)
        val normalizedSni = normalizeDomain(tlsSni)
        val normalizedHost = normalizeDomain(httpHost)
        val key = "$normalizedIp:$destinationPort:$normalizedDomain:$normalizedSni:$normalizedHost"
        decisionCache[key]?.let { return it }
        return resolveInternal(
            normalizedIp,
            destinationPort,
            normalizedDomain,
            normalizedSni,
            normalizedHost
        ).also { decisionCache[key] = it }
    }

    private fun resolveInternal(
        destinationIp: String,
        destinationPort: Int,
        resolvedDomain: String?,
        tlsSni: String?,
        httpHost: String?
    ): SharedRoutingDecision {
        val effectiveIp = if (parseNumericAddress(destinationIp) != null) {
            destinationIp
        } else {
            listOfNotNull(resolvedDomain, tlsSni, httpHost).firstOrNull { parseNumericAddress(it) != null } ?: destinationIp
        }
        parseNumericAddress(effectiveIp)?.let { addr ->
            if (BuiltInIranCatalog.isCensorshipSinkholeIp(addr)) {
                val matchType = if (addr.address.size == 16) RoutingMatchType.IPV6 else RoutingMatchType.IPV4
                return SharedRoutingDecision(RoutingMode.BLOCK, null, matchType, resolvedDomain ?: tlsSni ?: httpHost)
            }
        }
        matchIpRules(effectiveIp)?.let { return it }
        matchPortRules(destinationPort)?.let { return it }
        matchPrivate(effectiveIp)?.let { return it }
        resolvedDomain?.let { matchDomainRules(it, RoutingMatchType.DNS_CACHE)?.let { d -> return d } }
        tlsSni?.let { matchDomainRules(it, RoutingMatchType.SNI)?.let { d -> return d } }
        httpHost?.let { matchDomainRules(it, RoutingMatchType.HTTP_HOST)?.let { d -> return d } }

        if (bypassIran) {
            for (domainCandidate in listOfNotNull(resolvedDomain, tlsSni, httpHost)) {
                if (BuiltInIranCatalog.matchesDomain(domainCandidate, streamOpener)) {
                    return SharedRoutingDecision(RoutingMode.DIRECT, null, RoutingMatchType.IRAN_BUILTIN_DOMAIN, domainCandidate)
                }
            }
            parseNumericAddress(effectiveIp)?.let { addr ->
                if (BuiltInIranCatalog.matchesIp(addr, streamOpener)) {
                    return SharedRoutingDecision(RoutingMode.DIRECT, null, RoutingMatchType.IRAN_BUILTIN_IP, resolvedDomain ?: tlsSni ?: httpHost)
                }
            }
        }

        return SharedRoutingDecision(RoutingMode.TUNNEL, null, RoutingMatchType.DEFAULT, resolvedDomain ?: tlsSni ?: httpHost)
    }

    private fun matchIpRules(ip: String): SharedRoutingDecision? {
        val address = parseNumericAddress(ip) ?: return null
        for (rule in compiledRules) {
            if (!rule.normalizedPattern.startsWith("ip:")) continue
            val value = rule.normalizedPattern.removePrefix("ip:")
            if (matchesIp(address, value)) {
                val type = when {
                    value.contains('/') -> RoutingMatchType.CIDR
                    address.address.size == 16 -> RoutingMatchType.IPV6
                    else -> RoutingMatchType.IPV4
                }
                return SharedRoutingDecision(rule.source.mode, rule.source, type, null)
            }
        }
        return null
    }

    private fun matchPortRules(port: Int): SharedRoutingDecision? {
        if (port <= 0) return null
        for (rule in compiledRules) {
            val pattern = rule.normalizedPattern
            if (!pattern.startsWith("port:")) continue
            if (matchesPort(port, pattern.removePrefix("port:"))) {
                return SharedRoutingDecision(rule.source.mode, rule.source, RoutingMatchType.PORT, null)
            }
        }
        return null
    }

    private fun matchPrivate(ip: String): SharedRoutingDecision? {
        val address = parseNumericAddress(ip) ?: return null
        for (rule in compiledRules) {
            if (rule.normalizedPattern != "private") continue
            for (cidr in PRIVATE_NETWORKS) {
                if (matchesIp(address, cidr)) {
                    return SharedRoutingDecision(rule.source.mode, rule.source, RoutingMatchType.PRIVATE, null)
                }
            }
        }
        return null
    }

    private fun matchesPort(port: Int, pattern: String): Boolean {
        val trimmed = pattern.trim()
        if (trimmed.contains("-")) {
            val parts = trimmed.split("-", limit = 2)
            val start = parts[0].toIntOrNull() ?: return false
            val end = parts[1].toIntOrNull() ?: return false
            return port in start..end
        }
        val p = trimmed.toIntOrNull() ?: return false
        return port == p
    }

    private fun matchDomainRules(domain: String, sourceType: RoutingMatchType): SharedRoutingDecision? {
        for (rule in compiledRules) {
            val pattern = rule.normalizedPattern
            if (pattern.startsWith("ip:") || pattern == "private" || pattern.startsWith("port:")) continue
            val matched = when {
                pattern.startsWith("full:") -> domain == pattern.removePrefix("full:")
                pattern.startsWith("keyword:") -> domain.contains(pattern.removePrefix("keyword:"))
                pattern.startsWith("regexp:") -> rule.regex?.containsMatchIn(domain) == true
                else -> matchesDomain(domain, pattern.removePrefix("domain:"))
            }
            if (matched) {
                val matchType = when {
                    pattern.startsWith("full:") -> RoutingMatchType.FULL
                    pattern.startsWith("keyword:") -> RoutingMatchType.KEYWORD
                    pattern.startsWith("regexp:") -> RoutingMatchType.REGEX
                    else -> if (
                        sourceType == RoutingMatchType.DNS_CACHE ||
                        sourceType == RoutingMatchType.SNI ||
                        sourceType == RoutingMatchType.HTTP_HOST
                    ) sourceType else RoutingMatchType.DOMAIN_SUFFIX
                }
                return SharedRoutingDecision(rule.source.mode, rule.source, matchType, domain)
            }
        }
        return null
    }

    private fun compileRule(rule: RoutingRule): CompiledRule? {
        val raw = rule.pattern.trim()
        if (raw.isEmpty()) return null
        val lower = raw.lowercase(Locale.ROOT)
        val modeWeight = when (rule.mode) {
            RoutingMode.BLOCK -> 300
            RoutingMode.TUNNEL -> 200
            RoutingMode.DIRECT -> 100
        }
        return when {
            lower == "private" -> CompiledRule(rule, "private", null, modeWeight + 40)
            lower.startsWith("port:") -> CompiledRule(rule, lower, null, modeWeight + 45)
            lower.startsWith("full:") -> CompiledRule(rule, "full:${lower.removePrefix("full:").trim().trimEnd('.')}", null, modeWeight + 40)
            lower.startsWith("keyword:") -> CompiledRule(rule, "keyword:${lower.removePrefix("keyword:").trim()}", null, modeWeight + 20)
            lower.startsWith("regexp:") -> {
                val expr = raw.substring(7).trim()
                val regex = runCatching { Regex(expr, RegexOption.IGNORE_CASE) }.getOrNull() ?: return null
                CompiledRule(rule, "regexp:$expr", regex, modeWeight + 10)
            }
            lower.startsWith("domain:") -> CompiledRule(rule, "domain:${lower.removePrefix("domain:").trim().trimStart('.').trimEnd('.')}", null, modeWeight + 30)
            lower.startsWith("ip:") -> CompiledRule(rule, "ip:${raw.substring(3).trim()}", null, modeWeight + 50)
            parseNumericAddress(raw.substringBefore('/')) != null -> CompiledRule(rule, "ip:$raw", null, modeWeight + 50)
            else -> CompiledRule(rule, "domain:${lower.removePrefix("*.").trim().trimEnd('.')}", null, modeWeight + 30)
        }
    }

    private fun matchesDomain(domain: String, pattern: String): Boolean {
        if (pattern.isEmpty()) return false
        return domain == pattern || domain.endsWith(".$pattern")
    }

    private fun matchesIp(address: InetAddress, pattern: String): Boolean {
        if (!pattern.contains('/')) {
            val target = parseNumericAddress(pattern) ?: return false
            return address.address.contentEquals(target.address)
        }
        val parts = pattern.split('/', limit = 2)
        val networkAddr = parseNumericAddress(parts[0]) ?: return false
        val prefix = parts[1].toIntOrNull() ?: return false
        val aBytes = address.address
        val nBytes = networkAddr.address
        if (aBytes.size != nBytes.size || prefix < 0 || prefix > aBytes.size * 8) return false
        val fullBytes = prefix / 8
        for (i in 0 until fullBytes) {
            if (aBytes[i] != nBytes[i]) return false
        }
        val remainingBits = prefix % 8
        if (remainingBits == 0) return true
        val mask = (0xFF shl (8 - remainingBits)) and 0xFF
        return (aBytes[fullBytes].toInt() and mask) == (nBytes[fullBytes].toInt() and mask)
    }

    private fun parseNumericAddress(value: String): InetAddress? {
        val cleaned = value.trim().trim('[', ']')
        if (cleaned.isEmpty()) return null
        val isV4 = cleaned.all { it.isDigit() || it == '.' }
        val isV6 = cleaned.contains(':') && cleaned.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        if (!isV4 && !isV6) return null
        return runCatching { InetAddress.getByName(cleaned) }.getOrNull()
    }

    private fun normalizeDomain(value: String?): String? {
        val cleaned = value?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)
        return cleaned?.takeIf { it.isNotEmpty() }
    }

    fun clearCache() {
        decisionCache.clear()
    }

    companion object {
        private val PRIVATE_NETWORKS = listOf(
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10"
        )

        fun isPrivateOrLocalAddress(ipOrHost: String): Boolean {
            val cleaned = ipOrHost.trim().trim('[', ']')
            if (cleaned.equals("localhost", ignoreCase = true)) return true
            val isV4 = cleaned.all { it.isDigit() || it == '.' }
            val isV6 = cleaned.contains(':')
            if (!isV4 && !isV6) return false
            val addr = runCatching { InetAddress.getByName(cleaned) }.getOrNull() ?: return false
            return addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress
        }
    }
}
