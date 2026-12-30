package io.github.immaghzbad.aetherst.shared.model

import io.github.immaghzbad.aetherst.platform.isWindows
import io.github.immaghzbad.aetherst.shared.i18n.AppStrings
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import java.util.Locale

@Serializable
enum class AetherProtocol(val rawValue: String, val displayName: String, val description: String) {
    MASQUE("masque", "MASQUE", "HTTP/2/3 Tunneling (MASQUE)"),
    WG("wg", "WireGuard", "Lean speed WireGuard tunnel"),
    GOOL("gool", "Gool (Dual WireGuard)", "Double encryption WireGuard / WG-in-MASQUE"),
    MIM("mim", "MIM (Dual MASQUE)", "Two MASQUE hops for foreign IP exit (Pure TCP/H2)"),
    ZERO_TRUST("zt", "Zero Trust", "Cloudflare for Organizations")
}

@Serializable
enum class MasqueHttpVersion(val rawValue: String, val displayName: String, val description: String) {
    AUTO("auto", "Auto (Smart)", "Automatic H2/H3 negotiation"),
    H3("h3", "H3 (HTTP/3 QUIC)", "Fastest UDP/QUIC transport"),
    H2("h2", "H2 (HTTP/2 TCP)", "Anti-DPI TCP/TLS transport (Recommended for Iran)"),
    H1("h1", "H1 (HTTP/1.1 Legacy)", "Plain HTTP/1.1 CONNECT over TLS")
}

@Serializable
enum class AetherNoise(val rawValue: String, val displayName: String) {
    FIREWALL("firewall", "Firewall (Strict Censorship)"),
    GFW("gfw", "GFW (Heavy DPI Obfuscation)"),
    OFF("off", "Off (No Noise)"),
    BALANCED("balanced", "Balanced Stealth & Speed"),
    AGGRESSIVE("aggressive", "Aggressive Decoy Packets"),
    LIGHT("light", "Light Overhead")
}

@Serializable
enum class AetherScanMode(val rawValue: String, val description: String) {
    TURBO("turbo", "Fastest endpoint match"),
    BALANCED("balanced", "Optimal speed & reliability"),
    THOROUGH("thorough", "Deep ping & latency optimization"),
    STEALTH("stealth", "Quiet verified scanning (maps to verified)"),
    IRONCLAD("ironclad", "Full end-to-end HTTP data probe verification"),
    VERIFIED("verified", "Verified connect-ip edges & separate 2-hop ranges");

    fun cliValue(): String = when (this) {
        STEALTH -> "verified"
        else -> rawValue
    }
}

@Serializable
enum class AetherIpMode(val rawValue: String, val displayName: String) {
    AUTO("Auto", "Auto (Smart)"),
    IPV4("IPv4", "IPv4 Only"),
    IPV6("IPv6", "IPv6 Only"),
    DUAL("Dual", "Dual Stack (4+6)");

    fun cliEnvValue(): String = when (this) {
        IPV4 -> "v4"
        IPV6 -> "v6"
        else -> "both"
    }
}

@Serializable
enum class AetherPerfProfile(val rawValue: String, val displayName: String) {
    AUTO("auto", "Auto (Recommended)"),
    LOW("low", "Power Saver (Low CPU)"),
    MEDIUM("medium", "Balanced Performance"),
    HIGH("high", "Maximum Speed (High CPU)")
}

@Serializable
enum class AetherLogLevel(val displayName: String, val rawValue: String) {
    OFF("Off (Disabled - Default, Zero RAM Overhead)", "off"),
    ERROR("Error Only", "error"),
    WARN("Warning & Error", "warn"),
    INFO("Info, Warn & Error", "info"),
    DEBUG("Debug (All Verbose Output)", "debug")
}

@Serializable
enum class TunnelEngine(val displayName: String) {
    HEV_TUN2SOCKS("HEV Tun2Socks"),
    SOCKS_TUN_BRIDGE("SocksTunBridge")
}

@Serializable
enum class ExitNodeMode(val rawValue: String, val displayName: String) {
    DIRECT("direct", "Direct Primary Tunnel"),
    PSIPHON_POOL("psiphon_pool", "Psiphon Multi-Core"),
    CUSTOM_WG("custom_wg", "Custom WireGuard Exit"),
    CUSTOM_SOCKS5("custom_socks5", "Custom SOCKS5"),
    CUSTOM_PROXY("custom_proxy", "Custom Proxy (sing-box)"),
    FIREFOX_VPN("firefox_vpn", "Firefox VPN (Mozilla / Fastly)")
}

@Serializable
enum class ProtonProfileSortOrder(val rawValue: String) {
    MANUAL("manual"),
    NAME_ASC("name_asc"),
    NAME_DESC("name_desc"),
    NEWEST_FIRST("newest_first"),
    FAVORITES_FIRST("favorites_first")
}

@Serializable
data class CustomWireGuardConfig(
    val id: String = "",
    val name: String = "",
    val rawConfig: String = "",
    val privateKey: String = "",
    val addressV4: String = "",
    val addressV6: String = "",
    val dns: String = "1.1.1.1",
    val mtu: Int = 1280,
    val publicKey: String = "",
    val presharedKey: String = "",
    val endpoint: String = "",
    val allowedIpsV4: String = "0.0.0.0/0",
    val allowedIpsV6: String = "::/0",
    val persistentKeepalive: Int = 25,
    val lastPingMs: Long = -1L,
    val createdAtMs: Long = 0L,
    val isFavorite: Boolean = false,
    val manualOrder: Int = 0
) {
    fun isValid(): Boolean {
        val priv = privateKey.trim()
        val pub = publicKey.trim()
        val ep = endpoint.trim()
        if (priv.isEmpty() || pub.isEmpty() || ep.isEmpty()) return false
        if (!isValidWgKeyFormat(priv) || !isValidWgKeyFormat(pub)) return false
        val psk = presharedKey.trim()
        if (psk.isNotEmpty() && !isValidWgKeyFormat(psk)) return false
        if (!hasValidEndpointFormat(ep)) return false
        val hasAddr = addressV4.isNotBlank() || addressV6.isNotBlank() || rawConfig.contains("Address", ignoreCase = true)
        return hasAddr
    }

    private fun isValidWgKeyFormat(key: String): Boolean {
        val k = key.trim()
        // Standard 32-byte WireGuard key in Base64 (44 chars ending with '=') or 64-char hex
        val b64Regex = Regex("^[A-Za-z0-9+/]{42,43}={1,2}$")
        val hexRegex = Regex("^[0-9a-fA-F]{64}$")
        return b64Regex.matches(k) || hexRegex.matches(k)
    }

    private fun hasValidEndpointFormat(ep: String): Boolean {
        val trimmed = ep.trim()
        if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf(']')
            if (closeIdx <= 1 || closeIdx + 2 > trimmed.length || trimmed[closeIdx + 1] != ':') return false
            val port = trimmed.substring(closeIdx + 2).trim().toIntOrNull() ?: return false
            return port in 1..65535
        }
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx <= 0 || colonIdx == trimmed.length - 1) return false
        val host = trimmed.substring(0, colonIdx).trim()
        val port = trimmed.substring(colonIdx + 1).trim().toIntOrNull() ?: return false
        return host.isNotEmpty() && !host.contains(' ') && port in 1..65535
    }

    val displayName: String get() = name.ifBlank { endpoint.ifBlank { "Proton WireGuard" } }
    val dnsServers: List<String> get() = dns.split(",").map { it.trim() }.filter { it.isNotEmpty() }
    fun filterForPrimarySupport(supportsIpv6: Boolean): CustomWireGuardConfig {
        return if (supportsIpv6) {
            this
        } else {
            copy(addressV6 = "", allowedIpsV6 = "")
        }
    }
}

@Serializable
enum class PsiphonChainMode(val rawValue: String, val displayName: String) {
    AUTO("auto", "Auto"),
    ALWAYS("always", "Always"),
    FALLBACK("fallback", "Fallback")
}

@Serializable
enum class ChainProvider(val rawValue: String, val displayName: String) {
    PSIPHON("psiphon", "Psiphon"),
    TOR("tor", "Tor")
}

@Serializable
enum class TorMode(val rawValue: String, val displayName: String) {
    TOR("chain", "Tor inside tunnel"),
    TOR_REVERSE("reverse", "Tunnel through Tor"),
    TOR_ONLY("only", "Tor only")
}

@Serializable
enum class IpInfoProvider(val rawValue: String, val displayName: String) {
    AUTO("auto", "Auto"),
    CLOUDFLARE("cloudflare", "Cloudflare Trace"),
    IPSB("ipsb", "ip.sb"),
    IPWHOIS("ipwhois", "ipwho.is"),
    FREEIPAPI("freeipapi", "freeipapi.com"),
    FREE_FREEIPAPI("free_freeipapi", "free.freeipapi.com"),
    GEOJS("geojs", "geojs.io"),
    REALLYFREE("reallyfree", "reallyfreegeoip"),
    GEOIPLOOKUP("geoiplookup", "geoiplookup.io"),
    IPIFY("ipify", "ipify (IP only)"),
    IFCONFIG("ifconfig", "ifconfig.me (IP only)"),
    IPINFO("ipinfo", "ipinfo.io"),
    AMAZON("amazon", "Amazon (IP only)")
}

@Serializable
enum class ConnectionMode {
    TUNNEL,
    PROXY_ONLY,
    SYSTEM_PROXY,
    HOTSPOT_TUNNEL;

    fun isFullSystemTun(): Boolean = this == TUNNEL || this == HOTSPOT_TUNNEL
}

@Serializable
data class HotspotTunnelDiagnostics(
    val active: Boolean = false,
    val stageMessage: String = "Ready to connect via Android Hotspot SOCKS5 (:2028)",
    val wifiAdapter: String = "Auto-Detect",
    val gatewayIp: String = "Auto-Detect",
    val targetSocksEndpoint: String = "Auto:2028",
    val socksProbeStatus: String = "Standby",
    val tunAdapterStatus: String = "Inactive",
    val dnsProtectionStatus: String = "Standby (198.18.0.2 -> Tunnel TCP DNS)",
    val ipv6ProtectionStatus: String = "Standby (2000::/3 Blocked)",
    val killSwitchStatus: String = "Standby",
    val lastError: String? = null
)

object HotspotTunnelStatusRegistry {
    private val _diagnostics = MutableStateFlow(HotspotTunnelDiagnostics())
    val diagnostics: StateFlow<HotspotTunnelDiagnostics> = _diagnostics.asStateFlow()

    fun update(transform: (HotspotTunnelDiagnostics) -> HotspotTunnelDiagnostics) {
        _diagnostics.value = transform(_diagnostics.value)
    }

    fun reset() {
        _diagnostics.value = HotspotTunnelDiagnostics()
    }
}

@Serializable
enum class ConnectionStatus {
    STOPPED,
    STARTING,
    VALIDATING,
    DATAPLANE_VALIDATED,
    SOCKS_READY,
    TUN_ACTIVE,
    RUNNING,
    RECONNECTING,
    STOPPING,
    ERROR,
    FAILED
}

@Serializable
enum class SocksReadiness {
    NOT_READY,
    LISTENING,
    PROBED_OK
}

@Serializable
enum class RoutingMode {
    TUNNEL,
    DIRECT,
    BLOCK
}

@Serializable
data class RoutingRule(
    val pattern: String,
    val mode: RoutingMode
)

@Serializable
data class AetherConfig(
    val presetId: String = "turbo",
    /**
     * Beginner-friendly mode: hides advanced settings pages and advanced transport/chain
     * controls so only the essentials (protocol, exit, connect mode, kill-switch basics) are
     * visible. Off reveals every advanced page and option again.
     */
    val simpleMode: Boolean = true,
    val protocol: AetherProtocol = AetherProtocol.WG,
    val noise: AetherNoise = AetherNoise.GFW,
    val scanMode: AetherScanMode = AetherScanMode.TURBO,
    val ipMode: AetherIpMode = AetherIpMode.AUTO,
    val echEnabled: Boolean = false,
    val httpProxyEnabled: Boolean = false,
    val perfProfile: AetherPerfProfile = AetherPerfProfile.AUTO,
    val httpVersion: MasqueHttpVersion = MasqueHttpVersion.H2,
    val h2Mode: Boolean = true,
    val h2Fragment: Boolean = true,
    val fragmentSize: String = "30-60",
    val fragmentDelay: String = "5-15",
    val masqueSni: String = "consumer-masque.cloudflareclient.com",
    val noDataCheck: Boolean = false,
    val quickReconnect: Boolean = true,
    val socksHost: String = "127.0.0.1",
    val socksPort: String = "2020",
    val httpPort: String = "2021",
    val appLogLevel: AetherLogLevel = AetherLogLevel.INFO,
    val coreLogLevel: AetherLogLevel = AetherLogLevel.INFO,
    val peer: String = "",
    val wgPeer: String = "",
    /**
     * Cached WARP account (id, token, X25519 keys, assigned addresses) created and used by the
     * WARP endpoint scanner. Empty until the first scan registers one.
     */
    val warpAccount: String = "",
    /**
     * When enabled (WG / GOOL), connecting first runs a real WARP endpoint scan and, as soon as an
     * endpoint answers under [autoWarpScanMaxMs], stores it in [wgPeer] and connects with it.
     */
    val autoWarpScan: Boolean = true,
    /** Latency ceiling (milliseconds) for the automatic pre-connect endpoint scan. */
    val autoWarpScanMaxMs: Int = 70,
    val wiwOuter: String = "",
    val wiwInner: String = "",
    val wiwScan: Boolean = true,
    val goolClassic: Boolean = false,
    val goolNeighborEgress: Boolean = true,
    val masqueMtu: Int = 0,
    val netstackTcpRx: Int = 0,
    val netstackTcpTx: Int = 0,
    val keepaliveEnabled: Boolean = true,
    // Battery: 5s keepalives kept the cellular modem in its high-power state almost
    // continuously (twice per layer in chained mode). 25s is the WireGuard default.
    val keepalive: Int = 25,
    // Battery: the core's data-plane validation was every 10s. 60s cuts idle wakeups and
    // probe traffic while remaining responsive to network changes (Android clamps to >= 30s).
    val validateSecs: Int = 60,
    val reconnectSecs: Int = 2,
    val wgEndpointCooldownSecs: Int = 300,
    val noProfileRetry: Boolean = false,
    val tlsGroups: String = "",
    val mtu: Int = 1440,
    // Default to full TUN mode on every desktop platform (previously Windows defaulted to the
    // system proxy); users who need the old behaviour can still pick it in Connection settings.
    val connectionMode: ConnectionMode = ConnectionMode.TUNNEL,
    val tunnelEngine: TunnelEngine = TunnelEngine.HEV_TUN2SOCKS,
    val excludedPackages: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val tunneledPackages: Set<String> = emptySet(),
    val routingRules: List<RoutingRule> = emptyList(),
    val bypassIran: Boolean = false,
    val teamName: String = "",
    val accessEmail: String = "",
    val accessId: String = "",
    val accessSecret: String = "",
    val accessToken: String = "",
    val ztStaySignedIn: Boolean = true,
    val ztTokenExpiry: Long = 0,
    val useGateway: Boolean = false,
    val killSwitch: Boolean = false,
    val ipv6Leak: Boolean = true,
    val smartReconnect: Boolean = true,
    val reconnectRetryLimit: Int = 10,
    val strictKillSwitch: Boolean = false,
    val dnsEnabled: Boolean = false,
    val dnsList: String = "1.1.1.1,2606:4700:4700::1111",
    val shareHotspot: Boolean = false,
    val tunnelAllApps: Boolean = true,
    val upstreamProxy: String = "",
    val upstreamProxyEnabled: Boolean = false,
    val routeSniffing: Boolean = true,
    val sniffingTimeoutMs: Int = 100,
    val reprovision: Boolean = true,
    val hevLogLevel: String = "warn",
    val hevConnectTimeoutMs: Int = 5000,
    val hevReadWriteTimeoutMs: Int = 60000,
    val hevMaxSessionCount: Int = 0,
    val hevMapdnsCacheSize: Int = 10000,
    val hevUdpMode: String = "udp",
    val cloakEnabled: Boolean = false,
    val cloakSniList: String = "www.hcaptcha.com,www.speedtest.net,www.bing.com",
    val cloakTtlList: String = "4,5,6,8",
    val cloakJitterMin: Int = 20,
    val cloakJitterMax: Int = 80,
    val cloakFragment: Boolean = false,
    val cloakAdaptive: Boolean = true,
    val cloakFallbackPorts: String = "443,2053,2083,2087,2096,8443",
    val cloakLogLevel: String = "info",
    val cloakRandomizeSniCase: Boolean = false,
    val psiphonEnabled: Boolean = false,
    val psiphonChainOuter: String = "masque",
    val psiphonSocksPort: String = "3080",
    val psiphonEgressRegion: String = "",
    val psiphonChainMode: PsiphonChainMode = PsiphonChainMode.AUTO,
    val psiphonMasqueOrder: String = "auto",
    val psiphonViaAether: Boolean = true,
    val psiphonOnly: Boolean = false,
    val chainProvider: ChainProvider = ChainProvider.PSIPHON,
    val torEnabled: Boolean = false,
    val torMode: TorMode = TorMode.TOR,
    val torBindPort: String = "3081",
    val torBridgesMode: String = "auto",
    val torBridgeLines: String = "",
    val torPtDir: String = "",
    val torPtBinaries: String = "",
    val torCountry: String = "",
    val mimEnabled: Boolean = false,
    val mimOuter: String = "",
    val mimInner: String = "",
    val mimScan: Boolean = true,
    val quicV2Probe: Boolean = true,
    val firewallMark: String = "",
    val halfCloseSecs: Int = 0,
    val tcpKeepaliveSecs: Int = 0,
    val tcpConnectSecs: Int = 0,
    val maxClients: Int = 0,
    val pingUrl: String = "https://www.gstatic.com/generate_204",
    val ipInfoProvider: IpInfoProvider = IpInfoProvider.AUTO,
    val connectButtonStyle: String = "capsule",
    val appLanguage: String = "auto",
    val appTheme: String = "default",
    val exitNodeMode: ExitNodeMode = ExitNodeMode.DIRECT,
    val customWgConfig: CustomWireGuardConfig = CustomWireGuardConfig(),
    val customWgProfiles: List<CustomWireGuardConfig> = emptyList(),
    val customWgAutoSelect: Boolean = false,
    val customWgSortOrder: ProtonProfileSortOrder = ProtonProfileSortOrder.MANUAL,
    val customWgFavoritesOnly: Boolean = false,
    val singBoxProfiles: List<SingBoxProxyProfile> = emptyList(),
    val singBoxProfileId: String = "",
    val singBoxAutoSelect: Boolean = false,
    /** Experimental Android-only mock location (requires AetherST to be selected as mock location app). */
    val mockLocationEnabled: Boolean = false,
    val mockLocationLat: Double = 35.6892,
    val mockLocationLon: Double = 51.3890,
    /** When true, mock coordinates follow the VPN exit IP (resolved through the tunnel after connect). */
    val mockLocationAuto: Boolean = true,
    val customSocks5Host: String = "",
    val customSocks5Port: Int = 1080,
    val customSocks5Username: String = "",
    val customSocks5Password: String = "",
    val firefoxVpnAccount: String = "",
    val firefoxVpnToken: String = "",
    val firefoxVpnCountry: String = "",
    val firefoxVpnPort: Int = 10810,
    val hotspotSocksHost: String = "",
    val hotspotSocksPort: Int = 2028
) {
    fun effectiveHttpVersion(): MasqueHttpVersion {
        return if (httpVersion != MasqueHttpVersion.AUTO) httpVersion else if (h2Mode) MasqueHttpVersion.H2 else MasqueHttpVersion.H3
    }

    companion object {
        fun sanitizeTeamName(raw: String): String {
            var s = raw.trim()
            if (s.startsWith("https://", ignoreCase = true)) s = s.substring(8)
            else if (s.startsWith("http://", ignoreCase = true)) s = s.substring(7)
            s = s.substringBefore('/')
            val cfSuffixIdx = s.indexOf(".cloudflareaccess.com", ignoreCase = true)
            if (cfSuffixIdx >= 0) {
                s = s.substring(0, cfSuffixIdx)
            }
            return s.trim()
        }
    }

    fun normalizedTeamName(): String = sanitizeTeamName(teamName)

    fun zeroTrustError(): String? {
        if (protocol != AetherProtocol.ZERO_TRUST) return null
        if (normalizedTeamName().isBlank()) return "Organization Team Name is required for Zero Trust"
        val hasEmail = accessEmail.isNotBlank()
        val hasServiceToken = accessId.isNotBlank() || accessSecret.isNotBlank()
        val hasToken = accessToken.isNotBlank()
        if (!hasEmail && !hasServiceToken && !hasToken) return "Provide one authentication method: Access Email, Service Token, or Access Token"
        if (hasServiceToken && (accessId.isBlank() || accessSecret.isBlank())) return "Service Token requires both Access Client ID and Access Client Secret"
        if (listOf(hasEmail, hasServiceToken, hasToken).count { it } > 1) return "Use only one authentication method at a time"
        return null
    }

    fun zeroTrustErrorLocalized(strings: AppStrings): String? {
        if (protocol != AetherProtocol.ZERO_TRUST) return null
        if (normalizedTeamName().isBlank()) return strings.TOAST_ZT_TEAM_REQUIRED
        val hasEmail = accessEmail.isNotBlank()
        val hasServiceToken = accessId.isNotBlank() || accessSecret.isNotBlank()
        val hasToken = accessToken.isNotBlank()
        if (!hasEmail && !hasServiceToken && !hasToken) return strings.TOAST_ZT_PROVIDE_ONE_AUTH
        if (hasServiceToken && (accessId.isBlank() || accessSecret.isBlank())) return strings.TOAST_ZT_SERVICE_TOKEN_REQUIRES
        if (listOf(hasEmail, hasServiceToken, hasToken).count { it } > 1) return strings.TOAST_ZT_ONLY_ONE_AUTH
        return null
    }

    fun effectiveZeroTrustConfig(): AetherConfig {
        if (protocol != AetherProtocol.ZERO_TRUST) return this
        val cleanTeam = normalizedTeamName()
        val base = if (cleanTeam != teamName) this.copy(teamName = cleanTeam) else this
        if (!base.ztStaySignedIn) return base.copy(accessToken = "", accessId = "", accessSecret = "")
        if (base.accessToken.isNotBlank() && base.ztTokenExpiry != 0L && base.ztTokenExpiry < System.currentTimeMillis()) return base.copy(accessToken = "")
        return base
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun parseJwtExpiry(token: String): Long {
        val parts = token.split(".")
        if (parts.size < 2) return 0
        return try {
            var p = parts[1]
            val rem = p.length % 4
            if (rem != 0) p = p.padEnd(p.length + (4 - rem), '=')
            val json = Base64.UrlSafe.decode(p).decodeToString()
            Regex("\"exp\"\\s*:\\s*(\\d+)").find(json)?.groupValues?.get(1)?.toLongOrNull()?.times(1000) ?: 0
        } catch (_: Exception) { 0 }
    }

    fun resolvedLanguage(): String {
        if (appLanguage != "auto") return appLanguage
        return try {
            if (Locale.getDefault().language.lowercase().startsWith("fa")) "fa" else "en"
        } catch (_: Exception) { "en" }
    }

    fun effectiveIpMode(): AetherIpMode = if (ipMode == AetherIpMode.AUTO) AetherIpMode.DUAL else ipMode
    fun isPsiphonActive(): Boolean = (chainProvider == ChainProvider.PSIPHON && psiphonEnabled) || exitNodeMode == ExitNodeMode.PSIPHON_POOL
    fun isTorActive(): Boolean = chainProvider == ChainProvider.TOR && torEnabled
}

object SplitTunnelAppManager {
    private val _customApps = MutableStateFlow<List<AppInfo>>(emptyList())
    val customApps: StateFlow<List<AppInfo>> = _customApps.asStateFlow()

    private val _removedPackages = MutableStateFlow<Set<String>>(emptySet())
    val removedPackages: StateFlow<Set<String>> = _removedPackages.asStateFlow()

    var onPickDesktopApp: (((AppInfo?) -> Unit) -> Unit)? = null
    var onRemoveApp: ((String) -> Unit)? = null
    var onRestoreRemovedApps: (() -> Unit)? = null

    fun setState(custom: List<AppInfo>, removed: Set<String>) {
        _customApps.value = custom
        _removedPackages.value = removed
    }
}
