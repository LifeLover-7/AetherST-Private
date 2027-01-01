package io.github.immaghzbad.aetherst.shared.data

import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.platform.isDesktop
import io.github.immaghzbad.aetherst.platform.isWindows
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject

data class BackupRestoreResult(
    val success: Boolean,
    val stage: String,
    val errorType: String? = null,
    val errorMessage: String? = null,
    val backupVersion: Int? = null
)

class AetherConfigRepository private constructor(private val settings: Settings) {

    private val _config = MutableStateFlow(loadConfig())
    val config: StateFlow<AetherConfig> = _config.asStateFlow()

    private val _isOnboardingComplete = MutableStateFlow(value = settings.getBoolean("onboarding_complete", false))
    val isOnboardingComplete: StateFlow<Boolean> = _isOnboardingComplete.asStateFlow()

    companion object {
        @Volatile
        private var INSTANCE: AetherConfigRepository? = null

        fun getInstance(settings: Settings): AetherConfigRepository {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: AetherConfigRepository(settings).also { INSTANCE = it }
            }
        }

        internal fun createForTest(settings: Settings): AetherConfigRepository = AetherConfigRepository(settings)
    }

    private val backupJson = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        prettyPrint = true
    }

    init {
        LogRepository.currentAppLogLevel = _config.value.appLogLevel
        LogRepository.currentCoreLogLevel = _config.value.coreLogLevel
        PsiphonEgressRegistry.setAvailableRegions(loadCachedEgressRegions())
    }

    private fun loadCachedEgressRegions(): List<String> {
        val defaultRegions = listOf("AT", "AU", "BE", "BR", "CA", "CH", "CZ", "DE", "DK", "ES", "FI", "FR", "GB", "ID", "IE", "IN", "IT", "JP", "NL", "NO", "PL", "RO", "RS", "SE", "SG", "US")
        val cached = settings.getString("psiphon_egress_regions_cache", "")
            .split(",")
            .map { it.trim().uppercase() }
            .filter { it.matches(Regex("^[A-Z]{2}$")) }
            .distinct()
        return if (cached.isEmpty()) defaultRegions else (defaultRegions + cached).distinct().sorted()
    }

    fun cacheEgressRegions(regions: List<String>) {
        val defaultRegions = listOf("AT", "AU", "BE", "BR", "CA", "CH", "CZ", "DE", "DK", "ES", "FI", "FR", "GB", "ID", "IE", "IN", "IT", "JP", "NL", "NO", "PL", "RO", "RS", "SE", "SG", "US")
        val existing = settings.getString("psiphon_egress_regions_cache", "").split(",").map { it.trim().uppercase() }.filter { it.matches(Regex("^[A-Z]{2}$")) }
        val normalized = (defaultRegions + existing + regions.map { it.trim().uppercase() }.filter { it.matches(Regex("^[A-Z]{2}$")) }).distinct().sorted()
        settings.putString("psiphon_egress_regions_cache", normalized.joinToString(","))
        PsiphonEgressRegistry.setAvailableRegions(normalized)
    }

    private fun loadConfig(): AetherConfig {
        migrateCoreLoggingDefault()
        migrateLegacyDefaultPorts()
        return readFromSettings("")
    }

    private fun migrateCoreLoggingDefault() {
        if (settings.getBoolean("core_logging_default_v2", false)) return
        val current = settings.getString("core_log_level", "")
        val manual = settings.getString("manual_core_log_level", "")
        
        if (current.isEmpty() || (current == AetherLogLevel.OFF.name)) {
            settings.putString("core_log_level", AetherLogLevel.INFO.name)
        }
        if (manual.isEmpty() || (manual == AetherLogLevel.OFF.name)) {
            settings.putString("manual_core_log_level", AetherLogLevel.INFO.name)
        }
        settings.putBoolean("core_logging_default_v2", true)
    }

    /**
     * One-shot idempotent migration from legacy default local ports (1819 SOCKS / 1820 HTTP)
     * to the aligned 2020 / 2021 defaults. Any non-default custom ports chosen by the user are preserved.
     */
    private fun migrateLegacyDefaultPorts() {
        if (settings.getBoolean("default_ports_migrated_2020", false)) return
        for (prefix in listOf("", "manual_")) {
            val sKey = "${prefix}socks_port"
            val hKey = "${prefix}http_port"
            val currentSocks = settings.getString(sKey, "").trim()
            val currentHttp = settings.getString(hKey, "").trim()
            if (currentSocks == "1819") {
                settings.putString(sKey, "2020")
            }
            if (currentHttp == "1820") {
                settings.putString(hKey, "2021")
            }
        }
        settings.putBoolean("default_ports_migrated_2020", true)
    }

    private fun loadManualConfig(): AetherConfig {
        return readFromSettings("manual_")
    }

    private fun readFromSettings(prefix: String): AetherConfig {
        val protocolStr = settings.getString("${prefix}protocol", AetherProtocol.WG.name)
        val noiseStr = settings.getString("${prefix}noise", AetherNoise.FIREWALL.name)
        val scanModeStr = settings.getString("${prefix}scan_mode", AetherScanMode.BALANCED.name)
        val ipModeStr = settings.getString("${prefix}ip_mode", AetherIpMode.AUTO.name)
        val appLogLevelStr = settings.getString("${prefix}app_log_level", AetherLogLevel.INFO.name)
        val coreLogLevelStr = settings.getString("${prefix}core_log_level", AetherLogLevel.INFO.name)
        val perfProfileStr = settings.getString("${prefix}perf_profile", AetherPerfProfile.AUTO.name)
        val connectionModeStr = settings.getString("${prefix}connection_mode", "")
        val legacyProxyOnly = settings.getBoolean("${prefix}proxy_only", false)
        
        // Fresh installs default to full TUN mode on every platform; the legacy proxy-only flag
        // is still honoured for upgraded installs.
        val connectionMode = if (connectionModeStr.isNotEmpty()) {
            runCatching { ConnectionMode.valueOf(connectionModeStr) }.getOrDefault(ConnectionMode.TUNNEL)
        } else {
            if (legacyProxyOnly) ConnectionMode.PROXY_ONLY else ConnectionMode.TUNNEL
        }

        val protocol = runCatching { AetherProtocol.valueOf(protocolStr) }.getOrDefault(AetherProtocol.WG)
        val finalConnectionMode = connectionMode

        val presetId = settings.getString("${prefix}preset_id", "custom")
        val socksHost = settings.getString("${prefix}socks_host", "127.0.0.1")
        val cleanHost = if (socksHost == "198.18.0.1") "127.0.0.1" else socksHost
        
        return AetherConfig(
            presetId = presetId,
            simpleMode = settings.getBoolean("${prefix}simple_mode", true),
            mockLocationEnabled = settings.getBoolean("${prefix}mock_location_enabled", false),
            mockLocationLat = settings.getString("${prefix}mock_location_lat", "35.6892").toDoubleOrNull()
                ?.takeIf { it in -90.0..90.0 } ?: 35.6892,
            mockLocationLon = settings.getString("${prefix}mock_location_lon", "51.3890").toDoubleOrNull()
                ?.takeIf { it in -180.0..180.0 } ?: 51.3890,
            mockLocationAuto = settings.getBoolean("${prefix}mock_location_auto", true),
            protocol = protocol,
            noise = runCatching { AetherNoise.valueOf(noiseStr) }.getOrDefault(AetherNoise.FIREWALL),
            scanMode = runCatching { AetherScanMode.valueOf(scanModeStr) }.getOrDefault(AetherScanMode.BALANCED),
            ipMode = runCatching { AetherIpMode.valueOf(ipModeStr) }.getOrDefault(AetherIpMode.AUTO),
            echEnabled = settings.getBoolean("${prefix}ech_enabled", false),
            httpProxyEnabled = settings.getBoolean("${prefix}http_proxy_enabled", false),
            perfProfile = runCatching { AetherPerfProfile.valueOf(perfProfileStr) }.getOrDefault(AetherPerfProfile.AUTO),
            httpVersion = runCatching { MasqueHttpVersion.valueOf(settings.getString("${prefix}http_version", MasqueHttpVersion.H2.name)) }.getOrDefault(MasqueHttpVersion.H2),
            h2Mode = settings.getBoolean("${prefix}h2_mode", true),
            h2Fragment = settings.getBoolean("${prefix}h2_fragment", true),
            fragmentSize = settings.getString("${prefix}fragment_size", "30-60"),
            fragmentDelay = settings.getString("${prefix}fragment_delay", "5-15"),
            masqueSni = settings.getString("${prefix}masque_sni", "consumer-masque.cloudflareclient.com").ifBlank { "consumer-masque.cloudflareclient.com" },
            noDataCheck = settings.getBoolean("${prefix}no_data_check", false),
            quickReconnect = settings.getBoolean("${prefix}quick_reconnect", true),
            socksHost = cleanHost,
            socksPort = settings.getString("${prefix}socks_port", "2020"),
            httpPort = settings.getString("${prefix}http_port", "2021"),
            appLogLevel = runCatching { AetherLogLevel.valueOf(appLogLevelStr) }.getOrDefault(AetherLogLevel.INFO),
            coreLogLevel = runCatching { AetherLogLevel.valueOf(coreLogLevelStr) }.getOrDefault(AetherLogLevel.INFO),
            peer = settings.getString("${prefix}peer", ""),
            wgPeer = settings.getString("${prefix}wg_peer", ""),
            warpAccount = settings.getString("${prefix}warp_account", ""),
            autoWarpScan = settings.getBoolean("${prefix}auto_warp_scan", true),
            autoWarpScanMaxMs = settings.getInt("${prefix}auto_warp_scan_max_ms", 70),
            wiwOuter = settings.getString("${prefix}wiw_outer", ""),
            wiwInner = settings.getString("${prefix}wiw_inner", ""),
            wiwScan = settings.getBoolean("${prefix}wiw_scan", true),
            goolClassic = settings.getBoolean("${prefix}gool_classic", false),
            goolNeighborEgress = settings.getBoolean("${prefix}gool_neighbor_egress", true),
            masqueMtu = settings.getInt("${prefix}masque_mtu", 0),
            netstackTcpRx = settings.getInt("${prefix}netstack_tcp_rx", 0),
            netstackTcpTx = settings.getInt("${prefix}netstack_tcp_tx", 0),
            keepaliveEnabled = settings.getBoolean("${prefix}keepalive_enabled", true),
            keepalive = settings.getInt("${prefix}keepalive", 25),
            validateSecs = settings.getInt("${prefix}validate_secs", 60),
            reconnectSecs = settings.getInt("${prefix}reconnect_secs", 2),
            wgEndpointCooldownSecs = settings.getInt("${prefix}wg_endpoint_cooldown_secs", 300),
            noProfileRetry = settings.getBoolean("${prefix}no_profile_retry", false),
            tlsGroups = settings.getString("${prefix}tls_groups", ""),
            mtu = settings.getInt("${prefix}mtu", 1440),
            connectionMode = finalConnectionMode,
            routingRules = settings.getString("${prefix}routing_rules", "").let {
                if (it.isEmpty()) emptyList() else runCatching { Json.decodeFromString<List<RoutingRule>>(it) }.getOrDefault(emptyList())
            },
            bypassIran = settings.getBoolean("${prefix}bypass_iran", io.github.immaghzbad.aetherst.platform.isDesktop),
            teamName = settings.getString("${prefix}team_name", ""),
            accessEmail = settings.getString("${prefix}access_email", ""),
            accessId = settings.getString("${prefix}access_id", ""),
            accessSecret = settings.getString("${prefix}access_secret", ""),
            accessToken = settings.getString("${prefix}access_token", ""),
            useGateway = settings.getBoolean("${prefix}use_gateway", false),
            smartReconnect = settings.getBoolean("${prefix}smart_reconnect", true),
            reconnectRetryLimit = settings.getInt("${prefix}reconnect_retry_limit", 10),
            dnsEnabled = settings.getBoolean("${prefix}dns_enabled", false),
            dnsList = settings.getString("${prefix}dns_list", "1.1.1.1,2606:4700:4700::1111"),
            shareHotspot = settings.getBoolean("${prefix}share_hotspot", false),
            upstreamProxy = settings.getString("${prefix}upstream_proxy", ""),
            upstreamProxyEnabled = settings.getBoolean("${prefix}upstream_proxy_enabled", false),
            routeSniffing = settings.getBoolean("${prefix}route_sniffing", true),
            sniffingTimeoutMs = settings.getInt("${prefix}sniffing_timeout_ms", 100),
            reprovision = settings.getBoolean("${prefix}reprovision", true),
            hevLogLevel = sanitizeHevLogLevel(settings.getString("${prefix}hev_log_level", "warn")),
            hevConnectTimeoutMs = settings.getInt("${prefix}hev_connect_timeout_ms", 5000),
            hevReadWriteTimeoutMs = settings.getInt("${prefix}hev_read_write_timeout_ms", 60000),
            hevMaxSessionCount = settings.getInt("${prefix}hev_max_session_count", 0),
            hevMapdnsCacheSize = settings.getInt("${prefix}hev_mapdns_cache_size", 10000),
            hevUdpMode = sanitizeHevUdpMode(settings.getString("${prefix}hev_udp_mode", "udp")),
            cloakEnabled = settings.getBoolean("${prefix}cloak_enabled", false),
            cloakSniList = settings.getString("${prefix}cloak_sni_list", "www.hcaptcha.com,www.speedtest.net,www.bing.com"),
            cloakTtlList = settings.getString("${prefix}cloak_ttl_list", "4,5,6,8"),
            cloakJitterMin = settings.getInt("${prefix}cloak_jitter_min", 20),
            cloakJitterMax = settings.getInt("${prefix}cloak_jitter_max", 80),
            cloakFragment = settings.getBoolean("${prefix}cloak_fragment", false),
            cloakAdaptive = settings.getBoolean("${prefix}cloak_adaptive", true),
            cloakFallbackPorts = settings.getString("${prefix}cloak_fallback_ports", "443,2053,2083,2087,2096,8443"),
            cloakLogLevel = sanitizeHevLogLevel(settings.getString("${prefix}cloak_log_level", "info")),
            cloakRandomizeSniCase = settings.getBoolean("${prefix}cloak_randomize_sni_case", false),
            psiphonEnabled = settings.getBoolean("${prefix}psiphon_enabled", false),
            psiphonChainOuter = settings.getString("${prefix}psiphon_chain_outer", "masque"),
            psiphonSocksPort = settings.getString("${prefix}psiphon_socks_port", "3080"),
            psiphonEgressRegion = sanitizePsiphonEgressRegion(settings.getString("${prefix}psiphon_egress_region", "")),
            psiphonChainMode = sanitizePsiphonChainMode(settings.getString("${prefix}psiphon_chain_mode", "AUTO")),
            psiphonMasqueOrder = settings.getString("${prefix}psiphon_masque_order", "auto"),
            psiphonViaAether = settings.getBoolean("${prefix}psiphon_via_aether", true),
            psiphonOnly = settings.getBoolean("${prefix}psiphon_only", false),
            chainProvider = sanitizeChainProvider(settings.getString("${prefix}chain_provider", "PSIPHON")),
            torEnabled = settings.getBoolean("${prefix}tor_enabled", false),
            torMode = sanitizeTorMode(settings.getString("${prefix}tor_mode", "TOR")),
            torBindPort = settings.getString("${prefix}tor_bind_port", "3081"),
            torBridgesMode = sanitizeTorBridgesMode(settings.getString("${prefix}tor_bridges_mode", "auto")),
            torBridgeLines = settings.getString("${prefix}tor_bridge_lines", ""),
            torPtDir = settings.getString("${prefix}tor_pt_dir", ""),
            torPtBinaries = settings.getString("${prefix}tor_pt_binaries", ""),
            torCountry = sanitizeTorCountry(settings.getString("${prefix}tor_country", "")),
            mimEnabled = settings.getBoolean("${prefix}mim_enabled", false),
            mimOuter = settings.getString("${prefix}mim_outer", ""),
            mimInner = settings.getString("${prefix}mim_inner", ""),
            mimScan = settings.getBoolean("${prefix}mim_scan", true),
            quicV2Probe = settings.getBoolean("${prefix}quic_v2_probe", true),
            firewallMark = settings.getString("${prefix}firewall_mark", ""),
            halfCloseSecs = settings.getInt("${prefix}half_close_secs", 0),
            tcpKeepaliveSecs = settings.getInt("${prefix}tcp_keepalive_secs", 0),
            tcpConnectSecs = settings.getInt("${prefix}tcp_connect_secs", 0),
            maxClients = settings.getInt("${prefix}max_clients", 0),
            pingUrl = sanitizePingUrl(settings.getString("${prefix}ping_url", "https://www.gstatic.com/generate_204")),
            ipInfoProvider = sanitizeIpInfoProvider(settings.getString("${prefix}ip_info_provider", "AUTO")),
            ztStaySignedIn = settings.getBoolean("${prefix}zt_stay_signed_in", true),
            ztTokenExpiry = settings.getString("${prefix}zt_token_expiry", "0").toLongOrNull() ?: 0,
            connectButtonStyle = sanitizeConnectButtonStyle(settings.getString("${prefix}connect_button_style", "swipe")),
            appLanguage = sanitizeAppLanguage(settings.getString("${prefix}app_language", "auto")),
            tunnelAllApps = settings.getBoolean("${prefix}tunnel_all_apps", true),
            excludedPackages = settings.getStringSet("${prefix}excluded_packages", emptySet()),
            blockedPackages = settings.getStringSet("${prefix}blocked_packages", emptySet()),
            tunneledPackages = settings.getStringSet("${prefix}tunneled_packages", emptySet()),
            exitNodeMode = sanitizeExitNodeMode(settings.getString("${prefix}exit_node_mode", ExitNodeMode.DIRECT.name)),
            customWgConfig = loadCustomWgConfig(prefix),
            customWgProfiles = loadCustomWgProfiles(prefix),
            customWgAutoSelect = settings.getBoolean("${prefix}custom_wg_auto_select", false),
            customWgSortOrder = sanitizeProtonSortOrder(settings.getString("${prefix}custom_wg_sort_order", ProtonProfileSortOrder.MANUAL.name)),
            customWgFavoritesOnly = settings.getBoolean("${prefix}custom_wg_favorites_only", false),
            singBoxProfiles = loadSingBoxProfiles(prefix),
            singBoxProfileId = settings.getString("${prefix}sing_box_profile_id", ""),
            singBoxAutoSelect = settings.getBoolean("${prefix}sing_box_auto_select", false),
            customSocks5Host = settings.getString("${prefix}custom_socks5_host", ""),
            customSocks5Port = settings.getInt("${prefix}custom_socks5_port", 1080),
            customSocks5Username = settings.getString("${prefix}custom_socks5_username", ""),
            customSocks5Password = settings.getString("${prefix}custom_socks5_password", ""),
            firefoxVpnAccount = settings.getString("${prefix}firefox_vpn_account", ""),
            firefoxVpnToken = settings.getString("${prefix}firefox_vpn_token", ""),
            firefoxVpnCountry = settings.getString("${prefix}firefox_vpn_country", ""),
            firefoxVpnPort = settings.getInt("${prefix}firefox_vpn_port", 10810),
            hotspotSocksHost = settings.getString("${prefix}hotspot_socks_host", "").trim(),
            hotspotSocksPort = settings.getInt("${prefix}hotspot_socks_port", 2028).let { if (it in 1..65535) it else 2028 },
            tunnelEngine = runCatching {
                TunnelEngine.valueOf(settings.getString("${prefix}tunnel_engine", TunnelEngine.HEV_TUN2SOCKS.name))
            }.getOrDefault(TunnelEngine.HEV_TUN2SOCKS),
            killSwitch = settings.getBoolean("${prefix}kill_switch", false),
            ipv6Leak = settings.getBoolean("${prefix}ipv6_leak", true),
            strictKillSwitch = settings.getBoolean("${prefix}strict_kill_switch", false),
            appTheme = run {
                val themeFallback = if (prefix.isEmpty()) {
                    settings.getString("app_theme_pref", "default").ifBlank { "default" }
                } else {
                    "default"
                }
                settings.getString("${prefix}app_theme", themeFallback).ifBlank { themeFallback }
            }
        ).let { enforceWireGuardConstraints(it) }
    }

    private fun sanitizeExitNodeMode(value: String): ExitNodeMode {
        return try { ExitNodeMode.valueOf(value.uppercase()) } catch (_: Exception) { ExitNodeMode.DIRECT }
    }

    private fun sanitizeProtonSortOrder(value: String): ProtonProfileSortOrder {
        return try {
            ProtonProfileSortOrder.valueOf(value.uppercase())
        } catch (_: Exception) {
            ProtonProfileSortOrder.entries.firstOrNull { it.rawValue.equals(value, ignoreCase = true) }
                ?: ProtonProfileSortOrder.MANUAL
        }
    }

    private fun loadCustomWgConfig(prefix: String): CustomWireGuardConfig {
        return CustomWireGuardConfig(
            id = settings.getString("${prefix}custom_wg_id", ""),
            name = settings.getString("${prefix}custom_wg_name", ""),
            rawConfig = settings.getString("${prefix}custom_wg_raw", ""),
            privateKey = settings.getString("${prefix}custom_wg_privkey", ""),
            addressV4 = settings.getString("${prefix}custom_wg_addr_v4", ""),
            addressV6 = settings.getString("${prefix}custom_wg_addr_v6", ""),
            dns = settings.getString("${prefix}custom_wg_dns", "1.1.1.1"),
            mtu = settings.getInt("${prefix}custom_wg_mtu", 1280),
            publicKey = settings.getString("${prefix}custom_wg_pubkey", ""),
            presharedKey = settings.getString("${prefix}custom_wg_psk", ""),
            endpoint = settings.getString("${prefix}custom_wg_endpoint", ""),
            allowedIpsV4 = settings.getString("${prefix}custom_wg_allowed_v4", "0.0.0.0/0"),
            allowedIpsV6 = settings.getString("${prefix}custom_wg_allowed_v6", "::/0"),
            persistentKeepalive = settings.getInt("${prefix}custom_wg_keepalive", 25)
        )
    }

    private fun saveCustomWgConfig(prefix: String, wg: CustomWireGuardConfig) {
        settings.putString("${prefix}custom_wg_id", wg.id)
        settings.putString("${prefix}custom_wg_name", wg.name)
        settings.putString("${prefix}custom_wg_raw", wg.rawConfig)
        settings.putString("${prefix}custom_wg_privkey", wg.privateKey)
        settings.putString("${prefix}custom_wg_addr_v4", wg.addressV4)
        settings.putString("${prefix}custom_wg_addr_v6", wg.addressV6)
        settings.putString("${prefix}custom_wg_dns", wg.dns)
        settings.putInt("${prefix}custom_wg_mtu", wg.mtu)
        settings.putString("${prefix}custom_wg_pubkey", wg.publicKey)
        settings.putString("${prefix}custom_wg_psk", wg.presharedKey)
        settings.putString("${prefix}custom_wg_endpoint", wg.endpoint)
        settings.putString("${prefix}custom_wg_allowed_v4", wg.allowedIpsV4)
        settings.putString("${prefix}custom_wg_allowed_v6", wg.allowedIpsV6)
        settings.putInt("${prefix}custom_wg_keepalive", wg.persistentKeepalive)
    }

    private fun loadCustomWgProfiles(prefix: String): List<CustomWireGuardConfig> {
        val rawJson = settings.getString("${prefix}custom_wg_profiles_json", "")
        if (rawJson.isNotBlank()) {
            try {
                return Json.decodeFromString(rawJson)
            } catch (_: Exception) {}
        }
        val single = loadCustomWgConfig(prefix)
        return if (single.isValid()) listOf(single) else emptyList()
    }

    private fun saveCustomWgProfiles(prefix: String, profiles: List<CustomWireGuardConfig>) {
        try {
            val rawJson = Json.encodeToString(profiles)
            settings.putString("${prefix}custom_wg_profiles_json", rawJson)
        } catch (_: Exception) {}
    }

    /**
     * Loads the saved sing-box (VLESS/VMess/Trojan/...) profiles. They used to live only in the
     * in-memory [AetherConfig] and were never written to settings, so every restart wiped the
     * user's imported links. Unknown/corrupt entries are skipped instead of failing the whole list.
     */
    private fun loadSingBoxProfiles(prefix: String): List<SingBoxProxyProfile> {
        val rawJson = settings.getString("${prefix}sing_box_profiles_json", "")
        if (rawJson.isBlank()) return emptyList()
        return try {
            Json.decodeFromString<List<SingBoxProxyProfile>>(rawJson)
                .filter { it.protocol.isNotBlank() && it.host.isNotBlank() && it.port in 1..65535 && it.outboundJson.isNotBlank() }
                .distinctBy { it.id }
        } catch (_: Exception) {
            // Fall back to decoding entries one by one so a single damaged profile does not drop all.
            runCatching {
                val array = Json.parseToJsonElement(rawJson) as? kotlinx.serialization.json.JsonArray
                array?.mapNotNull { element ->
                    runCatching { Json.decodeFromString<SingBoxProxyProfile>(element.toString()) }.getOrNull()
                }?.filter { it.protocol.isNotBlank() && it.host.isNotBlank() && it.outboundJson.isNotBlank() }
                    ?.distinctBy { it.id }
                    ?: emptyList()
            }.getOrDefault(emptyList())
        }
    }

    private fun saveSingBoxProfiles(prefix: String, profiles: List<SingBoxProxyProfile>) {
        try {
            settings.putString("${prefix}sing_box_profiles_json", Json.encodeToString(profiles))
        } catch (_: Exception) {}
    }

    private fun sanitizeHevLogLevel(value: String): String {
        return if (value in setOf("error", "warn", "info", "debug")) value else "warn"
    }

    private fun sanitizeHevUdpMode(value: String): String {
        val v = value.lowercase().trim()
        return if (v in setOf("udp", "icmp", "off", "false")) v else "udp"
    }

    private fun enforceWireGuardConstraints(cfg: AetherConfig): AetherConfig {
        var out = cfg
        if (out.chainProvider == ChainProvider.TOR && out.psiphonEnabled) {
            out = out.copy(psiphonEnabled = false)
        }
        if (out.chainProvider == ChainProvider.PSIPHON && out.torEnabled) {
            out = out.copy(torEnabled = false)
        }
        if (out.psiphonEnabled && !out.httpProxyEnabled) {
            out = out.copy(httpProxyEnabled = true)
        }
        if (out.torEnabled && !out.httpProxyEnabled) {
            out = out.copy(httpProxyEnabled = true)
        }
        if (out.exitNodeMode == ExitNodeMode.PSIPHON_POOL && !out.httpProxyEnabled) {
            out = out.copy(httpProxyEnabled = true)
        }
        if ((out.psiphonChainOuter == "wg" || out.psiphonChainOuter == "gool") && out.psiphonChainMode == PsiphonChainMode.FALLBACK) {
            out = out.copy(psiphonChainMode = PsiphonChainMode.AUTO)
        }
        val sPort = out.socksPort.toIntOrNull() ?: 2020
        val hPort = out.httpPort.toIntOrNull() ?: 2021
        if (sPort == hPort) {
            out = out.copy(httpPort = if (sPort == 2020) "2021" else (sPort + 1).toString())
        }
        return out
    }

    private fun sanitizePingUrl(value: String): String {
        val v = value.trim()
        if (v.isEmpty()) return "https://www.gstatic.com/generate_204"
        val lower = v.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return "https://www.gstatic.com/generate_204"
        val withoutScheme = v.substringAfter("://")
        val hostPart = withoutScheme.substringBefore("/").substringBefore(":")
        if (hostPart.isBlank() || !hostPart.contains(".")) return "https://www.gstatic.com/generate_204"
        return v
    }

    private fun sanitizePsiphonEgressRegion(value: String): String {
        val v = value.trim().uppercase()
        return if (v.isEmpty() || v.matches(Regex("^[A-Z]{2}$"))) v else ""
    }

    private fun sanitizeConnectButtonStyle(value: String): String {
        val v = value.trim().lowercase()
        return if (v == "capsule" || v == "swipe") v else "swipe"
    }

    private fun sanitizeAppLanguage(value: String): String {
        val v = value.trim().lowercase()
        return if (v == "auto" || v == "fa" || v == "en") v else "auto"
    }

    private fun sanitizePsiphonChainMode(value: String): PsiphonChainMode {
        return try { PsiphonChainMode.valueOf(value.uppercase()) } catch (_: Exception) { PsiphonChainMode.AUTO }
    }

    private fun sanitizeChainProvider(value: String): ChainProvider {
        return try { ChainProvider.valueOf(value.uppercase()) } catch (_: Exception) { ChainProvider.PSIPHON }
    }

    private fun sanitizeTorMode(value: String): TorMode {
        return try { TorMode.valueOf(value.uppercase()) } catch (_: Exception) { TorMode.TOR }
    }

    private fun sanitizeIpInfoProvider(value: String): IpInfoProvider {
        return try { IpInfoProvider.valueOf(value.uppercase()) } catch (_: Exception) { IpInfoProvider.AUTO }
    }

    private fun sanitizeTorBridgesMode(value: String): String {
        val v = value.trim().lowercase()
        return if (v == "force" || v == "off" || v == "manual") v else "auto"
    }

    private fun sanitizeTorCountry(value: String): String {
        val v = value.trim().lowercase()
        return if (v.isEmpty() || v.matches(Regex("^[a-z]{2}$"))) v else ""
    }

    fun updateConfig(newConfig: AetherConfig) {
        val oldConfig = _config.value
        val sanitized = newConfig
        var manualConfig = enforceWireGuardConstraints(sanitized.copy(presetId = "custom"))
        
        val finalConfig = if (oldConfig.protocol != manualConfig.protocol) {
            saveProtocolSettings(oldConfig)
            val loaded = loadProtocolSettings(manualConfig.protocol, manualConfig)
            // Switching into a protocol that was never configured applies its defaults. Keep any
            // field the user edited together with the switch (e.g. picking MASQUE and typing a
            // custom SNI in the same step) instead of silently overwriting it with the default.
            val targetInitialized = settings.getBoolean("protocol_${manualConfig.protocol.name}_initialized", false)
            if (!targetInitialized) {
                loaded.copy(
                    noise = if (manualConfig.noise != oldConfig.noise) manualConfig.noise else loaded.noise,
                    scanMode = if (manualConfig.scanMode != oldConfig.scanMode) manualConfig.scanMode else loaded.scanMode,
                    ipMode = if (manualConfig.ipMode != oldConfig.ipMode) manualConfig.ipMode else loaded.ipMode,
                    masqueSni = if (manualConfig.masqueSni != oldConfig.masqueSni) manualConfig.masqueSni else loaded.masqueSni,
                    peer = if (manualConfig.peer != oldConfig.peer) manualConfig.peer else loaded.peer,
                    wgPeer = if (manualConfig.wgPeer != oldConfig.wgPeer) manualConfig.wgPeer else loaded.wgPeer,
                    autoWarpScan = if (manualConfig.autoWarpScan != oldConfig.autoWarpScan) manualConfig.autoWarpScan else loaded.autoWarpScan,
                    fragmentSize = if (manualConfig.fragmentSize != oldConfig.fragmentSize) manualConfig.fragmentSize else loaded.fragmentSize,
                    fragmentDelay = if (manualConfig.fragmentDelay != oldConfig.fragmentDelay) manualConfig.fragmentDelay else loaded.fragmentDelay,
                    mtu = if (manualConfig.mtu != oldConfig.mtu) manualConfig.mtu else loaded.mtu
                )
            } else {
                loaded
            }
        } else {
            saveProtocolSettings(manualConfig)
            manualConfig
        }

        saveToSettings("", finalConfig)
        saveToSettings("manual_", finalConfig)
        LogRepository.currentAppLogLevel = finalConfig.appLogLevel
        LogRepository.currentCoreLogLevel = finalConfig.coreLogLevel
        _config.value = finalConfig
    }

    /**
     * Updates only the persisted mock-location coordinates (used when auto mode syncs them from
     * the exit IP). Returns true when the stored config changed.
     */
    fun updateMockLocationCoordinates(latitude: Double, longitude: Double): Boolean {
        if (latitude !in -90.0..90.0 || longitude !in -180.0..180.0) return false
        if (latitude == 0.0 && longitude == 0.0) return false
        val current = _config.value
        if (!current.mockLocationEnabled || !current.mockLocationAuto) return false
        if (current.mockLocationLat == latitude && current.mockLocationLon == longitude) return false
        val updated = current.copy(mockLocationLat = latitude, mockLocationLon = longitude)
        saveToSettings("", updated)
        saveToSettings("manual_", updated)
        _config.value = updated
        return true
    }

    fun applyDetectedConfig(newConfig: AetherConfig) {
        val oldConfig = _config.value
        var manualConfig = enforceWireGuardConstraints(newConfig.copy(presetId = "custom"))

        if (oldConfig.protocol != manualConfig.protocol) {
            saveProtocolSettings(oldConfig)
        }
        saveProtocolSettings(manualConfig)

        saveToSettings("", manualConfig)
        saveToSettings("manual_", manualConfig)
        LogRepository.currentAppLogLevel = manualConfig.appLogLevel
        LogRepository.currentCoreLogLevel = manualConfig.coreLogLevel
        _config.value = manualConfig
    }

    fun setOnboardingComplete(complete: Boolean) {
        settings.putBoolean("onboarding_complete", complete)
        _isOnboardingComplete.value = complete
    }

    fun getOnboardingStep(): OnboardingStep {
        val name = settings.getString("onboarding_step_name", OnboardingStep.WELCOME.name)
        return try { OnboardingStep.valueOf(name) } catch (_: Exception) { OnboardingStep.WELCOME }
    }

    fun setOnboardingStep(step: OnboardingStep) {
        settings.putString("onboarding_step_name", step.name)
    }

    private fun saveToSettings(prefix: String, cfg: AetherConfig) {
        settings.putString("${prefix}preset_id", cfg.presetId)
        settings.putBoolean("${prefix}simple_mode", cfg.simpleMode)
        settings.putBoolean("${prefix}mock_location_enabled", cfg.mockLocationEnabled)
        settings.putString("${prefix}mock_location_lat", cfg.mockLocationLat.toString())
        settings.putString("${prefix}mock_location_lon", cfg.mockLocationLon.toString())
        settings.putBoolean("${prefix}mock_location_auto", cfg.mockLocationAuto)
        settings.putString("${prefix}protocol", cfg.protocol.name)
        settings.putString("${prefix}noise", cfg.noise.name)
        settings.putString("${prefix}scan_mode", cfg.scanMode.name)
        settings.putString("${prefix}ip_mode", cfg.ipMode.name)
        settings.putBoolean("${prefix}ech_enabled", cfg.echEnabled)
        settings.putBoolean("${prefix}http_proxy_enabled", cfg.httpProxyEnabled)
        settings.putString("${prefix}perf_profile", cfg.perfProfile.name)
        settings.putString("${prefix}http_version", cfg.httpVersion.name)
        settings.putBoolean("${prefix}h2_mode", cfg.h2Mode)
        settings.putBoolean("${prefix}h2_fragment", cfg.h2Fragment)
        settings.putString("${prefix}fragment_size", cfg.fragmentSize)
        settings.putString("${prefix}fragment_delay", cfg.fragmentDelay)
        settings.putString("${prefix}masque_sni", cfg.masqueSni)
        settings.putBoolean("${prefix}no_data_check", cfg.noDataCheck)
        settings.putBoolean("${prefix}quick_reconnect", cfg.quickReconnect)
        settings.putString("${prefix}socks_host", cfg.socksHost)
        settings.putString("${prefix}socks_port", cfg.socksPort)
        settings.putString("${prefix}http_port", cfg.httpPort)
        settings.putString("${prefix}app_log_level", cfg.appLogLevel.name)
        settings.putString("${prefix}core_log_level", cfg.coreLogLevel.name)
        settings.putString("${prefix}peer", cfg.peer)
        settings.putString("${prefix}wg_peer", cfg.wgPeer)
        settings.putString("${prefix}warp_account", cfg.warpAccount)
        settings.putBoolean("${prefix}auto_warp_scan", cfg.autoWarpScan)
        settings.putInt("${prefix}auto_warp_scan_max_ms", cfg.autoWarpScanMaxMs)
        settings.putString("${prefix}wiw_outer", cfg.wiwOuter)
        settings.putString("${prefix}wiw_inner", cfg.wiwInner)
        settings.putBoolean("${prefix}wiw_scan", cfg.wiwScan)
        settings.putBoolean("${prefix}gool_classic", cfg.goolClassic)
        settings.putBoolean("${prefix}gool_neighbor_egress", cfg.goolNeighborEgress)
        settings.putInt("${prefix}masque_mtu", cfg.masqueMtu.coerceIn(0, 9000))
        settings.putInt("${prefix}netstack_tcp_rx", cfg.netstackTcpRx.coerceIn(0, 67108864))
        settings.putInt("${prefix}netstack_tcp_tx", cfg.netstackTcpTx.coerceIn(0, 67108864))
        settings.putBoolean("${prefix}keepalive_enabled", cfg.keepaliveEnabled)
        settings.putInt("${prefix}keepalive", cfg.keepalive)
        settings.putInt("${prefix}validate_secs", cfg.validateSecs)
        settings.putInt("${prefix}reconnect_secs", cfg.reconnectSecs)
        settings.putInt("${prefix}wg_endpoint_cooldown_secs", cfg.wgEndpointCooldownSecs)
        settings.putBoolean("${prefix}no_profile_retry", cfg.noProfileRetry)
        settings.putString("${prefix}tls_groups", cfg.tlsGroups)
        settings.putInt("${prefix}mtu", cfg.mtu)
        settings.putString("${prefix}connection_mode", cfg.connectionMode.name)
        settings.putString("${prefix}routing_rules", Json.encodeToString(cfg.routingRules))
        settings.putBoolean("${prefix}bypass_iran", cfg.bypassIran)
        settings.putString("${prefix}team_name", cfg.teamName)
        settings.putString("${prefix}access_email", cfg.accessEmail)
        settings.putString("${prefix}access_id", cfg.accessId)
        settings.putString("${prefix}access_secret", cfg.accessSecret)
        settings.putString("${prefix}access_token", cfg.accessToken)
        settings.putBoolean("${prefix}use_gateway", cfg.useGateway)
        settings.putBoolean("${prefix}smart_reconnect", cfg.smartReconnect)
        settings.putInt("${prefix}reconnect_retry_limit", cfg.reconnectRetryLimit)
        settings.putBoolean("${prefix}dns_enabled", cfg.dnsEnabled)
        settings.putString("${prefix}dns_list", cfg.dnsList)
        settings.putBoolean("${prefix}share_hotspot", cfg.shareHotspot)
        settings.putString("${prefix}upstream_proxy", cfg.upstreamProxy)
        settings.putBoolean("${prefix}upstream_proxy_enabled", cfg.upstreamProxyEnabled)
        settings.putBoolean("${prefix}route_sniffing", cfg.routeSniffing)
        settings.putInt("${prefix}sniffing_timeout_ms", cfg.sniffingTimeoutMs)
        settings.putBoolean("${prefix}reprovision", cfg.reprovision)
        settings.putString("${prefix}hev_log_level", sanitizeHevLogLevel(cfg.hevLogLevel))
        settings.putInt("${prefix}hev_connect_timeout_ms", cfg.hevConnectTimeoutMs.coerceIn(500, 120000))
        settings.putInt("${prefix}hev_read_write_timeout_ms", cfg.hevReadWriteTimeoutMs.coerceIn(1000, 600000))
        settings.putInt("${prefix}hev_max_session_count", cfg.hevMaxSessionCount.coerceIn(0, 200000))
        settings.putInt("${prefix}hev_mapdns_cache_size", cfg.hevMapdnsCacheSize.coerceIn(100, 1000000))
        settings.putString("${prefix}hev_udp_mode", sanitizeHevUdpMode(cfg.hevUdpMode))
        settings.putBoolean("${prefix}cloak_enabled", cfg.cloakEnabled)
        settings.putString("${prefix}cloak_sni_list", cfg.cloakSniList)
        settings.putString("${prefix}cloak_ttl_list", cfg.cloakTtlList)
        settings.putInt("${prefix}cloak_jitter_min", cfg.cloakJitterMin.coerceIn(5, 500))
        settings.putInt("${prefix}cloak_jitter_max", cfg.cloakJitterMax.coerceIn(10, 1000))
        settings.putBoolean("${prefix}cloak_fragment", cfg.cloakFragment)
        settings.putBoolean("${prefix}cloak_adaptive", cfg.cloakAdaptive)
        settings.putString("${prefix}cloak_fallback_ports", cfg.cloakFallbackPorts)
        settings.putString("${prefix}cloak_log_level", sanitizeHevLogLevel(cfg.cloakLogLevel))
        settings.putBoolean("${prefix}cloak_randomize_sni_case", cfg.cloakRandomizeSniCase)
        settings.putBoolean("${prefix}psiphon_enabled", cfg.psiphonEnabled)
        settings.putString("${prefix}psiphon_chain_outer", cfg.psiphonChainOuter)
        settings.putString("${prefix}psiphon_socks_port", cfg.psiphonSocksPort)
        settings.putString("${prefix}psiphon_egress_region", sanitizePsiphonEgressRegion(cfg.psiphonEgressRegion))
        settings.putString("${prefix}psiphon_chain_mode", cfg.psiphonChainMode.name)
        settings.putString("${prefix}psiphon_masque_order", cfg.psiphonMasqueOrder)
        settings.putBoolean("${prefix}psiphon_via_aether", cfg.psiphonViaAether)
        settings.putBoolean("${prefix}psiphon_only", cfg.psiphonOnly)
        settings.putString("${prefix}chain_provider", cfg.chainProvider.name)
        settings.putBoolean("${prefix}tor_enabled", cfg.torEnabled)
        settings.putString("${prefix}tor_mode", cfg.torMode.name)
        settings.putString("${prefix}tor_bind_port", cfg.torBindPort)
        settings.putString("${prefix}tor_bridges_mode", sanitizeTorBridgesMode(cfg.torBridgesMode))
        settings.putString("${prefix}tor_bridge_lines", cfg.torBridgeLines)
        settings.putString("${prefix}tor_pt_dir", cfg.torPtDir)
        settings.putString("${prefix}tor_pt_binaries", cfg.torPtBinaries)
        settings.putString("${prefix}tor_country", sanitizeTorCountry(cfg.torCountry))
        settings.putBoolean("${prefix}mim_enabled", cfg.mimEnabled)
        settings.putString("${prefix}mim_outer", cfg.mimOuter)
        settings.putString("${prefix}mim_inner", cfg.mimInner)
        settings.putBoolean("${prefix}mim_scan", cfg.mimScan)
        settings.putBoolean("${prefix}quic_v2_probe", cfg.quicV2Probe)
        settings.putString("${prefix}firewall_mark", cfg.firewallMark)
        settings.putInt("${prefix}half_close_secs", cfg.halfCloseSecs.coerceIn(0, 3600))
        settings.putInt("${prefix}tcp_keepalive_secs", cfg.tcpKeepaliveSecs.coerceIn(0, 3600))
        settings.putInt("${prefix}tcp_connect_secs", cfg.tcpConnectSecs.coerceIn(0, 600))
        settings.putInt("${prefix}max_clients", cfg.maxClients.coerceIn(0, 65536))
        settings.putString("${prefix}ping_url", sanitizePingUrl(cfg.pingUrl))
        settings.putString("${prefix}ip_info_provider", cfg.ipInfoProvider.name)
        settings.putBoolean("${prefix}zt_stay_signed_in", cfg.ztStaySignedIn)
        settings.putString("${prefix}zt_token_expiry", cfg.ztTokenExpiry.toString())
        settings.putString("${prefix}connect_button_style", sanitizeConnectButtonStyle(cfg.connectButtonStyle))
        settings.putString("${prefix}app_language", sanitizeAppLanguage(cfg.appLanguage))
        settings.putBoolean("${prefix}tunnel_all_apps", cfg.tunnelAllApps)
        settings.putStringSet("${prefix}excluded_packages", cfg.excludedPackages)
        settings.putStringSet("${prefix}blocked_packages", cfg.blockedPackages)
        settings.putStringSet("${prefix}tunneled_packages", cfg.tunneledPackages)
        settings.putString("${prefix}exit_node_mode", cfg.exitNodeMode.name)
        saveCustomWgConfig(prefix, cfg.customWgConfig)
        saveCustomWgProfiles(prefix, cfg.customWgProfiles)
        settings.putBoolean("${prefix}custom_wg_auto_select", cfg.customWgAutoSelect)
        settings.putString("${prefix}custom_wg_sort_order", cfg.customWgSortOrder.name)
        settings.putBoolean("${prefix}custom_wg_favorites_only", cfg.customWgFavoritesOnly)
        saveSingBoxProfiles(prefix, cfg.singBoxProfiles)
        settings.putString("${prefix}sing_box_profile_id", cfg.singBoxProfileId)
        settings.putBoolean("${prefix}sing_box_auto_select", cfg.singBoxAutoSelect)
        settings.putString("${prefix}custom_socks5_host", cfg.customSocks5Host)
        settings.putInt("${prefix}custom_socks5_port", cfg.customSocks5Port)
        settings.putString("${prefix}custom_socks5_username", cfg.customSocks5Username)
        settings.putString("${prefix}custom_socks5_password", cfg.customSocks5Password)
        settings.putString("${prefix}firefox_vpn_account", cfg.firefoxVpnAccount)
        settings.putString("${prefix}firefox_vpn_token", cfg.firefoxVpnToken)
        settings.putString("${prefix}firefox_vpn_country", cfg.firefoxVpnCountry)
        settings.putInt("${prefix}firefox_vpn_port", cfg.firefoxVpnPort)
        settings.putString("${prefix}hotspot_socks_host", cfg.hotspotSocksHost.trim())
        settings.putInt("${prefix}hotspot_socks_port", cfg.hotspotSocksPort.let { if (it in 1..65535) it else 2028 })
        settings.putString("${prefix}tunnel_engine", cfg.tunnelEngine.name)
        settings.putBoolean("${prefix}kill_switch", cfg.killSwitch)
        settings.putBoolean("${prefix}ipv6_leak", cfg.ipv6Leak)
        settings.putBoolean("${prefix}strict_kill_switch", cfg.strictKillSwitch)
        val cleanTheme = cfg.appTheme.ifBlank { "default" }
        settings.putString("${prefix}app_theme", cleanTheme)
        if (prefix.isEmpty()) {
            settings.putString("app_theme_pref", cleanTheme)
        }
    }

    fun resetToDefaults() {
        val defaultConfig = AetherConfig()
        updateConfig(defaultConfig)
        LogRepository.i("System reset: All settings restored to factory defaults")
    }

    private fun sanitizeConfigForBackup(cfg: AetherConfig, themeOverride: String? = null): AetherConfig {
        val normalizedProfiles = when {
            cfg.customWgProfiles.isNotEmpty() -> cfg.customWgProfiles
            cfg.customWgConfig.isValid() -> listOf(cfg.customWgConfig)
            else -> emptyList()
        }
        val normalizedActiveWg = when {
            cfg.customWgConfig.isValid() -> cfg.customWgConfig
            normalizedProfiles.isNotEmpty() -> normalizedProfiles.first()
            else -> cfg.customWgConfig
        }
        return cfg.copy(
            appTheme = themeOverride?.ifBlank { null } ?: cfg.appTheme.ifBlank { "default" },
            customWgConfig = normalizedActiveWg,
            customWgProfiles = normalizedProfiles,
            // Exclude Firefox/Proton account credentials from backups while retaining non-credential prefs and WG tunnels.
            firefoxVpnAccount = "",
            firefoxVpnToken = ""
        )
    }

    private fun mergeRestoredConfig(
        restored: AetherConfig,
        preservedAccount: String,
        preservedToken: String,
        restoredTheme: String
    ): AetherConfig {
        val normalizedProfiles = when {
            restored.customWgProfiles.isNotEmpty() -> restored.customWgProfiles
            restored.customWgConfig.isValid() -> listOf(restored.customWgConfig)
            else -> emptyList()
        }
        val normalizedActiveWg = when {
            restored.customWgConfig.isValid() -> restored.customWgConfig
            normalizedProfiles.isNotEmpty() -> normalizedProfiles.first()
            else -> restored.customWgConfig
        }
        return enforceWireGuardConstraints(
            restored.copy(
                appTheme = restoredTheme,
                customWgConfig = normalizedActiveWg,
                customWgProfiles = normalizedProfiles,
                firefoxVpnAccount = preservedAccount,
                firefoxVpnToken = preservedToken
            )
        )
    }

    fun getFullConfigJson(): String {
        val liveTheme = settings.getString("app_theme_pref", _config.value.appTheme)
            .ifBlank { _config.value.appTheme }
            .ifBlank { "default" }
        val activeSanitized = sanitizeConfigForBackup(_config.value, themeOverride = liveTheme)
        val manualSanitized = sanitizeConfigForBackup(loadManualConfig(), themeOverride = liveTheme)
        val protocolMap = linkedMapOf<String, AetherConfig>()
        for (proto in AetherProtocol.entries) {
            if (settings.getBoolean("protocol_${proto.name}_initialized", false)) {
                protocolMap[proto.name] = sanitizeConfigForBackup(
                    loadProtocolSettings(proto, activeSanitized),
                    themeOverride = liveTheme
                )
            }
        }
        val cachedRegions = settings.getString("psiphon_egress_regions_cache", "")
            .split(",")
            .map { it.trim().uppercase() }
            .filter { it.matches(Regex("^[A-Z]{2}$")) }
            .distinct()
            .sorted()
        val backup = AetherFullBackup(
            backupVersion = 2,
            activeConfig = activeSanitized,
            manualConfig = manualSanitized,
            protocolConfigs = protocolMap,
            speedTestConfig = SpeedTestRepository.exportConfig(settings),
            dnsBenchmark = DnsBenchmarkRepository.exportBackup(settings),
            appTheme = liveTheme,
            psiphonEgressRegions = cachedRegions
        )
        return backupJson.encodeToString(backup)
    }

    fun restoreFullConfig(json: String): Boolean = restoreFullConfigWithDiagnostics(json).success

    fun restoreFullConfigWithDiagnostics(json: String): BackupRestoreResult {
        val cleanJson = json.removePrefix("\uFEFF").trim()
        val byteLen = cleanJson.length
        if (cleanJson.isEmpty()) {
            LogRepository.w("[Backup] Restore rejected at stage=validate_input: empty payload", "Backup")
            return BackupRestoreResult(false, stage = "validate_input", errorType = "EmptyInput", errorMessage = "Backup file is empty")
        }
        if (byteLen > 4 * 1024 * 1024) {
            LogRepository.w("[Backup] Restore rejected at stage=validate_input: oversized payload (chars=$byteLen)", "Backup")
            return BackupRestoreResult(false, stage = "validate_input", errorType = "PayloadTooLarge", errorMessage = "Backup file exceeds 4 MB limit")
        }

        val root = try {
            val elem = backupJson.parseToJsonElement(cleanJson)
            if (elem !is JsonObject) {
                LogRepository.w("[Backup] Restore rejected at stage=parse_json: root is not JsonObject (chars=$byteLen)", "Backup")
                return BackupRestoreResult(false, stage = "parse_json", errorType = "InvalidRootType", errorMessage = "Backup root must be a JSON object")
            }
            elem
        } catch (t: Exception) {
            LogRepository.w("[Backup] Restore failed at stage=parse_json: ${t::class.simpleName} (chars=$byteLen)", "Backup")
            return BackupRestoreResult(false, stage = "parse_json", errorType = t::class.simpleName ?: "JsonParseError", errorMessage = "Malformed backup JSON")
        }

        val declaredVersion = root["backupVersion"]?.let { vElem ->
            val parsed = (vElem as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                ?: (vElem as? JsonPrimitive)?.intOrNull
            if (parsed == null) {
                LogRepository.w("[Backup] Restore rejected at stage=validate_version: non-numeric backupVersion", "Backup")
                return BackupRestoreResult(false, stage = "validate_version", errorType = "InvalidVersion", errorMessage = "Invalid backup version field")
            }
            if (parsed < 1 || parsed > 2) {
                LogRepository.w("[Backup] Restore rejected at stage=validate_version: unsupported backupVersion=$parsed", "Backup")
                return BackupRestoreResult(false, stage = "validate_version", errorType = "UnsupportedVersion", errorMessage = "Unsupported backup version: v$parsed", backupVersion = parsed)
            }
            parsed
        }

        val hasActiveConfigObj = root.containsKey("activeConfig") && root["activeConfig"] is JsonObject
        val backup = try {
            if (root.containsKey("activeConfig")) {
                if (!hasActiveConfigObj) {
                    LogRepository.w("[Backup] Restore rejected at stage=validate_schema: activeConfig is not an object", "Backup")
                    return BackupRestoreResult(false, stage = "validate_schema", errorType = "InvalidSchema", errorMessage = "Invalid backup activeConfig structure", backupVersion = declaredVersion)
                }
                val activeObj = root["activeConfig"]!!.jsonObject
                if (activeObj.isEmpty()) {
                    LogRepository.w("[Backup] Restore rejected at stage=validate_schema: activeConfig is empty", "Backup")
                    return BackupRestoreResult(false, stage = "validate_schema", errorType = "IncompleteBackup", errorMessage = "Backup activeConfig is empty", backupVersion = declaredVersion)
                }
                val manualElem = root["manualConfig"]
                if (manualElem != null && manualElem !is kotlinx.serialization.json.JsonNull && manualElem !is JsonObject) {
                    LogRepository.w("[Backup] Restore rejected at stage=validate_schema: manualConfig is not an object", "Backup")
                    return BackupRestoreResult(false, stage = "validate_schema", errorType = "InvalidSchema", errorMessage = "Invalid backup manualConfig structure", backupVersion = declaredVersion)
                }
                val protoMapElem = root["protocolConfigs"]
                if (protoMapElem != null && protoMapElem !is kotlinx.serialization.json.JsonNull && protoMapElem !is JsonObject) {
                    LogRepository.w("[Backup] Restore rejected at stage=validate_schema: protocolConfigs is not an object", "Backup")
                    return BackupRestoreResult(false, stage = "validate_schema", errorType = "InvalidSchema", errorMessage = "Invalid backup protocolConfigs structure", backupVersion = declaredVersion)
                }
                backupJson.decodeFromString<AetherFullBackup>(cleanJson)
            } else {
                val hasKnownLegacyKey = listOf(
                    "protocol", "presetId", "socksPort", "routingRules",
                    "customWgConfig", "customWgProfiles", "connectionMode", "exitNodeMode"
                ).any { root.containsKey(it) }
                if (!hasKnownLegacyKey) {
                    LogRepository.w("[Backup] Restore rejected at stage=validate_schema: unrecognized backup keys", "Backup")
                    return BackupRestoreResult(false, stage = "validate_schema", errorType = "UnrecognizedSchema", errorMessage = "File does not contain recognized AetherST backup fields")
                }
                val legacyCfg = backupJson.decodeFromString<AetherConfig>(cleanJson)
                AetherFullBackup(
                    backupVersion = declaredVersion ?: 1,
                    activeConfig = legacyCfg,
                    appTheme = legacyCfg.appTheme
                )
            }
        } catch (t: Exception) {
            LogRepository.w("[Backup] Restore failed at stage=decode_backup: ${t::class.simpleName} (version=${declaredVersion ?: "legacy"})", "Backup")
            return BackupRestoreResult(false, stage = "decode_backup", errorType = t::class.simpleName ?: "DecodeError", errorMessage = "Incompatible or corrupt backup data", backupVersion = declaredVersion)
        }

        val validationError = validateBackupSemantics(backup, hasActiveConfigObj)
        if (validationError != null) {
            LogRepository.w("[Backup] Restore rejected at stage=validate_semantics: $validationError (version=${backup.backupVersion})", "Backup")
            return BackupRestoreResult(false, stage = "validate_semantics", errorType = "ValidationError", errorMessage = validationError, backupVersion = backup.backupVersion)
        }

        // Prepare restored objects before touching live state
        val preservedFfAccount = _config.value.firefoxVpnAccount
        val preservedFfToken = _config.value.firefoxVpnToken
        val resolvedTheme = backup.appTheme.ifBlank { backup.activeConfig.appTheme }.ifBlank { "default" }
        val restoredActive = mergeRestoredConfig(
            restored = backup.activeConfig,
            preservedAccount = preservedFfAccount,
            preservedToken = preservedFfToken,
            restoredTheme = resolvedTheme
        )
        val restoredManual = backup.manualConfig?.let {
            mergeRestoredConfig(
                restored = it,
                preservedAccount = preservedFfAccount,
                preservedToken = preservedFfToken,
                restoredTheme = resolvedTheme
            )
        } ?: restoredActive
        val preparedProtocolConfigs = if (hasActiveConfigObj) {
            backup.protocolConfigs.mapNotNull { (protoName, protoCfg) ->
                val proto = AetherProtocol.entries.find { it.name == protoName } ?: return@mapNotNull null
                proto to mergeRestoredConfig(
                    restored = protoCfg.copy(protocol = proto),
                    preservedAccount = preservedFfAccount,
                    preservedToken = preservedFfToken,
                    restoredTheme = resolvedTheme
                )
            }
        } else {
            emptyList()
        }

        // Snapshot live state for atomic rollback on any persistence/refresh error
        val prevActive = _config.value
        val prevManual = loadManualConfig()
        val prevThemePref = settings.getString("app_theme_pref", prevActive.appTheme)
        val prevProtocolInitialized = AetherProtocol.entries.associateWith {
            settings.getBoolean("protocol_${it.name}_initialized", false)
        }
        val prevProtocolConfigs = prevProtocolInitialized
            .filterValues { it }
            .keys
            .associateWith { loadProtocolSettings(it, prevActive) }
        val prevSpeedTest = SpeedTestRepository.exportConfig(settings)
        val prevDnsBench = DnsBenchmarkRepository.exportBackup(settings)
        val prevEgressCache = settings.getString("psiphon_egress_regions_cache", "")
        val prevAppLog = LogRepository.currentAppLogLevel
        val prevCoreLog = LogRepository.currentCoreLogLevel

        return try {
            if (hasActiveConfigObj) {
                for (proto in AetherProtocol.entries) {
                    if (proto != restoredActive.protocol && !backup.protocolConfigs.containsKey(proto.name)) {
                        settings.putBoolean("protocol_${proto.name}_initialized", false)
                    }
                }
                preparedProtocolConfigs.forEach { (_, mergedProto) ->
                    saveProtocolSettings(mergedProto)
                }
            }
            saveProtocolSettings(restoredActive)
            saveToSettings("manual_", restoredManual)
            saveToSettings("", restoredActive)

            backup.speedTestConfig?.let { SpeedTestRepository.restoreConfig(it, settings) }
            backup.dnsBenchmark?.let { DnsBenchmarkRepository.restoreBackup(it, settings) }
            if (backup.psiphonEgressRegions.isNotEmpty()) {
                cacheEgressRegions(backup.psiphonEgressRegions)
            }

            LogRepository.currentAppLogLevel = restoredActive.appLogLevel
            LogRepository.currentCoreLogLevel = restoredActive.coreLogLevel
            _config.value = restoredActive
            LogRepository.i("Full configuration restored from backup successfully (v${backup.backupVersion})", "Backup")
            BackupRestoreResult(true, stage = "complete", backupVersion = backup.backupVersion)
        } catch (t: Exception) {
            LogRepository.e("[Backup] Restore failed at stage=apply_atomic (${t::class.simpleName}); rolling back to previous configuration", "Backup")
            runCatching {
                prevProtocolInitialized.forEach { (proto, wasInit) ->
                    if (wasInit) {
                        prevProtocolConfigs[proto]?.let { saveProtocolSettings(it) }
                    } else {
                        settings.putBoolean("protocol_${proto.name}_initialized", false)
                    }
                }
                saveToSettings("manual_", prevManual)
                saveToSettings("", prevActive)
                settings.putString("app_theme_pref", prevThemePref)
                SpeedTestRepository.restoreConfig(prevSpeedTest, settings)
                DnsBenchmarkRepository.restoreBackup(prevDnsBench, settings)
                settings.putString("psiphon_egress_regions_cache", prevEgressCache)
                LogRepository.currentAppLogLevel = prevAppLog
                LogRepository.currentCoreLogLevel = prevCoreLog
                _config.value = prevActive
            }
            BackupRestoreResult(
                false,
                stage = "apply_atomic",
                errorType = t::class.simpleName ?: "ApplyError",
                errorMessage = "Restore failed while applying settings; previous configuration preserved",
                backupVersion = backup.backupVersion
            )
        }
    }

    private fun validateBackupSemantics(backup: AetherFullBackup, isV2: Boolean): String? {
        if (backup.backupVersion !in 1..2) {
            return "Unsupported backup version: v${backup.backupVersion}"
        }
        fun validateConfigEntry(label: String, cfg: AetherConfig): String? {
            val sPort = cfg.socksPort.trim().toIntOrNull()
            if (sPort == null || sPort !in 1..65535) return "$label has invalid SOCKS port"
            val hPort = cfg.httpPort.trim().toIntOrNull()
            if (hPort == null || hPort !in 1..65535) return "$label has invalid HTTP port"
            if (cfg.mtu !in 576..9000) return "$label has out-of-range MTU (${cfg.mtu})"
            if (cfg.customSocks5Port !in 1..65535) return "$label has invalid custom SOCKS5 port"
            if (cfg.firefoxVpnPort !in 1..65535) return "$label has invalid Firefox VPN port"
            if (cfg.hotspotSocksPort !in 1..65535) return "$label has invalid Hotspot SOCKS5 port"
            return null
        }
        validateConfigEntry("activeConfig", backup.activeConfig)?.let { return it }
        backup.manualConfig?.let { validateConfigEntry("manualConfig", it) }?.let { return it }
        if (isV2) {
            for ((name, cfg) in backup.protocolConfigs) {
                if (AetherProtocol.entries.none { it.name == name }) {
                    return "Unknown protocol entry '$name' in protocolConfigs"
                }
                validateConfigEntry("protocolConfigs[$name]", cfg)?.let { return it }
            }
        }
        return null
    }

    fun applyPreset(presetId: String) {
        val current = _config.value
        if (presetId == "custom") {
            val manualRaw = loadManualConfig()
            if (current.protocol != manualRaw.protocol) {
                saveProtocolSettings(current)
            }
            val manual = enforceWireGuardConstraints(manualRaw)
            saveToSettings("", manual)
            saveProtocolSettings(manual)
            LogRepository.i("Configuration profile applied: custom")
            LogRepository.currentAppLogLevel = manual.appLogLevel
            LogRepository.currentCoreLogLevel = manual.coreLogLevel
            _config.value = manual
            return
        }
        val targetProtocol = when (presetId) {
            "turbo", "thorough", "mci" -> AetherProtocol.MASQUE
            "gaming", "irancell" -> AetherProtocol.GOOL
            "stealth" -> AetherProtocol.MIM
            "ironclad" -> AetherProtocol.WG
            else -> return
        }
        if (current.protocol != targetProtocol) {
            saveProtocolSettings(current)
        }
        val base = loadProtocolSettings(targetProtocol, current)
        var updated = when (presetId) {
            "mci" -> base.copy(
                presetId = "mci",
                protocol = AetherProtocol.MASQUE,
                noise = AetherNoise.FIREWALL,
                scanMode = AetherScanMode.BALANCED,
                perfProfile = AetherPerfProfile.MEDIUM,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                validateSecs = 20,
                keepaliveEnabled = true,
                keepalive = 15,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            "irancell" -> base.copy(
                presetId = "irancell",
                protocol = AetherProtocol.GOOL,
                noise = AetherNoise.BALANCED,
                scanMode = AetherScanMode.BALANCED,
                perfProfile = AetherPerfProfile.MEDIUM,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                goolClassic = false,
                goolNeighborEgress = true,
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            "gaming" -> base.copy(
                presetId = "gaming",
                protocol = AetherProtocol.GOOL,
                noise = AetherNoise.BALANCED,
                scanMode = AetherScanMode.TURBO,
                perfProfile = AetherPerfProfile.HIGH,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                goolClassic = false,
                goolNeighborEgress = true,
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                keepaliveEnabled = true,
                keepalive = 10,
                validateSecs = 15,
                hevUdpMode = "udp",
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                connectionMode = ConnectionMode.TUNNEL
            )
            "turbo" -> base.copy(
                presetId = "turbo",
                protocol = AetherProtocol.MASQUE,
                noise = AetherNoise.FIREWALL,
                scanMode = AetherScanMode.TURBO,
                perfProfile = AetherPerfProfile.HIGH,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                keepaliveEnabled = true,
                keepalive = 10,
                validateSecs = 15,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            "thorough" -> base.copy(
                presetId = "thorough",
                protocol = AetherProtocol.MASQUE,
                noise = AetherNoise.GFW,
                scanMode = AetherScanMode.THOROUGH,
                perfProfile = AetherPerfProfile.MEDIUM,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            "stealth" -> base.copy(
                presetId = "stealth",
                protocol = AetherProtocol.MIM,
                noise = AetherNoise.FIREWALL,
                scanMode = AetherScanMode.STEALTH,
                perfProfile = AetherPerfProfile.MEDIUM,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                mimEnabled = true,
                mimScan = true,
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1240,
                keepaliveEnabled = true,
                keepalive = 20,
                validateSecs = 20,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            "ironclad" -> base.copy(
                presetId = "ironclad",
                protocol = AetherProtocol.WG,
                noise = AetherNoise.GFW,
                scanMode = AetherScanMode.IRONCLAD,
                perfProfile = AetherPerfProfile.MEDIUM,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                tlsGroups = "",
                mtu = 1280,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                dnsEnabled = true,
                dnsList = "1.1.1.1,8.8.8.8",
                hevUdpMode = "udp",
                connectionMode = ConnectionMode.TUNNEL
            )
            else -> current
        }
        updated = enforceWireGuardConstraints(updated)
        LogRepository.i("Configuration profile applied: $presetId")
        saveToSettings("", updated)
        saveProtocolSettings(updated)
        saveToSettings("manual_", updated)
        LogRepository.currentAppLogLevel = updated.appLogLevel
        LogRepository.currentCoreLogLevel = updated.coreLogLevel
        _config.value = updated
    }

    private fun saveProtocolSettings(cfg: AetherConfig) {
        val p = "protocol_${cfg.protocol.name}_"
        settings.putString("${p}noise", cfg.noise.name)
        settings.putString("${p}scan_mode", cfg.scanMode.name)
        settings.putString("${p}ip_mode", cfg.ipMode.name)
        settings.putBoolean("${p}ech_enabled", cfg.echEnabled)
        settings.putBoolean("${p}http_proxy_enabled", cfg.httpProxyEnabled)
        settings.putString("${p}http_version", cfg.httpVersion.name)
        settings.putBoolean("${p}h2_mode", cfg.h2Mode)
        settings.putBoolean("${p}h2_fragment", cfg.h2Fragment)
        settings.putString("${p}fragment_size", cfg.fragmentSize)
        settings.putString("${p}fragment_delay", cfg.fragmentDelay)
        settings.putBoolean("${p}no_data_check", cfg.noDataCheck)
        settings.putBoolean("${p}quick_reconnect", cfg.quickReconnect)
        settings.putString("${p}peer", cfg.peer)
        settings.putString("${p}wg_peer", cfg.wgPeer)
        settings.putString("${p}warp_account", cfg.warpAccount)
        settings.putBoolean("${p}auto_warp_scan", cfg.autoWarpScan)
        settings.putInt("${p}auto_warp_scan_max_ms", cfg.autoWarpScanMaxMs)
        settings.putString("${p}wiw_outer", cfg.wiwOuter)
        settings.putString("${p}wiw_inner", cfg.wiwInner)
        settings.putBoolean("${p}wiw_scan", cfg.wiwScan)
        settings.putBoolean("${p}gool_classic", cfg.goolClassic)
        settings.putBoolean("${p}gool_neighbor_egress", cfg.goolNeighborEgress)
        settings.putString("${p}masque_sni", cfg.masqueSni)
        settings.putInt("${p}masque_mtu", cfg.masqueMtu.coerceIn(0, 9000))
        settings.putInt("${p}netstack_tcp_rx", cfg.netstackTcpRx.coerceIn(0, 67108864))
        settings.putInt("${p}netstack_tcp_tx", cfg.netstackTcpTx.coerceIn(0, 67108864))
        settings.putBoolean("${p}keepalive_enabled", cfg.keepaliveEnabled)
        settings.putInt("${p}keepalive", cfg.keepalive)
        settings.putInt("${p}validate_secs", cfg.validateSecs)
        settings.putInt("${p}reconnect_secs", cfg.reconnectSecs)
        settings.putInt("${p}wg_endpoint_cooldown_secs", cfg.wgEndpointCooldownSecs)
        settings.putBoolean("${p}no_profile_retry", cfg.noProfileRetry)
        settings.putString("${p}tls_groups", cfg.tlsGroups)
        settings.putInt("${p}mtu", cfg.mtu)
        settings.putString("${p}team_name", cfg.teamName)
        settings.putString("${p}access_email", cfg.accessEmail)
        settings.putString("${p}access_id", cfg.accessId)
        settings.putString("${p}access_secret", cfg.accessSecret)
        settings.putString("${p}access_token", cfg.accessToken)
        settings.putBoolean("${p}zt_stay_signed_in", cfg.ztStaySignedIn)
        settings.putString("${p}zt_token_expiry", cfg.ztTokenExpiry.toString())
        settings.putBoolean("${p}use_gateway", cfg.useGateway)
        settings.putString("${p}upstream_proxy", cfg.upstreamProxy)
        settings.putBoolean("${p}upstream_proxy_enabled", cfg.upstreamProxyEnabled)
        settings.putBoolean("${p}route_sniffing", cfg.routeSniffing)
        settings.putInt("${p}sniffing_timeout_ms", cfg.sniffingTimeoutMs)
        settings.putBoolean("${p}reprovision", cfg.reprovision)
        settings.putBoolean("${p}initialized", true)
    }

    private fun protocolDefaults(base: AetherConfig, protocol: AetherProtocol): AetherConfig {
        return when (protocol) {
            AetherProtocol.MASQUE -> base.copy(
                protocol = protocol,
                noise = AetherNoise.FIREWALL,
                scanMode = AetherScanMode.TURBO,
                ipMode = AetherIpMode.AUTO,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                quickReconnect = true,
                peer = "",
                wgPeer = "",
                wiwOuter = "",
                wiwInner = "",
                wiwScan = true,
                goolClassic = false,
                masqueMtu = 0,
                netstackTcpRx = 0,
                netstackTcpTx = 0,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                reconnectSecs = 2,
                wgEndpointCooldownSecs = 300,
                noProfileRetry = false,
                tlsGroups = "",
                mtu = 1280
            )
            AetherProtocol.WG -> base.copy(
                protocol = protocol,
                noise = AetherNoise.BALANCED,
                scanMode = AetherScanMode.BALANCED,
                ipMode = AetherIpMode.AUTO,
                echEnabled = false,
                httpProxyEnabled = true,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                quickReconnect = true,
                peer = "",
                wgPeer = "",
                wiwOuter = "",
                wiwInner = "",
                wiwScan = true,
                goolClassic = false,
                masqueMtu = 0,
                netstackTcpRx = 0,
                netstackTcpTx = 0,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                reconnectSecs = 2,
                wgEndpointCooldownSecs = 300,
                noProfileRetry = false,
                tlsGroups = "",
                mtu = 1440
            )
            AetherProtocol.GOOL -> base.copy(
                protocol = protocol,
                noise = AetherNoise.BALANCED,
                scanMode = AetherScanMode.TURBO,
                ipMode = AetherIpMode.AUTO,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                noDataCheck = false,
                quickReconnect = true,
                peer = "",
                wgPeer = "",
                wiwOuter = "",
                wiwInner = "",
                wiwScan = true,
                goolClassic = false,
                goolNeighborEgress = true,
                masqueMtu = 0,
                netstackTcpRx = 0,
                netstackTcpTx = 0,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                reconnectSecs = 2,
                wgEndpointCooldownSecs = 300,
                noProfileRetry = false,
                tlsGroups = "",
                mtu = 1240
            )
            AetherProtocol.MIM -> base.copy(
                protocol = protocol,
                noise = AetherNoise.FIREWALL,
                scanMode = AetherScanMode.TURBO,
                ipMode = AetherIpMode.IPV4,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = true,
                fragmentSize = "30-60",
                fragmentDelay = "5-15",
                masqueSni = "www.cloudflare.com",
                mimEnabled = true,
                mimOuter = "",
                mimInner = "",
                mimScan = true,
                noDataCheck = false,
                quickReconnect = true,
                peer = "",
                wgPeer = "",
                wiwOuter = "",
                wiwInner = "",
                wiwScan = true,
                goolClassic = false,
                masqueMtu = 0,
                netstackTcpRx = 0,
                netstackTcpTx = 0,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 15,
                reconnectSecs = 2,
                wgEndpointCooldownSecs = 300,
                noProfileRetry = false,
                tlsGroups = "",
                mtu = 1240
            )
            AetherProtocol.ZERO_TRUST -> base.copy(
                protocol = protocol,
                noise = AetherNoise.OFF,
                scanMode = AetherScanMode.BALANCED,
                ipMode = AetherIpMode.AUTO,
                echEnabled = false,
                httpProxyEnabled = false,
                httpVersion = MasqueHttpVersion.H2,
                h2Mode = true,
                h2Fragment = false,
                fragmentSize = "16-32",
                fragmentDelay = "2-10",
                noDataCheck = false,
                quickReconnect = true,
                peer = "",
                wgPeer = "",
                wiwOuter = "",
                wiwInner = "",
                wiwScan = true,
                masqueMtu = 0,
                netstackTcpRx = 0,
                netstackTcpTx = 0,
                keepaliveEnabled = true,
                keepalive = 15,
                validateSecs = 20,
                reconnectSecs = 2,
                wgEndpointCooldownSecs = 300,
                noProfileRetry = false,
                tlsGroups = "",
                mtu = 1420
            )
        }
    }

    private fun loadProtocolSettings(protocol: AetherProtocol, base: AetherConfig): AetherConfig {
        val p = "protocol_${protocol.name}_"
        if (!settings.getBoolean("${p}initialized", false)) {
            return protocolDefaults(base, protocol)
        }
        return base.copy(
            protocol = protocol,
            noise = runCatching { AetherNoise.valueOf(settings.getString("${p}noise", "")) }.getOrDefault(base.noise),
            scanMode = runCatching { AetherScanMode.valueOf(settings.getString("${p}scan_mode", "")) }.getOrDefault(base.scanMode),
            ipMode = runCatching { AetherIpMode.valueOf(settings.getString("${p}ip_mode", "")) }.getOrDefault(base.ipMode),
            echEnabled = settings.getBoolean("${p}ech_enabled", false),
            httpProxyEnabled = settings.getBoolean("${p}http_proxy_enabled", base.httpProxyEnabled),
            httpVersion = runCatching { MasqueHttpVersion.valueOf(settings.getString("${p}http_version", MasqueHttpVersion.H2.name)) }.getOrDefault(MasqueHttpVersion.H2),
            h2Mode = settings.getBoolean("${p}h2_mode", true),
            h2Fragment = settings.getBoolean("${p}h2_fragment", false),
            fragmentSize = settings.getString("${p}fragment_size", "16-32"),
            fragmentDelay = settings.getString("${p}fragment_delay", "2-10"),
            masqueSni = settings.getString("${p}masque_sni", "consumer-masque.cloudflareclient.com").ifBlank { "consumer-masque.cloudflareclient.com" },
            noDataCheck = settings.getBoolean("${p}no_data_check", false),
            quickReconnect = settings.getBoolean("${p}quick_reconnect", true),
            peer = settings.getString("${p}peer", ""),
            wgPeer = settings.getString("${p}wg_peer", ""),
            warpAccount = settings.getString("${p}warp_account", ""),
            autoWarpScan = settings.getBoolean("${p}auto_warp_scan", true),
            autoWarpScanMaxMs = settings.getInt("${p}auto_warp_scan_max_ms", 70),
            wiwOuter = settings.getString("${p}wiw_outer", ""),
            wiwInner = settings.getString("${p}wiw_inner", ""),
            wiwScan = settings.getBoolean("${p}wiw_scan", true),
            goolClassic = settings.getBoolean("${p}gool_classic", false),
            goolNeighborEgress = settings.getBoolean("${p}gool_neighbor_egress", true),
            masqueMtu = settings.getInt("${p}masque_mtu", 0),
            netstackTcpRx = settings.getInt("${p}netstack_tcp_rx", 0),
            netstackTcpTx = settings.getInt("${p}netstack_tcp_tx", 0),
            keepaliveEnabled = settings.getBoolean("${p}keepalive_enabled", true),
            keepalive = settings.getInt("${p}keepalive", 5),
            validateSecs = settings.getInt("${p}validate_secs", 10),
            reconnectSecs = settings.getInt("${p}reconnect_secs", 2),
            wgEndpointCooldownSecs = settings.getInt("${p}wg_endpoint_cooldown_secs", 300),
            noProfileRetry = settings.getBoolean("${p}no_profile_retry", false),
            tlsGroups = settings.getString("${p}tls_groups", ""),
            mtu = settings.getInt("${p}mtu", 1100),
            teamName = settings.getString("${p}team_name", ""),
            accessEmail = settings.getString("${p}access_email", ""),
            accessId = settings.getString("${p}access_id", ""),
            accessSecret = settings.getString("${p}access_secret", ""),
            accessToken = settings.getString("${p}access_token", ""),
            ztStaySignedIn = settings.getBoolean("${p}zt_stay_signed_in", true),
            ztTokenExpiry = settings.getString("${p}zt_token_expiry", "0").toLongOrNull() ?: 0,
            useGateway = settings.getBoolean("${p}use_gateway", false),
            upstreamProxy = settings.getString("${p}upstream_proxy", ""),
            upstreamProxyEnabled = settings.getBoolean("${p}upstream_proxy_enabled", false),
            routeSniffing = settings.getBoolean("${p}route_sniffing", true),
            sniffingTimeoutMs = settings.getInt("${p}sniffing_timeout_ms", 100),
            reprovision = settings.getBoolean("${p}reprovision", true)
        )
    }
}
