package io.github.immaghzbad.aetherst.shared.model

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64

/**
 * A Layer-2 exit profile described by a share link (vless://, vmess://, trojan://, ss://,
 * hysteria2:///hy2://, tuic://). The sing-box outbound JSON is computed once at import time
 * ([outboundJson]) so starting a connection does not need to parse the link again.
 */
@Serializable
data class SingBoxProxyProfile(
    val id: String = "",
    val name: String = "",
    val protocol: String = "",
    val host: String = "",
    val port: Int = 0,
    val rawLink: String = "",
    val outboundJson: String = "",
    val lastPingMs: Long = -1L
) {
    fun isValid(): Boolean = protocol.isNotBlank() && host.isNotBlank() && port in 1..65535 && outboundJson.isNotBlank()

    /** Outbound object without the [detour] field (which is added when the config is built). */
    fun outboundObject(): JsonObject? = SingBoxProxyLinks.parseOutbound(outboundJson)

    /** TCP-based outbounds can dial through the Layer-1 SOCKS5 outbound; QUIC ones go direct. */
    fun supportsLayer1Detour(): Boolean = protocol in setOf("vless", "vmess", "trojan", "shadowsocks")
}

object SingBoxProxyLinks {

    val SUPPORTED_PROTOCOLS: List<String> = listOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic")

    fun parse(link: String): SingBoxProxyProfile? {
        val trimmed = link.trim()
        val scheme = trimmed.substringBefore("://", "").lowercase()
        if (scheme.isEmpty()) return null
        return runCatching {
            when (scheme) {
                "vless" -> parseVless(trimmed)
                "vmess" -> parseVmess(trimmed)
                "trojan" -> parseTrojan(trimmed)
                "ss" -> parseShadowsocks(trimmed)
                "hysteria2", "hy2" -> parseHysteria2(trimmed)
                "tuic" -> parseTuic(trimmed)
                else -> null
            }
        }.getOrNull()
    }

    fun parseBatch(text: String): List<SingBoxProxyProfile> =
        text.split('\n', '\r', ' ', '\t', ',')
            .map { it.trim() }
            .filter { it.contains("://") }
            .mapNotNull { parse(it) }
            .distinctBy { it.rawLink }

    /**
     * Subscription bodies are usually a base64 blob of newline-separated links; plain-text bodies
     * are returned unchanged. Tries standard/URL-safe base64 with or without padding.
     */
    fun decodeSubscriptionBody(body: String): String {
        val trimmed = body.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.contains("://")) return trimmed
        val decoded = decodeBase64(trimmed) ?: return trimmed
        return if (decoded.contains("://")) decoded else trimmed
    }

    fun parseOutbound(json: String): JsonObject? {
        val trimmed = json.trim()
        if (!trimmed.startsWith("{")) return null
        return runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(trimmed) as? JsonObject
        }.getOrNull()
    }

    /**
     * Builds the complete sing-box config: local SOCKS5 inbound -> profile outbound.
     *
     * When [chainViaLayer1] is true (the default), TCP-based outbounds carry a `detour` to a
     * `layer1` SOCKS5 outbound pointing at the primary tunnel so the proxy server never sees the
     * real client IP. When false the profile dials its server directly (how a normal Xray/VLESS
     * client behaves); this is used as a fallback when the chained path cannot establish.
     */
    fun buildSingBoxConfig(
        listenPort: Int,
        primarySocksHost: String,
        primarySocksPort: Int,
        profile: SingBoxProxyProfile,
        chainViaLayer1: Boolean = true,
        sniOverride: String? = null
    ): String? {
        val baseOutbound = profile.outboundObject() ?: return null
        // Optional alternate TLS server name (e.g. the link's `host` parameter) for retries.
        val outbound = if (sniOverride.isNullOrBlank()) baseOutbound else withServerName(baseOutbound, sniOverride)
        val useDetour = chainViaLayer1 && profile.supportsLayer1Detour()
        val outbounds = buildJsonArray {
            add(buildJsonObject {
                outbound.forEach { (key, value) ->
                    if (key == "detour" || key == "tag") return@forEach
                    put(key, value)
                }
                if (useDetour) put("detour", "layer1")
                put("tag", "proxy")
            })
            if (useDetour) {
                add(buildJsonObject {
                    put("type", "socks")
                    put("tag", "layer1")
                    put("server", primarySocksHost)
                    put("server_port", primarySocksPort)
                    put("version", "5")
                })
            }
            add(buildJsonObject {
                put("type", "direct")
                put("tag", "direct")
            })
        }
        val config = buildJsonObject {
            putJsonObject("log") {
                // "info" (same as the WireGuard exit) keeps connection attempts and per-outbound
                // errors visible in the app log when a profile cannot reach its server.
                put("level", "info")
                put("timestamp", true)
            }
            putJsonObject("dns") {
                put("servers", buildJsonArray {
                    add(buildJsonObject {
                        put("type", "local")
                        put("tag", "dns-local")
                    })
                })
                put("final", "dns-local")
            }
            // SOCKS5-only inbound: an HTTP inbound on listenPort-1 could collide with other
            // Layer-2 exit listeners (e.g. the custom SOCKS5 relay's default port) and nothing
            // consumes an HTTP port for this exit.
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "socks")
                    put("tag", "socks-proxy-exit-in")
                    put("listen", "127.0.0.1")
                    put("listen_port", listenPort)
                })
            })
            put("outbounds", outbounds)
            putJsonObject("route") {
                put("default_domain_resolver", "dns-local")
                put("final", "proxy")
            }
        }
        return config.toString()
    }

    /** Returns a copy of [outbound] whose TLS `server_name` is replaced with [serverName]. */
    private fun withServerName(outbound: JsonObject, serverName: String): JsonObject {
        val tls = outbound["tls"] as? JsonObject ?: return outbound
        val patchedTls = JsonObject(tls.toMutableMap().apply { put("server_name", JsonPrimitive(serverName)) })
        return JsonObject(outbound.toMutableMap().apply { put("tls", patchedTls) })
    }

    /** TLS `server_name` of the outbound, or null when TLS is not enabled. */
    fun tlsServerName(outbound: JsonObject): String? {
        val tls = outbound["tls"] as? JsonObject ?: return null
        return (tls["server_name"] as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
    }

    /**
     * Alternate TLS server name taken from the transport's `Host` header (WS/CDN `host` link
     * parameter) when it differs from the configured TLS `server_name`. CDN-fronted links want
     * this value as SNI, while plain relays want the server address that is already configured;
     * the tunnel tries the configured one first and this value as a fallback.
     */
    fun suggestedAltSni(outbound: JsonObject): String? {
        val transport = outbound["transport"] as? JsonObject ?: return null
        val type = (transport["type"] as? JsonPrimitive)?.contentOrNull
        val hostHeader = when (type) {
            "ws" -> ((transport["headers"] as? JsonObject)?.get("Host") as? JsonPrimitive)?.contentOrNull
            "http", "httpupgrade" -> when (val hostValue = transport["host"]) {
                is JsonPrimitive -> hostValue.contentOrNull
                is kotlinx.serialization.json.JsonArray -> (hostValue.firstOrNull() as? JsonPrimitive)?.contentOrNull
                else -> null
            }
            else -> null
        }?.substringBefore(",")?.trim()?.takeIf { it.isNotBlank() } ?: return null
        val current = tlsServerName(outbound)
        return if (hostHeader.equals(current, ignoreCase = true)) null else hostHeader
    }

    /**
     * Human-readable outbound description for logs with all credentials masked
     * (uuid/password/public_key/short_id), so the user's link secrets never reach the log file.
     */
    fun describeOutboundForLog(outbound: JsonObject): String {
        val masked = outbound.toMutableMap()
        for (secret in listOf("uuid", "password", "public_key", "short_id")) {
            if (masked.containsKey(secret)) masked[secret] = JsonPrimitive("***")
        }
        val tls = outbound["tls"] as? JsonObject
        if (tls != null) {
            val tlsCopy = tls.toMutableMap()
            if (tlsCopy.containsKey("reality")) {
                val reality = (tlsCopy["reality"] as? JsonObject)?.toMutableMap()
                if (reality != null) {
                    if (reality.containsKey("public_key")) reality["public_key"] = JsonPrimitive("***")
                    if (reality.containsKey("short_id")) reality["short_id"] = JsonPrimitive("***")
                    tlsCopy["reality"] = JsonObject(reality)
                }
            }
            masked["tls"] = JsonObject(tlsCopy)
        }
        return JsonObject(masked).toString()
    }

    // ---- link parsers ---------------------------------------------------------------------

    private fun parseVless(link: String): SingBoxProxyProfile? {
        val query = parseQuery(link)
        val name = fragmentName(link)
        val (userInfo, hostPort) = splitAuthority(link.substringAfter("://").substringBefore("#").substringBefore("?")) ?: return null
        val (host, port) = splitHostPort(hostPort) ?: return null
        val uuid = decode(userInfo).substringBefore(":")
        if (uuid.isBlank()) return null

        val security = query["security"].orEmpty().lowercase()
        val network = query["type"].orEmpty().lowercase().ifBlank { "tcp" }
        // Only explicit SNI fields are used by default. Falling back to `host` (the WS/CDN host
        // header) breaks links whose TLS endpoint expects the server name/address instead, so the
        // `host` value is tried separately as an alternate SNI variant when the first try fails.
        val sni = query["sni"] ?: query["serverName"] ?: query["peer"]
        val fp = query["fp"]
        val pbk = query["pbk"]
        val sid = query["sid"]
        val flow = query["flow"].orEmpty()
        val insecure = isTrue(query["allowInsecure"]) || isTrue(query["allow_insecure"]) || isTrue(query["insecure"])

        val outbound = buildJsonObject {
            put("type", "vless")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            if (flow.isNotBlank()) put("flow", flow)
            tlsObject(security, host, sni, fp, pbk, sid, insecure, query["alpn"])?.let { put("tls", it) }
            transportObject(network, query)?.let { put("transport", it) }
        }
        return buildProfile(link, name.ifBlank { "VLESS $host:$port" }, "vless", host, port, outbound)
    }

    private fun parseVmess(link: String): SingBoxProxyProfile? {
        val payload = link.substringAfter("vmess://").substringBefore("#").trim()
        val jsonText = decodeBase64(payload) ?: return null
        val obj = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(jsonText) as? JsonObject }.getOrNull() ?: return null
        fun str(key: String): String = (obj[key] as? JsonPrimitive)?.content.orEmpty()
        val host = str("add").trim()
        val port = str("port").trim().toIntOrNull() ?: return null
        val uuid = str("id").trim()
        if (host.isBlank() || uuid.isBlank()) return null
        val aid = str("aid").trim().toIntOrNull() ?: 0
        val scy = str("scy").ifBlank { "auto" }
        val net = str("net").lowercase().ifBlank { "tcp" }
        val tls = str("tls").lowercase() == "tls"
        val sni = str("sni").ifBlank { str("host") }
        val insecure = isTrue(str("allowInsecure")) || isTrue(str("insecure"))
        val query = buildMap {
            put("path", str("path"))
            put("host", str("host"))
            put("serviceName", str("path"))
            put("fp", str("fp"))
            put("alpn", str("alpn"))
        }
        val outbound = buildJsonObject {
            put("type", "vmess")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            put("alter_id", aid)
            put("security", scy)
            if (tls) tlsObject("tls", host, sni, query["fp"], null, null, insecure, query["alpn"])?.let { put("tls", it) }
            transportObject(net, query)?.let { put("transport", it) }
        }
        return buildProfile(link, str("ps").ifBlank { "VMess $host:$port" }, "vmess", host, port, outbound)
    }

    private fun parseTrojan(link: String): SingBoxProxyProfile? {
        val query = parseQuery(link)
        val name = fragmentName(link)
        val (userInfo, hostPort) = splitAuthority(link.substringAfter("://").substringBefore("#").substringBefore("?")) ?: return null
        val (host, port) = splitHostPort(hostPort) ?: return null
        val password = decode(userInfo).substringBefore(":").ifBlank { return null }
        val network = query["type"].orEmpty().lowercase().ifBlank { "tcp" }
        val sni = query["sni"] ?: query["peer"] ?: query["serverName"]
        val insecure = isTrue(query["allowInsecure"]) || isTrue(query["allow_insecure"]) || isTrue(query["insecure"])
        val outbound = buildJsonObject {
            put("type", "trojan")
            put("server", host)
            put("server_port", port)
            put("password", password)
            tlsObject("tls", host, sni, query["fp"], null, null, insecure, query["alpn"])?.let { put("tls", it) }
            transportObject(network, query)?.let { put("transport", it) }
        }
        return buildProfile(link, name.ifBlank { "Trojan $host:$port" }, "trojan", host, port, outbound)
    }

    private fun parseShadowsocks(link: String): SingBoxProxyProfile? {
        val name = fragmentName(link)
        val body = link.substringAfter("ss://").substringBefore("#").substringBefore("?")
        var method: String
        var password: String
        var host: String
        var port: Int
        val atIndex = body.lastIndexOf('@')
        if (atIndex > 0) {
            val userInfo = body.substring(0, atIndex)
            val decodedUser = decodeBase64(userInfo) ?: decode(userInfo)
            val colon = decodedUser.indexOf(':')
            if (colon <= 0) return null
            method = decodedUser.substring(0, colon)
            password = decodedUser.substring(colon + 1)
            val (h, p) = splitHostPort(body.substring(atIndex + 1)) ?: return null
            host = h
            port = p
        } else {
            val decoded = decodeBase64(body) ?: return null
            val at = decoded.lastIndexOf('@')
            if (at <= 0) return null
            val cred = decoded.substring(0, at)
            val colon = cred.indexOf(':')
            if (colon <= 0) return null
            method = cred.substring(0, colon)
            password = cred.substring(colon + 1)
            val (h, p) = splitHostPort(decoded.substring(at + 1)) ?: return null
            host = h
            port = p
        }
        if (method.isBlank() || host.isBlank()) return null
        val outbound = buildJsonObject {
            put("type", "shadowsocks")
            put("server", host)
            put("server_port", port)
            put("method", method)
            put("password", password)
        }
        return buildProfile(link, name.ifBlank { "Shadowsocks $host:$port" }, "shadowsocks", host, port, outbound)
    }

    private fun parseHysteria2(link: String): SingBoxProxyProfile? {
        val query = parseQuery(link)
        val name = fragmentName(link)
        val (userInfo, hostPort) = splitAuthority(link.substringAfter("://").substringBefore("#").substringBefore("?")) ?: return null
        val (host, port) = splitHostPort(hostPort) ?: return null
        val password = decode(userInfo).substringBefore(":")
        val sni = query["sni"] ?: query["peer"]
        val insecure = isTrue(query["insecure"]) || isTrue(query["allowInsecure"])
        val obfs = query["obfs"].orEmpty().lowercase()
        val obfsPassword = query["obfs-password"] ?: query["obfs_password"]
        val outbound = buildJsonObject {
            put("type", "hysteria2")
            put("server", host)
            put("server_port", port)
            if (password.isNotBlank()) put("password", password)
            tlsObject("tls", host, sni, query["fp"], null, null, insecure, query["alpn"])?.let { put("tls", it) }
            if (obfs == "salamander" && !obfsPassword.isNullOrBlank()) {
                putJsonObject("obfs") {
                    put("type", "salamander")
                    put("password", obfsPassword)
                }
            }
        }
        return buildProfile(link, name.ifBlank { "Hysteria2 $host:$port" }, "hysteria2", host, port, outbound)
    }

    private fun parseTuic(link: String): SingBoxProxyProfile? {
        val query = parseQuery(link)
        val name = fragmentName(link)
        val (userInfo, hostPort) = splitAuthority(link.substringAfter("://").substringBefore("#").substringBefore("?")) ?: return null
        val (host, port) = splitHostPort(hostPort) ?: return null
        val decoded = decode(userInfo)
        val colon = decoded.indexOf(':')
        val uuid = if (colon > 0) decoded.substring(0, colon) else decoded
        val password = if (colon > 0) decoded.substring(colon + 1) else ""
        if (uuid.isBlank()) return null
        val unstable = isTrue(query["allow_insecure"]) || isTrue(query["insecure"])
        val outbound = buildJsonObject {
            put("type", "tuic")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            put("password", password)
            if (query["congestion_control"]?.isNotBlank() == true) put("congestion_control", query["congestion_control"]!!)
            if (query["udp_relay_mode"]?.isNotBlank() == true) put("udp_relay_mode", query["udp_relay_mode"]!!)
            put("tls", buildJsonObject {
                put("enabled", true)
                put("server_name", query["sni"] ?: host)
                put("insecure", unstable)
                query["alpn"]?.takeIf { it.isNotBlank() }?.let { alpn ->
                    put("alpn", buildJsonArray { alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(JsonPrimitive(it)) } })
                }
            })
        }
        return buildProfile(link, name.ifBlank { "TUIC $host:$port" }, "tuic", host, port, outbound)
    }

    // ---- helpers --------------------------------------------------------------------------

    private fun buildProfile(
        rawLink: String,
        name: String,
        protocol: String,
        host: String,
        port: Int,
        outbound: JsonObject
    ) = SingBoxProxyProfile(
        id = sha256Short(rawLink),
        name = name,
        protocol = protocol,
        host = host,
        port = port,
        rawLink = rawLink,
        outboundJson = outbound.toString()
    )

    private fun tlsObject(
        security: String,
        host: String,
        sni: String?,
        fp: String?,
        pbk: String?,
        sid: String?,
        insecure: Boolean,
        alpn: String?
    ): JsonObject? {
        if (security != "tls" && security != "reality") return null
        return buildJsonObject {
            put("enabled", true)
            put("server_name", sni?.takeIf { it.isNotBlank() } ?: host)
            put("insecure", insecure)
            alpn?.takeIf { it.isNotBlank() }?.let { list ->
                put("alpn", buildJsonArray { list.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(JsonPrimitive(it)) } })
            }
            if (!fp.isNullOrBlank()) {
                putJsonObject("utls") {
                    put("enabled", true)
                    put("fingerprint", fp)
                }
            } else if (security == "reality") {
                putJsonObject("utls") {
                    put("enabled", true)
                    put("fingerprint", "chrome")
                }
            }
            if (security == "reality" && !pbk.isNullOrBlank()) {
                putJsonObject("reality") {
                    put("enabled", true)
                    put("public_key", pbk)
                    put("short_id", sid.orEmpty())
                }
            }
        }
    }

    private fun transportObject(network: String, query: Map<String, String>): JsonObject? {
        val path = query["path"].orEmpty()
        val host = query["host"].orEmpty()
        val serviceName = query["serviceName"].orEmpty().ifBlank { query["path"].orEmpty() }
        return when (network) {
            "ws" -> buildJsonObject {
                put("type", "ws")
                put("path", path.ifBlank { "/" })
                if (host.isNotBlank()) {
                    putJsonObject("headers") { put("Host", host) }
                }
            }
            "grpc" -> buildJsonObject {
                put("type", "grpc")
                put("service_name", serviceName)
            }
            "http", "h2" -> buildJsonObject {
                put("type", "http")
                put("path", path.ifBlank { "/" })
                if (host.isNotBlank()) {
                    put("host", buildJsonArray { host.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(JsonPrimitive(it)) } })
                }
            }
            "httpupgrade" -> buildJsonObject {
                put("type", "httpupgrade")
                put("path", path.ifBlank { "/" })
                if (host.isNotBlank()) put("host", host)
            }
            else -> null
        }
    }

    private fun parseQuery(link: String): Map<String, String> {
        val q = link.substringAfter('?', "").substringBefore('#')
        if (q.isEmpty()) return emptyMap()
        val result = LinkedHashMap<String, String>()
        for (pair in q.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = decode(if (idx >= 0) pair.substring(0, idx) else pair)
            val value = decode(if (idx >= 0) pair.substring(idx + 1) else "")
            result[key] = value
        }
        return result
    }

    private fun fragmentName(link: String): String {
        val frag = link.substringAfter('#', "")
        return if (frag.isBlank()) "" else decode(frag).trim()
    }

    private fun splitAuthority(authority: String): Pair<String, String>? {
        val at = authority.lastIndexOf('@')
        if (at <= 0) return null
        return authority.substring(0, at) to authority.substring(at + 1)
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int>? {
        val s = hostPort.trim().trimEnd('/')
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end <= 0) return null
            val host = s.substring(1, end)
            val rest = s.substring(end + 1)
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).substringBefore('/').toIntOrNull() ?: return null
            return host to port
        }
        val colon = s.lastIndexOf(':')
        if (colon <= 0) return null
        val port = s.substring(colon + 1).substringBefore('/').toIntOrNull() ?: return null
        return s.substring(0, colon) to port
    }

    private fun isTrue(value: String?): Boolean {
        val v = value?.trim()?.lowercase() ?: return false
        return v == "1" || v == "true" || v == "yes"
    }

    private fun decode(value: String): String = runCatching { URLDecoder.decode(value, "UTF-8") }.getOrDefault(value)

    private fun decodeBase64(value: String): String? {
        val clean = value.trim().replace('-', '+').replace('_', '/').trimEnd('=')
        if (clean.isEmpty()) return null
        return runCatching {
            val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
            String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun sha256Short(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }
}
