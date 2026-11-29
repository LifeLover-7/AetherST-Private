package io.github.immaghzbad.aetherst.shared.util

import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import java.util.UUID

object WireGuardConfigParser {

    /**
     * Parses a standard WireGuard INI-style configuration file (.conf)
     * e.g. Proton VPN, Mullvad, IVPN, Cloudflare WARP, or standard wg-quick configurations.
     * Extracts server name, country flag, PrivateKey, PublicKey, PresharedKey, IPv4 & IPv6
     * addresses, AllowedIPs, DNS, PersistentKeepalive, and Endpoint.
     */
    /**
     * Exports a profile as a standard WireGuard .conf file.
     * The private key is included because this is an explicit user-initiated export/copy action.
     */
    fun serialize(config: CustomWireGuardConfig): String {
        val addresses = listOf(config.addressV4, config.addressV6)
            .map { it.trim() }.filter { it.isNotEmpty() }.joinToString(", ")
        val allowedIps = listOf(config.allowedIpsV4, config.allowedIpsV6)
            .map { it.trim() }.filter { it.isNotEmpty() }.joinToString(", ")
        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = ${config.privateKey.trim()}")
            if (addresses.isNotEmpty()) appendLine("Address = $addresses")
            if (config.dnsServers.isNotEmpty()) appendLine("DNS = ${config.dnsServers.joinToString(", ")}")
            if (config.mtu in 576..1420) appendLine("MTU = ${config.mtu}")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${config.publicKey.trim()}")
            if (config.presharedKey.isNotBlank()) appendLine("PresharedKey = ${config.presharedKey.trim()}")
            if (allowedIps.isNotEmpty()) appendLine("AllowedIPs = $allowedIps")
            appendLine("Endpoint = ${config.endpoint.trim()}")
            if (config.persistentKeepalive > 0) appendLine("PersistentKeepalive = ${config.persistentKeepalive}")
        }
    }

    fun parse(rawText: String, fileName: String? = null): CustomWireGuardConfig {
        val cleanText = rawText.removePrefix("\uFEFF")
        var privateKey = ""
        val addressV4List = mutableListOf<String>()
        val addressV6List = mutableListOf<String>()
        val dnsList = mutableListOf<String>()
        var mtu = 1280

        var publicKey = ""
        var presharedKey = ""
        var endpoint = ""
        val allowedIpsV4List = mutableListOf<String>()
        val allowedIpsV6List = mutableListOf<String>()
        var keepalive = 25

        var currentSection = ""
        var extractedName = ""

        val lines = cleanText.lines()
        for (rawLine in lines) {
            val trimmed = rawLine.trim()

            // Look for name/description in comments:
            // e.g. # Description: NL-FREE#123456, # Name: US-FREE#1, # NL-FREE#1
            if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
                val commentContent = trimmed.substring(1).trim()
                if (commentContent.startsWith("Description:", ignoreCase = true)) {
                    val desc = commentContent.substringAfter(":").trim()
                    if (desc.isNotEmpty() && extractedName.isEmpty()) extractedName = desc
                } else if (commentContent.startsWith("Name:", ignoreCase = true)) {
                    val n = commentContent.substringAfter(":").trim()
                    if (n.isNotEmpty() && extractedName.isEmpty()) extractedName = n
                } else if (extractedName.isEmpty() && commentContent.matches(Regex("""^[A-Z]{2}[-#].+"""))) {
                    extractedName = commentContent
                }
                continue
            }

            val line = trimmed.substringBefore('#').substringBefore(';').trim()
            if (line.isEmpty()) continue

            if (line.startsWith("[") && line.endsWith("]")) {
                currentSection = line.substring(1, line.length - 1).trim().lowercase()
                continue
            }

            val eqIdx = line.indexOf('=')
            if (eqIdx == -1) continue

            val key = line.substring(0, eqIdx).trim().lowercase()
            val value = line.substring(eqIdx + 1).trim()

            when (currentSection) {
                "interface" -> {
                    when (key) {
                        "privatekey" -> privateKey = value
                        "address" -> {
                            val parts = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                            for (p in parts) {
                                if (isIpv6Address(p)) {
                                    addressV6List.add(normalizeCidr(p, isV6 = true))
                                } else {
                                    addressV4List.add(normalizeCidr(p, isV6 = false))
                                }
                            }
                        }
                        "dns" -> {
                            val parts = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                            dnsList.addAll(parts)
                        }
                        "mtu" -> {
                            val parsedMtu = value.toIntOrNull()
                            mtu = if (parsedMtu != null && parsedMtu in 576..1420) minOf(parsedMtu, 1280) else 1280
                        }
                    }
                }
                "peer" -> {
                    when (key) {
                        "publickey" -> publicKey = value
                        "presharedkey", "pre_shared_key" -> presharedKey = value
                        "endpoint" -> endpoint = value
                        "allowedips" -> {
                            val parts = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                            for (p in parts) {
                                if (isIpv6Address(p)) {
                                    allowedIpsV6List.add(normalizeCidr(p, isV6 = true))
                                } else {
                                    allowedIpsV4List.add(normalizeCidr(p, isV6 = false))
                                }
                            }
                        }
                        "persistentkeepalive" -> {
                            keepalive = value.toIntOrNull()?.coerceIn(0, 300) ?: 25
                        }
                    }
                }
            }
        }

        val epHost = parseEndpointHostPort(endpoint)?.first ?: endpoint.substringBefore(':')
        val candidateName = when {
            extractedName.isNotBlank() -> extractedName
            !fileName.isNullOrBlank() -> fileName.removeSuffix(".conf").removeSuffix(".wg")
            epHost.isNotBlank() -> "Proton $epHost"
            else -> "Proton WireGuard"
        }

        val formattedName = formatServerNameWithFlag(candidateName)

        return CustomWireGuardConfig(
            id = UUID.randomUUID().toString(),
            name = formattedName,
            rawConfig = rawText,
            privateKey = privateKey,
            addressV4 = addressV4List.joinToString(", "),
            addressV6 = addressV6List.joinToString(", "),
            dns = if (dnsList.isNotEmpty()) dnsList.joinToString(", ") else "1.1.1.1",
            mtu = mtu,
            publicKey = publicKey,
            presharedKey = presharedKey,
            endpoint = endpoint,
            allowedIpsV4 = if (allowedIpsV4List.isNotEmpty()) allowedIpsV4List.joinToString(", ") else "0.0.0.0/0",
            allowedIpsV6 = if (allowedIpsV6List.isNotEmpty()) allowedIpsV6List.joinToString(", ") else "::/0",
            persistentKeepalive = keepalive,
            lastPingMs = -1L
        )
    }

    /**
     * Extracts PresharedKey from rawConfig if the profile was saved before `presharedKey` field existed.
     */
    fun extractPresharedKeyFromRaw(rawConfig: String): String {
        if (rawConfig.isBlank()) return ""
        for (rawLine in rawConfig.lines()) {
            val line = rawLine.substringBefore('#').substringBefore(';').trim()
            val eqIdx = line.indexOf('=')
            if (eqIdx <= 0) continue
            val k = line.substring(0, eqIdx).trim().lowercase()
            if (k == "presharedkey" || k == "pre_shared_key") {
                return line.substring(eqIdx + 1).trim()
            }
        }
        return ""
    }

    /**
     * Extracts IPv4 / IPv6 addresses from rawConfig if addressV4/addressV6 were not populated separately.
     */
    fun extractAddressesFromRaw(rawConfig: String): Pair<List<String>, List<String>> {
        if (rawConfig.isBlank()) return emptyList<String>() to emptyList()
        val v4 = mutableListOf<String>()
        val v6 = mutableListOf<String>()
        for (rawLine in rawConfig.lines()) {
            val line = rawLine.substringBefore('#').substringBefore(';').trim()
            val eqIdx = line.indexOf('=')
            if (eqIdx <= 0) continue
            val k = line.substring(0, eqIdx).trim().lowercase()
            if (k == "address") {
                val parts = line.substring(eqIdx + 1).split(',').map { it.trim() }.filter { it.isNotEmpty() }
                for (p in parts) {
                    if (isIpv6Address(p)) v6.add(normalizeCidr(p, true)) else v4.add(normalizeCidr(p, false))
                }
            }
        }
        return v4 to v6
    }

    /**
     * Parses `host:port` or `[ipv6]:port` safely into `(host, port)`.
     */
    fun parseEndpointHostPort(rawEndpoint: String, defaultPort: Int = 51820): Pair<String, Int>? {
        val trimmed = rawEndpoint.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf(']')
            if (closeIdx <= 1) return null
            val host = trimmed.substring(1, closeIdx).trim()
            val port = if (closeIdx + 2 <= trimmed.length && trimmed[closeIdx + 1] == ':') {
                trimmed.substring(closeIdx + 2).trim().toIntOrNull() ?: defaultPort
            } else {
                defaultPort
            }
            return if (host.isNotEmpty() && port in 1..65535) host to port else null
        }
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx <= 0 || colonIdx == trimmed.length - 1) return null
        val host = trimmed.substring(0, colonIdx).trim()
        val port = trimmed.substring(colonIdx + 1).trim().toIntOrNull() ?: return null
        return if (host.isNotEmpty() && port in 1..65535) host to port else null
    }

    fun normalizeCidr(addr: String, isV6: Boolean): String {
        val clean = addr.trim()
        if (clean.isEmpty()) return clean
        return if (clean.contains('/')) clean else if (isV6) "$clean/128" else "$clean/32"
    }

    fun formatServerNameWithFlag(rawName: String): String {
        val trimmed = rawName.trim()
        if (trimmed.isEmpty()) return "\uD83C\uDF10 Proton WireGuard"

        if (trimmed.codePoints().anyMatch { it > 0x1F000 }) {
            return trimmed
        }

        val match = Regex("""^([A-Za-z]{2})([-_#].*)?$""").find(trimmed)
        if (match != null) {
            val cc = match.groupValues[1].uppercase()
            val flag = countryCodeToEmoji(cc)
            return "$flag $trimmed"
        }

        return "\uD83C\uDF10 $trimmed"
    }

    fun countryCodeToEmoji(countryCode: String): String {
        if (countryCode.length != 2) return "\uD83C\uDF10"
        val upper = countryCode.uppercase()
        val c1 = upper[0]
        val c2 = upper[1]
        if (c1 !in 'A'..'Z' || c2 !in 'A'..'Z') return "\uD83C\uDF10"

        val firstCodePoint = 0x1F1E6 + (c1 - 'A')
        val secondCodePoint = 0x1F1E6 + (c2 - 'A')
        return String(Character.toChars(firstCodePoint)) + String(Character.toChars(secondCodePoint))
    }

    fun isIpv6Address(address: String): Boolean {
        val pure = address.substringBefore('/')
        return pure.contains(':')
    }

    fun filterForPrimarySupport(config: CustomWireGuardConfig, supportsIpv6: Boolean): CustomWireGuardConfig {
        return if (!supportsIpv6) {
            config.copy(
                addressV6 = "",
                allowedIpsV6 = ""
            )
        } else {
            config
        }
    }
}
