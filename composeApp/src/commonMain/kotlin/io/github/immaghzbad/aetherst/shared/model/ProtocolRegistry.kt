package io.github.immaghzbad.aetherst.shared.model

/**
 * Shared protocol and exit-node descriptor registry used by UI pickers, Auto-Detect discovery,
 * and capability reporting so newly registered protocols are automatically surfaced without
 * hardcoded per-screen lists.
 */
data class ProtocolDescriptor(
    val id: String,
    val protocol: AetherProtocol,
    val displayName: String,
    val supportsUdp: Boolean,
    val requiresManualConfig: Boolean,
    val defaultPort: Int,
    val isConfigAvailable: (AetherConfig) -> Boolean
)

data class ExitModeDescriptor(
    val id: String,
    val mode: ExitNodeMode,
    val displayName: String,
    val supportsUdp: Boolean,
    val requiresManualConfig: Boolean,
    val isConfigAvailable: (AetherConfig) -> Boolean
)

object ProtocolRegistry {
    private val extraCustomProtocols = mutableListOf<ProtocolDescriptor>()

    fun registerCustomProtocol(spec: ProtocolDescriptor) {
        synchronized(extraCustomProtocols) {
            extraCustomProtocols.removeAll { it.id == spec.id }
            extraCustomProtocols.add(spec)
        }
    }

    fun clearCustomRegistrations() {
        synchronized(extraCustomProtocols) {
            extraCustomProtocols.clear()
        }
    }

    fun discoverPrimaryProtocols(): List<ProtocolDescriptor> {
        val core = AetherProtocol.entries.map { proto ->
            when (proto) {
                AetherProtocol.MASQUE -> ProtocolDescriptor(
                    id = proto.rawValue,
                    protocol = proto,
                    displayName = proto.displayName,
                    supportsUdp = true,
                    requiresManualConfig = false,
                    defaultPort = 443,
                    isConfigAvailable = { true }
                )
                AetherProtocol.WG -> ProtocolDescriptor(
                    id = proto.rawValue,
                    protocol = proto,
                    displayName = proto.displayName,
                    supportsUdp = true,
                    requiresManualConfig = false,
                    defaultPort = 2408,
                    isConfigAvailable = { true }
                )
                AetherProtocol.GOOL -> ProtocolDescriptor(
                    id = proto.rawValue,
                    protocol = proto,
                    displayName = proto.displayName,
                    supportsUdp = true,
                    requiresManualConfig = false,
                    defaultPort = 2408,
                    isConfigAvailable = { true }
                )
                AetherProtocol.MIM -> ProtocolDescriptor(
                    id = proto.rawValue,
                    protocol = proto,
                    displayName = proto.displayName,
                    supportsUdp = true,
                    requiresManualConfig = false,
                    defaultPort = 443,
                    isConfigAvailable = { true }
                )
                AetherProtocol.ZERO_TRUST -> ProtocolDescriptor(
                    id = proto.rawValue,
                    protocol = proto,
                    displayName = proto.displayName,
                    supportsUdp = true,
                    requiresManualConfig = true,
                    defaultPort = 443,
                    isConfigAvailable = { cfg ->
                        cfg.normalizedTeamName().isNotBlank() &&
                            (cfg.accessEmail.isNotBlank() || cfg.accessId.isNotBlank() || cfg.accessSecret.isNotBlank() || cfg.accessToken.isNotBlank())
                    }
                )
            }
        }
        val extra = synchronized(extraCustomProtocols) { extraCustomProtocols.toList() }
        return (core + extra).distinctBy { it.id }
    }

    fun discoverExitModes(): List<ExitModeDescriptor> {
        return ExitNodeMode.entries.map { mode ->
            when (mode) {
                ExitNodeMode.DIRECT -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = true,
                    requiresManualConfig = false,
                    isConfigAvailable = { true }
                )
                ExitNodeMode.PSIPHON_POOL -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = false,
                    requiresManualConfig = false,
                    isConfigAvailable = { true }
                )
                ExitNodeMode.CUSTOM_WG -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = true,
                    requiresManualConfig = true,
                    isConfigAvailable = { cfg ->
                        cfg.customWgConfig.isValid() || cfg.customWgProfiles.any { it.isValid() }
                    }
                )
                ExitNodeMode.CUSTOM_SOCKS5 -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = false,
                    requiresManualConfig = true,
                    isConfigAvailable = { cfg ->
                        cfg.customSocks5Host.isNotBlank() && cfg.customSocks5Port in 1..65535
                    }
                )
                ExitNodeMode.CUSTOM_PROXY -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = true,
                    requiresManualConfig = true,
                    isConfigAvailable = { cfg ->
                        cfg.singBoxProfiles.any { it.isValid() }
                    }
                )
                ExitNodeMode.FIREFOX_VPN -> ExitModeDescriptor(
                    id = mode.rawValue,
                    mode = mode,
                    displayName = mode.displayName,
                    supportsUdp = false,
                    requiresManualConfig = true,
                    isConfigAvailable = { cfg ->
                        cfg.firefoxVpnToken.isNotBlank()
                    }
                )
            }
        }
    }
}
