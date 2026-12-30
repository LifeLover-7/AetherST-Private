package io.github.immaghzbad.aetherst.shared.platform

import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.model.SessionTraffic
import kotlinx.coroutines.flow.MutableStateFlow

interface BridgeContract {
    val statusOverride: MutableStateFlow<ConnectionStatus?>
    val trafficOverride: MutableStateFlow<SessionTraffic?>
    val elapsedOverride: MutableStateFlow<Long?>
    val isWaitingForCode: MutableStateFlow<Boolean?>
}

data class PickedTextFile(
    val name: String,
    val content: String
)

object Bridge : BridgeContract {
    var submitLoginCode: ((String) -> Unit)? = null

    @Volatile
    var mimGuardActive: Boolean = false
    
    override val statusOverride = MutableStateFlow<ConnectionStatus?>(null)
    override val trafficOverride = MutableStateFlow<SessionTraffic?>(null)
    override val elapsedOverride = MutableStateFlow<Long?>(null)
    override val isWaitingForCode = MutableStateFlow<Boolean?>(null)

    var pickFile: ((onResult: (String?) -> Unit) -> Unit)? = null
    var pickFiles: ((onResult: (List<PickedTextFile>) -> Unit) -> Unit)? = null
    var saveFile: ((fileName: String, content: String, onResult: (Boolean) -> Unit) -> Unit)? = null
    var getTunPerUidTraffic: (() -> Map<Int, Pair<Long, Long>>)? = null
    var dropTunUidConnections: ((Int) -> Int)? = null
    @Volatile var stopFirefoxVpnExitOnly: (() -> Unit)? = null
    @Volatile var clearFirefoxWebViewSession: (() -> Unit)? = null
    /**
     * Platform hook that excludes a datagram socket from the active VPN TUN (Android
     * `VpnService.protect`). Used by WireGuard profile ping so the probe reaches the
     * endpoint directly instead of looping back into the tunnel.
     */
    @Volatile var protectDatagramSocket: ((java.net.DatagramSocket) -> Boolean)? = null
    /**
     * Same as [protectDatagramSocket] for stream sockets (Android `VpnService.protect`).
     * Used by probe/control sockets that connect to the local loopback proxy so they are
     * never captured by the TUN device while the tunnel is active.
     */
    @Volatile var protectSocket: ((java.net.Socket) -> Boolean)? = null
    /**
     * Android-only hook that starts/stops the experimental mock location foreground service.
     * No-op on desktop (left as null).
     */
    @Volatile var applyMockLocation: ((enabled: Boolean, latitude: Double, longitude: Double) -> Unit)? = null
}
