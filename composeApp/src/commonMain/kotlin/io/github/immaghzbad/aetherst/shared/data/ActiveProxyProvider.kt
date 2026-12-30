package io.github.immaghzbad.aetherst.shared.data

object ActiveProxyProvider {
    @Volatile var psiphonProxyUrl: String? = null
    @Volatile var torProxyUrl: String? = null
    @Volatile var customWgPort: Int? = null
    @Volatile var firefoxVpnPort: Int? = null
    @Volatile var customSocks5Port: Int? = null
    @Volatile var customProxyPort: Int? = null
    @Volatile var layer1SocksPort: Int? = null
    @Volatile var layer1HttpPort: Int? = null
}
