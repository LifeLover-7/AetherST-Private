package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.data.PingRepository
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class PingRepositorySocksRequestTest {

    @Test
    fun ipv4LiteralIsSentAsAtyp1WithoutDns() {
        val req = PingRepository.buildSocks5ConnectRequest("1.1.1.1", 443)
        assertContentEquals(
            byteArrayOf(0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB.toByte()),
            req
        )
    }

    @Test
    fun domainIsSentAsAtyp3() {
        val req = PingRepository.buildSocks5ConnectRequest("www.gstatic.com", 443)
        assertEquals(0x05, req[0].toInt())
        assertEquals(0x01, req[1].toInt())
        assertEquals(0x03, req[3].toInt())
        val len = req[4].toInt() and 0xFF
        assertEquals("www.gstatic.com", String(req, 5, len, Charsets.US_ASCII))
        assertEquals(443, ((req[5 + len].toInt() and 0xFF) shl 8) or (req[6 + len].toInt() and 0xFF))
    }

    @Test
    fun ipv6LiteralIsSentAsAtyp4() {
        val req = PingRepository.buildSocks5ConnectRequest("2606:4700:4700::1111", 443)
        assertEquals(0x04, req[3].toInt())
        assertEquals(22, req.size)
    }

    @Test
    fun invalidIpv4LikeHostFallsBackToDomain() {
        val req = PingRepository.buildSocks5ConnectRequest("999.1.1.1", 80)
        assertEquals(0x03, req[3].toInt())
    }
}
