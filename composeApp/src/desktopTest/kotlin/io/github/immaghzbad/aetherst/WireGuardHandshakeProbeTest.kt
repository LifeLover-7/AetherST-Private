package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.net.WireGuardCrypto
import io.github.immaghzbad.aetherst.shared.net.WireGuardHandshakeProbe
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Proves that the handshake initiation used for WireGuard profile "ping" is a valid
 * Noise_IKpsk2 message: the responder can decrypt the static key and the timestamp, and
 * mac1 is computed with the documented key.
 */
class WireGuardHandshakeProbeTest {

    @Test
    fun initiationIsDecryptableByResponder() {
        val initiator = WireGuardCrypto.generateKeyPair()
        val responder = WireGuardCrypto.generateKeyPair()

        val initPriv = WireGuardCrypto.decodeBase64(initiator.privateKey)
        val initPub = WireGuardCrypto.decodeBase64(initiator.publicKey)
        val respPriv = WireGuardCrypto.decodeBase64(responder.privateKey)
        val respPub = WireGuardCrypto.decodeBase64(responder.publicKey)

        val msg = WireGuardHandshakeProbe.buildInitiation(initPriv, respPub)
        assertNotNull(msg)
        assertEquals(148, msg.size)
        assertEquals(1, msg[0].toInt())

        val decrypted = WireGuardHandshakeProbe.responderDecrypt(respPriv, initPub, msg)
        assertNotNull(decrypted, "responder must be able to decrypt the initiation")
        assertTrue(decrypted.first.contentEquals(initPub), "decrypted static key must match initiator public key")
        assertEquals(12, decrypted.second.size, "timestamp must be 12 bytes (TAI64N)")

        // mac1 = BLAKE2s(data = msg[0..116], key = BLAKE2s("mac1----" || responder_static))
        val mac1Key = WireGuardCrypto.Blake2s.hash(
            "mac1----".toByteArray(Charsets.US_ASCII) + respPub, 32
        )
        val expectedMac1 = WireGuardCrypto.Blake2s.mac(msg.copyOfRange(0, 116), mac1Key, 16)
        assertTrue(msg.copyOfRange(116, 132).contentEquals(expectedMac1), "mac1 must match the WireGuard keyed BLAKE2s")
    }

    @Test
    fun mac1DiffersForDifferentResponder() {
        val initiator = WireGuardCrypto.generateKeyPair()
        val responderA = WireGuardCrypto.generateKeyPair()
        val responderB = WireGuardCrypto.generateKeyPair()

        val initPriv = WireGuardCrypto.decodeBase64(initiator.privateKey)
        val a = WireGuardHandshakeProbe.buildInitiation(initPriv, WireGuardCrypto.decodeBase64(responderA.publicKey))
        val b = WireGuardHandshakeProbe.buildInitiation(initPriv, WireGuardCrypto.decodeBase64(responderB.publicKey))
        assertNotNull(a); assertNotNull(b)
        assertTrue(!a.copyOfRange(116, 132).contentEquals(b.copyOfRange(116, 132)))
    }

    @Test
    fun matchesIndependentWireGuardReferenceVector() {
        // Reference vector generated with an independent implementation (Python
        // hashlib.blake2s + hmac + cryptography X25519/ChaCha20Poly1305) following
        // wireguard-go's HKDF-over-HMAC-BLAKE2s KDF. Catches self-consistent-but-wrong
        // crypto such as keyed BLAKE2s used in place of HMAC.
        val initPriv = ByteArray(32) { (it + 1).toByte() }
        val respPriv = ByteArray(32) { (it + 101).toByte() }
        val ephemPriv = ByteArray(32) { (it + 51).toByte() }
        val respPub = WireGuardCrypto.X25519.publicFromPrivate(respPriv)

        val msg = WireGuardHandshakeProbe.buildInitiation(
            staticPrivateKey = initPriv,
            peerPublicKey = respPub,
            ephemeralPrivateKey = ephemPriv,
            senderIndex = 0x11223344,
            nowMs = 1700000000123L
        )
        assertNotNull(msg)
        val expected = "0100000044332211c15d2265459455c9ff156e6c1da6bfb7910bb8af50f2b2f9f853ea9325259d4d" +
            "a8422fca94de16e9bd46f07c90ff3040ac54c85dbeb0aeeae0ea4761b08b31356762afe1b96619dbd876a6d80bab0e94" +
            "fefca08be99a99079fe4c9b651012045f1462771f821531a2f846d76237d74cb97f3c5309e057899496d1293" +
            "00000000000000000000000000000000"
        assertEquals(expected, msg.joinToString("") { "%02x".format(it.toInt() and 0xff) })
    }

    @Test
    fun malformedKeysAreRejected() {
        assertEquals(null, WireGuardHandshakeProbe.buildInitiation(ByteArray(31), ByteArray(32)))
        assertEquals(-1L, WireGuardHandshakeProbe.measure("not-base64", "also-not", "127.0.0.1", 51820, 200))
    }
}
