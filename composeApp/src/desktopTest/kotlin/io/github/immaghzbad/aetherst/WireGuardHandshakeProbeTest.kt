package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.net.WireGuardCrypto
import io.github.immaghzbad.aetherst.shared.net.WireGuardHandshakeProbe
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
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
        // Reference vector generated with an independent implementation (Node.js/OpenSSL
        // X25519 + ChaCha20-Poly1305 and Python hashlib.blake2s for HMAC/mac1) following
        // wireguard-go CreateMessageInitiation step by step: KDF1(ck, E_pub) for mixKey,
        // then KDF2(ck, DH(E, S)) for the static key and KDF2(ck, DH(S, S)) for the
        // timestamp. Catches self-consistent-but-wrong crypto such as keyed BLAKE2s used
        // in place of HMAC or a wrong Noise transcript order.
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
            "628c6ddbb78e850c1ad4cee2a68a859e4c392f8572ccd082c0c0e18c9f52df207b8d9d850cb562b4d0a5987fbf02298d" +
            "dbc2d1b96c787affe699c3692cd5c5ad689441ebc7e0e57d46b07b1ca839f386e0864242eb929574bbcc8eb6" +
            "00000000000000000000000000000000"
        assertEquals(expected, msg.joinToString("") { "%02x".format(it.toInt() and 0xff) })
    }

    @Test
    fun measuresRttThroughSocks5UdpAssociate() {
        val initiator = WireGuardCrypto.generateKeyPair()
        val responder = WireGuardCrypto.generateKeyPair()

        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val relay = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val receivedInitiationSize = AtomicInteger(0)
        try {
            thread(isDaemon = true) {
                try {
                    server.accept().use { ctrl ->
                        val ins = DataInputStream(ctrl.getInputStream())
                        val out = ctrl.getOutputStream()
                        val greeting = ByteArray(3)
                        ins.readFully(greeting)
                        out.write(byteArrayOf(0x05, 0x00)); out.flush()
                        val req = ByteArray(10)
                        ins.readFully(req)
                        out.write(
                            byteArrayOf(
                                0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                                ((relay.localPort ushr 8) and 0xFF).toByte(),
                                (relay.localPort and 0xFF).toByte()
                            )
                        )
                        out.flush()
                        val buf = ByteArray(512)
                        val pkt = DatagramPacket(buf, buf.size)
                        relay.soTimeout = 5_000
                        relay.receive(pkt)
                        // 10-byte SOCKS5 UDP header + 148-byte initiation
                        receivedInitiationSize.set(pkt.length - 10)
                        val response = ByteArray(10 + 92)
                        response[3] = 0x01
                        System.arraycopy(pkt.data, 4, response, 4, 4)
                        response[8] = pkt.data[8]; response[9] = pkt.data[9]
                        response[10] = 2 // Type-2 handshake response
                        relay.send(
                            DatagramPacket(response, response.size, pkt.address, pkt.port)
                        )
                        Thread.sleep(500)
                    }
                } catch (_: Exception) {
                }
            }

            val rtt = WireGuardHandshakeProbe.measure(
                privateKeyBase64 = initiator.privateKey,
                peerPublicKeyBase64 = responder.publicKey,
                host = "127.0.0.1",
                port = 51820,
                timeoutMs = 2_000,
                socksPort = server.localPort
            )
            assertTrue(rtt > 0, "probe must return a positive RTT through SOCKS5 UDP ASSOCIATE, got $rtt")
            assertEquals(148, receivedInitiationSize.get(), "relay must receive the full WireGuard initiation")
        } finally {
            runCatching { server.close() }
            runCatching { relay.close() }
        }
    }

    @Test
    fun socksProbeReportsTimeoutDetailWhenNothingAnswers() {
        val initiator = WireGuardCrypto.generateKeyPair()
        val responder = WireGuardCrypto.generateKeyPair()
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val relay = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        try {
            thread(isDaemon = true) {
                try {
                    server.accept().use { ctrl ->
                        val ins = DataInputStream(ctrl.getInputStream())
                        val out = ctrl.getOutputStream()
                        ins.readFully(ByteArray(3))
                        out.write(byteArrayOf(0x05, 0x00)); out.flush()
                        ins.readFully(ByteArray(10))
                        out.write(
                            byteArrayOf(
                                0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                                ((relay.localPort ushr 8) and 0xFF).toByte(),
                                (relay.localPort and 0xFF).toByte()
                            )
                        )
                        out.flush()
                        Thread.sleep(2_000)
                    }
                } catch (_: Exception) {
                }
            }

            val outcome = WireGuardHandshakeProbe.measureOutcome(
                privateKeyBase64 = initiator.privateKey,
                peerPublicKeyBase64 = responder.publicKey,
                host = "127.0.0.1",
                port = 51820,
                timeoutMs = 400,
                socksPort = server.localPort
            )
            assertEquals(-1L, outcome.rttMs)
            assertEquals("socks:${server.localPort}", outcome.path)
            assertTrue(outcome.detail?.contains("no response") == true, "detail=${outcome.detail}")
        } finally {
            runCatching { server.close() }
            runCatching { relay.close() }
        }
    }

    @Test
    fun malformedKeysAreRejected() {
        assertEquals(null, WireGuardHandshakeProbe.buildInitiation(ByteArray(31), ByteArray(32)))
        assertEquals(-1L, WireGuardHandshakeProbe.measure("not-base64", "also-not", "127.0.0.1", 51820, 200))
    }
}
