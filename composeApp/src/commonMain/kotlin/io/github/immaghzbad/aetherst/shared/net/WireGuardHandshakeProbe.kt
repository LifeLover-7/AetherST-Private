package io.github.immaghzbad.aetherst.shared.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.SecureRandom
import io.github.immaghzbad.aetherst.shared.platform.Bridge

/**
 * Real WireGuard handshake probe.
 *
 * The previous "ping" for WireGuard profiles sent a 148-byte buffer filled with random
 * bytes. A WireGuard server authenticates `mac1` (BLAKE2s keyed with the hash of
 * "mac1----" + responder static public key) and decrypts the static/timestamp fields,
 * so an invalid initiation is silently dropped - every probe therefore timed out and the
 * UI never showed a latency for imported WireGuard profiles (and "select fastest profile"
 * had nothing to sort by).
 *
 * This implementation builds a spec-compliant Type-1 handshake initiation from the
 * profile's own keys and measures the time until the peer answers with a Type-2
 * handshake response. Nothing is installed on either side: the responder only keeps a
 * pending session that is never confirmed, which expires by itself.
 */
object WireGuardHandshakeProbe {

    private const val TYPE_INITIATION = 1
    private const val TYPE_RESPONSE = 2
    private const val INITIATION_SIZE = 148
    private const val MAC1_OFFSET = 116

    private const val CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    private const val IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com"
    private const val LABEL_MAC1 = "mac1----"

    private val random = SecureRandom()

    private fun hash(vararg parts: ByteArray): ByteArray {
        var total = 0
        for (p in parts) total += p.size
        val buf = ByteArray(total)
        var off = 0
        for (p in parts) {
            System.arraycopy(p, 0, buf, off, p.size)
            off += p.size
        }
        return WireGuardCrypto.Blake2s.hash(buf, 32)
    }

    // WireGuard's KDF is HKDF instantiated with HMAC-BLAKE2s (RFC 2104 over BLAKE2s, 64-byte
    // block). Keyed BLAKE2s is a different construction and produces a chaining key the peer
    // rejects, which is why the probe must use real HMAC here.
    private fun hmac(key: ByteArray, input: ByteArray): ByteArray {
        val blockSize = 64
        val k = if (key.size > blockSize) WireGuardCrypto.Blake2s.hash(key, 32) else key
        val ipad = ByteArray(blockSize + input.size)
        val opad = ByteArray(blockSize + 32)
        for (i in 0 until blockSize) {
            val kb = if (i < k.size) k[i].toInt() else 0
            ipad[i] = (kb xor 0x36).toByte()
            opad[i] = (kb xor 0x5c).toByte()
        }
        System.arraycopy(input, 0, ipad, blockSize, input.size)
        val inner = WireGuardCrypto.Blake2s.hash(ipad, 32)
        System.arraycopy(inner, 0, opad, blockSize, 32)
        return WireGuardCrypto.Blake2s.hash(opad, 32)
    }

    private fun kdf1(key: ByteArray, input: ByteArray): ByteArray {
        val t0 = hmac(key, input)
        return hmac(t0, byteArrayOf(0x01))
    }

    private fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val t0 = hmac(key, input)
        val t1 = hmac(t0, byteArrayOf(0x01))
        val t2 = hmac(t0, t1 + byteArrayOf(0x02))
        return t1 to t2
    }

    private fun tai64n(nowMs: Long = System.currentTimeMillis()): ByteArray {
        val seconds = nowMs / 1000L + 0x400000000000000aL
        val nanos = ((nowMs % 1000L) * 1_000_000L).toInt()
        val buf = ByteBuffer.allocate(12)
        buf.putLong(seconds)
        buf.putInt(nanos)
        return buf.array()
    }

    /**
     * Builds a WireGuard Type-1 handshake initiation message for the given peer.
     * @return 148-byte message or null when the keys are unusable.
     */
    fun buildInitiation(
        staticPrivateKey: ByteArray,
        peerPublicKey: ByteArray,
        ephemeralPrivateKey: ByteArray? = null,
        senderIndex: Int = random.nextInt(),
        nowMs: Long = System.currentTimeMillis()
    ): ByteArray? {
        if (staticPrivateKey.size != 32 || peerPublicKey.size != 32) return null
        if (ephemeralPrivateKey != null && ephemeralPrivateKey.size != 32) return null
        return runCatching {
            val staticPublicKey = WireGuardCrypto.X25519.publicFromPrivate(staticPrivateKey)
            val ephemeralPrivate = ephemeralPrivateKey ?: WireGuardCrypto.X25519.generatePrivateKey()
            val ephemeralPublic = WireGuardCrypto.X25519.publicFromPrivate(ephemeralPrivate)

            var chainingKey = hash(CONSTRUCTION.toByteArray(Charsets.US_ASCII))
            var handshakeHash = hash(chainingKey, IDENTIFIER.toByteArray(Charsets.US_ASCII))
            handshakeHash = hash(handshakeHash, peerPublicKey)

            // WireGuard's Noise_IKpsk2 initiation transcript (matches wireguard-go
            // CreateMessageInitiation exactly):
            //   1. mixKey(ephemeral_public)          -> KDF1(ck, E_pub)
            //   2. KDF2(ck, DH(E_priv, S_pub))       -> key for encrypted static key
            //   3. KDF2(ck, DH(S_priv, S_pub))       -> key for encrypted timestamp
            chainingKey = kdf1(chainingKey, ephemeralPublic)
            handshakeHash = hash(handshakeHash, ephemeralPublic)

            val ephemeralStatic = WireGuardCrypto.X25519.scalarMult(ephemeralPrivate, peerPublicKey)
            var (ck, key) = kdf2(chainingKey, ephemeralStatic)
            chainingKey = ck
            val encryptedStatic = WireGuardCrypto.ChaCha20Poly1305.encrypt(key, 0L, staticPublicKey, handshakeHash)
            handshakeHash = hash(handshakeHash, encryptedStatic)

            val staticStatic = WireGuardCrypto.X25519.scalarMult(staticPrivateKey, peerPublicKey)
            val pair = kdf2(chainingKey, staticStatic)
            chainingKey = pair.first
            key = pair.second
            val encryptedTimestamp = WireGuardCrypto.ChaCha20Poly1305.encrypt(key, 0L, tai64n(nowMs), handshakeHash)
            handshakeHash = hash(handshakeHash, encryptedTimestamp)

            val msg = ByteArray(INITIATION_SIZE)
            msg[0] = TYPE_INITIATION.toByte()
            val senderIndexBytes = ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .putInt(senderIndex).array()
            System.arraycopy(senderIndexBytes, 0, msg, 4, 4)
            System.arraycopy(ephemeralPublic, 0, msg, 8, 32)
            System.arraycopy(encryptedStatic, 0, msg, 40, 48)
            System.arraycopy(encryptedTimestamp, 0, msg, 88, 28)

            // mac1 = MAC(key = HASH("mac1----" || responder_static), data = msg[0..116])
            val mac1Key = hash(LABEL_MAC1.toByteArray(Charsets.US_ASCII), peerPublicKey)
            val mac1 = WireGuardCrypto.Blake2s.mac(msg.copyOfRange(0, MAC1_OFFSET), mac1Key, 16)
            System.arraycopy(mac1, 0, msg, MAC1_OFFSET, 16)
            // mac2 stays zero: no cookie was issued to us.
            msg
        }.getOrNull()
    }

    /**
     * Verifies that a Type-1 initiation built by [buildInitiation] is decryptable by the
     * responder (used by unit tests to prove the Noise_IKpsk2 transcript is correct).
     */
    internal fun responderDecrypt(
        responderPrivateKey: ByteArray,
        initiatorStaticPublicKey: ByteArray,
        message: ByteArray
    ): Pair<ByteArray, ByteArray>? {
        if (message.size != INITIATION_SIZE || message[0].toInt() != TYPE_INITIATION) return null
        return runCatching {
            val responderPublicKey = WireGuardCrypto.X25519.publicFromPrivate(responderPrivateKey)
            var chainingKey = hash(CONSTRUCTION.toByteArray(Charsets.US_ASCII))
            var handshakeHash = hash(chainingKey, IDENTIFIER.toByteArray(Charsets.US_ASCII))
            handshakeHash = hash(handshakeHash, responderPublicKey)

            val ephemeral = message.copyOfRange(8, 40)
            chainingKey = kdf1(chainingKey, ephemeral)
            handshakeHash = hash(handshakeHash, ephemeral)

            val ephemeralStatic = WireGuardCrypto.X25519.scalarMult(responderPrivateKey, ephemeral)
            val (ck1, key1) = kdf2(chainingKey, ephemeralStatic)
            chainingKey = ck1
            val encryptedStatic = message.copyOfRange(40, 88)
            val staticKey = WireGuardCrypto.ChaCha20Poly1305.decrypt(key1, 0L, encryptedStatic, handshakeHash)
            handshakeHash = hash(handshakeHash, encryptedStatic)

            val staticStatic = WireGuardCrypto.X25519.scalarMult(responderPrivateKey, initiatorStaticPublicKey)
            val (ck2, key2) = kdf2(chainingKey, staticStatic)
            chainingKey = ck2
            val encryptedTimestamp = message.copyOfRange(88, 116)
            val timestamp = WireGuardCrypto.ChaCha20Poly1305.decrypt(key2, 0L, encryptedTimestamp, handshakeHash)
            staticKey to timestamp
        }.getOrNull()
    }

    /**
     * Result of one probe attempt. [rttMs] is -1 when the peer did not answer and
     * [detail] carries the reason (used for the on-device ping log).
     */
    data class ProbeOutcome(
        val rttMs: Long,
        val path: String,
        val detail: String? = null
    )

    /**
     * Measures the handshake RTT to [host]:[port].
     *
     * @param socksPort when non-null the datagram is tunnelled through the SOCKS5
     *        UDP ASSOCIATE relay on 127.0.0.1:[socksPort], otherwise sent directly.
     * @return milliseconds, or -1 when the peer did not answer within [timeoutMs].
     */
    fun measure(
        privateKeyBase64: String,
        peerPublicKeyBase64: String,
        host: String,
        port: Int,
        timeoutMs: Int = 1500,
        socksPort: Int? = null
    ): Long = measureOutcome(privateKeyBase64, peerPublicKeyBase64, host, port, timeoutMs, socksPort).rttMs

    fun measureOutcome(
        privateKeyBase64: String,
        peerPublicKeyBase64: String,
        host: String,
        port: Int,
        timeoutMs: Int = 1500,
        socksPort: Int? = null
    ): ProbeOutcome {
        val path = if (socksPort != null) "socks:$socksPort" else "direct"
        val privateKey = runCatching { WireGuardCrypto.decodeBase64(privateKeyBase64) }.getOrNull()
            ?: return ProbeOutcome(-1L, path, "invalid private key")
        val peerKey = runCatching { WireGuardCrypto.decodeBase64(peerPublicKeyBase64) }.getOrNull()
            ?: return ProbeOutcome(-1L, path, "invalid peer public key")
        val initiation = buildInitiation(privateKey, peerKey)
            ?: return ProbeOutcome(-1L, path, "failed to build handshake initiation")
        val peerIp = try {
            InetAddress.getByName(host).address
        } catch (e: Exception) {
            return ProbeOutcome(-1L, path, "resolve $host failed: ${e.javaClass.simpleName}")
        }
        return try {
            if (socksPort != null) {
                measureViaSocks(socksPort, peerIp, port, initiation, timeoutMs)
            } else {
                measureDirect(peerIp, port, initiation, timeoutMs)
            }
        } catch (e: Exception) {
            ProbeOutcome(-1L, path, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun measureDirect(peerIp: ByteArray, port: Int, initiation: ByteArray, timeoutMs: Int): ProbeOutcome {
        DatagramSocket().use { ds ->
            // On Android an unprotected UDP socket is captured by the TUN device and its
            // packets are looped back into our own tunnel, so the probe would never reach
            // the WireGuard peer. VpnService.protect() keeps the probe on the real network.
            Bridge.protectDatagramSocket?.invoke(ds)
            val peer = InetSocketAddress(InetAddress.getByAddress(peerIp), port)
            val started = System.nanoTime()
            val deadlineNs = started + timeoutMs.toLong() * 1_000_000L
            ds.send(DatagramPacket(initiation, initiation.size, peer))
            val rx = ByteArray(512)
            val pkt = DatagramPacket(rx, rx.size)
            while (true) {
                val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                if (remainingMs <= 0) return ProbeOutcome(-1L, "direct", "no response within ${timeoutMs}ms")
                ds.soTimeout = remainingMs
                try {
                    ds.receive(pkt)
                } catch (_: java.net.SocketTimeoutException) {
                    return ProbeOutcome(-1L, "direct", "no response within ${timeoutMs}ms")
                }
                if (pkt.length >= 92 && rx[0].toInt() == TYPE_RESPONSE) {
                    return ProbeOutcome(
                        ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L),
                        "direct"
                    )
                }
            }
        }
    }

    private fun measureViaSocks(
        socksPort: Int,
        peerIp: ByteArray,
        port: Int,
        initiation: ByteArray,
        timeoutMs: Int
    ): ProbeOutcome {
        val path = "socks:$socksPort"
        var ctrl: Socket? = null
        var udp: DatagramSocket? = null
        try {
            val s = Socket()
            s.soTimeout = timeoutMs
            runCatching { Bridge.protectSocket?.invoke(s) }
            s.connect(InetSocketAddress("127.0.0.1", socksPort), minOf(800, timeoutMs))
            ctrl = s
            val out = s.getOutputStream()
            val ins = s.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val greet = ByteArray(2)
            var read = 0
            while (read < 2) {
                val n = ins.read(greet, read, 2 - read)
                if (n <= 0) return ProbeOutcome(-1L, path, "socks greeting EOF")
                read += n
            }
            if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
                return ProbeOutcome(-1L, path, "socks greeting rejected")
            }

            // UDP ASSOCIATE with DST 0.0.0.0:0
            out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            val hdr = ByteArray(4)
            read = 0
            while (read < 4) {
                val n = ins.read(hdr, read, 4 - read)
                if (n <= 0) return ProbeOutcome(-1L, path, "socks associate EOF")
                read += n
            }
            if (hdr[0] != 0x05.toByte() || hdr[1] != 0x00.toByte()) {
                return ProbeOutcome(-1L, path, "udp associate refused (rep=${hdr[1].toInt() and 0xFF})")
            }
            var relayPort: Int
            when (hdr[3].toInt() and 0xFF) {
                0x01 -> { ins.readNBytes(4); relayPort = readPort(ins) }
                0x04 -> { ins.readNBytes(16); relayPort = readPort(ins) }
                0x03 -> {
                    val len = ins.read()
                    if (len > 0) ins.readNBytes(len)
                    relayPort = readPort(ins)
                }
                else -> return ProbeOutcome(-1L, path, "udp associate bad atyp")
            }
            if (relayPort <= 0) return ProbeOutcome(-1L, path, "udp associate no relay port")

            val ds = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
            runCatching { Bridge.protectDatagramSocket?.invoke(ds) }
            ds.soTimeout = timeoutMs
            udp = ds

            val packet = ByteArray(10 + initiation.size)
            packet[3] = 0x01 // IPv4
            System.arraycopy(peerIp, 0, packet, 4, 4)
            packet[8] = ((port ushr 8) and 0xFF).toByte()
            packet[9] = (port and 0xFF).toByte()
            System.arraycopy(initiation, 0, packet, 10, initiation.size)

            val started = System.nanoTime()
            val deadlineNs = started + timeoutMs.toLong() * 1_000_000L
            ds.send(DatagramPacket(packet, packet.size, InetSocketAddress("127.0.0.1", relayPort)))
            val rx = ByteArray(512)
            val pkt = DatagramPacket(rx, rx.size)
            while (true) {
                val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                if (remainingMs <= 0) return ProbeOutcome(-1L, path, "no response within ${timeoutMs}ms")
                ds.soTimeout = remainingMs
                try {
                    ds.receive(pkt)
                } catch (_: java.net.SocketTimeoutException) {
                    return ProbeOutcome(-1L, path, "no response within ${timeoutMs}ms")
                }
                val offset = if (pkt.length > 10 && rx[0].toInt() == 0 && rx[1].toInt() == 0 && rx[2].toInt() == 0) 10 else 0
                if (pkt.length >= offset + 92 && rx[offset].toInt() == TYPE_RESPONSE) {
                    return ProbeOutcome(
                        ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L),
                        path
                    )
                }
            }
        } catch (e: Exception) {
            return ProbeOutcome(-1L, path, "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            runCatching { udp?.close() }
            runCatching { ctrl?.close() }
        }
    }

    private fun readPort(ins: java.io.InputStream): Int {
        val b = ByteArray(2)
        var read = 0
        while (read < 2) {
            val n = ins.read(b, read, 2 - read)
            if (n <= 0) return -1
            read += n
        }
        return ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
    }
}
