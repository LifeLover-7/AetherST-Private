package io.github.immaghzbad.aetherst.shared.net

import okhttp3.Dns
import okhttp3.OkHttpClient
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

/**
 * Shared SOCKS5 remote-DNS helper for OkHttp clients so hostnames are resolved remotely by the
 * upstream tunnel (`ATYP=0x03`) instead of local system DNS (`Dns.SYSTEM`), preventing poisoned
 * ISP replies, local IPv6 AAAA mismatches on IPv4-only tunnels, and SNI-sniffing stalls.
 */
object Socks5RemoteDnsClient {

    internal fun syntheticIpv4ForHost(hostname: String): InetAddress {
        val h = hostname.lowercase().hashCode()
        val b3 = ((h ushr 8) and 0xFF).toByte()
        val b4 = (((h and 0xFF) or 1) and 0xFE).coerceAtLeast(2).toByte()
        return InetAddress.getByAddress(hostname, byteArrayOf(198.toByte(), 18, b3, b4))
    }

    internal fun parseIpv4Literal(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val v = parts[i].toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    val remoteDns: Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val clean = hostname.trim()
            val literalV4 = parseIpv4Literal(clean)
            if (literalV4 != null) {
                return listOf(InetAddress.getByAddress(clean, literalV4))
            }
            return listOf(syntheticIpv4ForHost(clean))
        }
    }

    private class Socks5RemoteDnsSocket(
        private val socksHost: String,
        private val socksPort: Int,
        private val defaultTimeoutMs: Int
    ) : Socket() {
        override fun connect(endpoint: SocketAddress?, timeout: Int) {
            val inetEp = endpoint as? InetSocketAddress
                ?: throw IOException("Invalid endpoint: $endpoint")
            val targetHost = inetEp.hostString.ifBlank { inetEp.hostName }
            val targetPort = inetEp.port
            val effectiveTimeout = if (timeout > 0) timeout else defaultTimeoutMs

            super.connect(InetSocketAddress(socksHost, socksPort), effectiveTimeout)
            soTimeout = effectiveTimeout
            tcpNoDelay = true

            val ins = DataInputStream(getInputStream())
            val out = getOutputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            if (ins.read() != 0x05 || ins.read() != 0x00) {
                runCatching { close() }
                throw IOException("SOCKS5 greeting rejected by $socksHost:$socksPort")
            }

            val literalV4 = parseIpv4Literal(targetHost)
            val req = if (literalV4 != null) {
                ByteArray(10).apply {
                    this[0] = 0x05
                    this[1] = 0x01
                    this[2] = 0x00
                    this[3] = 0x01
                    System.arraycopy(literalV4, 0, this, 4, 4)
                    this[8] = ((targetPort ushr 8) and 0xFF).toByte()
                    this[9] = (targetPort and 0xFF).toByte()
                }
            } else {
                val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
                if (hostBytes.size > 255) {
                    runCatching { close() }
                    throw IOException("Hostname too long for SOCKS5 CONNECT: ${targetHost.length}")
                }
                ByteArray(7 + hostBytes.size).apply {
                    this[0] = 0x05
                    this[1] = 0x01
                    this[2] = 0x00
                    this[3] = 0x03
                    this[4] = hostBytes.size.toByte()
                    System.arraycopy(hostBytes, 0, this, 5, hostBytes.size)
                    this[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
                    this[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
                }
            }
            out.write(req)
            out.flush()

            val rVer = ins.read()
            val rRep = ins.read()
            ins.read()
            val rAtyp = ins.read()
            if (rVer != 0x05 || rRep != 0x00) {
                runCatching { close() }
                throw IOException("SOCKS5 CONNECT to $targetHost:$targetPort failed (rep=$rRep)")
            }
            val skip = when (rAtyp) {
                0x01 -> 6
                0x04 -> 18
                0x03 -> ins.readUnsignedByte() + 2
                else -> 6
            }
            ins.readFully(ByteArray(skip))
        }
    }

    class RemoteDnsSocketFactory(
        private val socksHost: String,
        private val socksPort: Int,
        private val defaultTimeoutMs: Int = 12_000
    ) : SocketFactory() {
        override fun createSocket(): Socket = Socks5RemoteDnsSocket(socksHost, socksPort, defaultTimeoutMs)
        override fun createSocket(host: String, port: Int): Socket =
            Socks5RemoteDnsSocket(socksHost, socksPort, defaultTimeoutMs).apply {
                connect(InetSocketAddress.createUnresolved(host, port), defaultTimeoutMs)
            }
        override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            createSocket(host, port)
        override fun createSocket(host: InetAddress, port: Int): Socket =
            Socks5RemoteDnsSocket(socksHost, socksPort, defaultTimeoutMs).apply {
                connect(InetSocketAddress(host, port), defaultTimeoutMs)
            }
        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            createSocket(address, port)
    }

    fun applyToBuilder(
        builder: OkHttpClient.Builder,
        socksHost: String,
        socksPort: Int,
        connectTimeoutMs: Long
    ): OkHttpClient.Builder {
        return builder
            .proxy(java.net.Proxy.NO_PROXY)
            .dns(remoteDns)
            .socketFactory(RemoteDnsSocketFactory(socksHost, socksPort, connectTimeoutMs.toInt().coerceIn(2_000, 15_000)))
    }

    fun buildClient(
        base: OkHttpClient,
        socksHost: String,
        socksPort: Int,
        timeoutMs: Long,
        followRedirects: Boolean = true,
        retryOnConnectionFailure: Boolean = false
    ): OkHttpClient {
        val builder = base.newBuilder()
            .followRedirects(followRedirects)
            .followSslRedirects(followRedirects)
            .retryOnConnectionFailure(retryOnConnectionFailure)
            .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        return applyToBuilder(builder, socksHost, socksPort, timeoutMs).build()
    }
}
