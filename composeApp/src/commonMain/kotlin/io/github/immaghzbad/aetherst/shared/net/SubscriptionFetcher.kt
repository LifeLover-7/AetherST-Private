package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyLinks
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Downloads a proxy subscription (plain text or base64 list of share links) over HTTP(S).
 * Only https/http URLs are accepted, redirects are followed by [HttpURLConnection] for the same
 * protocol, and the body is capped to keep a hostile/huge response from exhausting memory.
 * The request goes through the device network stack, so on Android it also passes through the
 * active VPN when one is running.
 */
object SubscriptionFetcher {
    private const val MAX_BODY_BYTES = 2 * 1024 * 1024
    private const val USER_AGENT = "v2rayNG/1.9.16"

    fun fetch(url: String, timeoutMs: Int = 15_000): Result<String> {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://", ignoreCase = true) && !trimmed.startsWith("http://", ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("Subscription URL must start with http:// or https://"))
        }
        return runCatching {
            val conn = (URL(trimmed).openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                requestMethod = "GET"
                setRequestProperty("User-Agent", USER_AGENT)
                setRequestProperty("Accept", "*/*")
            }
            try {
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IllegalStateException("Subscription server returned HTTP $code")
                }
                val bytes = conn.inputStream.use { readCapped(it) }
                val body = String(bytes, Charsets.UTF_8)
                SingBoxProxyLinks.decodeSubscriptionBody(body)
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun readCapped(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val read = input.read(buf)
            if (read < 0) break
            out.write(buf, 0, read)
            if (out.size() > MAX_BODY_BYTES) throw IllegalStateException("Subscription body is too large")
        }
        return out.toByteArray()
    }
}
