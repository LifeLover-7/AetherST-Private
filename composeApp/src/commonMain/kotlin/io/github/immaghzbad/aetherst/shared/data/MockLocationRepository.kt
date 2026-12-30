package io.github.immaghzbad.aetherst.shared.data

import io.github.immaghzbad.aetherst.shared.core.NetworkClient
import io.github.immaghzbad.aetherst.shared.net.Socks5RemoteDnsClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.Call
import okhttp3.Callback
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import kotlin.coroutines.resume

/**
 * Resolves geographic coordinates for the current VPN exit IP.
 *
 * Lookups always go through the active SOCKS5 exit (never the direct ISP IP), so the mock
 * location matches the exit country only after the tunnel is up. Both providers are raced in
 * parallel and the first valid answer wins.
 */
object MockLocationRepository {
    data class Coordinates(val latitude: Double, val longitude: Double)

    private val json = Json { ignoreUnknownKeys = true }

    private val providers: List<Pair<String, (JsonObject) -> Coordinates?>> = listOf(
        "https://ipwho.is/" to ::parseIpWhoIs,
        "https://freeipapi.com/api/json" to ::parseFreeIpApi
    )

    suspend fun resolveFromExitIp(
        socksHost: String,
        socksPort: Int,
        timeoutMs: Long = 9_000L
    ): Coordinates? {
        if (socksHost.isBlank() || socksPort !in 1..65535) return null
        val client = runCatching {
            Socks5RemoteDnsClient.buildClient(
                base = NetworkClient.instance,
                socksHost = socksHost,
                socksPort = socksPort,
                timeoutMs = 6_000L,
                followRedirects = true,
                retryOnConnectionFailure = false
            )
        }.getOrNull() ?: return null
        return withTimeoutOrNull(timeoutMs) {
            race(client)
        }
    }

    private suspend fun race(client: OkHttpClient): Coordinates? = coroutineScope {
        val first = async { fetch(client, providers[0].first, providers[0].second) }
        val second = async { fetch(client, providers[1].first, providers[1].second) }
        try {
            val winner = select<Pair<Int, Coordinates?>> {
                first.onAwait { 0 to it }
                second.onAwait { 1 to it }
            }
            if (winner.second != null) {
                winner.second
            } else if (winner.first == 0) {
                second.await()
            } else {
                first.await()
            }
        } finally {
            first.cancel()
            second.cancel()
        }
    }

    private suspend fun fetch(
        client: OkHttpClient,
        url: String,
        parse: (JsonObject) -> Coordinates?
    ): Coordinates? = withContext(Dispatchers.IO) {
        suspendCancellableCoroutine { cont ->
            val call = client.newCall(
                Request.Builder().url(url).header("User-Agent", "Mozilla/5.0").build()
            )
            cont.invokeOnCancellation { runCatching { call.cancel() } }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) cont.resume(null)
                }

                override fun onResponse(call: Call, response: Response) {
                    val coords = runCatching {
                        response.use { res ->
                            if (!res.isSuccessful) return@use null
                            val body = res.body?.string() ?: return@use null
                            parse(json.parseToJsonElement(body).jsonObject)
                        }
                    }.getOrNull()
                    if (cont.isActive) cont.resume(coords)
                }
            })
        }
    }

    private fun parseIpWhoIs(root: JsonObject): Coordinates? {
        val success = (root["success"] as? JsonPrimitive)?.booleanOrNull
        if (success == false) return null
        return valid(
            (root["latitude"] as? JsonPrimitive)?.doubleOrNull,
            (root["longitude"] as? JsonPrimitive)?.doubleOrNull
        )
    }

    private fun parseFreeIpApi(root: JsonObject): Coordinates? {
        return valid(
            (root["latitude"] as? JsonPrimitive)?.doubleOrNull,
            (root["longitude"] as? JsonPrimitive)?.doubleOrNull
        )
    }

    internal fun valid(latitude: Double?, longitude: Double?): Coordinates? {
        if (latitude == null || longitude == null) return null
        if (latitude.isNaN() || longitude.isNaN()) return null
        if (latitude !in -90.0..90.0 || longitude !in -180.0..180.0) return null
        if (latitude == 0.0 && longitude == 0.0) return null
        return Coordinates(latitude, longitude)
    }
}
