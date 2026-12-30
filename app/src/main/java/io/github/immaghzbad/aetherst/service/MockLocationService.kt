package io.github.immaghzbad.aetherst.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.location.Criteria
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import io.github.immaghzbad.aetherst.MainActivity
import io.github.immaghzbad.aetherst.shared.data.LogRepository

/**
 * Experimental GPS/Wi-Fi mock location provider.
 *
 * Works WITHOUT root only after the user selects AetherST as the mock location app in
 * Android's Developer options (Settings -> System -> Developer options -> Select mock
 * location app). Android sends these positions to every app that uses the platform location
 * API, but each app can see that the fix is a mock (Location.isFromMockProvider / isMock),
 * so apps that check for mock locations (including some Google/banking apps) may ignore or
 * flag it.
 */
class MockLocationService : Service() {

    companion object {
        const val ACTION_START = "io.github.immaghzbad.aetherst.MOCK_LOCATION_START"
        const val ACTION_STOP = "io.github.immaghzbad.aetherst.MOCK_LOCATION_STOP"
        const val EXTRA_LAT = "lat"
        const val EXTRA_LON = "lon"
        const val CHANNEL_ID = "aether_mock_location"
        const val NOTIFICATION_ID = 1004
        private const val PREFS = "aether_mock_location"
        private val PROVIDERS = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
    }

    @Volatile private var enabled = false
    @Volatile private var latitude = 35.6892
    @Volatile private var longitude = 51.3890
    private var worker: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return try {
            val action = intent?.action
            if (action == ACTION_STOP) {
                shutdown()
                return START_NOT_STICKY
            }
            val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            latitude = intent?.getDoubleExtra(EXTRA_LAT, prefs.getFloat("lat", latitude.toFloat()).toDouble()) ?: prefs.getFloat("lat", latitude.toFloat()).toDouble()
            longitude = intent?.getDoubleExtra(EXTRA_LON, prefs.getFloat("lon", longitude.toFloat()).toDouble()) ?: prefs.getFloat("lon", longitude.toFloat()).toDouble()
            prefs.edit().putFloat("lat", latitude.toFloat()).putFloat("lon", longitude.toFloat()).apply()
            startInForeground()
            startOrUpdateSpoofing()
            START_STICKY
        } catch (e: Throwable) {
            LogRepository.w("[MockLocation] start failed: ${e.javaClass.simpleName}: ${e.message}")
            runCatching { shutdown() }
            START_NOT_STICKY
        }
    }

    private fun startInForeground() {
        try {
            val notification = buildNotification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            LogRepository.w("[MockLocation] startForeground failed: ${e.message}")
        }
    }

    @Suppress("DEPRECATION")
    private fun startOrUpdateSpoofing() {
        if (worker?.isAlive == true) return
        val lm = getSystemService(LOCATION_SERVICE) as? LocationManager ?: return
        var registered = 0
        for (provider in PROVIDERS) {
            try {
                runCatching { lm.removeTestProvider(provider) }
                lm.addTestProvider(
                    provider,
                    false, false, false, false,
                    true, true, true,
                    Criteria.POWER_LOW,
                    Criteria.ACCURACY_FINE
                )
                lm.setTestProviderEnabled(provider, true)
                registered++
            } catch (e: SecurityException) {
                LogRepository.e(
                    "[MockLocation] AetherST is not allowed to mock locations. Enable Developer options -> Select mock location app -> AetherST. (${e.message})",
                    "MockLocation"
                )
                return
            } catch (e: Exception) {
                LogRepository.w("[MockLocation] provider $provider unavailable: ${e.message}", "MockLocation")
            }
        }
        if (registered == 0) {
            LogRepository.w("[MockLocation] No location provider could be mocked on this device", "MockLocation")
            return
        }
        enabled = true
        worker = Thread({
            LogRepository.i("[MockLocation] Spoofing $registered provider(s) to %.5f, %.5f".format(latitude, longitude), "MockLocation")
            while (enabled) {
                try {
                    val now = System.currentTimeMillis()
                    val elapsed = SystemClock.elapsedRealtimeNanos()
                    for (provider in PROVIDERS) {
                        val loc = Location(provider).apply {
                            latitude = this@MockLocationService.latitude
                            longitude = this@MockLocationService.longitude
                            altitude = 0.0
                            accuracy = 5f
                            time = now
                            elapsedRealtimeNanos = elapsed
                        }
                        runCatching { lm.setTestProviderLocation(provider, loc) }
                    }
                } catch (_: Throwable) {
                }
                try {
                    Thread.sleep(1000L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "MockLocation-Push").apply {
            isDaemon = true
            start()
        }
    }

    private fun shutdown() {
        enabled = false
        runCatching { worker?.interrupt() }
        runCatching { worker?.join(300) }
        worker = null
        val lm = runCatching { getSystemService(LOCATION_SERVICE) as? LocationManager }.getOrNull()
        if (lm != null) {
            for (provider in PROVIDERS) {
                runCatching { lm.setTestProviderEnabled(provider, false) }
                runCatching { lm.removeTestProvider(provider) }
            }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
        stopSelf()
    }

    override fun onDestroy() {
        enabled = false
        runCatching { worker?.interrupt() }
        worker = null
        val lm = runCatching { getSystemService(LOCATION_SERVICE) as? LocationManager }.getOrNull()
        if (lm != null) {
            for (provider in PROVIDERS) {
                runCatching { lm.removeTestProvider(provider) }
            }
        }
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val contentIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_mylocation)
            .setContentTitle("AetherST")
            .setContentText("Mock location active (%.4f, %.4f)".format(latitude, longitude))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(contentIntent)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "AetherST Mock Location", NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                setShowBadge(false)
            }
            (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannel(channel)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }
}
