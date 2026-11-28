package io.github.immaghzbad.aetherst.platform

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class DesktopSettings private constructor() : Settings {
    private val props = Properties()
    private val file: File
    private val writeExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "Aether-SettingsWrite").apply { isDaemon = true }
    }
    private val writeScheduled = AtomicBoolean(false)

    init {
        val isWindows = System.getProperty("os.name").lowercase().contains("win")
        val baseDir = if (isWindows) {
            System.getenv("AppData") ?: System.getProperty("user.home")
        } else {
            System.getProperty("user.home") + "/.config"
        }
        val dir = File(baseDir, "AetherST-Tunnel")
        if (!dir.exists()) dir.mkdirs()
        file = File(dir, "settings.properties")
    }

    init {
        if (file.exists()) {
            try {
                FileInputStream(file).use { props.load(it) }
            } catch (_: Exception) {
                
            }
        }
    }

    private fun save() {
        if (!writeScheduled.compareAndSet(false, true)) return
        writeExecutor.execute {
            writeScheduled.set(false)
            try {
                val snapshot = Properties()
                synchronized(props) {
                    snapshot.putAll(props)
                }
                val tmp = File(file.parentFile, "${file.name}.tmp")
                FileOutputStream(tmp).use { snapshot.store(it, null) }
                try {
                    Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                } catch (_: Exception) {
                    Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                }
            } catch (_: Throwable) {
            }
        }
    }

    override fun getString(key: String, defaultValue: String): String = synchronized(props) { props.getProperty(key, defaultValue) ?: defaultValue }
    override fun putString(key: String, value: String) { synchronized(props) { props.setProperty(key, value) }; save() }
    override fun getBoolean(key: String, defaultValue: Boolean): Boolean = synchronized(props) { props.getProperty(key, defaultValue.toString()).toBoolean() }
    override fun putBoolean(key: String, value: Boolean) { synchronized(props) { props.setProperty(key, value.toString()) }; save() }
    override fun getInt(key: String, defaultValue: Int): Int = synchronized(props) { props.getProperty(key, defaultValue.toString()).toIntOrNull() ?: defaultValue }
    override fun putInt(key: String, value: Int) { synchronized(props) { props.setProperty(key, value.toString()) }; save() }
    override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> {
        val value = synchronized(props) { props.getProperty(key) } ?: return defaultValue
        return value.split(",").filter { it.isNotEmpty() }.toSet()
    }
    override fun putStringSet(key: String, value: Set<String>) { synchronized(props) { props.setProperty(key, value.joinToString(",")) }; save() }

    companion object {
        @Volatile
        private var instance: DesktopSettings? = null
        fun getInstance(): DesktopSettings =
            instance ?: synchronized(this) {
                instance ?: DesktopSettings().also { instance = it }
            }
    }
}

actual fun getSettings(context: PlatformContext): Settings = DesktopSettings.getInstance()
