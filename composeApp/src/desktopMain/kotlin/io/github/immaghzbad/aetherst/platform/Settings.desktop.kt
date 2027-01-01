package io.github.immaghzbad.aetherst.platform

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Desktop/Windows settings store backed by `settings.properties`.
 *
 * Writes are serialized, forced to disk (`fd.sync`) and atomically renamed into place, and the
 * previous good file is kept as `settings.properties.bak`. A power cut or hard kill can therefore
 * never leave an empty file behind: on the next start the backup is used when the main file is
 * missing, unreadable or has fewer keys than the backup. All pending writes are also flushed from
 * a JVM shutdown hook so a quick exit does not drop the last changes.
 */
class DesktopSettings private constructor() : Settings {
    private val props = Properties()
    private val file: File
    private val backupFile: File
    private val writeLock = Any()
    private val writeExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "Aether-SettingsWrite").apply { isDaemon = true }
    }
    private val writeScheduled = AtomicBoolean(false)

    init {
        val isWindows = System.getProperty("os.name").lowercase().contains("win")
        val baseDir = if (isWindows) {
            System.getenv("APPDATA")
                ?: System.getenv("AppData")
                ?: System.getProperty("user.home")
        } else {
            System.getProperty("user.home") + "/.config"
        }
        val dir = File(baseDir, "AetherST-Tunnel")
        if (!dir.exists()) dir.mkdirs()
        file = File(dir, "settings.properties")
        backupFile = File(dir, "settings.properties.bak")
    }

    init {
        loadFromDisk()
        runCatching {
            Runtime.getRuntime().addShutdownHook(
                Thread({ flushNow() }, "Aether-SettingsFlush")
            )
        }
    }

    private fun readFile(target: File): Properties? {
        if (!target.exists() || target.length() == 0L) return null
        return try {
            val loaded = Properties()
            FileInputStream(target).use { loaded.load(it) }
            if (loaded.isEmpty) null else loaded
        } catch (_: Exception) {
            null
        }
    }

    private fun loadFromDisk() {
        val primary = readFile(file)
        val backup = readFile(backupFile)
        // Keys are never deleted, so a healthy main file is always a superset of the backup.
        // If the main file is unreadable/truncated (power cut during write), the backup wins.
        val chosen = when {
            primary == null -> backup
            backup == null -> primary
            backup.size > primary.size -> backup
            else -> primary
        }
        if (chosen != null) {
            synchronized(props) {
                props.clear()
                props.putAll(chosen)
            }
        }
    }

    private fun save() {
        if (!writeScheduled.compareAndSet(false, true)) return
        try {
            writeExecutor.execute {
                writeScheduled.set(false)
                writeNow()
            }
        } catch (_: Exception) {
            writeScheduled.set(false)
        }
    }

    private fun writeNow(): Boolean = synchronized(writeLock) {
        try {
            val snapshot = Properties()
            synchronized(props) { snapshot.putAll(props) }
            val dir = file.parentFile ?: return false
            if (!dir.exists()) dir.mkdirs()

            // Keep the last known-good file as a backup before replacing it.
            if (file.exists() && file.length() > 0L) {
                runCatching {
                    val bakTmp = File(dir, "${backupFile.name}.tmp")
                    file.copyTo(bakTmp, overwrite = true)
                    try {
                        Files.move(
                            bakTmp.toPath(), backupFile.toPath(),
                            StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE
                        )
                    } catch (_: Exception) {
                        Files.move(bakTmp.toPath(), backupFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    }
                }
            }

            val tmp = File(dir, "${file.name}.tmp")
            FileOutputStream(tmp).use { out ->
                snapshot.store(out, null)
                out.flush()
                runCatching { out.fd.sync() }
            }

            var moved = false
            var attempt = 0
            while (attempt < 5 && !moved) {
                try {
                    Files.move(
                        tmp.toPath(), file.toPath(),
                        StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE
                    )
                    moved = true
                } catch (_: Exception) {
                    try {
                        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                        moved = true
                    } catch (_: Exception) {
                        // Windows can briefly lock the file (antivirus / indexer); retry shortly.
                        runCatching { Thread.sleep(40L * (attempt + 1)) }
                    }
                }
                attempt++
            }
            if (!moved) {
                // Last resort: write straight to the target file.
                runCatching {
                    FileOutputStream(file).use { out ->
                        snapshot.store(out, null)
                        out.flush()
                        runCatching { out.fd.sync() }
                    }
                    moved = true
                }
            }
            moved
        } catch (_: Throwable) {
            false
        }
    }

    /** Writes any pending change immediately; called on app exit / shutdown hook. */
    fun flushNow() {
        try {
            // Wait for an already queued write so ordering is preserved.
            writeExecutor.submit { writeScheduled.set(false) }.get(1500, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
        }
        writeScheduled.set(false)
        writeNow()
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
