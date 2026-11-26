package io.github.immaghzbad.aetherst.desktop

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import io.github.immaghzbad.aetherst.shared.desktop.DesktopLogger
import kotlinx.coroutines.*

interface Kernel32Lib : Library {
    fun SetProcessWorkingSetSize(hProcess: Pointer, dwMinimumWorkingSetSize: Long, dwMaximumWorkingSetSize: Long): Boolean
    fun GetCurrentProcess(): Pointer
}

object WindowsMemoryTrimmer {

    private val kernel32: Kernel32Lib? by lazy {
        try {
            val isWin = System.getProperty("os.name")?.lowercase()?.contains("win") == true
            if (isWin) {
                Native.load("kernel32", Kernel32Lib::class.java)
            } else null
        } catch (e: Throwable) {
            DesktopLogger.w("MemoryTrimmer", "Kernel32 load failed: ${e.message}")
            null
        }
    }

    private val trimmerScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    @Volatile
    private var isStarted = false
    @Volatile
    private var lastTrimAtMs = 0L

    fun trim(triggerGc: Boolean = false) {
        val now = System.currentTimeMillis()
        if (now - lastTrimAtMs < 5000L) return
        lastTrimAtMs = now
        try {
            if (triggerGc) System.gc()
            val k32 = kernel32 ?: return
            val proc = k32.GetCurrentProcess()
            k32.SetProcessWorkingSetSize(proc, -1L, -1L)
        } catch (_: Throwable) {}
    }

    fun startPeriodicTrimmer() {
        if (isStarted) return
        isStarted = true
        trimmerScope.launch {
            // Trim working set once after startup settles; avoid aggressive 15s System.gc() thrashing
            delay(8000)
            trim(triggerGc = false)
        }
    }
}

