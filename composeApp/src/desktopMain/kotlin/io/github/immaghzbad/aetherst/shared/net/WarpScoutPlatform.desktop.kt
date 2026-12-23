package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.platform.DesktopSystemUtils
import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import java.io.File

actual object WarpScoutPlatform {
    /**
     * Resolves the warpscout engine: an explicit `AETHERST_WARPSCOUT_BIN` override first, then
     * the bundled binary (packaged resources dir or the dev workspace).
     */
    actual fun engineBinaryPath(): String? {
        val override = System.getenv("AETHERST_WARPSCOUT_BIN")?.trim().orEmpty()
        if (override.isNotEmpty() && File(override).isFile) return override
        return runCatching { DesktopBinaryManager().prepareBinary("warpscout") }.getOrNull()
    }

    actual fun workDir(): String =
        runCatching { DesktopSystemUtils().getFilesDir() }.getOrDefault(System.getProperty("java.io.tmpdir").orEmpty())
}
