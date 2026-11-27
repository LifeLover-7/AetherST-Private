package io.github.immaghzbad.aetherst

import android.annotation.SuppressLint
import android.content.pm.ActivityInfo
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.WindowCompat
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.shared.App
import io.github.immaghzbad.aetherst.shared.platform.Bridge
import io.github.immaghzbad.aetherst.shared.platform.PickedTextFile

class MainActivity : ComponentActivity() {

    private var pendingSaveContent: String? = null
    private var saveCallback: ((Boolean) -> Unit)? = null
    private var pickCallback: ((String?) -> Unit)? = null
    private var pickMultipleCallback: ((List<PickedTextFile>) -> Unit)? = null

    private fun readPickedUri(uri: android.net.Uri): PickedTextFile? {
        var displayName = uri.lastPathSegment?.substringAfterLast('/')?.trim().orEmpty()
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val colIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (colIdx >= 0) {
                        val queried = cursor.getString(colIdx)?.trim().orEmpty()
                        if (queried.isNotEmpty()) displayName = queried
                    }
                }
            }
        }
        val content = runCatching {
            contentResolver.openInputStream(uri)?.use { ins ->
                val bytes = ins.readBytes()
                if (bytes.size > 2 * 1024 * 1024) return@use null // guard against accidental huge binaries
                String(bytes, Charsets.UTF_8).removePrefix("\uFEFF")
            }
        }.onFailure { e ->
            io.github.immaghzbad.aetherst.shared.data.LogRepository.w("readPickedUri failed ($displayName): ${e.message}")
        }.getOrNull() ?: return null
        return PickedTextFile(name = displayName.ifBlank { "config.conf" }, content = content)
    }

    private val saveLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) {
            try {
                contentResolver.openOutputStream(uri)?.use { os ->
                    os.write(pendingSaveContent?.toByteArray() ?: ByteArray(0))
                }
                saveCallback?.invoke(true)
            } catch (e: Exception) {
                io.github.immaghzbad.aetherst.shared.data.LogRepository.w("saveLauncher failed: ${e.message}")
                saveCallback?.invoke(false)
            }
        } else {
            saveCallback?.invoke(false)
        }
        pendingSaveContent = null
        saveCallback = null
    }

    private val pickLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val content = if (uri != null) readPickedUri(uri)?.content else null
        pickCallback?.invoke(content)
        pickCallback = null
    }

    private val pickMultipleLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val picked = uris.mapNotNull { readPickedUri(it) }
        pickMultipleCallback?.invoke(picked)
        pickMultipleCallback = null
    }

    @SuppressLint("SourceLockedOrientationActivity")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        Bridge.saveFile = { fileName, content, onResult ->
            pendingSaveContent = content
            saveCallback = onResult
            saveLauncher.launch(fileName)
        }
        
        Bridge.pickFile = { onResult ->
            pickCallback = onResult
            pickLauncher.launch(arrayOf("*/*"))
        }

        Bridge.pickFiles = { onResult ->
            pickMultipleCallback = onResult
            pickMultipleLauncher.launch(arrayOf("*/*"))
        }

        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
        }
        val savedTheme = io.github.immaghzbad.aetherst.platform.getSettings(io.github.immaghzbad.aetherst.platform.PlatformContext(this)).getString("app_theme_pref", "")
        if (savedTheme.isNotBlank()) {
            io.github.immaghzbad.aetherst.shared.ui.theme.AppPalette.currentTheme = savedTheme
        }
        setContent {
            App(PlatformContext(this))
        }
    }

    override fun onDestroy() {
        saveCallback = null
        pickCallback = null
        pickMultipleCallback = null
        pendingSaveContent = null
        super.onDestroy()
    }
}
