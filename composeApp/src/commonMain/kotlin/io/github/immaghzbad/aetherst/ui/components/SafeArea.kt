package io.github.immaghzbad.aetherst.shared.ui.components

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.statusBars
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.immaghzbad.aetherst.platform.isDesktop

/**
 * Top padding for screen content that is drawn edge-to-edge (status bar / notch).
 *
 * Android runs with `enableEdgeToEdge`, so a hardcoded `36.dp` guess slides content
 * underneath the clock, cutout and notch on taller devices. Read the real status-bar
 * inset instead and add a small breathing gap. Desktop has no system status bar, so it
 * keeps a compact fixed value.
 */
@Composable
fun statusBarTopPadding(desktopDp: Dp = 12.dp, androidExtraDp: Dp = 8.dp): Dp {
    if (isDesktop) return desktopDp
    val inset = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    return inset + androidExtraDp
}
