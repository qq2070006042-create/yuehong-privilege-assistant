package roro.stellar.yuehong.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Density

private const val DESIGN_WIDTH_DP = 390f
private const val MIN_LAYOUT_SCALE = 0.85f

/**
 * Applies one shared compact-width rule to every assistant Compose entry point.
 * System font scale is deliberately preserved for accessibility.
 */
@Composable
fun AssistantUiScaleProvider(content: @Composable () -> Unit) {
    val screenWidthDp = LocalConfiguration.current.screenWidthDp.coerceAtLeast(1)
    val currentDensity = LocalDensity.current
    val layoutScale = (screenWidthDp / DESIGN_WIDTH_DP).coerceIn(MIN_LAYOUT_SCALE, 1f)

    if (layoutScale >= 1f) {
        content()
    } else {
        CompositionLocalProvider(
            LocalDensity provides Density(
                density = currentDensity.density * layoutScale,
                fontScale = currentDensity.fontScale,
            ),
            content = content,
        )
    }
}

/** Centers a page and prevents single-column content from stretching on wide windows. */
@Composable
fun AssistantContentFrame(
    maxWidth: Dp = 720.dp,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Box(
            modifier = Modifier
                .widthIn(max = maxWidth)
                .fillMaxSize(),
        ) {
            content()
        }
    }
}
