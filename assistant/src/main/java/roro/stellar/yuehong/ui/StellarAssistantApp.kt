package roro.stellar.yuehong.ui

import android.app.Activity
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext

private enum class AppPage {
    NecessaryPermissions,
    ModeSelection,
}

@Composable
fun StellarAssistantApp(workbenchContent: @Composable () -> Unit) {
    AssistantUiScaleProvider {
        StellarTheme {
            val context = LocalContext.current
            BackHandler { (context as? Activity)?.moveTaskToBack(true) }
            var page by rememberSaveable {
                mutableStateOf(
                    if (NecessaryPermissions.allGranted(context)) {
                        AppPage.ModeSelection
                    } else {
                        AppPage.NecessaryPermissions
                    },
                )
            }
            AnimatedContent(
                targetState = page,
                transitionSpec = {
                    val forward = targetState.ordinal > initialState.ordinal
                    val direction = if (forward) 1 else -1
                    val enter = slideInHorizontally(
                        animationSpec = tween(480, easing = FastOutSlowInEasing),
                        initialOffsetX = { width -> direction * width / 3 },
                    ) + fadeIn(tween(320)) + scaleIn(tween(420), initialScale = 0.985f)
                    val exit = slideOutHorizontally(
                        animationSpec = tween(420, easing = FastOutSlowInEasing),
                        targetOffsetX = { width -> -direction * width / 4 },
                    ) + fadeOut(tween(260)) + scaleOut(tween(360), targetScale = 0.99f)
                    enter togetherWith exit
                },
                label = "app-page-transition",
            ) { activePage ->
                when (activePage) {
                    AppPage.NecessaryPermissions -> NecessaryPermissionsScreen(
                        onGranted = { page = AppPage.ModeSelection },
                        onExit = { (context as? Activity)?.moveTaskToBack(true) },
                    )

                    AppPage.ModeSelection -> workbenchContent()
                }
            }
        }
    }
}
