package com.madshield.app.ui.components

import android.view.HapticFeedbackConstants
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalView

/**
 * The app's motion vocabulary in one place, so every screen moves the same way.
 *
 * Pages push like a stack: the new page covers the old one in full width on a long, soft deceleration (about 420 ms),
 * while the page underneath moves only about a quarter of the way. Tabs do not slide; they cross-fade with a hint of
 * scale, because a tab is a place, not a step. Blocks that grow in place use a short fade and expand.
 *
 * Direction: [dir] is +1 when new content comes from the reading-end side. In a right-to-left language (Persian) the
 * reading end is the left, so callers pass -1 there and everything mirrors with the layout.
 */
object Motion {
    const val ENTER_MS = 300
    const val EXIT_MS = 200
    const val PUSH_MS = 420

    val Decelerate = CubicBezierEasing(0.05f, 0.7f, 0.1f, 1f)
    val Accelerate = CubicBezierEasing(0.3f, 0f, 0.8f, 0.15f)
    /** Long, soft landing of a pushed page. */
    val Push = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)

    /** A page pushed on top: arrives from the reading-end edge. */
    fun pushIn(dir: Int): EnterTransition =
        slideInHorizontally(tween(PUSH_MS, easing = Push)) { dir * it }

    /** The page that is covered: moves a quarter of the way the other way. */
    fun pushUnder(dir: Int): ExitTransition =
        slideOutHorizontally(tween(PUSH_MS, easing = Push)) { -dir * (it * 0.26f).toInt() }

    /** Back: the covered page returns from its quarter-way position. */
    fun popIn(dir: Int): EnterTransition =
        slideInHorizontally(tween(PUSH_MS, easing = Push)) { -dir * (it * 0.26f).toInt() }

    /** Back: the top page leaves through the reading-end edge. */
    fun popOut(dir: Int): ExitTransition =
        slideOutHorizontally(tween(PUSH_MS, easing = Push)) { dir * it }

    /** Switching tabs: the new tab settles in from slightly small, the old one is already gone. */
    val tabs: ContentTransform =
        (fadeIn(tween(240, delayMillis = 70, easing = Decelerate)) + scaleIn(tween(300, easing = Decelerate), initialScale = 0.975f)) togetherWith
            fadeOut(tween(90, easing = Accelerate))

    /** Show/hide of a block that grows in place (help text, a folded card's body). */
    val reveal: EnterTransition =
        fadeIn(tween(ENTER_MS - 60, delayMillis = 60, easing = Decelerate)) +
            expandVertically(tween(ENTER_MS, easing = Decelerate), expandFrom = Alignment.Top)

    val conceal: ExitTransition =
        fadeOut(tween(EXIT_MS - 50, easing = Accelerate)) +
            shrinkVertically(tween(EXIT_MS, easing = Accelerate), shrinkTowards = Alignment.Top)

    /** A line of text or a small panel replaced by another in place: the old one leaves fast, the new one settles in. */
    val crossfade: ContentTransform =
        fadeIn(tween(ENTER_MS - 80, delayMillis = 90, easing = Decelerate)) togetherWith
            fadeOut(tween(90, easing = Accelerate))
}

/**
 * A light tick for a selection change. It goes through the view, so the system's "touch feedback" setting decides
 * whether the phone vibrates at all; the app never overrides that.
 */
@Composable
fun rememberTick(): () -> Unit {
    val view = LocalView.current
    return remember(view) { { view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK) } }
}
