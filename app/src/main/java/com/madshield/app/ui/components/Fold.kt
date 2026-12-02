package com.madshield.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import com.madshield.app.ui.theme.Mad

/**
 * A row inside a group that unfolds more rows right below it. The body is only composed while open, so a folded group
 * costs one row. Open or closed survives a rotation. Used for what a person rarely needs (free-text forms, expert
 * options) so the first view of a page stays short.
 */
@Composable
fun MadFold(
    title: String,
    modifier: Modifier = Modifier,
    value: String? = null,
    icon: ImageVector? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    var open by rememberSaveable(title) { mutableStateOf(false) }
    val turn by animateFloatAsState(if (open) 180f else 0f, tween(Motion.ENTER_MS, easing = Motion.Decelerate), label = "fold-chevron")
    Column(modifier) {
        MadRow(
            title, value = value, icon = icon, onClick = { open = !open }, chevron = false,
            trailing = { Icon(Icons.Rounded.ExpandMore, null, Modifier.rotate(turn), tint = Mad.colors.inkFaint) }
        )
        AnimatedVisibility(visible = open, enter = Motion.reveal, exit = Motion.conceal) {
            Column { MadDivider(); content() }
        }
    }
}
