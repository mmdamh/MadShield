package com.madshield.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.madshield.app.R
import com.madshield.app.ui.theme.LocalMadColors
import com.madshield.app.ui.theme.Mad

/**
 * A bottom sheet. In the dark theme the sheet is the card colour and the groups inside it step up one level, so the
 * groups stay visible on it. The close button is always there (it is easy to miss a drag handle).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MadSheet(
    onDismiss: () -> Unit,
    title: String? = null,
    fullHeight: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val c = Mad.colors
    val inner = if (c.dark) c.copy(card = c.raised, raised = c.fill) else c
    val shape = Mad.metrics.r(30.dp).let { RoundedCornerShape(topStart = it, topEnd = it) }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = fullHeight),
        containerColor = if (c.dark) c.card else c.bg,
        contentColor = c.ink,
        shape = shape,
        scrimColor = Color.Black.copy(alpha = 0.42f),
        dragHandle = {
            Box(Modifier.padding(top = 10.dp, bottom = 4.dp).size(36.dp, 5.dp).clip(CircleShape).background(c.inkFaint.copy(alpha = 0.5f)))
        }
    ) {
        CompositionLocalProvider(LocalMadColors provides inner) {
            Column(Modifier.fillMaxWidth().navigationBarsPadding()) {
                Row(Modifier.fillMaxWidth().padding(start = 20.dp, end = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        title ?: "", style = MaterialTheme.typography.titleLarge.followLayout(), color = c.ink,
                        modifier = Modifier.weight(1f)
                    )
                    MadIconButton(Icons.Rounded.Close, stringResource(R.string.action_close), onDismiss)
                }
                content()
            }
        }
    }
}

/**
 * A centred alert. [onConfirm] is the one action; [dismissText] adds the way out. [destructive] draws the action in the
 * danger colour. Extra [content] (a field, a list) sits between the message and the buttons.
 */
@Composable
fun MadDialog(
    onDismiss: () -> Unit,
    title: String,
    confirmText: String?,
    onConfirm: () -> Unit,
    message: String? = null,
    dismissText: String? = null,
    onDismissClick: (() -> Unit)? = null,
    destructive: Boolean = false,
    confirmEnabled: Boolean = true,
    /** False for a dialog that must be answered with its own buttons (back and a tap outside do nothing). */
    dismissable: Boolean = true,
    content: (@Composable ColumnScope.() -> Unit)? = null
) {
    val c = Mad.colors
    val shape = Mad.metrics.shape(28.dp)
    Dialog(
        onDismissRequest = onDismiss,
        properties = androidx.compose.ui.window.DialogProperties(dismissOnBackPress = dismissable, dismissOnClickOutside = dismissable)
    ) {
        Column(
            Modifier.widthIn(max = 340.dp).fillMaxWidth().clip(shape)
                .background(if (c.dark) c.raised else c.card)
                .border(1.dp, Brush.verticalGradient(listOf(c.rimTop, c.rimBottom)), shape)
                .padding(start = 22.dp, end = 22.dp, top = 24.dp, bottom = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = c.ink, textAlign = TextAlign.Center)
            if (message != null) {
                Spacer(Modifier.height(8.dp))
                Text(message, style = MaterialTheme.typography.bodyMedium, color = c.inkSub, textAlign = TextAlign.Center)
            }
            if (content != null) {
                Spacer(Modifier.height(14.dp))
                content()
            }
            if (confirmText != null || dismissText != null) {
                Spacer(Modifier.height(20.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (dismissText != null) {
                        MadButton(dismissText, onDismissClick ?: onDismiss, Modifier.weight(1f), kind = MadButtonKind.Tinted)
                    }
                    if (confirmText != null) {
                        MadButton(
                            confirmText, onConfirm, Modifier.weight(1f),
                            kind = if (destructive) MadButtonKind.Danger else MadButtonKind.Primary, enabled = confirmEnabled
                        )
                    }
                }
            } else {
                Spacer(Modifier.height(4.dp))
            }
        }
    }
}
