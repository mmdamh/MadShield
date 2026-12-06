package com.madshield.app.ui

import android.widget.Toast
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadLazyScreen
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MonoFamily
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.util.LogRedactor
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.filter

/** Title and header sit in front of the lines in the list, so line N is list item N + this. */
private const val ITEMS_BEFORE_LINES = 2

/** How often the open page asks the buffer "did it change?" (update57: once a second, was 400 ms). */
private const val POLL_MS = 1000L

/**
 * The log view costs nothing while it is not on screen: the buffer never publishes anything by itself, this
 * screen asks "did it change?" once a second, and only while it is composed AND the app is in the foreground.
 * New lines therefore show up within about a second, and closing the page (or switching away from the
 * app) stops all work. The page opens at the newest line (update57: it did not always: the first, not yet
 * scrolled, layout was taken for "the user scrolled up"), and follows it only while the user is at the bottom.
 * [debugLog] is the switch that decides how much is recorded at all, see [RingLogBuffer.debug].
 */
@Composable
fun LogScreen(debugLog: Boolean, onDebugLog: (Boolean) -> Unit, onBack: () -> Unit) {
    val foreground by rememberIsForeground()
    var lines by remember { mutableStateOf(RingLogBuffer.snapshot()) }
    var removePrivate by remember { mutableStateOf(true) }
    var pinned by remember { mutableStateOf(true) }
    val listState = rememberLazyListState()
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val copied = stringResource(R.string.copied)

    LaunchedEffect(foreground) {
        if (!foreground) return@LaunchedEffect
        var seen = -1L
        while (true) {
            val v = RingLogBuffer.version
            if (v != seen) {
                seen = v
                lines = RingLogBuffer.snapshot()
            }
            delay(POLL_MS)
        }
    }

    // A finished scroll gesture decides whether we keep following the newest line.
    // The first value is the state before anything was scrolled: it must not unpin the freshly opened page (drop(1)).
    LaunchedEffect(listState) {
        snapshotFlow { listState.isScrollInProgress }.drop(1).filter { !it }.collect { pinned = !listState.canScrollForward }
    }
    LaunchedEffect(lines) {
        if (foreground && pinned && lines.isNotEmpty()) listState.scrollToItem(lines.lastIndex + ITEMS_BEFORE_LINES)
    }

    SelectionContainer {
        MadLazyScreen(
            title = stringResource(R.string.log_title),
            subtitle = stringResource(R.string.log_note),
            onBack = onBack,
            state = listState,
            itemSpacing = 0.dp,
            actions = {
                MadIconButton(Icons.Rounded.ContentCopy, stringResource(R.string.action_copy), {
                    val text = if (removePrivate) LogRedactor.redactLines(lines) else lines
                    clipboard.setText(AnnotatedString(text.joinToString("\n")))
                    Toast.makeText(context, copied, Toast.LENGTH_SHORT).show()
                })
                MadIconButton(Icons.Rounded.DeleteSweep, stringResource(R.string.action_clear), { RingLogBuffer.clear(); lines = emptyList() })
            },
            header = {
                MadGroup(Modifier.padding(bottom = 14.dp)) {
                    MadSwitchRow(
                        stringResource(R.string.log_debug), debugLog, onDebugLog,
                        subtitle = stringResource(R.string.log_debug_sub)
                    )
                    MadDivider()
                    MadSwitchRow(
                        stringResource(R.string.log_redact_copy), removePrivate, { removePrivate = it },
                        subtitle = stringResource(R.string.log_redact_copy_sub)
                    )
                }
            }
        ) {
            itemsIndexed(lines, key = { index, _ -> index }) { _, line ->
                Text(
                    line,
                    modifier = Modifier.padding(vertical = 1.5.dp),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFamily, textDirection = TextDirection.Ltr),
                    color = Mad.colors.ink
                )
            }
        }
    }
}
