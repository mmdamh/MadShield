package com.madshield.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bookmarks
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.Protocol
import com.madshield.app.core.Setup
import com.madshield.app.core.SetupAdd
import com.madshield.app.core.SetupApply
import com.madshield.app.core.SetupBook
import com.madshield.app.core.Setups
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadChoice
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Setups: a name for a whole set of tunnel settings (engine, protocol, chain, DNS, rules, MTU...) that can be brought
 * back with one tap. This file holds the three places that show them: the page, the quick switcher sheet and the
 * small pill on Home. All of it is app-side: applying one is the same store write as editing the settings by hand, so
 * the usual "reconnect to apply" question does the rest. The Kill Switch is never part of a Setup.
 */

/** What the pages need to know about the saved Setups, kept fresh while the screen is shown. */
internal class SetupsState(val book: SetupBook, val modified: Boolean, val linkId: String?)

@Composable
internal fun rememberSetups(store: SettingsStore, config: EngineConfig): SetupsState {
    val book by store.setupsFlow.collectAsState(initial = SetupBook())
    var linkId by remember { mutableStateOf<String?>(null) }
    // The active link lives in the Keystore store: read it off the main thread, again when the settings change.
    LaunchedEffect(config) { linkId = withContext(Dispatchers.IO) { store.loadLinkBook().activeId } }
    val modified = remember(book, config, linkId) { Setups.isModified(book, config, linkId) }
    return SetupsState(book, modified, linkId)
}

/** One line under a Setup's name: the engine, the protocol it uses and the exit it chains to. */
@Composable
private fun setupSummary(s: Setup): String {
    val engine = EngineKind.fromStored(s.values["engine"])
    val parts = mutableListOf<String>()
    when (engine) {
        EngineKind.WARP -> {
            val p = runCatching { Protocol.valueOf(s.values["protocol"].orEmpty()) }.getOrNull()
            parts += if (p != null) protocolShort(p) else stringResource(R.string.fx_engine_warp)
        }
        EngineKind.MASQUE2 -> parts += stringResource(R.string.m2_title)
        EngineKind.FIREFOX -> parts += stringResource(R.string.fx_engine_firefox)
    }
    when (runCatching { PrivacyChain.valueOf(s.values["chain"].orEmpty()) }.getOrDefault(PrivacyChain.NONE)) {
        PrivacyChain.PSIPHON -> parts += "Psiphon"
        PrivacyChain.TOR -> parts += "Tor"
        PrivacyChain.SINGBOX -> parts += stringResource(R.string.setups_own_link)
        PrivacyChain.NONE -> {}
    }
    return parts.joinToString(" · ")
}

private fun randomLong(): Long = System.nanoTime() xor java.util.Random().nextLong()

/** Applies one Setup and says what happened when it did not work. [say] gets the text for the person. */
private suspend fun applyAndReport(store: SettingsStore, id: String, texts: Triple<String, String, String>, say: (String) -> Unit) {
    when (withContext(Dispatchers.IO) { store.applySetup(id) }) {
        is SetupApply.Ready -> {}
        SetupApply.LinkMissing -> say(texts.first)
        SetupApply.NotFound -> say(texts.second)
        SetupApply.StoreFailed -> say(texts.third)
    }
}

// ------------------------------------------------------------------------------------------------------- page

@Composable
fun SetupsScreen(config: EngineConfig, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember { SettingsStore(ctx.applicationContext) }
    val scope = rememberCoroutineScope()
    val st = rememberSetups(store, config)
    val book = st.book

    var message by remember { mutableStateOf<String?>(null) }
    var naming by remember { mutableStateOf(false) }
    var acting by remember { mutableStateOf<Setup?>(null) }

    val tLink = stringResource(R.string.setups_link_missing)
    val tGone = stringResource(R.string.setups_gone)
    val tFail = stringResource(R.string.setups_failed)
    val tFull = stringResource(R.string.setups_full, Setups.MAX_SETUPS)

    MadScreen(title = stringResource(R.string.setups_title), subtitle = stringResource(R.string.setups_subtitle), onBack = onBack) {
        message?.let { MadPad { MadNotice(it, tone = MadTone.Warn) } }

        MadGroup(footer = stringResource(R.string.setups_note)) {
            if (book.items.isEmpty()) {
                MadPad { Text(stringResource(R.string.setups_empty), color = Mad.colors.inkSub, style = MaterialTheme.typography.bodyMedium) }
            }
            book.items.forEachIndexed { i, s ->
                if (i > 0) MadDivider(withIcon = true)
                val active = s.id == book.activeId
                MadRow(
                    s.name, subtitle = setupSummary(s), icon = Icons.Rounded.Bookmarks, chevron = false,
                    onClick = {
                        message = null
                        scope.launch { applyAndReport(store, s.id, Triple(tLink, tGone, tFail)) { message = it } }
                    },
                    trailing = {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (active && st.modified) MadTag(stringResource(R.string.setups_modified), tone = MadTone.Warn)
                            else if (active) MadTag(stringResource(R.string.setups_active), tone = MadTone.Ok)
                            MadIconButton(Icons.Rounded.MoreVert, stringResource(R.string.setups_actions), { acting = s })
                        }
                    }
                )
            }
            MadDivider(withIcon = true)
            MadRow(
                stringResource(R.string.setups_save_current), icon = Icons.Rounded.Add, chevron = false,
                enabled = book.items.size < Setups.MAX_SETUPS,
                onClick = { naming = true }
            )
        }
    }

    if (naming) {
        NameDialog(
            title = stringResource(R.string.setups_save_current), initial = "", confirm = stringResource(R.string.action_save),
            onDismiss = { naming = false },
            onConfirm = { name ->
                naming = false
                scope.launch {
                    val linkId = st.linkId
                    when (val r = Setups.add(book, name, config, linkId, ::randomLong)) {
                        is SetupAdd.Added -> withContext(Dispatchers.IO) { store.saveSetups { cur -> Setups.add(cur, name, config, linkId, ::randomLong).let { x -> (x as? SetupAdd.Added)?.book ?: cur } } }
                        SetupAdd.Full -> message = tFull
                        SetupAdd.EmptyName -> {}
                    }
                }
            }
        )
    }

    acting?.let { s ->
        ActionsSheet(
            setup = s, isActive = s.id == book.activeId, modified = st.modified, first = book.items.firstOrNull()?.id == s.id,
            last = book.items.lastOrNull()?.id == s.id, canCopy = book.items.size < Setups.MAX_SETUPS,
            onDismiss = { acting = null },
            onSaveChanges = { acting = null; scope.launch { store.saveSetups { Setups.overwrite(it, s.id, config, st.linkId) } } },
            onRename = { name -> acting = null; scope.launch { store.saveSetups { Setups.rename(it, s.id, name) } } },
            onDuplicate = { acting = null; scope.launch { store.saveSetups { Setups.duplicate(it, s.id, ::randomLong) } } },
            onMove = { d -> scope.launch { store.saveSetups { Setups.move(it, s.id, d) } } },
            onDelete = { acting = null; scope.launch { store.saveSetups { Setups.delete(it, s.id) } } }
        )
    }
}

@Composable
private fun NameDialog(title: String, initial: String, confirm: String, onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var name by remember { mutableStateOf(initial) }
    MadDialog(
        onDismiss = onDismiss, title = title, confirmText = confirm,
        onConfirm = { onConfirm(name) }, confirmEnabled = Setups.cleanName(name).isNotEmpty(),
        dismissText = stringResource(R.string.action_cancel)
    ) {
        MadTextField(name, { name = it.take(Setups.MAX_NAME) }, label = stringResource(R.string.setups_name))
    }
}

@Composable
private fun ActionsSheet(
    setup: Setup, isActive: Boolean, modified: Boolean, first: Boolean, last: Boolean, canCopy: Boolean,
    onDismiss: () -> Unit, onSaveChanges: () -> Unit, onRename: (String) -> Unit, onDuplicate: () -> Unit,
    onMove: (Int) -> Unit, onDelete: () -> Unit
) {
    var renaming by remember { mutableStateOf(false) }
    var asking by remember { mutableStateOf(false) }
    MadSheet(onDismiss = onDismiss, title = setup.name) {
        MadGroup {
            if (isActive && modified) {
                MadRow(stringResource(R.string.setups_save_changes), subtitle = stringResource(R.string.setups_save_changes_sub), chevron = false, onClick = onSaveChanges)
                MadDivider()
            }
            MadRow(stringResource(R.string.setups_rename), chevron = false, onClick = { renaming = true })
            MadDivider()
            MadRow(stringResource(R.string.setups_duplicate), chevron = false, enabled = canCopy, onClick = onDuplicate)
            MadDivider()
            MadRow(stringResource(R.string.setups_move_up), chevron = false, enabled = !first, onClick = { onMove(-1) })
            MadDivider()
            MadRow(stringResource(R.string.setups_move_down), chevron = false, enabled = !last, onClick = { onMove(1) })
            MadDivider()
            MadRow(stringResource(R.string.setups_delete), chevron = false, danger = true, onClick = { asking = true })
        }
    }
    if (renaming) {
        NameDialog(
            title = stringResource(R.string.setups_rename), initial = setup.name, confirm = stringResource(R.string.action_save),
            onDismiss = { renaming = false }, onConfirm = { renaming = false; onRename(it) }
        )
    }
    if (asking) {
        MadDialog(
            onDismiss = { asking = false }, title = stringResource(R.string.setups_delete),
            message = stringResource(R.string.setups_delete_ask, ltr(setup.name)),
            confirmText = stringResource(R.string.setups_delete), onConfirm = { asking = false; onDelete() },
            dismissText = stringResource(R.string.action_cancel), destructive = true
        )
    }
}

// ------------------------------------------------------------------------------------------- Home: pill and sheet

/** The small control under the brand bar: the current Setup's name (with a dot when the settings moved away from it). */
@Composable
internal fun SetupPill(config: EngineConfig, onClick: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember { SettingsStore(ctx.applicationContext) }
    val st = rememberSetups(store, config)
    val c = Mad.colors
    val name = st.book.active?.name ?: stringResource(R.string.setups_title)
    Row(
        Modifier.clip(RoundedCornerShape(50)).background(c.fill).clickable(onClick = onClick)
            .padding(start = 12.dp, end = 14.dp, top = 7.dp, bottom = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(Icons.Rounded.Bookmarks, null, Modifier.size(16.dp), tint = c.inkSub)
        Spacer(Modifier.width(7.dp))
        Text(name, style = MaterialTheme.typography.labelLarge, color = c.ink, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
        if (st.modified) {
            Spacer(Modifier.width(7.dp))
            Box(Modifier.size(7.dp).clip(CircleShape).background(c.warn))
        }
    }
}

/** Quick switch: tap a name and it is applied. [onManage] opens the full page. */
@Composable
internal fun SetupSwitcherSheet(config: EngineConfig, onDismiss: () -> Unit, onManage: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember { SettingsStore(ctx.applicationContext) }
    val scope = rememberCoroutineScope()
    val st = rememberSetups(store, config)
    var message by remember { mutableStateOf<String?>(null) }
    val tLink = stringResource(R.string.setups_link_missing)
    val tGone = stringResource(R.string.setups_gone)
    val tFail = stringResource(R.string.setups_failed)

    MadSheet(onDismiss = onDismiss, title = stringResource(R.string.setups_title)) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
        message?.let { MadPad { MadNotice(it, tone = MadTone.Warn) } }
        if (st.book.items.isEmpty()) {
            MadPad { Text(stringResource(R.string.setups_empty), color = Mad.colors.inkSub, style = MaterialTheme.typography.bodyMedium) }
        }
        st.book.items.forEach { s ->
            MadChoice(
                s.name, selected = s.id == st.book.activeId, subtitle = setupSummary(s),
                tag = if (s.id == st.book.activeId && st.modified) stringResource(R.string.setups_modified) else null,
                onClick = {
                    scope.launch {
                        var failed = false
                        applyAndReport(store, s.id, Triple(tLink, tGone, tFail)) { message = it; failed = true }
                        if (!failed) onDismiss()
                    }
                }
            )
        }
        MadGroup(modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
            MadRow(stringResource(R.string.setups_manage), icon = Icons.Rounded.Bookmarks, onClick = { onDismiss(); onManage() })
        }
        }
    }
}
