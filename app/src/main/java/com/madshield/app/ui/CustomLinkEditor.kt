package com.madshield.app.ui

import android.content.Context
import java.io.InputStreamReader
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.MoreHoriz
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.ui.components.groupedItem
import com.madshield.app.ui.components.MadSearchField
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.LazyColumn
import com.madshield.app.core.AetherController
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.LinkAdd
import com.madshield.app.core.LinkError
import com.madshield.app.core.LinkParse
import com.madshield.app.core.LinkProfile
import com.madshield.app.core.LinkProfileKind
import com.madshield.app.core.WireGuardConfigParser
import com.madshield.app.core.WireGuardParseResult
import com.madshield.app.core.LinkProfileBook
import com.madshield.app.core.LinkProfiles
import com.madshield.app.core.LinkSwapState
import com.madshield.app.core.ProxyLink
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * The saved links of the custom chain: a short list you can switch between with one tap.
 *
 * Tap a link = it becomes the one the chain uses. While connected that happens LIVE: only the sing-box part is
 * replaced, the WARP tunnel stays up (see ChainLinkSwapper); when disconnected it is used on the next connect. Each
 * link is checked by the same parser as before before it can be saved, so nothing is stored that the app could not
 * turn into a sing-box configuration. The links hold a UUID or a password: they live only in the Keystore-backed
 * store ([SettingsStore.saveLinkBook]), the page shows only a name and a credential-free summary, and the field where
 * you paste one is masked unless you ask to see it.
 *
 * The engine still reads a single link; [SettingsStore.saveLinkBook] keeps that one equal to the active link.
 * This file only draws it: the behaviour is the one it always had. It emits the inside of a card (rows and pads).
 */
@Composable
fun CustomLinkEditor() {
    val ctx = LocalContext.current
    val appContext = ctx.applicationContext
    val store = remember { SettingsStore(appContext) }
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val lock = remember { Mutex() }
    var loaded by remember { mutableStateOf(false) }
    var book by remember { mutableStateOf(LinkProfileBook()) }
    var storeFailed by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var adding by rememberSaveable { mutableStateOf(false) }
    var showAll by rememberSaveable { mutableStateOf(false) }
    var actions by remember { mutableStateOf<LinkProfile?>(null) }
    var renaming by remember { mutableStateOf<LinkProfile?>(null) }
    var deleting by remember { mutableStateOf<LinkProfile?>(null) }
    val swap by AetherController.linkSwap.collectAsState()
    val connected = AetherController.state.collectAsState().value is ConnectionState.Connected

    LaunchedEffect(Unit) {
        book = withContext(Dispatchers.IO) { store.loadLinkBook() }
        loaded = true
    }
    // The service puts the saved choice back to the working link when a switch fails: show what is really saved.
    LaunchedEffect(swap) {
        when (swap) {
            is LinkSwapState.Failed -> book = withContext(Dispatchers.IO) { store.loadLinkBook() }
            is LinkSwapState.Done -> { delay(4_000); if (AetherController.linkSwap.value is LinkSwapState.Done) AetherController.setLinkSwap(LinkSwapState.Idle) }
            else -> Unit
        }
    }

    /** One change at a time: each is computed from the latest saved book and only shown once it really was saved. */
    fun commit(switchLive: Boolean = false, transform: (LinkProfileBook) -> LinkProfileBook) {
        scope.launch {
            lock.withLock {
                val next = transform(book)
                if (next != book) {
                    val oldKind = book.active?.kind
                    val ok = withContext(Dispatchers.IO) { store.saveLinkBook(next) }
                    if (ok) {
                        book = next; storeFailed = false
                        // Proxy-to-proxy switches can be applied live. Switching into or out of a standalone
                        // WireGuard endpoint requires a fresh TUN/session; never feed a WG .conf to the proxy swapper.
                        val newKind = next.active?.kind
                        if (switchLive && connected &&
                            (oldKind == LinkProfileKind.WIREGUARD || newKind == LinkProfileKind.WIREGUARD)) {
                            message = ctx.getString(R.string.link_reconnect_profile)
                        } else if (switchLive && connected && next.activeId != null) {
                            AetherController.requestLinkSwap()
                        }
                    } else { storeFailed = true }
                }
            }
        }
    }

    fun addLink(raw: String, name: String) {
        scope.launch {
            lock.withLock {
                when (val r = LinkProfiles.add(book, raw, name)) {
                    is LinkAdd.Added -> {
                        val ok = withContext(Dispatchers.IO) { store.saveLinkBook(r.book) }
                        if (ok) {
                            book = r.book
                            storeFailed = false
                            message = if (connected && r.profile.kind == LinkProfileKind.WIREGUARD && r.book.activeId == r.profile.id)
                                ctx.getString(R.string.link_reconnect_profile) else null
                        } else { storeFailed = true }
                    }
                    is LinkAdd.Duplicate -> { message = ctx.getString(R.string.link_dup, r.existing.name) }
                    LinkAdd.Full -> { message = ctx.getString(R.string.link_full, LinkProfiles.MAX_PROFILES) }
                    is LinkAdd.Invalid -> { message = linkErrorText(ctx, r.error) }
                    is LinkAdd.InvalidWireGuard -> { message = r.reason }
                }
            }
        }
    }

    val openWireGuardFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            val raw = withContext(Dispatchers.IO) {
                runCatching {
                    appContext.contentResolver.openInputStream(uri)?.use { stream ->
                        InputStreamReader(stream, Charsets.UTF_8).use { reader ->
                            val text = StringBuilder()
                            val buffer = CharArray(4096)
                            while (text.length <= 128 * 1024) {
                                val count = reader.read(buffer)
                                if (count < 0) break
                                text.append(buffer, 0, count)
                            }
                            text.toString()
                        }
                    }
                }.getOrNull()
            }
            if (raw.isNullOrBlank()) message = ctx.getString(R.string.link_clipboard_empty) else {
                adding = false
                addLink(raw, "")
            }
        }
    }

    Column(Modifier.fillMaxWidth()) {
        if (!loaded) {
            Spacer(Modifier.height(72.dp))
        } else if (book.profiles.isEmpty()) {
            MadRow(stringResource(R.string.link_title), subtitle = stringResource(R.string.link_empty), icon = Icons.Rounded.Link)
        } else if (book.profiles.size <= INLINE_MAX) {
            book.profiles.forEachIndexed { i, p ->
                if (i > 0) MadDivider()
                LinkRow(
                    profile = p,
                    active = p.id == book.activeId,
                    onUse = { commit(switchLive = true) { LinkProfiles.activate(it, p.id) } },
                    onMore = { actions = p }
                )
            }
        } else {
            // Many links: the card stays short. The link in use, and one row that opens the whole list.
            book.active?.let { a ->
                LinkRow(profile = a, active = true, onUse = {}, onMore = { actions = a })
                MadDivider()
            }
            MadRow(
                stringResource(R.string.link_all), value = book.profiles.size.toString(),
                icon = Icons.Rounded.Link, onClick = { showAll = true }
            )
        }

        if (loaded) {
            MadDivider()
            MadPad(vertical = 12.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MadButton(
                        stringResource(R.string.link_paste_add),
                        onClick = {
                            val text = clipboard.getText()?.text?.trim().orEmpty()
                            if (text.isEmpty()) message = ctx.getString(R.string.link_clipboard_empty) else addLink(text, "")
                        },
                        modifier = Modifier.weight(1f), kind = MadButtonKind.Tinted, icon = Icons.Rounded.ContentPaste, compact = true
                    )
                    MadButton(
                        stringResource(R.string.link_add),
                        onClick = { adding = true; message = null },
                        modifier = Modifier.weight(1f), kind = MadButtonKind.Tinted, icon = Icons.Rounded.Add, compact = true
                    )
                }
                val status: String? = when {
                    storeFailed -> stringResource(R.string.link_keystore_fail)
                    message != null -> message
                    book.profiles.isEmpty() -> stringResource(R.string.link_need)
                    book.active == null -> stringResource(R.string.link_pick)
                    else -> null
                }
                if (status != null) {
                    Spacer(Modifier.height(10.dp))
                    MadNotice(status, tone = MadTone.Danger)
                }
                when (val sw = swap) {
                    LinkSwapState.Swapping -> {
                        Spacer(Modifier.height(12.dp))
                        MadProgress(Modifier.fillMaxWidth())
                        Spacer(Modifier.height(6.dp))
                        Text(stringResource(R.string.link_swapping), style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub)
                    }
                    is LinkSwapState.Done -> {
                        Spacer(Modifier.height(10.dp))
                        MadNotice(stringResource(R.string.link_swapped), tone = MadTone.Ok)
                    }
                    is LinkSwapState.Failed -> {
                        Spacer(Modifier.height(10.dp))
                        MadNotice(
                            stringResource(if (sw.restored) R.string.link_swap_failed_restored else R.string.link_swap_failed, sw.reason.take(160)),
                            tone = MadTone.Danger
                        )
                    }
                    LinkSwapState.Idle -> if (connected && book.active?.kind == LinkProfileKind.PROXY && !storeFailed && message == null) {
                        Spacer(Modifier.height(8.dp))
                        Text(stringResource(R.string.link_live_hint), style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub)
                    }
                }
            }
        }
    }

    if (showAll) {
        MadSheet(onDismiss = { showAll = false }, title = stringResource(R.string.link_all), fullHeight = true) {
            AllLinksList(
                book = book,
                onUse = { p -> showAll = false; commit(switchLive = true) { LinkProfiles.activate(it, p.id) } },
                onMore = { p -> actions = p }
            )
        }
    }

    if (adding) {
        MadSheet(onDismiss = { adding = false }, title = stringResource(R.string.link_add), fullHeight = true) {
            AddLinkSheet(
                book = book,
                onPasteText = { clipboard.getText()?.text?.trim().orEmpty() },
                onPickFile = { openWireGuardFile.launch(arrayOf("*/*")) },
                onSave = { link, name -> adding = false; addLink(link, name) }
            )
        }
    }

    actions?.let { target ->
        MadSheet(onDismiss = { actions = null }, title = target.name) {
            Column(Modifier.padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
                MadGroup {
                    MadRow(stringResource(R.string.link_rename), icon = Icons.Rounded.Edit, onClick = { actions = null; renaming = target })
                    MadDivider(withIcon = true)
                    MadRow(stringResource(R.string.link_remove), icon = Icons.Rounded.Delete, danger = true, onClick = { actions = null; deleting = target })
                }
            }
        }
    }

    renaming?.let { target ->
        var text by remember(target.id) { mutableStateOf(target.name) }
        MadDialog(
            onDismiss = { renaming = null },
            title = stringResource(R.string.link_rename),
            confirmText = stringResource(R.string.action_save),
            confirmEnabled = LinkProfiles.cleanName(text).isNotEmpty(),
            onConfirm = { commit { LinkProfiles.rename(it, target.id, text) }; renaming = null },
            dismissText = stringResource(R.string.action_cancel)
        ) {
            MadTextField(text, { text = it.take(LinkProfiles.MAX_NAME) })
        }
    }

    deleting?.let { target ->
        MadDialog(
            onDismiss = { deleting = null },
            title = stringResource(R.string.link_delete_title, target.name),
            message = stringResource(R.string.link_delete_body),
            confirmText = stringResource(R.string.link_remove),
            destructive = true,
            onConfirm = { commit(switchLive = true) { LinkProfiles.remove(it, target.id) }; deleting = null },
            dismissText = stringResource(R.string.action_cancel)
        )
    }
}

/** Up to this many saved links are listed in the card itself; more than this and the card shows only the one in use. */
private const val INLINE_MAX = 3

/** Every saved link in one searchable list (name or the credential-free summary). A tap uses the link and closes the list. */
@Composable
private fun AllLinksList(book: LinkProfileBook, onUse: (LinkProfile) -> Unit, onMore: (LinkProfile) -> Unit) {
    var query by remember { mutableStateOf("") }
    val shown = remember(book, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) book.profiles else book.profiles.filter { p ->
            val summary = profileSummary(p)
            p.name.lowercase().contains(q) || summary.lowercase().contains(q)
        }
    }
    Column(Modifier.fillMaxWidth().fillMaxHeight(0.88f).padding(horizontal = 16.dp)) {
        MadSearchField(query, { query = it }, stringResource(R.string.link_search))
        Spacer(Modifier.height(10.dp))
        if (shown.isEmpty()) {
            Text(stringResource(R.string.link_no_match), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub, modifier = Modifier.padding(8.dp))
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
            itemsIndexed(shown, key = { _, p -> p.id }) { i, p ->
                Column(Modifier.groupedItem(i, shown.size)) {
                    if (i > 0) MadDivider()
                    LinkRow(profile = p, active = p.id == book.activeId, onUse = { onUse(p) }, onMore = { onMore(p) })
                }
            }
            item(key = "end") { Spacer(Modifier.navigationBarsPadding().height(24.dp)) }
        }
    }
}

/** One saved link: a tap uses it. Shows the name and a credential-free summary, never the link itself. */
@Composable
private fun LinkRow(profile: LinkProfile, active: Boolean, onUse: () -> Unit, onMore: () -> Unit) {
    val c = Mad.colors
    val parsed = remember(profile.link, profile.kind) { profileSummary(profile) }
    Row(
        Modifier.fillMaxWidth()
            .then(Modifier.madClick(onUse, role = Role.RadioButton))
            .heightIn(min = Mad.metrics.rowMin).padding(start = 16.dp, top = Mad.metrics.rowPadV, bottom = Mad.metrics.rowPadV, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(26.dp), contentAlignment = Alignment.CenterStart) {
            if (active) Icon(Icons.Rounded.Check, null, tint = c.accent, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(profile.name, style = MaterialTheme.typography.bodyLarge, color = c.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                parsed,
                style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                color = if (parsed == stringResource(R.string.link_unusable)) c.danger else c.inkSub
            )
        }
        if (active) {
            Text(stringResource(R.string.link_active), style = MaterialTheme.typography.labelMedium, color = c.accent, modifier = Modifier.padding(horizontal = 6.dp))
        }
        Box(Modifier.size(48.dp).madClick(onMore), contentAlignment = Alignment.Center) {
            Icon(Icons.Rounded.MoreHoriz, null, tint = c.inkSub)
        }
    }
}

/** The "add a link" sheet: paste (or type), see at once whether the app can use it, give it a name if you like. */
@Composable
private fun AddLinkSheet(book: LinkProfileBook, onPasteText: () -> String, onPickFile: () -> Unit, onSave: (link: String, name: String) -> Unit) {
    val ctx = LocalContext.current
    var link by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var show by remember { mutableStateOf(false) }

    val isWireGuard = remember(link) { LinkProfiles.isWireGuardConfig(link) }
    val parsed = remember(link, isWireGuard) {
        if (link.isBlank()) null else if (isWireGuard) WireGuardConfigParser.parse(link) else ProxyLink.parse(link)
    }
    val duplicate = remember(link, book) { book.profiles.firstOrNull { it.link == link.trim() } }
    val full = book.profiles.size >= LinkProfiles.MAX_PROFILES
    val canSave = (parsed is LinkParse.Ok || parsed is WireGuardParseResult.Ok) && duplicate == null && !full

    Column(
        Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp).navigationBarsPadding().imePadding(),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        MadTextField(
            value = link, onChange = { link = it },
            label = stringResource(R.string.link_label), mono = true, ltrText = true,
            visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
            error = parsed is LinkParse.Err || parsed is WireGuardParseResult.Error,
            trailing = {
                Text(
                    stringResource(if (show) R.string.link_hide else R.string.link_show),
                    style = MaterialTheme.typography.labelLarge, color = Mad.colors.accent,
                    modifier = Modifier.madClick({ show = !show }).padding(horizontal = 6.dp, vertical = 8.dp)
                )
            }
        )
        MadButton(
            stringResource(R.string.link_paste),
            onClick = { onPasteText().takeIf { it.isNotEmpty() }?.let { link = it } },
            kind = MadButtonKind.Tinted, icon = Icons.Rounded.ContentPaste, compact = true
        )
        MadButton(
            stringResource(R.string.link_import_conf),
            onClick = onPickFile,
            kind = MadButtonKind.Tinted, icon = Icons.Rounded.FileOpen, compact = true
        )
        MadTextField(
            value = name, onChange = { name = it.take(LinkProfiles.MAX_NAME) },
            label = stringResource(R.string.link_name),
            placeholder = when (parsed) {
                is LinkParse.Ok -> LinkProfiles.defaultName(parsed)
                is WireGuardParseResult.Ok -> "WireGuard · ${parsed.config.displayEndpoint}"
                else -> null
            }
        )
        when {
            parsed is LinkParse.Err -> MadNotice(linkErrorText(ctx, parsed), tone = MadTone.Danger)
            parsed is WireGuardParseResult.Error -> MadNotice(parsed.reason, tone = MadTone.Danger)
            duplicate != null -> MadNotice(stringResource(R.string.link_dup, duplicate.name), tone = MadTone.Danger)
            full -> MadNotice(stringResource(R.string.link_full, LinkProfiles.MAX_PROFILES), tone = MadTone.Danger)
            parsed is LinkParse.Ok -> MadNotice(ltr(parsed.summary), tone = MadTone.Ok)
            parsed is WireGuardParseResult.Ok -> MadNotice(ltr(parsed.config.displaySummary), tone = MadTone.Ok)
        }
        // Say it when the link turns certificate checking off (it still works as before).
        if (parsed is LinkParse.Ok && ProxyLink.isInsecure(parsed)) MadNotice(stringResource(R.string.link_insecure), tone = MadTone.Warn)
        MadButton(stringResource(R.string.action_save), { onSave(link.trim(), name) }, Modifier.fillMaxWidth(), enabled = canSave)
    }
}

private fun linkErrorText(ctx: Context, e: LinkParse.Err): String {
    val base = ctx.getString(
        when (e.error) {
            LinkError.EMPTY -> R.string.link_err_empty
            LinkError.SCHEME -> R.string.link_err_scheme
            LinkError.MALFORMED -> R.string.link_err_malformed
            LinkError.PORT -> R.string.link_err_port
            LinkError.CREDENTIAL -> R.string.link_err_credential
            LinkError.XHTTP -> R.string.link_err_xhttp
            LinkError.TRANSPORT -> R.string.link_err_transport
            LinkError.SECURITY -> R.string.link_err_security
            LinkError.METHOD -> R.string.link_err_method
            LinkError.PLUGIN -> R.string.link_err_plugin
            LinkError.ENCRYPTION -> R.string.link_err_encryption
        }
    )
    return if (e.detail.isNotEmpty()) "$base (${e.detail})" else base
}


/** Credential-free summary for the common profile list. */
private fun profileSummary(profile: LinkProfile): String = when (profile.kind) {
    LinkProfileKind.PROXY -> (ProxyLink.parse(profile.link) as? LinkParse.Ok)?.summary ?: "Unavailable profile"
    LinkProfileKind.WIREGUARD -> when (val parsed = WireGuardConfigParser.parse(profile.link)) {
        is WireGuardParseResult.Ok -> parsed.config.displaySummary
        is WireGuardParseResult.Error -> "Invalid WireGuard profile"
    }
}
