package com.madshield.app.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineEnv
import com.madshield.app.core.EngineKind
import com.madshield.app.core.Masque2
import com.madshield.app.core.Masque2Account
import com.madshield.app.core.Masque2Add
import com.madshield.app.core.Masque2Book
import com.madshield.app.core.Masque2Enroll
import com.madshield.app.core.Masque2Import
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadFold
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** An account file is a few hundred bytes; anything much larger is not one. */
private const val MAX_FILE_BYTES = 64 * 1024

/**
 * The MASQUE-2 page: the accounts of the second MASQUE engine. A person can make one with a tap, take the one the WARP
 * engine already has, paste or import one, edit every part of it, and pick which one the engine uses. The key is never
 * shown or logged here; an edit that leaves the key field empty keeps the saved key.
 */
@Composable
fun Masque2Screen(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember { SettingsStore(ctx.applicationContext) }
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val engineOk = remember { File(ctx.applicationInfo.nativeLibraryDir, EngineEnv.MASQUE2_BIN).isFile }

    var book by remember { mutableStateOf(Masque2Book()) }
    LaunchedEffect(Unit) { book = withContext(Dispatchers.IO) { store.loadMasque2Book() } }

    var message by remember { mutableStateOf<String?>(null) }
    var messageOk by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Masque2Account?>(null) }

    val tSaveFailed = stringResource(R.string.m2_save_failed)
    val tInvalid = stringResource(R.string.m2_invalid)
    val tFull = stringResource(R.string.m2_full, Masque2.MAX_ACCOUNTS)
    val tFileBig = stringResource(R.string.m2_file_big)

    /** Saves [next] and shows it, or says it could not. */
    fun commit(next: Masque2Book, ok: String? = null) {
        scope.launch {
            val saved = withContext(Dispatchers.IO) { store.saveMasque2Book(next) }
            if (saved) { book = next; message = ok; messageOk = ok != null } else { message = tSaveFailed; messageOk = false }
        }
    }

    fun addDraft(draft: Masque2Account) {
        when (val r = Masque2.add(book, draft)) {
            is Masque2Add.Added -> commit(r.book, ctx.getString(R.string.m2_added, r.account.name))
            is Masque2Add.Duplicate -> { message = ctx.getString(R.string.m2_dup, r.existing.name); messageOk = false }
            is Masque2Add.Full -> { message = tFull; messageOk = false }
            is Masque2Add.Invalid -> { message = tInvalid; messageOk = false }
        }
    }

    fun importText(text: String) {
        when (val r = Masque2.parseImport(text, "WARP") { "" }) {
            is Masque2Import.Ok -> addDraft(r.account)
            is Masque2Import.Err -> { message = tInvalid; messageOk = false }
        }
    }

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    ctx.contentResolver.openInputStream(uri)?.use { s ->
                        val buf = ByteArray(MAX_FILE_BYTES + 1)
                        var n = 0
                        while (n < buf.size) {
                            val r = s.read(buf, n, buf.size - n)
                            if (r < 0) break
                            n += r
                        }
                        if (n > MAX_FILE_BYTES) null else String(buf, 0, n, Charsets.UTF_8)
                    }
                }.getOrNull()
            }
            if (text == null) { message = tFileBig; messageOk = false } else importText(text)
        }
    }

    MadScreen(
        title = stringResource(R.string.m2_title),
        subtitle = stringResource(R.string.m2_subtitle),
        onBack = onBack
    ) {
        if (!engineOk) {
            MadPad { MadNotice(stringResource(R.string.m2_no_engine), tone = MadTone.Warn) }
        }

        // ------------------------------------------------------------------ engine switch
        val on = config.engineKind == EngineKind.MASQUE2
        MadGroup(footer = if (book.items.isEmpty()) stringResource(R.string.m2_need_account) else stringResource(R.string.m2_use_sub)) {
            MadSwitchRow(
                stringResource(R.string.m2_use), on,
                { v -> onUpdate { it.copy(engineKind = if (v) EngineKind.MASQUE2 else EngineKind.WARP) } },
                enabled = engineOk && (book.items.isNotEmpty() || on)
            )
        }

        message?.let { MadPad { MadNotice(it, tone = if (messageOk) MadTone.Ok else MadTone.Warn) } }

        // ------------------------------------------------------------------ accounts
        MadGroup(header = stringResource(R.string.m2_sec_accounts)) {
            if (book.items.isEmpty()) {
                MadPad { Text(stringResource(R.string.m2_empty), color = Mad.colors.inkSub, style = MaterialTheme.typography.bodyMedium) }
            }
            book.items.forEachIndexed { i, a ->
                if (i > 0) MadDivider(withIcon = true)
                val active = a.id == book.activeId
                MadRow(
                    a.name, subtitle = Masque2.summary(a), icon = Icons.Rounded.VpnKey, chevron = false,
                    onClick = { if (!active) commit(Masque2.activate(book, a.id)) },
                    trailing = {
                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (active) MadTag(stringResource(R.string.m2_active), tone = MadTone.Ok)
                            MadIconButton(Icons.Rounded.Edit, stringResource(R.string.m2_edit_title), { editing = a })
                        }
                    }
                )
            }
        }

        // ------------------------------------------------------------------ add
        MadGroup(header = stringResource(R.string.m2_sec_add)) {
            MadRow(
                if (busy) stringResource(R.string.m2_creating) else stringResource(R.string.m2_create),
                subtitle = stringResource(R.string.m2_create_sub), icon = Icons.Rounded.AutoAwesome, chevron = false,
                enabled = engineOk && !busy,
                onClick = {
                    busy = true; message = null
                    scope.launch {
                        when (val r = Masque2Enroll.createNew(ctx.applicationContext, "WARP")) {
                            is Masque2Enroll.Result.Ok -> addDraft(r.draft)
                            is Masque2Enroll.Result.Failed -> { message = ctx.getString(R.string.m2_failed, r.reason); messageOk = false }
                        }
                        busy = false
                    }
                }
            )
            MadDivider(withIcon = true)
            MadRow(
                stringResource(R.string.m2_from_warp), subtitle = stringResource(R.string.m2_from_warp_sub),
                icon = Icons.Rounded.Tune, chevron = false, enabled = engineOk && !busy,
                onClick = {
                    busy = true; message = null
                    scope.launch {
                        when (val r = Masque2Enroll.fromWarpEngine(ctx.applicationContext, "WARP")) {
                            is Masque2Enroll.Result.Ok -> addDraft(r.draft)
                            is Masque2Enroll.Result.Failed -> { message = ctx.getString(R.string.m2_failed, r.reason); messageOk = false }
                        }
                        busy = false
                    }
                }
            )
            MadDivider(withIcon = true)
            MadRow(
                stringResource(R.string.m2_paste), subtitle = stringResource(R.string.m2_paste_sub),
                icon = Icons.Rounded.ContentPaste, chevron = false,
                onClick = { importText(clipboard.getText()?.text.orEmpty()) }
            )
            MadDivider(withIcon = true)
            MadRow(
                stringResource(R.string.m2_file), icon = Icons.Rounded.FolderOpen, chevron = false,
                onClick = { pick.launch(arrayOf("*/*")) }
            )
        }

        MadPad { MadNotice(stringResource(R.string.m2_chain_hint), tone = MadTone.Info) }
    }

    editing?.let { acc ->
        EditAccountSheet(
            account = acc,
            onDismiss = { editing = null },
            onSave = { edited ->
                editing = null
                commit(Masque2.replace(book, edited))
            },
            onDelete = {
                editing = null
                val next = Masque2.delete(book, acc.id)
                // When the engine would be left with no account, put the app back on the default engine.
                if (next.items.isEmpty()) onUpdate { it.copy(engineKind = if (it.engineKind == EngineKind.MASQUE2) EngineKind.WARP else it.engineKind) }
                commit(next)
            }
        )
    }
}

@Composable
private fun EditAccountSheet(
    account: Masque2Account,
    onDismiss: () -> Unit,
    onSave: (Masque2Account) -> Unit,
    onDelete: () -> Unit
) {
    var name by remember { mutableStateOf(account.name) }
    var endpoints by remember { mutableStateOf(account.endpoints.joinToString("\n")) }
    var sni by remember { mutableStateOf(account.sni) }
    var mtu by remember { mutableStateOf(if (account.mtu == 0) "" else account.mtu.toString()) }
    var addr4 by remember { mutableStateOf(account.addr4) }
    var addr6 by remember { mutableStateOf(account.addr6) }
    var peer by remember { mutableStateOf(account.peerPublicKey) }
    var newKey by remember { mutableStateOf("") }
    var ipMode by remember { mutableStateOf(Masque2.cleanIpMode(account.ipMode)) }
    var epMode by remember { mutableStateOf(Masque2.cleanEndpointMode(account.endpointMode)) }
    var transport by remember { mutableStateOf(Masque2.cleanTransport(account.transport)) }
    var congestion by remember { mutableStateOf(Masque2.cleanCongestion(account.congestion)) }
    var core by remember { mutableStateOf(Masque2.cleanCore(account.core)) }
    var askDelete by remember { mutableStateOf(false) }

    val (goodEndpoints, badEndpoints) = remember(endpoints) { Masque2.parseEndpoints(endpoints) }
    val keyBad = newKey.isNotBlank() && !Masque2.looksLikeKey(newKey)
    val mtuValue = mtu.trim().toIntOrNull()
    val mtuBad = mtu.isNotBlank() && (mtuValue == null || (mtuValue != 0 && mtuValue !in Masque2.MIN_MTU..Masque2.MAX_MTU))
    val addr4Bad = addr4.isNotBlank() && !Masque2.isIpv4(addr4.trim().substringBefore('/'))
    val addr6Bad = addr6.isNotBlank() && !Masque2.isIpv6(addr6.trim().substringBefore('/'))
    val canSave = name.isNotBlank() && badEndpoints.isEmpty() && !keyBad && !mtuBad && !addr4Bad && !addr6Bad

    MadSheet(onDismiss = onDismiss, title = stringResource(R.string.m2_edit_title), fullHeight = true) {
        Column(Modifier.verticalScroll(rememberScrollState()).imePadding()) {
            MadPad {
                MadTextField(name, { name = it.take(Masque2.MAX_NAME) }, label = stringResource(R.string.m2_name))
            }
            MadPad {
                MadSegments(
                    options = listOf(
                        MadSeg(Masque2.EP_AUTO, stringResource(R.string.m2_ep_auto)),
                        MadSeg(Masque2.EP_CUSTOM, stringResource(R.string.m2_ep_custom))
                    ),
                    selected = epMode, onSelect = { epMode = it }, label = stringResource(R.string.m2_ep_mode)
                )
                Text(
                    stringResource(if (epMode == Masque2.EP_AUTO) R.string.m2_ep_auto_help else R.string.m2_ep_custom_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }
            MadPad {
                MadTextField(
                    endpoints, { endpoints = it },
                    label = stringResource(if (epMode == Masque2.EP_AUTO) R.string.m2_endpoints_extra else R.string.m2_endpoints),
                    supporting = if (badEndpoints.isEmpty()) stringResource(R.string.m2_endpoints_help)
                    else stringResource(R.string.m2_endpoints_bad, badEndpoints.joinToString(", ")),
                    error = badEndpoints.isNotEmpty(), singleLine = false, minLines = 2, maxLines = 6, mono = true, ltrText = true,
                    placeholder = Masque2.DEFAULT_ENDPOINTS.first()
                )
            }
            MadPad {
                MadSegments(
                    options = listOf(
                        MadSeg(Masque2.IP_AUTO, stringResource(R.string.m2_ip_auto)),
                        MadSeg(Masque2.IP_V4, "IPv4"),
                        MadSeg(Masque2.IP_V6, "IPv6")
                    ),
                    selected = ipMode, onSelect = { ipMode = it }, label = stringResource(R.string.m2_ip)
                )
                if (ipMode == Masque2.IP_V6 && epMode == Masque2.EP_CUSTOM) {
                    MadNotice(stringResource(R.string.m2_ip_v6_help), modifier = Modifier.padding(top = 8.dp), tone = MadTone.Info)
                }
            }
            MadPad {
                MadSegments(
                    options = listOf(
                        MadSeg(Masque2.TR_AUTO, stringResource(R.string.m2_ip_auto)),
                        MadSeg(Masque2.TR_H3, "HTTP/3"),
                        MadSeg(Masque2.TR_H2, "HTTP/2")
                    ),
                    selected = transport, onSelect = { transport = it }, label = stringResource(R.string.m2_transport)
                )
                MadNotice(
                    stringResource(
                        when (transport) {
                            Masque2.TR_H3 -> R.string.m2_transport_h3_help
                            Masque2.TR_H2 -> R.string.m2_transport_h2_help
                            // the experimental core does not race the two, it takes turns
                            else -> if (core == Masque2.CORE_SINGBOX) R.string.m2_transport_turns_help else R.string.m2_transport_auto_help
                        }
                    ),
                    modifier = Modifier.padding(top = 8.dp), tone = MadTone.Info
                )
            }
            MadPad {
                MadSegments(
                    options = listOf(
                        MadSeg(Masque2.CORE_OWN, stringResource(R.string.m2_core_own)),
                        MadSeg(Masque2.CORE_SINGBOX, "sing-box")
                    ),
                    selected = core, onSelect = { core = it }, label = stringResource(R.string.m2_core)
                )
                MadNotice(
                    stringResource(if (core == Masque2.CORE_SINGBOX) R.string.m2_core_singbox_help else R.string.m2_core_own_help),
                    modifier = Modifier.padding(top = 8.dp), tone = MadTone.Info
                )
            }
            MadFold(stringResource(R.string.m2_advanced), icon = Icons.Rounded.Tune) {
                MadPad {
                    MadSegments(
                        options = listOf(MadSeg("", stringResource(R.string.m2_ip_auto))) + Masque2.SNI_PRESETS.map { MadSeg(it, it.removePrefix("www.")) },
                        selected = if (sni.isBlank() || sni in Masque2.SNI_PRESETS) sni else "custom",
                        onSelect = { sni = it }, label = stringResource(R.string.m2_sni_pick)
                    )
                }
                MadPad {
                    MadTextField(
                        sni, { sni = it.trim() }, label = stringResource(R.string.m2_sni), mono = true, ltrText = true,
                        supporting = stringResource(R.string.m2_sni_help)
                    )
                }
                if (transport != Masque2.TR_H2 && core == Masque2.CORE_OWN) {
                    MadPad {
                        MadSegments(
                            options = listOf(MadSeg(Masque2.CC_CUBIC, "Cubic"), MadSeg(Masque2.CC_RENO, "Reno"), MadSeg(Masque2.CC_BBR, "BBR")),
                            selected = congestion, onSelect = { congestion = it }, label = stringResource(R.string.m2_cc)
                        )
                        if (congestion == Masque2.CC_BBR) {
                            MadNotice(stringResource(R.string.m2_cc_bbr_help), modifier = Modifier.padding(top = 8.dp), tone = MadTone.Info)
                        }
                    }
                }
                MadPad {
                    MadTextField(
                        mtu, { mtu = it.filter { c -> c.isDigit() }.take(4) }, label = stringResource(R.string.m2_mtu),
                        error = mtuBad, mono = true, ltrText = true
                    )
                }
                MadPad { MadTextField(addr4, { addr4 = it.trim() }, label = stringResource(R.string.m2_addr4), error = addr4Bad, mono = true, ltrText = true) }
                MadPad { MadTextField(addr6, { addr6 = it.trim() }, label = stringResource(R.string.m2_addr6), error = addr6Bad, mono = true, ltrText = true) }
                MadPad {
                    MadTextField(
                        peer, { peer = it }, label = stringResource(R.string.m2_peer), singleLine = false, minLines = 2, maxLines = 5,
                        supporting = stringResource(R.string.m2_peer_help), mono = true, ltrText = true
                    )
                }
                MadPad {
                    MadTextField(
                        newKey, { newKey = it }, label = stringResource(R.string.m2_key_new), singleLine = false, minLines = 2, maxLines = 5,
                        error = keyBad, supporting = stringResource(if (keyBad) R.string.m2_key_bad else R.string.m2_key_help), mono = true, ltrText = true
                    )
                }
            }
            MadPad {
                Row(Modifier.padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MadButton(
                        stringResource(R.string.action_save),
                        onClick = {
                            onSave(
                                account.copy(
                                    name = name,
                                    endpoints = goodEndpoints,
                                    sni = sni,
                                    mtu = mtuValue ?: 0,
                                    addr4 = addr4.trim(),
                                    addr6 = addr6.trim(),
                                    peerPublicKey = peer.trim(),
                                    ipMode = ipMode,
                                    endpointMode = epMode,
                                    transport = transport,
                                    congestion = congestion,
                                    core = core,
                                    privateKey = if (newKey.isBlank()) account.privateKey else newKey.trim()
                                )
                            )
                        },
                        enabled = canSave, modifier = Modifier.weight(1f)
                    )
                    MadButton(stringResource(R.string.m2_delete), onClick = { askDelete = true }, kind = MadButtonKind.Danger, modifier = Modifier.weight(1f))
                }
            }
        }
    }

    if (askDelete) {
        MadDialog(
            onDismiss = { askDelete = false },
            title = stringResource(R.string.m2_delete),
            message = stringResource(R.string.m2_delete_ask, ltr(account.name)),
            confirmText = stringResource(R.string.m2_delete),
            onConfirm = { askDelete = false; onDelete() },
            dismissText = stringResource(R.string.action_cancel),
            destructive = true
        )
    }
}
