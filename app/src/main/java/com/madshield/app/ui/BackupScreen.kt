package com.madshield.app.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Checkbox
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.BackupDoc
import com.madshield.app.core.BackupFile
import com.madshield.app.core.BackupPart
import com.madshield.app.core.BackupRead
import com.madshield.app.core.BackupStore
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import java.util.Locale

private const val MIN_PASSWORD = 6

/**
 * Backup and restore (update41). The person picks which parts go into ONE file (settings, routing, appearance, usage
 * statistics, and, with a password only, saved links and secrets) and later picks again which parts to bring back.
 * Nothing runs in the background: the page reads and writes only while it is open and a button was pressed.
 */
@Composable
fun BackupScreen(store: SettingsStore, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by AetherController.state.collectAsState()
    val idle = state is ConnectionState.Idle

    var counts by remember { mutableStateOf<Map<BackupPart, Int>?>(null) }
    var chosen by remember { mutableStateOf(setOf(BackupPart.SETTINGS, BackupPart.ROUTING, BackupPart.APPEARANCE, BackupPart.USAGE)) }
    var usePassword by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var found by remember { mutableStateOf<BackupDoc?>(null) }
    var waitingText by remember { mutableStateOf<String?>(null) }
    var wrongPassword by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { counts = withContext(Dispatchers.IO) { BackupStore.summarize(ctx, store) } }

    val passwordOn = usePassword || BackupPart.SECRETS in chosen
    val passwordOk = !passwordOn || password.length >= MIN_PASSWORD
    val canCreate = chosen.isNotEmpty() && passwordOk && !busy

    val invalidMsg = stringResource(R.string.bk_invalid)
    val unreadableMsg = stringResource(R.string.bk_unreadable)
    val savedMsg = stringResource(R.string.bk_saved)
    val saveFailedMsg = stringResource(R.string.bk_save_failed)

    val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            val ok = withContext(Dispatchers.IO) {
                val doc = BackupStore.build(ctx, store, chosen)
                BackupStore.writeText(ctx, uri, BackupFile.write(doc, if (passwordOn) password else null))
            }
            busy = false
            message = if (ok) savedMsg else saveFailedMsg
        }
    }

    // Reads the text with the password (when it has one) and moves to the next step. Used for the first try and for each retry.
    suspend fun openText(text: String, pw: String?) {
        when (val r = withContext(Dispatchers.IO) { BackupFile.read(text, pw) }) {
            is BackupRead.Ok -> { found = r.doc; waitingText = null; wrongPassword = false }
            BackupRead.NeedsPassword -> { waitingText = text; wrongPassword = false }
            BackupRead.WrongPasswordOrDamaged -> { waitingText = text; wrongPassword = true }
            BackupRead.Invalid -> { waitingText = null; message = invalidMsg }
        }
    }

    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.IO) { BackupStore.readText(ctx, uri) }
            if (text == null) message = unreadableMsg else openText(text, null)
        }
    }

    MadScreen(title = stringResource(R.string.bk_title), subtitle = stringResource(R.string.bk_hero_sub), onBack = onBack) {
        MadGroup(header = stringResource(R.string.bk_pick_title)) {
            BackupPart.values().forEachIndexed { i, part ->
                if (i > 0) MadDivider(withIcon = true)
                val n = counts?.get(part)
                PartRow(
                    part = part, count = n, checked = part in chosen, enabled = n != 0,
                    onToggle = { chosen = if (part in chosen) chosen - part else chosen + part }
                )
            }
        }

        // ---- password
        MadGroup {
            MadSwitchRow(
                stringResource(R.string.bk_pw_switch), passwordOn, { usePassword = it },
                subtitle = stringResource(R.string.bk_pw_sub), icon = Icons.Rounded.Lock, enabled = BackupPart.SECRETS !in chosen
            )
            AnimatedVisibility(passwordOn, enter = Motion.reveal, exit = Motion.conceal) {
                Column {
                    MadDivider()
                    MadPad {
                        MadTextField(
                            password, { password = it.take(128) },
                            label = stringResource(R.string.bk_pw_field), ltrText = true,
                            supporting = stringResource(R.string.bk_pw_hint_min),
                            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            trailing = {
                                MadIconButton(
                                    if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                    stringResource(if (showPassword) R.string.bk_hide else R.string.bk_show),
                                    { showPassword = !showPassword }
                                )
                            }
                        )
                        if (BackupPart.SECRETS in chosen) MadNotice(stringResource(R.string.bk_pw_required), Modifier.padding(top = 10.dp))
                    }
                }
            }
        }

        MadButton(
            stringResource(if (busy) R.string.bk_creating else R.string.bk_create),
            onClick = { create.launch("madshield-backup-${java.time.LocalDate.now()}.json") },
            enabled = canCreate, icon = Icons.Rounded.Backup, modifier = Modifier.fillMaxWidth()
        )

        message?.let { MadNotice(it) }

        // ---- restore
        MadGroup(footer = stringResource(R.string.bk_foot)) {
            MadRow(stringResource(R.string.bk_restore_title), subtitle = stringResource(R.string.bk_restore_sub), icon = Icons.Rounded.Restore, chevron = false)
            MadPad(vertical = 10.dp) {
                MadButton(
                    stringResource(R.string.bk_restore_pick), onClick = { open.launch(arrayOf("*/*")) },
                    kind = MadButtonKind.Tinted, modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }

    // ---- password of a protected backup
    waitingText?.let { text ->
        var input by remember(text) { mutableStateOf("") }
        var checking by remember(text) { mutableStateOf(false) }
        MadDialog(
            onDismiss = { waitingText = null; wrongPassword = false },
            title = stringResource(R.string.bk_need_pw),
            message = stringResource(R.string.bk_need_pw_body),
            confirmText = stringResource(R.string.bk_open),
            confirmEnabled = input.isNotEmpty() && !checking,
            onConfirm = { scope.launch { checking = true; openText(text, input); checking = false } },
            dismissText = stringResource(R.string.action_cancel),
            onDismissClick = { waitingText = null; wrongPassword = false }
        ) {
            MadTextField(
                input, { input = it.take(128); wrongPassword = false },
                label = stringResource(R.string.bk_pw_field), error = wrongPassword, ltrText = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
            )
            if (wrongPassword) MadNotice(stringResource(R.string.bk_wrong_pw), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
        }
    }

    // ---- what to bring back
    found?.let { doc ->
        val contents = remember(doc) { BackupStore.contents(doc) }
        RestoreSheet(
            doc = doc, contents = contents, idle = idle,
            onDismiss = { found = null },
            onRestore = { parts ->
                found = null
                scope.launch {
                    busy = true
                    val report = withContext(Dispatchers.IO) { BackupStore.restore(ctx, store, doc, parts, allowUsage = idle) }
                    counts = withContext(Dispatchers.IO) { BackupStore.summarize(ctx, store) }
                    busy = false
                    val done = report.applied.filter { it.value > 0 }
                    val labels = done.entries.joinToString(" · ") { (p, n) -> "${ctx.getString(partTitle(p))} ${partCountText(ctx, p, n)}" }
                    message = buildString {
                        append(if (done.isEmpty()) ctx.getString(R.string.bk_restored_none) else ctx.getString(R.string.bk_restored, labels))
                        if (report.usageSkipped) append("\n").append(ctx.getString(R.string.bk_usage_skipped))
                        if (report.secretsFailed) append("\n").append(ctx.getString(R.string.bk_secrets_failed))
                    }
                }
            }
        )
    }
}

// ------------------------------------------------------------------------------------------------ pieces

private fun partIcon(p: BackupPart): ImageVector = when (p) {
    BackupPart.SETTINGS -> Icons.Rounded.Tune
    BackupPart.ROUTING -> Icons.Rounded.Security
    BackupPart.APPEARANCE -> Icons.Rounded.Palette
    BackupPart.USAGE -> Icons.Rounded.DataUsage
    BackupPart.SECRETS -> Icons.Rounded.Lock
}

private fun partTitle(p: BackupPart): Int = when (p) {
    BackupPart.SETTINGS -> R.string.bk_part_settings
    BackupPart.ROUTING -> R.string.bk_part_routing
    BackupPart.APPEARANCE -> R.string.bk_part_appearance
    BackupPart.USAGE -> R.string.bk_part_usage
    BackupPart.SECRETS -> R.string.bk_part_secrets
}

private fun partSub(p: BackupPart): Int = when (p) {
    BackupPart.SETTINGS -> R.string.bk_part_settings_sub
    BackupPart.ROUTING -> R.string.bk_part_routing_sub
    BackupPart.APPEARANCE -> R.string.bk_part_appearance_sub
    BackupPart.USAGE -> R.string.bk_part_usage_sub
    BackupPart.SECRETS -> R.string.bk_part_secrets_sub
}

private fun partCountText(ctx: android.content.Context, p: BackupPart, n: Int): String =
    ctx.getString(if (p == BackupPart.USAGE) R.string.bk_days else R.string.bk_items, n)

/** One selectable part: its icon, name, what it holds, how much of it there is, and a check box. */
@Composable
private fun PartRow(
    part: BackupPart, count: Int?, checked: Boolean, enabled: Boolean, onToggle: () -> Unit, note: String? = null
) {
    val ctx = LocalContext.current
    val line = note ?: when {
        count == null -> null
        count == 0 -> stringResource(R.string.bk_empty)
        else -> partCountText(ctx, part, count)
    }
    val on = checked && enabled
    MadRow(
        stringResource(partTitle(part)),
        modifier = Modifier.semantics { toggleableState = ToggleableState(on) },
        subtitle = listOfNotNull(stringResource(partSub(part)), line).joinToString("\n"),
        icon = partIcon(part), chevron = false, enabled = enabled, onClick = onToggle,
        trailing = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (part.sensitive) MadTag(stringResource(R.string.bk_sensitive), tone = MadTone.Warn)
                Checkbox(checked = on, onCheckedChange = null, enabled = enabled, modifier = Modifier.padding(start = 6.dp))
            }
        }
    )
}

/** What the picked file holds, each part with a check box; only the ticked ones are brought back. */
@Composable
private fun RestoreSheet(
    doc: BackupDoc, contents: Map<BackupPart, Int>, idle: Boolean,
    onDismiss: () -> Unit, onRestore: (Set<BackupPart>) -> Unit
) {
    val ctx = LocalContext.current
    var pick by remember(doc) { mutableStateOf(contents.filter { it.value > 0 && (idle || it.key != BackupPart.USAGE) }.keys.toSet()) }
    val made = if (doc.createdMs > 0) DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.getDefault()).format(Date(doc.createdMs)) else null
    MadSheet(onDismiss = onDismiss, title = stringResource(R.string.bk_found_title)) {
        MadPad(vertical = 0.dp) {
            if (made != null) {
                Text(
                    if (doc.appVersion.isNotEmpty()) stringResource(R.string.bk_found_sub, made, doc.appVersion) else stringResource(R.string.bk_found_sub_nover, made),
                    style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub, modifier = Modifier.padding(bottom = 12.dp)
                )
            }
        }
        MadGroup(Modifier.padding(horizontal = 16.dp)) {
            contents.entries.forEachIndexed { i, (part, n) ->
                if (i > 0) MadDivider(withIcon = true)
                val blocked = part == BackupPart.USAGE && !idle
                PartRow(
                    part = part, count = n, checked = part in pick, enabled = n > 0 && !blocked,
                    onToggle = { pick = if (part in pick) pick - part else pick + part },
                    note = when {
                        blocked -> stringResource(R.string.bk_note_usage_busy)
                        n == 0 -> null
                        else -> partCountText(ctx, part, n) + " · " + stringResource(
                            when (part) {
                                BackupPart.USAGE -> R.string.bk_note_usage
                                BackupPart.SECRETS -> R.string.bk_note_secrets
                                else -> R.string.bk_note_settings
                            }
                        )
                    }
                )
            }
        }
        MadPad(vertical = 16.dp) {
            MadButton(stringResource(R.string.bk_do_restore), onClick = { onRestore(pick) }, enabled = pick.isNotEmpty(), modifier = Modifier.fillMaxWidth())
        }
    }
}
