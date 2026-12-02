package com.madshield.app.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.*
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDialog
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSearchField
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSheet
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The Foxy page: sign in with a Firefox Account, see the data left, choose a location.
 *
 * It talks to the core's loopback API through [FxClient]. If a connection runs the Firefox engine, that engine's core is
 * used; otherwise this page starts a core of its own ([FxSession]) and stops it when the page closes, so nothing keeps
 * running for an account page. While the page is in the foreground it asks for the status every few seconds (every
 * 1.5 s only during a sign-in that is waiting for Mozilla); in the background it asks for nothing.
 */
@Composable
fun FirefoxVpnScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val foreground by rememberIsForeground()

    var loading by remember { mutableStateOf(true) }
    var fatal by remember { mutableStateOf<String?>(null) }
    var accounts by remember { mutableStateOf<List<FxAccount>>(emptyList()) }
    var status by remember { mutableStateOf<FxStatus?>(null) }
    var locations by remember { mutableStateOf<List<FxLocation>?>(null) }
    var signIn by remember { mutableStateOf<FxSignIn?>(null) }
    var signInError by remember { mutableStateOf<String?>(null) }
    var webSignIn by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }
    var renewing by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    val inBuild = remember { FxRuntime.isInBuild(ctx) }
    var split by remember { mutableStateOf(FxTricks.helloSplit(ctx)) }
    var sessions by remember { mutableStateOf(FxTricks.sessions(ctx)) }
    var transport by remember { mutableStateOf(FxTricks.transport(ctx)) }
    var relayText by remember { mutableStateOf(FxTricks.relay(ctx).orEmpty()) }
    var relayBad by remember { mutableStateOf(false) }

    /** One pass of reading: status and accounts, and the locations once an account exists. */
    suspend fun refresh(withLocations: Boolean) {
        withContext(Dispatchers.IO) {
            val ep = FxSession.ensure(ctx)
            FxSession.awaitApi(ep, FxVpn.START_ALLOWANCE_MS)
            val c = ep.client()
            val acc = c.accounts()
            val st = c.status()
            val locs = if (acc.isNotEmpty() && (withLocations || locations == null)) runCatching { c.locations() }.getOrNull() else null
            withContext(Dispatchers.Main) {
                accounts = acc
                status = st
                if (acc.isEmpty()) locations = null else if (locs != null) locations = locs
            }
        }
    }

    // The core of this page stops when the page closes (a connection's own core is never touched by this).
    DisposableEffect(Unit) { onDispose { FxSession.release() } }

    LaunchedEffect(reload) {
        if (!inBuild) { loading = false; return@LaunchedEffect }
        loading = true; fatal = null
        try {
            refresh(withLocations = true)
        } catch (e: Exception) {
            fatal = e.message ?: e.javaClass.simpleName
        } finally {
            loading = false
        }
    }

    // Light polling, foreground only: sign-in progress quickly, the rest slowly.
    val polling = inBuild && !loading && fatal == null && foreground
    LaunchedEffect(polling, signIn?.id, signIn?.step) {
        if (!polling) return@LaunchedEffect
        while (true) {
            val si = signIn
            val waitingOnMozilla = si != null && !si.step.finished && !si.step.needsInput
            delay(if (waitingOnMozilla) 1_500L else 6_000L)
            try {
                if (si != null && !si.step.finished) {
                    val next = withContext(Dispatchers.IO) { FxSession.ensure(ctx).client().signInGet(si.id) }
                    signIn = next
                    if (next.step == FxStep.DONE) { signIn = null; refresh(withLocations = true) }
                } else {
                    refresh(withLocations = false)
                }
            } catch (_: Exception) {
                // the core may be restarting (a connection started); the next round asks again
            }
        }
    }

    fun launchCall(block: suspend (FxClient) -> Unit) {
        scope.launch {
            busy = true
            try {
                withContext(Dispatchers.IO) { block(FxSession.ensure(ctx).client()) }
            } catch (e: Exception) {
                signInError = e.message ?: e.javaClass.simpleName
            } finally {
                busy = false
            }
        }
    }

    MadScreen(title = stringResource(R.string.fx_title), onBack = onBack) {
        // The place to exit from is the thing used most, so it comes first (once an account is signed in).
        if (inBuild && !loading && fatal == null && accounts.isNotEmpty()) {
            LocationGroup(
                locations = locations,
                selected = status?.selection ?: "",
                busy = busy,
                exitNow = status?.takeIf { it.exitCountry.isNotEmpty() }?.let {
                    stringResource(R.string.fx_exit_now, listOf(it.exitCity, it.exitCountry).filter { s -> s.isNotEmpty() }.joinToString(", "))
                },
                onPick = { code ->
                    launchCall { it.setLocation(code) }
                    // show the choice at once; the next status read confirms it
                    status = status?.copy(selection = code)
                }
            )
        }
        Column(Modifier.padding(horizontal = 4.dp)) {
            MadMore(stringResource(R.string.fx_intro))
            MadMore(stringResource(R.string.fx_privacy))
        }
        if (inBuild) {
            val connectionRuns = FxRuntime.endpoint != null && !FxSession.ownsCore
            /** This page's own core restarts with the new choice; a sign-in under way starts again. */
            fun restartPageCore() {
                if (FxSession.ownsCore) {
                    signIn = null; signInError = null
                    scope.launch { withContext(Dispatchers.IO) { FxSession.release() }; reload++ }
                }
            }
            HelloSplitGroup(split, running = connectionRuns) { v ->
                split = v
                FxTricks.setHelloSplit(ctx, v)
                restartPageCore()
            }
            SpeedGroup(
                sessions, transport, running = connectionRuns,
                onSessions = { n -> sessions = n; FxTricks.setSessions(ctx, n) },
                onTransport = { v -> transport = v; FxTricks.setTransport(ctx, v) }
            )
            RelayGroup(relayText, relayBad, running = connectionRuns, onText = { relayText = it; relayBad = false }) {
                if (FxTricks.setRelay(ctx, relayText)) { relayText = FxTricks.relay(ctx).orEmpty(); relayBad = false; restartPageCore() }
                else relayBad = true
            }
        }

        when {
            !inBuild -> MadNotice(stringResource(R.string.fx_engine_missing), tone = MadTone.Danger)
            loading -> MadGroup {
                MadPad {
                    Text(stringResource(R.string.fx_starting), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub)
                    MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
                }
            }
            fatal != null -> MadGroup(header = stringResource(R.string.fx_title)) {
                MadPad {
                    MadNotice(stringResource(R.string.fx_start_failed, fatal ?: ""), tone = MadTone.Danger)
                    MadButton(stringResource(R.string.fx_retry), onClick = { reload++ }, kind = MadButtonKind.Tinted, modifier = Modifier.padding(top = 12.dp))
                }
            }
            else -> {
                val account = accounts.firstOrNull() // one account only: the app never adds or switches between accounts
                val si = signIn
                if (account == null) {
                    SignInGroup(
                        signIn = si, error = signInError, busy = busy,
                        onBrowser = { signInError = null; webSignIn = true },
                        onStart = { email, password ->
                            signInError = null
                            scope.launch {
                                busy = true
                                try { signIn = withContext(Dispatchers.IO) { FxSession.ensure(ctx).client().signInStart(email.trim(), password) } }
                                catch (e: Exception) { signInError = e.message ?: e.javaClass.simpleName }
                                finally { busy = false }
                            }
                        },
                        onAnswer = { value ->
                            val id = si?.id ?: return@SignInGroup
                            signInError = null
                            scope.launch {
                                busy = true
                                try { signIn = withContext(Dispatchers.IO) { FxSession.ensure(ctx).client().signInAnswer(id, value.trim()) } }
                                catch (e: Exception) { signInError = e.message ?: e.javaClass.simpleName }
                                finally { busy = false }
                            }
                        },
                        onCancel = {
                            val id = si?.id
                            signIn = null; signInError = null
                            if (id != null) launchCall { it.signInCancel(id) }
                        }
                    )
                } else {
                    AccountGroup(account, status, onRenew = { renewing = true }, onRemove = { confirmRemove = true })
                    if (FxRuntime.endpoint != null && !FxSession.ownsCore) {
                        Text(
                            stringResource(R.string.fx_vpn_running_note),
                            style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub,
                            modifier = Modifier.padding(horizontal = 4.dp)
                        )
                    }
                }
            }
        }
    }

    if (webSignIn) {
        FxWebSignInDialog(
            client = { FxSession.ensure(ctx).client() },
            onDone = { webSignIn = false; scope.launch { try { refresh(withLocations = true) } catch (e: Exception) { signInError = e.message ?: e.javaClass.simpleName } } },
            onClose = { webSignIn = false }
        )
    }
    if (renewing) {
        val id = accounts.firstOrNull()?.id
        if (id == null) renewing = false
        else FxRenewDialog(
            accountId = id,
            client = { FxSession.ensure(ctx).client() },
            onClose = { renewing = false; scope.launch { try { refresh(withLocations = false) } catch (_: Exception) { } } }
        )
    }
    if (confirmRemove) {
        val id = accounts.firstOrNull()?.id
        MadDialog(
            onDismiss = { confirmRemove = false },
            title = stringResource(R.string.fx_remove_title),
            message = stringResource(R.string.fx_remove_text),
            confirmText = stringResource(R.string.fx_remove),
            destructive = true,
            dismissText = stringResource(R.string.action_cancel),
            onConfirm = {
                confirmRemove = false
                if (id != null) {
                    scope.launch {
                        busy = true
                        try {
                            withContext(Dispatchers.IO) { FxSession.ensure(ctx).client().removeAccount(id) }
                            refresh(withLocations = true)
                        } catch (e: Exception) {
                            signInError = e.message ?: e.javaClass.simpleName
                        } finally { busy = false }
                    }
                }
            }
        )
    }
}

// ------------------------------------------------------------------------------------------------ sign-in

@Composable
private fun SignInGroup(
    signIn: FxSignIn?,
    error: String?,
    busy: Boolean,
    onBrowser: () -> Unit,
    onStart: (String, String) -> Unit,
    onAnswer: (String) -> Unit,
    onCancel: () -> Unit
) {
    MadGroup(header = stringResource(R.string.fx_signin_title)) {
        MadPad {
            val step = signIn?.step
            if (signIn == null || step == FxStep.FAILED || step == FxStep.CANCELLED) {
                // Mozilla's bot check refuses a password sent from the app (HTTP 406); its own page, in a browser engine, passes it
                MadButton(stringResource(R.string.fx_web_button), onClick = onBrowser, enabled = !busy, modifier = Modifier.fillMaxWidth())
                MadMore(stringResource(R.string.fx_web_hint), Modifier.padding(top = 4.dp))
                var usePassword by remember { mutableStateOf(false) }
                if (!usePassword) {
                    MadButton(stringResource(R.string.fx_web_password_toggle), onClick = { usePassword = true }, kind = MadButtonKind.Plain, compact = true)
                } else {
                    var email by remember { mutableStateOf("") }
                    var password by remember { mutableStateOf("") }
                    MadTextField(
                        email, { email = it }, label = stringResource(R.string.fx_email), ltrText = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email), modifier = Modifier.padding(top = 8.dp)
                    )
                    MadTextField(
                        password, { password = it }, label = stringResource(R.string.fx_password), ltrText = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.padding(top = 10.dp)
                    )
                    (signIn?.takeIf { it.step == FxStep.FAILED }?.let { it.error.ifEmpty { it.message } } ?: error)?.let {
                        MadNotice(stringResource(R.string.fx_signin_failed, it), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                    }
                    MadButton(
                        stringResource(R.string.fx_signin),
                        onClick = { val p = password; password = ""; onStart(email, p) },
                        enabled = !busy && email.contains('@') && password.isNotEmpty(),
                        modifier = Modifier.padding(top = 12.dp)
                    )
                }
            } else {
                val info = when (step) {
                    FxStep.EMAIL_CODE -> R.string.fx_step_email_code
                    FxStep.TOTP -> R.string.fx_step_totp
                    FxStep.UNBLOCK_CODE -> R.string.fx_step_unblock
                    FxStep.CAPTCHA -> R.string.fx_step_captcha
                    FxStep.EMAIL_LINK -> R.string.fx_step_link
                    else -> R.string.fx_step_working
                }
                Text(stringResource(info), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.ink)
                if (step == FxStep.CAPTCHA) {
                    val bmp = remember(signIn.captcha) {
                        FxJson.dataUrlBytes(signIn.captcha)?.let { b -> runCatching { BitmapFactory.decodeByteArray(b, 0, b.size) }.getOrNull() }
                    }
                    if (bmp != null) Image(bmp.asImageBitmap(), contentDescription = null, modifier = Modifier.padding(top = 8.dp).height(100.dp))
                }
                if (step != null && step.needsInput) {
                    var code by remember(signIn.id, step) { mutableStateOf("") }
                    MadTextField(
                        code, { code = it }, label = stringResource(R.string.fx_code), ltrText = true,
                        keyboardOptions = KeyboardOptions(keyboardType = if (step == FxStep.CAPTCHA) KeyboardType.Text else KeyboardType.Number),
                        modifier = Modifier.padding(top = 10.dp)
                    )
                    if (signIn.error.isNotEmpty()) MadNotice(signIn.error, Modifier.padding(top = 10.dp), tone = MadTone.Danger)
                    MadButton(stringResource(R.string.fx_continue), onClick = { onAnswer(code) }, enabled = !busy && code.isNotBlank(), modifier = Modifier.padding(top = 12.dp))
                } else {
                    MadProgress(Modifier.fillMaxWidth().padding(top = 12.dp))
                }
                error?.let { MadNotice(it, Modifier.padding(top = 10.dp), tone = MadTone.Danger) }
                MadButton(stringResource(R.string.action_cancel), onClick = onCancel, kind = MadButtonKind.Plain, compact = true, modifier = Modifier.padding(top = 8.dp))
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ account

@Composable
private fun AccountGroup(account: FxAccount, status: FxStatus?, onRenew: () -> Unit, onRemove: () -> Unit) {
    val c = Mad.colors
    MadGroup(header = stringResource(R.string.fx_account)) {
        MadPad {
            Text(stringResource(R.string.fx_signed_in_as, account.email), style = MaterialTheme.typography.titleSmall.followLayout(), color = c.ink)
            if (account.status.isNotEmpty()) {
                Text(
                    stringResource(R.string.fx_account_status, account.status),
                    style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, modifier = Modifier.padding(top = 2.dp)
                )
            }
        }
        MadDivider()
        MadPad {
            Text(stringResource(R.string.fx_quota), style = MaterialTheme.typography.bodyLarge.followLayout(), color = c.ink)
            when {
                account.unlimited -> Text(stringResource(R.string.fx_quota_unlimited), style = MaterialTheme.typography.bodyMedium, color = c.inkSub, modifier = Modifier.padding(top = 6.dp))
                account.limitBytes > 0 -> {
                    LinearProgressIndicator(
                        progress = { (account.usedBytes.toFloat() / account.limitBytes.toFloat()).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().padding(top = 10.dp).height(6.dp).clip(CircleShape),
                        color = c.accent, trackColor = c.accentSoft
                    )
                    Text(
                        stringResource(R.string.fx_quota_used, fmtBytes(account.usedBytes), fmtBytes(account.limitBytes)),
                        style = MaterialTheme.typography.bodyMedium.tabular(), color = c.ink, modifier = Modifier.padding(top = 8.dp)
                    )
                    if (account.resetAt.length >= 10) {
                        Text(stringResource(R.string.fx_quota_resets, account.resetAt.take(10)), style = MaterialTheme.typography.bodySmall, color = c.inkSub, modifier = Modifier.padding(top = 2.dp))
                    }
                }
                else -> Text(stringResource(R.string.fx_quota_unknown), style = MaterialTheme.typography.bodyMedium, color = c.inkSub, modifier = Modifier.padding(top = 6.dp))
            }
            status?.let {
                if (it.downBytes + it.upBytes > 0) {
                    Text("↓ ${fmtBytes(it.downBytes)}   ↑ ${fmtBytes(it.upBytes)}", style = MaterialTheme.typography.bodySmall.tabular(), color = c.inkSub, modifier = Modifier.padding(top = 6.dp))
                }
            }
        }
        MadDivider()
        MadRow(stringResource(R.string.fx_renew_button), subtitle = stringResource(R.string.fx_renew_hint), onClick = onRenew)
        MadDivider()
        MadRow(stringResource(R.string.fx_remove), danger = true, chevron = false, onClick = onRemove)
    }
}

/** Shows the chosen location; a tap opens the list of every location with a search box. */
@Composable
private fun LocationGroup(locations: List<FxLocation>?, selected: String, busy: Boolean, exitNow: String?, onPick: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    MadGroup(
        header = stringResource(R.string.fx_location),
        footer = listOfNotNull(exitNow, if (!locations.isNullOrEmpty()) stringResource(R.string.fx_location_note) else null).joinToString("\n").ifEmpty { null }
    ) {
        when {
            locations == null -> MadPad { Text(stringResource(R.string.fx_location_loading), style = MaterialTheme.typography.bodyMedium, color = Mad.colors.inkSub) }
            locations.isEmpty() -> MadPad { Text(stringResource(R.string.fx_location_none), style = MaterialTheme.typography.bodyMedium, color = Mad.colors.inkSub) }
            else -> {
                // "" (or the recommended entry) is the core's own choice
                val current = locations.firstOrNull { l -> if (selected.isEmpty()) l.recommended else selected.equals(l.code, ignoreCase = true) }
                MadRow(
                    current?.let { it.name + if (it.city.isNotEmpty()) " · ${it.city}" else "" } ?: stringResource(R.string.fx_location_recommended),
                    subtitle = if (current?.recommended == true) stringResource(R.string.fx_location_recommended) else null,
                    value = stringResource(R.string.fx_location_change),
                    leadingFlag = current?.let { flagEmoji(it.code) }.orEmpty().ifEmpty { "🌐" },
                    enabled = !busy, onClick = { open = true }
                )
                if (open) {
                    MadSheet(onDismiss = { open = false }, title = stringResource(R.string.fx_location_choose), fullHeight = true) {
                        LocationSheet(locations, selected, onPick = { code -> open = false; onPick(code) })
                    }
                }
            }
        }
    }
}

/** Every location as a list: flag, name, city, ping, and a check; the search box filters by name, city or code. */
@Composable
private fun LocationSheet(locations: List<FxLocation>, selected: String, onPick: (String) -> Unit) {
    var query by remember { mutableStateOf("") }
    val shown = remember(locations, query) { filterLocations(locations, query) }
    val c = Mad.colors
    Column(Modifier.fillMaxWidth().fillMaxHeight(0.88f).padding(horizontal = 16.dp)) {
        MadSearchField(query, { query = it }, stringResource(R.string.fx_location_search))
        Spacer(Modifier.size(10.dp))
        LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
            items(shown, key = { it.code + "/" + it.city }) { l ->
                val isSel = if (selected.isEmpty()) l.recommended else selected.equals(l.code, ignoreCase = true)
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 52.dp)
                        .madClick({ onPick(if (l.recommended) "" else l.code) }, role = Role.RadioButton)
                        .semantics { this.selected = isSel }
                        .padding(horizontal = 6.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.width(40.dp), contentAlignment = Alignment.Center) {
                        Text(flagEmoji(l.code).ifEmpty { "🌐" }, style = MaterialTheme.typography.titleLarge)
                    }
                    Spacer(Modifier.width(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(l.name, style = MaterialTheme.typography.bodyLarge.followLayout(), color = c.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val sub = listOf(l.city, if (l.recommended) stringResource(R.string.fx_location_recommended) else "").filter { it.isNotEmpty() }.joinToString(" · ")
                        if (sub.isNotEmpty()) Text(sub, style = MaterialTheme.typography.bodySmall.followLayout(), color = c.inkSub, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (l.pingMs > 0) Text("${l.pingMs} ms", style = MaterialTheme.typography.labelMedium.tabular(), color = c.inkSub)
                    Box(Modifier.width(36.dp), contentAlignment = Alignment.Center) {
                        if (isSel) Icon(Icons.Rounded.Check, null, tint = c.accent, modifier = Modifier.size(20.dp))
                    }
                }
            }
            item(key = "end") { Spacer(Modifier.navigationBarsPadding().size(24.dp)) }
        }
    }
}

private fun fmtBytes(b: Long): String = when {
    b >= 1L shl 30 -> String.format(java.util.Locale.US, "%.1f GB", b / (1024.0 * 1024.0 * 1024.0))
    b >= 1L shl 20 -> String.format(java.util.Locale.US, "%.0f MB", b / (1024.0 * 1024.0))
    else -> String.format(java.util.Locale.US, "%d KB", b / 1024)
}

/** A footer made of the group's own explanation and, only while a connection is running, the note that it applies next time. */
@Composable
private fun footerWith(sub: String, running: Boolean): String =
    if (running) sub + "\n" + stringResource(R.string.fx_split_running) else sub

/**
 * Speed options for a network that slows the connection to Mozilla down: more parallel sessions (each new connection takes
 * the next one) and HTTP/3 instead of HTTP/2. Read when a connection's core starts; no sign-in needs them.
 */
@Composable
private fun SpeedGroup(
    sessions: Int, transport: FxTransport, running: Boolean,
    onSessions: (Int) -> Unit, onTransport: (FxTransport) -> Unit
) {
    MadGroup(header = stringResource(R.string.fx_speed_title), footer = footerWith(stringResource(R.string.fx_speed_sub), running)) {
        MadPad {
            Text(stringResource(R.string.fx_speed_sessions), style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink, modifier = Modifier.padding(bottom = 10.dp))
            MadSegments(
                options = (FxSessions.MIN..FxSessions.MAX).map { MadSeg(it, it.toString()) },
                selected = sessions, onSelect = onSessions, label = stringResource(R.string.fx_speed_sessions)
            )
        }
        MadDivider()
        MadPad {
            Text(stringResource(R.string.fx_speed_transport), style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink, modifier = Modifier.padding(bottom = 10.dp))
            MadSegments(
                options = listOf(
                    MadSeg(FxTransport.H2, stringResource(R.string.fx_speed_h2)),
                    MadSeg(FxTransport.H3, stringResource(R.string.fx_speed_h3))
                ),
                selected = transport, onSelect = onTransport, label = stringResource(R.string.fx_speed_transport)
            )
        }
    }
}

/** How the TLS hello of the core's connections to Mozilla goes out (see [FxHelloSplit]). Read when a core starts. */
@Composable
private fun HelloSplitGroup(selected: FxHelloSplit, running: Boolean, onPick: (FxHelloSplit) -> Unit) {
    MadGroup(header = stringResource(R.string.fx_split_title), footer = footerWith(stringResource(R.string.fx_split_sub), running)) {
        MadPad {
            MadChips(
                options = listOf(
                    MadSeg(FxHelloSplit.SNI, stringResource(R.string.fx_split_sni)),
                    MadSeg(FxHelloSplit.FIRST_BYTE, stringResource(R.string.fx_split_first)),
                    MadSeg(FxHelloSplit.RECORD, stringResource(R.string.fx_split_record)),
                    MadSeg(FxHelloSplit.OFF, stringResource(R.string.fx_split_off))
                ),
                selected = selected, onSelect = onPick
            )
        }
    }
}

/**
 * The user's own Guardian relay (a Cloudflare Worker they deployed from tools/guardian-relay). Empty means Mozilla directly.
 * Read when a core starts. The relay sees the account's access token: only an address the user controls belongs here.
 */
@Composable
private fun RelayGroup(text: String, bad: Boolean, running: Boolean, onText: (String) -> Unit, onSave: () -> Unit) {
    MadGroup(header = stringResource(R.string.fx_relay_title), footer = footerWith(stringResource(R.string.fx_relay_sub), running)) {
        MadPad {
            MadTextField(
                text, onText, label = stringResource(R.string.fx_relay_field), ltrText = true, error = bad,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
            )
            if (bad) MadNotice(stringResource(R.string.fx_relay_bad), Modifier.padding(top = 10.dp), tone = MadTone.Danger)
            MadButton(stringResource(R.string.fx_relay_save), onClick = onSave, modifier = Modifier.padding(top = 12.dp))
        }
    }
}
