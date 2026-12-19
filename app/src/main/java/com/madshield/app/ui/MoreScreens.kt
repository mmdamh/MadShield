package com.madshield.app.ui

import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.IdentityReset
import com.madshield.app.core.LiveUpdate
import com.madshield.app.core.PrivacyChain
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.rememberIsForeground

/*
 * The three pages that sit one level under the More hub. They hold what used to fill the first screen: the long
 * explanation of each switch (behind its "More" line, unchanged), the permissions, and the identity tools. The settings
 * themselves are the same ones; only where they are drawn moved.
 */

/** The switches that keep the connection from leaking. */
@Composable
fun ProtectionScreen(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit, onBack: () -> Unit) {
    val ctx = LocalContext.current
    MadScreen(title = stringResource(R.string.more_protection), subtitle = stringResource(R.string.more_protection_sub), onBack = onBack) {
        MadGroup {
            SwitchWithHelp(
                stringResource(R.string.sw_kill), stringResource(R.string.sw_kill_sub) + "\n\n" + stringResource(R.string.leak_limits),
                config.killSwitchEnabled, { v -> onUpdate { it.copy(killSwitchEnabled = v) } }
            )
            // update19: the Kill Switch lives in this app's process. If Android ends the process, only Android's own
            // lockdown keeps traffic from leaving. Shown only while connected and only when lockdown is known to be off.
            val lockdown by AetherController.lockdown.collectAsState()
            AnimatedVisibility(visible = config.killSwitchEnabled && lockdown == false, enter = Motion.reveal, exit = Motion.conceal) {
                MadPad {
                    MadNotice(
                        stringResource(R.string.lockdown_warning), tone = MadTone.Warn,
                        actionText = stringResource(R.string.lockdown_open),
                        onAction = { runCatching { ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }
                    )
                }
            }
            MadDivider()
            SwitchWithHelp(
                stringResource(R.string.sw_exit_guard), stringResource(R.string.sw_exit_guard_sub),
                config.exitLoc?.contains("!IR") == true, { v -> onUpdate { it.copy(exitLoc = if (v) "!IR" else null) } }
            )
            MadDivider()
            val udpInfo = buildString {
                append(stringResource(R.string.sw_udp_sub))
                if (!config.udpEnabled) append("\n\n").append(stringResource(R.string.udp_off_dns_note))
                if (config.udpEnabled && config.effectiveChain.let { it == PrivacyChain.PSIPHON || it == PrivacyChain.TOR }) {
                    append("\n\n").append(stringResource(R.string.udp_chain_note))
                }
            }
            SwitchWithHelp(stringResource(R.string.sw_udp), udpInfo, config.udpEnabled, { v -> onUpdate { it.copy(udpEnabled = v) } })
        }
    }
}

/** Battery saver, the speed notification and the two permissions they depend on. */
@Composable
fun PowerScreen(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onAskPermission: (PermKind) -> Unit,
    onBack: () -> Unit
) {
    val ctx = LocalContext.current
    val foreground by rememberIsForeground()
    // Re-read when the app comes back from the system's own settings.
    val notifOk = remember(foreground) { Perms.notificationsAllowed(ctx) }
    val batteryOk = remember(foreground) { Perms.batteryExempt(ctx) }
    MadScreen(title = stringResource(R.string.more_power), subtitle = stringResource(R.string.more_power_sub), onBack = onBack) {
        MadGroup {
            SwitchWithHelp(
                stringResource(R.string.sw_power_saver), stringResource(R.string.sw_power_saver_sub), config.powerSaver,
                { v ->
                    onUpdate { it.copy(powerSaver = v) }
                    if (v && !batteryOk) onAskPermission(PermKind.BATTERY)
                }
            )
            MadDivider()
            SwitchWithHelp(
                stringResource(R.string.sw_notif_speed), stringResource(R.string.sw_notif_speed_sub), config.notifSpeed,
                { v ->
                    onUpdate { it.copy(notifSpeed = v) }
                    if (v && !notifOk) onAskPermission(PermKind.NOTIFICATIONS)
                }
            )
            if (LiveUpdate.supported()) {
                val liveOk = remember(foreground) { LiveUpdate.allowed(ctx) }
                MadDivider()
                SwitchWithHelp(
                    stringResource(R.string.sw_live_update), stringResource(R.string.sw_live_update_sub), config.liveUpdate,
                    { v ->
                        onUpdate { it.copy(liveUpdate = v) }
                        if (v && !liveOk) runCatching { ctx.startActivity(LiveUpdate.settingsIntent(ctx)) }
                    }
                )
                if (config.liveUpdate && !liveOk) {
                    MadDivider()
                    PermRow(stringResource(R.string.sw_live_update), false, "", stringResource(R.string.live_off)) {
                        runCatching { ctx.startActivity(LiveUpdate.settingsIntent(ctx)) }
                    }
                }
            }
        }
        MadGroup(header = stringResource(R.string.more_permissions)) {
            PermRow(stringResource(R.string.perm_notif_row), notifOk, stringResource(R.string.perm_on), stringResource(R.string.perm_off)) {
                onAskPermission(PermKind.NOTIFICATIONS)
            }
            MadDivider()
            PermRow(stringResource(R.string.perm_battery_row), batteryOk, stringResource(R.string.perm_unrestricted), stringResource(R.string.perm_restricted)) {
                onAskPermission(PermKind.BATTERY)
            }
        }
    }
}

/** The WARP identity tools: start over with a new identity, and the Zero Trust team name. */
@Composable
fun AccountScreen(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit, onBack: () -> Unit) {
    val ctx = LocalContext.current
    MadScreen(title = stringResource(R.string.sec_account), subtitle = stringResource(R.string.account_summary), onBack = onBack) {
        MadGroup {
            MadRow(
                stringResource(R.string.action_reset_identity), danger = true, chevron = false, icon = Icons.Rounded.VpnKey,
                onClick = {
                    val n = IdentityReset.reset(ctx.filesDir)
                    Toast.makeText(
                        ctx,
                        if (n > 0) ctx.getString(R.string.identity_reset_done, n) else ctx.getString(R.string.identity_reset_none),
                        Toast.LENGTH_LONG
                    ).show()
                }
            )
            MadPad(vertical = 4.dp) { MadMore(stringResource(R.string.identity_reset_help)) }
        }
        MadGroup(header = stringResource(R.string.lbl_zt_team)) {
            var team by remember(config.zeroTrustTeam) { mutableStateOf(config.zeroTrustTeam ?: "") }
            MadPad {
                MadTextField(team, { team = it }, label = stringResource(R.string.lbl_zt_team))
                MadMore(stringResource(R.string.zt_help), Modifier.padding(top = 4.dp))
                MadButton(
                    stringResource(R.string.action_save),
                    onClick = { onUpdate { it.copy(zeroTrustTeam = team.trim().ifBlank { null }) } },
                    enabled = team.trim() != (config.zeroTrustTeam ?: ""),
                    modifier = Modifier.padding(top = 8.dp), compact = true
                )
            }
        }
    }
}
