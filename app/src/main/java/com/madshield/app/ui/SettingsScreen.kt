package com.madshield.app.ui

import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.vector.ImageVector
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.IdentityReset
import com.madshield.app.core.LiveUpdate
import com.madshield.app.core.Perms
import com.madshield.app.core.PrivacyChain
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadFold
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.Motion
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad

/**
 * The More tab. The switches that protect the connection come first, then power and notifications, then the pages
 * behind a row, grouped by what a person is trying to do: look at activity, look after the app, use a tool. Each
 * switch keeps its long explanation behind a "More" line right under it; nothing about what a switch does changed.
 */
@Composable
fun SettingsScreen(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenAdvanced: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenConnections: () -> Unit,
    onOpenUsage: () -> Unit,
    onOpenStorage: () -> Unit,
    onOpenBackup: () -> Unit,
    onAskPermission: (PermKind) -> Unit,
    bottomClearance: Dp = NavClearance
) {
    val ctx = LocalContext.current
    val foreground by rememberIsForeground()
    // Re-read when the app comes back from the system's own settings.
    val notifOk = remember(foreground) { Perms.notificationsAllowed(ctx) }
    val batteryOk = remember(foreground) { Perms.batteryExempt(ctx) }

    MadScreen(
        title = stringResource(R.string.nav_settings),
        subtitle = stringResource(R.string.settings_apply_next),
        bottomClearance = bottomClearance
    ) {
        // ---------------------------------------------------------------- protection
        MadGroup(header = stringResource(R.string.sec_protection)) {
            SwitchWithHelp(
                stringResource(R.string.sw_kill), stringResource(R.string.sw_kill_sub) + "\n\n" + stringResource(R.string.leak_limits),
                config.killSwitchEnabled, { v -> onUpdate { it.copy(killSwitchEnabled = v) } }
            )
            // update19: the Kill Switch lives in this app's process. If Android ends the process, only Android's own
            // lockdown keeps traffic from leaving. Shown only while connected and only when lockdown is known to be off.
            val lockdown by AetherController.lockdown.collectAsState()
            androidx.compose.animation.AnimatedVisibility(
                visible = config.killSwitchEnabled && lockdown == false, enter = Motion.reveal, exit = Motion.conceal
            ) {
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

        // ---------------------------------------------------------------- power and notifications
        MadGroup(header = stringResource(R.string.sec_power_notif)) {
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
            MadDivider()
            PermRow(stringResource(R.string.perm_notif_row), notifOk, stringResource(R.string.perm_on), stringResource(R.string.perm_off)) {
                onAskPermission(PermKind.NOTIFICATIONS)
            }
            MadDivider()
            PermRow(stringResource(R.string.perm_battery_row), batteryOk, stringResource(R.string.perm_unrestricted), stringResource(R.string.perm_restricted)) {
                onAskPermission(PermKind.BATTERY)
            }
        }

        // ---------------------------------------------------------------- account
        MadGroup {
            MadFold(stringResource(R.string.sec_account), value = stringResource(R.string.account_summary), icon = Icons.Rounded.VpnKey) {
                MadRow(
                    stringResource(R.string.action_reset_identity), danger = true, chevron = false,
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
                MadDivider()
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

        // ---------------------------------------------------------------- pages
        MadGroup(header = stringResource(R.string.grp_activity)) {
            MadRow(stringResource(R.string.conn_title), subtitle = stringResource(R.string.conn_nav_sub), icon = Icons.Rounded.SwapVert, onClick = onOpenConnections)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.usage_title), subtitle = stringResource(R.string.usage_nav_sub), icon = Icons.Rounded.DataUsage, onClick = onOpenUsage)
        }
        MadGroup(header = stringResource(R.string.grp_app)) {
            MadRow(stringResource(R.string.sec_appearance), subtitle = stringResource(R.string.appearance_nav_sub), icon = Icons.Rounded.Palette, onClick = onOpenAppearance)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.storage_title), subtitle = stringResource(R.string.storage_nav_sub), icon = Icons.Rounded.Storage, onClick = onOpenStorage)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.bk_title), subtitle = stringResource(R.string.bk_nav_sub), icon = Icons.Rounded.Backup, onClick = onOpenBackup)
        }
        MadGroup(header = stringResource(R.string.grp_tools)) {
            MadRow(stringResource(R.string.sec_advanced), subtitle = stringResource(R.string.advanced_nav_sub), icon = Icons.Rounded.Tune, onClick = onOpenAdvanced)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.diag_title), subtitle = stringResource(R.string.diag_nav_sub), icon = Icons.Rounded.Speed, onClick = onOpenDiagnostics)
        }

        // ---------------------------------------------------------------- privacy
        MadGroup(header = stringResource(R.string.sec_privacy)) {
            MadPad {
                Text(
                    stringResource(R.string.privacy_body),
                    style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub
                )
            }
        }
    }
}

/** A switch with its long explanation one tap away, right under it. */
@Composable
internal fun SwitchWithHelp(
    title: String,
    help: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    icon: ImageVector? = null
) {
    Column(Modifier.fillMaxWidth()) {
        MadSwitchRow(title, checked, onChange, icon = icon)
        MadPad(vertical = 2.dp) { MadMore(help) }
    }
}

/** One line: what it is, whether the phone allows it now, and (when it does not) the button that fixes it. */
@Composable
private fun PermRow(title: String, ok: Boolean, okText: String, offText: String, onFix: () -> Unit) {
    MadRow(
        title, subtitle = if (ok) null else offText, chevron = false,
        trailing = {
            if (ok) MadTag(okText, tone = MadTone.Ok)
            else MadButton(stringResource(R.string.perm_allow), onClick = onFix, kind = MadButtonKind.Tinted, compact = true)
        }
    )
}
