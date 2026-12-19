package com.madshield.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.BatterySaver
import androidx.compose.material.icons.rounded.Bookmarks
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.ManageAccounts
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.vector.ImageVector
import com.madshield.app.R
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.EngineKind
import com.madshield.app.core.PrivacyChain
import com.madshield.app.core.SettingsStore
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadFold
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.NavClearance
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.rememberIsForeground
import com.madshield.app.ui.theme.Mad

/**
 * The More tab, rebuilt as a short hub. The top shows the Setup in use and what it runs; under it the three switches a
 * person reaches for most (Kill Switch, UDP, Battery saver); then rows that open a page, grouped by what the person is
 * doing. Nothing long is shown here: the explanations and the rarely used controls live one page down (Protection,
 * Power, Account), so the first screen is a dozen lines, not forty. Every setting is the same one as before.
 */
@Composable
fun SettingsScreen(
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onOpenSetups: () -> Unit,
    onOpenMasque2: () -> Unit,
    onOpenProtection: () -> Unit,
    onOpenPower: () -> Unit,
    onOpenAccount: () -> Unit,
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
    val batteryOk = remember(foreground) { Perms.batteryExempt(ctx) }
    val store = remember { SettingsStore(ctx.applicationContext) }
    val st = rememberSetups(store, config)

    MadScreen(title = stringResource(R.string.nav_settings), bottomClearance = bottomClearance) {
        // ---------------------------------------------------------------- what is running
        val engine = when (config.engineKind) {
            EngineKind.WARP -> protocolShort(config.protocol)
            EngineKind.MASQUE2 -> stringResource(R.string.m2_title)
            EngineKind.FIREFOX -> stringResource(R.string.fx_engine_firefox)
        }
        val exit = when (config.effectiveChain) {
            PrivacyChain.NONE -> null
            PrivacyChain.PSIPHON -> "Psiphon"
            PrivacyChain.TOR -> "Tor"
            PrivacyChain.SINGBOX -> stringResource(R.string.setups_own_link)
        }
        MadGroup {
            MadRow(
                st.book.active?.name ?: stringResource(R.string.more_no_setup),
                subtitle = listOfNotNull(engine, exit).joinToString(" · "),
                icon = Icons.Rounded.Bookmarks, onClick = onOpenSetups,
                trailing = if (st.modified) ({ MadTag(stringResource(R.string.setups_modified), tone = MadTone.Warn) }) else null,
                value = if (st.modified) null else st.book.items.size.takeIf { it > 0 }?.toString()
            )
        }

        // ---------------------------------------------------------------- the three switches
        MadGroup {
            MadSwitchRow(
                stringResource(R.string.sw_kill), config.killSwitchEnabled,
                { v -> onUpdate { it.copy(killSwitchEnabled = v) } }, icon = Icons.Rounded.Shield
            )
            MadDivider(withIcon = true)
            MadSwitchRow(
                stringResource(R.string.sw_udp), config.udpEnabled,
                { v -> onUpdate { it.copy(udpEnabled = v) } }, icon = Icons.Rounded.SwapVert
            )
            MadDivider(withIcon = true)
            MadSwitchRow(
                stringResource(R.string.sw_power_saver), config.powerSaver,
                { v ->
                    onUpdate { it.copy(powerSaver = v) }
                    if (v && !batteryOk) onAskPermission(PermKind.BATTERY)
                }, icon = Icons.Rounded.BatterySaver
            )
        }

        // ---------------------------------------------------------------- the connection
        MadGroup(header = stringResource(R.string.more_grp_connection)) {
            MadRow(stringResource(R.string.m2_title), subtitle = stringResource(R.string.more_m2_sub), icon = Icons.Rounded.VpnKey, onClick = onOpenMasque2)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.more_protection), subtitle = stringResource(R.string.more_protection_sub), icon = Icons.Rounded.Shield, onClick = onOpenProtection)
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.more_power), subtitle = stringResource(R.string.more_power_sub), icon = Icons.Rounded.Notifications, onClick = onOpenPower)
        }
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
            MadDivider(withIcon = true)
            MadRow(stringResource(R.string.sec_account), subtitle = stringResource(R.string.account_summary), icon = Icons.Rounded.ManageAccounts, onClick = onOpenAccount)
        }

        // ---------------------------------------------------------------- privacy, folded
        MadGroup {
            MadFold(stringResource(R.string.sec_privacy), icon = Icons.Rounded.Lock) {
                MadPad {
                    Text(
                        stringResource(R.string.privacy_body),
                        style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub
                    )
                }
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
internal fun PermRow(title: String, ok: Boolean, okText: String, offText: String, onFix: () -> Unit) {
    MadRow(
        title, subtitle = if (ok) null else offText, chevron = false,
        trailing = {
            if (ok) MadTag(okText, tone = MadTone.Ok)
            else MadButton(stringResource(R.string.perm_allow), onClick = onFix, kind = MadButtonKind.Tinted, compact = true)
        }
    )
}
