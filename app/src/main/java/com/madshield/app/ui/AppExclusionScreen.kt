package com.madshield.app.ui

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.AppRouting
import com.madshield.app.core.AppSelectionMode
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.RouteReason
import com.madshield.app.core.RouteStatus
import com.madshield.app.core.RouteView
import com.madshield.app.core.SplitTunnel
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadLazyScreen
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadSearchField
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.components.groupedItem
import com.madshield.app.ui.components.madClick
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class AppEntry(val packageName: String, val label: String, val isSystem: Boolean)

/**
 * Per-app routing. The mode and the ticked apps are a draft until Save: leaving the page any other way changes
 * nothing. Under every app is what it will do and whether that has been verified against the running VPN.
 */
@Composable
fun AppExclusionScreen(
    packageManager: PackageManager,
    selfPackage: String,
    config: EngineConfig,
    onUpdate: ((EngineConfig) -> EngineConfig) -> Unit,
    onBack: () -> Unit
) {
    var showSystem by remember { mutableStateOf(false) }

    // Apps with a launcher icon are always listed. "Show system apps" adds every other installed package
    // (system services, Google Play services...), which is where background traffic often comes from.
    // Built on the IO dispatcher: with system apps shown that is hundreds of PackageManager calls, and they used to
    // run on the main thread (a visible freeze when the screen opened or the switch was flipped). null = still loading.
    val apps by produceState<List<AppEntry>?>(initialValue = null, showSystem) {
        value = withContext(Dispatchers.IO) {
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val launcher = packageManager.queryIntentActivities(launcherIntent, 0).map { it.activityInfo.packageName }
            val pkgs = if (showSystem) {
                (launcher + runCatching { packageManager.getInstalledApplications(0).map { it.packageName } }.getOrDefault(emptyList()))
            } else launcher
            pkgs.distinct()
                .filter { it != selfPackage }
                .mapNotNull { pkg ->
                    runCatching {
                        val ai = packageManager.getApplicationInfo(pkg, 0)
                        AppEntry(
                            pkg,
                            packageManager.getApplicationLabel(ai).toString(),
                            (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        )
                    }.getOrNull()
                }
                .sortedBy { it.label.lowercase() }
        }
    }

    var mode by remember(config.appSelectionMode) { mutableStateOf(config.appSelectionMode) }
    var selected by remember(config.selectedPackages) { mutableStateOf(config.selectedPackages) }
    var query by remember { mutableStateOf("") }
    val shown = remember(apps, query) {
        val list = apps ?: emptyList()
        if (query.isBlank()) list
        else list.filter { it.label.contains(query.trim(), ignoreCase = true) || it.packageName.contains(query.trim(), ignoreCase = true) }
    }

    // What the RUNNING VPN interface was built with (null when none): the only thing that can be called verified.
    val active by AetherController.active.collectAsState()
    val applied = active?.let { AppRouting(it.appSelectionMode, it.selectedPackages) }
    val draft = AppRouting(mode, selected)

    MadLazyScreen(
        title = stringResource(R.string.apps_title),
        onBack = onBack,
        itemSpacing = 0.dp,
        actions = {
            MadButton(
                stringResource(R.string.action_save),
                onClick = {
                    onUpdate { it.copy(appSelectionMode = mode, selectedPackages = selected) }
                    onBack()
                },
                kind = MadButtonKind.Tinted, compact = true
            )
        },
        header = {
            Column(Modifier.padding(bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                MadSegments(
                    options = listOf(
                        MadSeg(AppSelectionMode.NONE, stringResource(R.string.apps_mode_none)),
                        MadSeg(AppSelectionMode.EXCLUDE_SELECTED, stringResource(R.string.apps_mode_exclude)),
                        MadSeg(AppSelectionMode.INCLUDE_ONLY_SELECTED, stringResource(R.string.apps_mode_include))
                    ),
                    selected = mode, onSelect = { mode = it }, label = stringResource(R.string.apps_title)
                )
                MadNotice(stringResource(R.string.apps_vpn_only))
                Text(
                    stringResource(R.string.apps_status_note),
                    style = MaterialTheme.typography.bodySmall.followLayout(), color = Mad.colors.inkSub,
                    modifier = Modifier.padding(horizontal = 4.dp)
                )
                MadGroup {
                    MadSwitchRow(
                        stringResource(R.string.apps_show_system), showSystem, { showSystem = it },
                        subtitle = stringResource(R.string.apps_show_system_sub)
                    )
                }
                MadSearchField(query, { query = it }, stringResource(R.string.apps_search))
                if (apps == null) MadProgress(Modifier.fillMaxWidth())
            }
        }
    ) {
        itemsIndexed(shown, key = { _, app -> app.packageName }) { index, app ->
            val view = SplitTunnel.view(app.packageName, selfPackage, draft, config.mode, applied)
            val checked = app.packageName in selected
            val toggle = {
                selected = if (checked) selected - app.packageName else selected + app.packageName
            }
            Column(Modifier.groupedItem(index, shown.size)) {
                Row(
                    Modifier.fillMaxWidth()
                        .then(
                            if (mode != AppSelectionMode.NONE) {
                                Modifier.madClick(toggle, role = Role.Checkbox)
                                    .semantics { toggleableState = ToggleableState(checked) }
                            } else Modifier
                        )
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (mode != AppSelectionMode.NONE) {
                        Checkbox(checked = checked, onCheckedChange = null)
                        Spacer(Modifier.width(12.dp))
                    }
                    AppIcon(rememberAppFace(packageManager, app.packageName))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            if (app.isSystem) "${app.label}  ·  ${stringResource(R.string.apps_system_badge)}" else app.label,
                            style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink
                        )
                        Text(
                            routeText(view),
                            style = MaterialTheme.typography.bodySmall.followLayout(),
                            color = routeColor(view.status)
                        )
                    }
                }
                if (index < shown.lastIndex) MadDivider()
            }
        }
    }
}

@Composable
private fun plannedWord(s: RouteStatus): String =
    stringResource(if (s == RouteStatus.VIA_VPN) R.string.app_planned_via else R.string.app_planned_direct)

@Composable
private fun routeText(v: RouteView): String = when (v.reason) {
    RouteReason.THIS_APP -> stringResource(R.string.app_route_this_app)
    RouteReason.PROXY_MODE -> stringResource(R.string.app_route_unverified_proxy)
    RouteReason.NOT_CONNECTED -> stringResource(R.string.app_route_unverified_disconnected, plannedWord(v.planned))
    RouteReason.PENDING_RECONNECT -> stringResource(R.string.app_route_unverified_pending, plannedWord(v.planned))
    RouteReason.NONE -> stringResource(if (v.status == RouteStatus.VIA_VPN) R.string.app_route_via else R.string.app_route_direct)
}

@Composable
private fun routeColor(s: RouteStatus): Color = when (s) {
    RouteStatus.VIA_VPN -> Mad.colors.accent
    RouteStatus.DIRECT -> Mad.colors.inkSub
    RouteStatus.UNVERIFIABLE -> Mad.colors.warn
}
