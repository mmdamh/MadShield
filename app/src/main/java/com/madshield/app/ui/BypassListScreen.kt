package com.madshield.app.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.RuleLists
import com.madshield.app.core.RuleParser
import com.madshield.app.core.RuleSource
import com.madshield.app.core.RuleTarget
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadIconButton
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSegments
import com.madshield.app.ui.components.MadSwitch
import com.madshield.app.ui.components.MadTag
import com.madshield.app.ui.components.MadTextField
import com.madshield.app.ui.components.MadTone
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad
import java.text.DateFormat
import java.util.Date

/**
 * "Direct" = bypass the tunnel entirely (domestic sites that reject foreign IPs, banks, ...).
 * "Block" = refuse the connection outright (ad and tracker lists).
 *
 * Two kinds of rules live here:
 *  - typed rules, in the text box (small; kept in settings);
 *  - imported lists (a file, or a link to a hosts / AdGuard / domain list), which can be huge. Those are
 *    cleaned and stored as files by [RuleLists], never put in the text box.
 * The rule grammar belongs to the engine (example.com, full:, keyword:, regexp:, CIDR, port:, "private").
 */
@Composable
fun BypassListScreen(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit, onBack: () -> Unit) {
    val context = LocalContext.current
    val lists = remember { RuleLists.get(context) }
    val sources by lists.sources.collectAsState()
    val status by lists.status.collectAsState()

    var tab by remember { mutableIntStateOf(0) }
    var directText by remember(config.directRules) { mutableStateOf(config.directRules.joinToString("\n")) }
    var blockText by remember(config.blockRules) { mutableStateOf(config.blockRules.joinToString("\n")) }
    var url by remember { mutableStateOf("") }
    val target = if (tab == 0) RuleTarget.DIRECT else RuleTarget.BLOCK

    // Any file type: hosts files and list dumps often have no "text/plain" type and would be greyed out.
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) lists.importFile(uri, if (tab == 0) RuleTarget.DIRECT else RuleTarget.BLOCK)
    }

    /** Through the tunnel when it is up (list hosts are often unreachable from a filtered network). */
    fun tunnelPort(): Int? = if (AetherController.state.value is ConnectionState.Connected) config.socksPort else null

    DisposableEffect(Unit) { onDispose { lists.clearMessage() } }

    MadScreen(title = stringResource(R.string.rules_title), onBack = onBack) {
        MadSegments(
            options = listOf(
                MadSeg(0, stringResource(R.string.rules_direct)),
                MadSeg(1, stringResource(R.string.rules_block))
            ),
            selected = tab, onSelect = { tab = it }, label = stringResource(R.string.rules_title)
        )
        Text(
            stringResource(if (tab == 0) R.string.rules_direct_help else R.string.rules_block_help),
            style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub,
            modifier = Modifier.padding(horizontal = 4.dp)
        )

        // ---- imported lists
        MadGroup(header = stringResource(R.string.rules_sources_title)) {
            val mine = sources.filter { it.target == target }
            if (mine.isEmpty()) {
                MadPad { Text(stringResource(R.string.rules_sources_empty), style = MaterialTheme.typography.bodyMedium.followLayout(), color = Mad.colors.inkSub) }
            } else {
                mine.forEachIndexed { i, src ->
                    if (i > 0) MadDivider()
                    SourceRow(
                        src = src,
                        busy = status.busy,
                        onToggle = { lists.setEnabled(src.id, it) },
                        onRefresh = if (src.url != null) ({ lists.refresh(src.id, tunnelPort()) }) else null,
                        onDelete = { lists.remove(src.id) }
                    )
                }
            }
            MadDivider()
            MadRow(stringResource(R.string.rules_import), icon = Icons.Rounded.UploadFile, enabled = !status.busy, onClick = { picker.launch(arrayOf("*/*")) })
            MadDivider()
            MadPad {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    MadTextField(
                        url, { url = it }, modifier = Modifier.weight(1f),
                        placeholder = "https://…", mono = true, ltrText = true
                    )
                    MadIconButton(
                        Icons.Rounded.Add, stringResource(R.string.rules_url_add),
                        onClick = { lists.addUrl(url, target, tunnelPort()); url = "" },
                        enabled = url.isNotBlank() && !status.busy
                    )
                }
                MadMore(stringResource(R.string.rules_url_help), Modifier.padding(top = 4.dp))
            }
        }

        // ---- recommended lists
        val recommended = RECOMMENDED.filter { it.target == target }
        fun isAdded(r: Recommended) = sources.any { it.url.equals(r.url, ignoreCase = true) && it.target == target }
        val toAdd = recommended.filter { it.default && !isAdded(it) }
        MadGroup(header = stringResource(R.string.rules_recommended_title), footer = stringResource(R.string.rules_size_note)) {
            MadRow(
                stringResource(R.string.rules_add_all), icon = Icons.Rounded.Add, chevron = false,
                enabled = toAdd.isNotEmpty() && !status.busy,
                onClick = { lists.addMany(toAdd.map { it.url to it.name }, target, tunnelPort()) }
            )
            recommended.forEach { r ->
                MadDivider()
                val added = isAdded(r)
                MadRow(
                    r.name, subtitle = stringResource(r.descRes), chevron = false,
                    trailing = {
                        if (added) MadTag(stringResource(R.string.rules_added), tone = MadTone.Ok)
                        else MadButton(
                            stringResource(R.string.rules_add), kind = MadButtonKind.Tinted, compact = true, enabled = !status.busy,
                            onClick = { lists.addUrl(r.url, target, tunnelPort(), r.name) }
                        )
                    }
                )
            }
        }
        if (status.busy) MadProgress(Modifier.fillMaxWidth())
        status.message?.let { MadNotice(it, tone = if (status.error) MadTone.Danger else MadTone.Info) }

        // ---- typed rules
        MadGroup(header = stringResource(R.string.rules_manual_title)) {
            MadPad {
                if (tab == 0) {
                    MadTextField(
                        directText, { directText = it },
                        placeholder = "example.ir\nfull:bank.example.ir\nkeyword:sheba\n10.0.0.0/8",
                        mono = true, ltrText = true, singleLine = false, minLines = 6
                    )
                } else {
                    MadTextField(
                        blockText, { blockText = it },
                        placeholder = "ads.example.com\nkeyword:tracker",
                        mono = true, ltrText = true, singleLine = false, minLines = 6
                    )
                }
            }
        }
        // One Save for both boxes: saving from one tab used to throw away unsaved edits in the other.
        MadButton(
            stringResource(R.string.action_save),
            onClick = {
                val d = RuleParser.normalizeManual(directText)
                val b = RuleParser.normalizeManual(blockText)
                onUpdate { it.copy(directRules = d, blockRules = b) }
                onBack()
            },
            modifier = Modifier.fillMaxWidth()
        )
    }
}

private class Recommended(
    val url: String,
    val name: String,
    val descRes: Int,
    val target: RuleTarget,
    /** Part of "Add all". The AdGuard DNS filter overlaps heavily with Hagezi and 1Hosts, so it is opt-in. */
    val default: Boolean = true
)

/**
 * Built-in list of known-good links. Nothing is downloaded until the user taps Add (or Add all): a list is
 * several MB, and fetching it unasked would cost data and battery.
 *  - Chocolate4U .dat files are v2ray geoip/geosite databases; only their Iran entries are used (see GeoDat).
 *  - Hagezi Pro (adblock format) and 1Hosts Lite (plain domains) are the general ad/tracker/malware lists.
 *  - The two AdGuard annoyance lists are mostly page-level rules; only their domain-based part can work here.
 */
private val RECOMMENDED = listOf(
    Recommended(
        "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip.dat",
        "Iran IPs (Chocolate4U)", R.string.rec_ir_ip, RuleTarget.DIRECT
    ),
    Recommended(
        "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite.dat",
        "Iran sites (Chocolate4U)", R.string.rec_ir_sites, RuleTarget.DIRECT
    ),
    Recommended(
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
        "Hagezi Pro", R.string.rec_hagezi, RuleTarget.BLOCK
    ),
    Recommended(
        "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/domains.txt",
        "1Hosts Lite", R.string.rec_1hosts, RuleTarget.BLOCK
    ),
    Recommended(
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_19_Annoyances_Popups/filter.txt",
        "AdGuard Popups", R.string.rec_popups, RuleTarget.BLOCK
    ),
    Recommended(
        "https://filters.adtidy.org/android/filters/18_optimized.txt",
        "AdGuard Cookie Notices", R.string.rec_cookies, RuleTarget.BLOCK
    ),
    Recommended(
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "AdGuard DNS filter", R.string.rec_adguard_dns, RuleTarget.BLOCK, default = false
    )
)

@Composable
private fun SourceRow(
    src: RuleSource,
    busy: Boolean,
    onToggle: (Boolean) -> Unit,
    onRefresh: (() -> Unit)?,
    onDelete: () -> Unit
) {
    val date = remember(src.updatedAt) { DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(src.updatedAt)) }
    MadRow(
        src.name, subtitle = stringResource(R.string.rules_source_sub, src.count, date), chevron = false,
        trailing = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (onRefresh != null) MadIconButton(Icons.Rounded.Refresh, stringResource(R.string.rules_source_refresh), onRefresh, enabled = !busy)
                MadIconButton(Icons.Rounded.Delete, stringResource(R.string.rules_source_delete), onDelete)
                MadSwitch(checked = src.enabled, onChange = onToggle)
            }
        }
    )
    if (src.dropped > 0) {
        MadPad(vertical = 6.dp) { MadNotice(stringResource(R.string.rules_source_dropped, src.dropped), tone = MadTone.Danger) }
    }
}
