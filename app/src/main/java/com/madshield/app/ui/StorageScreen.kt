package com.madshield.app.ui

import android.widget.Toast
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.CleanPolicy
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.StorageCleaner
import com.madshield.app.core.StoragePrefs
import com.madshield.app.core.StorageReport
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadChips
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadGroup
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadRow
import com.madshield.app.ui.components.MadScreen
import com.madshield.app.ui.components.MadSeg
import com.madshield.app.ui.components.MadSwitchRow
import com.madshield.app.ui.components.followLayout
import com.madshield.app.ui.theme.Mad
import com.madshield.app.ui.theme.tabular
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** What the app keeps on the phone, and the leftovers clean-up. Sizes are read once when the page opens. */
@Composable
fun StorageScreen(prefs: StoragePrefs, onUpdate: ((StoragePrefs) -> StoragePrefs) -> Unit, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by AetherController.state.collectAsState()
    val idle = state is ConnectionState.Idle
    var report by remember { mutableStateOf<StorageReport?>(null) }
    var reclaim by remember { mutableLongStateOf(0L) }
    var tick by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(tick, prefs.maxAgeDays, prefs.keepEngineData) {
        withContext(Dispatchers.IO) {
            report = StorageCleaner.report(ctx.filesDir, ctx.cacheDir, ctx.applicationInfo.dataDir?.let { java.io.File(it) })
            reclaim = StorageCleaner.reclaimable(ctx.filesDir, ctx.cacheDir, prefs.policy(), System.currentTimeMillis())
        }
    }

    MadScreen(title = stringResource(R.string.storage_title), onBack = onBack) {
        val r = report
        MadGroup(header = stringResource(R.string.storage_used)) {
            MadPad {
                Text(
                    formatBytes(r?.total ?: 0L),
                    style = MaterialTheme.typography.headlineLarge.tabular(), color = Mad.colors.ink
                )
            }
            if (r != null) {
                MadDivider()
                MadRow(stringResource(R.string.storage_rules), value = formatBytes(r.rules), chevron = false)
                MadDivider()
                MadRow(stringResource(R.string.storage_engine), value = formatBytes(r.engine), chevron = false)
                MadDivider()
                MadRow(stringResource(R.string.storage_cache), value = formatBytes(r.cache), chevron = false)
                MadDivider()
                MadRow(stringResource(R.string.storage_settings), value = formatBytes(r.settings), chevron = false)
            }
        }

        MadGroup(
            header = stringResource(R.string.storage_auto_title),
            footer = if (prefs.lastCleanMs > 0L)
                stringResource(R.string.storage_last, DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(prefs.lastCleanMs)))
            else stringResource(R.string.storage_never)
        ) {
            MadSwitchRow(
                stringResource(R.string.storage_auto), prefs.autoClean, { v -> onUpdate { it.copy(autoClean = v) } },
                subtitle = stringResource(R.string.storage_auto_sub)
            )
            MadDivider()
            MadPad {
                Text(
                    stringResource(R.string.storage_older_than),
                    style = MaterialTheme.typography.bodyLarge.followLayout(), color = Mad.colors.ink,
                    modifier = Modifier.padding(bottom = 10.dp)
                )
                MadChips(
                    StoragePrefs.CHOICES.map { MadSeg(it, stringResource(R.string.storage_days, it)) }, prefs.maxAgeDays,
                    { d -> onUpdate { it.copy(maxAgeDays = d) } }
                )
            }
            MadDivider()
            MadSwitchRow(
                stringResource(R.string.storage_keep_engine), prefs.keepEngineData, { v -> onUpdate { it.copy(keepEngineData = v) } },
                subtitle = stringResource(R.string.storage_keep_engine_sub)
            )
        }

        MadGroup(footer = stringResource(R.string.storage_safe)) {
            MadPad {
                if (!idle) MadNotice(stringResource(R.string.storage_disconnect_first), Modifier.padding(bottom = 12.dp))
                MadButton(
                    stringResource(R.string.storage_clean_now),
                    onClick = {
                        busy = true
                        scope.launch {
                            val freed = withContext(Dispatchers.IO) {
                                StorageCleaner.clean(ctx.filesDir, ctx.cacheDir, CleanPolicy(0, prefs.keepEngineData), System.currentTimeMillis())
                            }
                            busy = false
                            tick++
                            Toast.makeText(ctx, ctx.getString(R.string.storage_cleaned, formatBytes(freed)), Toast.LENGTH_SHORT).show()
                        }
                    },
                    enabled = idle && !busy, modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}
