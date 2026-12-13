package com.madshield.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.EngineConfig
import com.madshield.app.core.MasqueSni
import com.madshield.app.core.SettingsStore
import com.madshield.app.core.SniChecker
import com.madshield.app.ui.components.MadButton
import com.madshield.app.ui.components.MadButtonKind
import com.madshield.app.ui.components.MadChoice
import com.madshield.app.ui.components.MadDivider
import com.madshield.app.ui.components.MadMore
import com.madshield.app.ui.components.MadNotice
import com.madshield.app.ui.components.MadPad
import com.madshield.app.ui.components.MadProgress
import com.madshield.app.ui.components.MadTone
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The SNI checker: one button, the progress while it runs, then the names fastest first. Tapping a name that answered
 * uses it. It runs only while disconnected (it needs the same WARP identity as a connection).
 */
@Composable
fun SniCheckPanel(config: EngineConfig, onUpdate: ((EngineConfig) -> EngineConfig) -> Unit) {
    val appContext = LocalContext.current.applicationContext
    val store = remember { SettingsStore(appContext) }
    val scope = rememberCoroutineScope()
    val check by SniChecker.state.collectAsState()
    val connection by AetherController.state.collectAsState()
    val idle = connection is ConnectionState.Idle || connection is ConnectionState.Error
    val chosen = MasqueSni.names(config.masqueSni)

    MadPad {
        if (check.running) {
            MadProgress(Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Hint(stringResource(R.string.sni_check_running, check.results.size, check.total))
            Spacer(Modifier.height(8.dp))
            MadButton(stringResource(R.string.sni_check_stop), kind = MadButtonKind.Danger, compact = true, onClick = { SniChecker.cancel() })
        } else {
            MadButton(
                stringResource(R.string.sni_check), kind = MadButtonKind.Tinted, compact = true, enabled = idle,
                onClick = {
                    scope.launch {
                        val secrets = withContext(Dispatchers.IO) { store.secretEnvFor(config) }
                        SniChecker.start(appContext, config, secrets)
                    }
                }
            )
            if (!idle) Hint(stringResource(R.string.sni_check_disconnect), Modifier.padding(vertical = 6.dp))
        }
        check.error?.let { MadNotice(stringResource(R.string.sni_check_failed, it), Modifier.padding(vertical = 6.dp), tone = MadTone.Danger) }
        if (check.finished && check.results.isNotEmpty() && check.fastest == null) {
            MadNotice(stringResource(R.string.sni_check_none), Modifier.padding(vertical = 6.dp), tone = MadTone.Warn)
        }
        MadMore(stringResource(R.string.sni_check_help))
    }

    if (check.results.isNotEmpty()) {
        Column(Modifier.fillMaxWidth()) {
            check.ranked.forEach { r ->
                MadDivider()
                MadChoice(
                    title = r.name,
                    tag = r.ms?.let { stringResource(R.string.sni_check_ms, it.toInt()) } ?: stringResource(R.string.sni_check_blocked),
                    selected = r.name in chosen,
                    enabled = r.ms != null,
                    onClick = { onUpdate { it.copy(masqueSni = r.name) } }
                )
            }
        }
        val working = check.ranked.filter { it.ms != null }.map { it.name }
        if (working.isNotEmpty()) {
            MadPad {
                MadButton(
                    stringResource(R.string.sni_use_fastest), compact = true,
                    enabled = chosen != listOf(working.first()),
                    onClick = { onUpdate { it.copy(masqueSni = working.first()) } }
                )
                if (working.size > 1) {
                    Spacer(Modifier.height(8.dp))
                    MadButton(
                        stringResource(R.string.sni_use_working), kind = MadButtonKind.Tinted, compact = true,
                        onClick = { onUpdate { it.copy(masqueSni = working.take(MasqueSni.MAX_LIST).joinToString(",")) } }
                    )
                }
            }
        }
    }
}
