package com.madshield.app

import android.app.Application
import com.madshield.app.core.SettingsStore
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * Deliberately minimal. No analytics SDK init, no crash reporter init, no
 * WorkManager scheduling of anything that phones home -- there is nothing to
 * initialize here beyond what Android requires by default.
 *
 * The one thing it does (update57): keep the in-memory log's "Debug log" switch in step with the stored setting, so the
 * VPN service, the quick-settings tile and the UI all see the same value without each one reading the settings.
 */
class MadShieldApp : Application() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        scope.launch {
            runCatching {
                SettingsStore(this@MadShieldApp).configFlow.map { it.debugLog }.distinctUntilChanged().collect { RingLogBuffer.debug = it }
            }
        }
    }
}
