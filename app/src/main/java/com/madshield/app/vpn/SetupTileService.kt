package com.madshield.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.madshield.app.MainActivity
import com.madshield.app.R
import com.madshield.app.core.AetherController
import com.madshield.app.core.ConnectionState
import com.madshield.app.core.SetupApply
import com.madshield.app.core.SetupBook
import com.madshield.app.core.SettingsStore
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The second Quick Settings tile: it shows the Setup in use and switches to the next one in the list with a tap.
 * It changes the saved settings exactly as choosing the Setup in the app does; a running connection keeps what it was
 * started with, so the tile says "reconnect to apply" while connected. Like the first tile it reads nothing until the
 * shade is open (onStartListening .. onStopListening), so it costs nothing otherwise. With no Setup saved a tap opens
 * the app.
 */
class SetupTileService : TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        super.onStartListening()
        val s = CoroutineScope(Dispatchers.Main.immediate + SupervisorJob())
        scope = s
        s.launch { runCatching { render(readBook()) } }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    private suspend fun readBook(): SetupBook =
        runCatching { withContext(Dispatchers.IO) { SettingsStore(applicationContext).setupsFlow.first() } }.getOrDefault(SetupBook())

    private fun render(book: SetupBook, note: String? = null) {
        val tile = qsTile ?: return
        val active = book.active
        tile.state = if (active != null) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = active?.name ?: getString(R.string.setups_title)
        val connected = AetherController.state.value is ConnectionState.Connected
        val sub = note ?: when {
            book.items.isEmpty() -> getString(R.string.tile_setup_none)
            connected -> getString(R.string.tile_setup_reconnect)
            else -> getString(R.string.tile_setup_tap)
        }
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = sub
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        // Its own scope: closing the shade right after the tap must not cancel the switch half way.
        CoroutineScope(Dispatchers.Main.immediate + SupervisorJob()).launch {
            val book = readBook()
            if (book.items.isEmpty()) { runCatching { openApp() }; return@launch }
            val from = book.items.indexOfFirst { it.id == book.activeId }
            val next = book.items[(from + 1).mod(book.items.size)]
            val result = runCatching { withContext(Dispatchers.IO) { SettingsStore(applicationContext).applySetup(next.id) } }.getOrNull()
            when (result) {
                is SetupApply.Ready -> runCatching { render(readBook()) }
                else -> {
                    RingLogBuffer.append("[tile] a Setup could not be applied")
                    runCatching { openApp() }
                }
            }
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 3, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
