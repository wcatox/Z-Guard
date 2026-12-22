package ru.zguard.app

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat

class ZGuardTileService : TileService() {

    companion object {
        fun requestUpdate(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                try {
                    requestListeningState(
                        context.applicationContext,
                        ComponentName(context.applicationContext, ZGuardTileService::class.java)
                    )
                } catch (_: Exception) {
                }
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val prefs = ZGuardPrefs(this)
        val state = TunnelState.state

        tile.label = "Z-Guard"

        when (state) {
            "connected" -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (prefs.routingMode == "full") "Весь трафик" else "Умная"
                }
            }
            "connecting" -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Подключение…"
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (prefs.activeLink.isNotBlank()) "Отключено" else "Нет профиля"
                }
            }
        }

        tile.updateTile()
    }

    override fun onClick() {
        val state = TunnelState.state

        if (state == "connected" || state == "connecting") {
            val sent = try {
                startService(Intent(this, ZGuardVpnService::class.java).apply {
                    action = ZGuardVpnService.ACTION_STOP
                }) != null
            } catch (_: Exception) {
                false
            }
            if (sent) {
                val tile = qsTile ?: return
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Отключено"
                }
                tile.updateTile()
            }
        } else {
            val prefs = ZGuardPrefs(this)
            val link = prefs.activeLink

            if (link.isNotBlank() && VpnService.prepare(this) == null) {
                try {
                    ContextCompat.startForegroundService(this, Intent(this, ZGuardVpnService::class.java).apply {
                        action = ZGuardVpnService.ACTION_START
                        putExtra(ZGuardVpnService.EXTRA_LINK, link)
                    })
                } catch (_: Exception) {
                    return
                }

                val tile = qsTile ?: return
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Подключение…"
                }
                tile.updateTile()
            } else {
                val intent = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = PendingIntent.getActivity(
                        this,
                        0,
                        intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(intent)
                }
            }
        }
    }
}