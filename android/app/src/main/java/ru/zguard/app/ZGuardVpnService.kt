package ru.zguard.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object TunnelState {
    @Volatile var state: String = "disconnected"
    @Volatile var error: String = ""
    @Volatile var pingMs: Long = -1
    @Volatile var rxBytes: Long = 0
    @Volatile var txBytes: Long = 0
    @Volatile var logs: String = ""
    @Volatile var endpointInfo: String = ""
    @Volatile var listener: (() -> Unit)? = null

    fun notifyChanged() {
        listener?.invoke()
    }
}

class ZGuardVpnService : VpnService() {

    companion object {
        const val ACTION_START = "ru.zguard.app.START"
        const val ACTION_STOP = "ru.zguard.app.STOP"
        const val EXTRA_LINK = "link"
        const val EXTRA_EXCLUDED = "excluded"
        private const val CHANNEL_ID = "zguard_vpn"
        private const val NOTIF_ID = 1001
    }

    private val running = AtomicBoolean(false)
    private val nativeHandle = AtomicLong(0L)
    private var workerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        val link = intent?.getStringExtra(EXTRA_LINK)?.trim().orEmpty()
        if (link.isEmpty()) {
            TunnelState.state = "error"
            TunnelState.error = "Не указана ссылка zguard://"
            TunnelState.notifyChanged()
            stopSelf()
            return START_NOT_STICKY
        }

        val excluded = intent?.getStringArrayListExtra(EXTRA_EXCLUDED) ?: arrayListOf()
        ensureChannel()
        startForeground(NOTIF_ID, buildNotification("Подключение к Z-Guard…"))

        stopWorkerOnly()
        running.set(true)
        TunnelState.state = "connecting"
        TunnelState.error = ""
        TunnelState.pingMs = -1
        TunnelState.rxBytes = 0
        TunnelState.txBytes = 0
        TunnelState.notifyChanged()

        workerThread = Thread({
            runTunnel(link, excluded)
        }, "zguard-vpn-worker").apply { start() }

        return START_STICKY
    }

    private fun runTunnel(link: String, excluded: List<String>) {
        try {
            val decoded = JSONObject(ZGuardNative.decodeProfile(link))
            if (!decoded.optBoolean("ok", false)) {
                throw IllegalStateException(decoded.optString("error", "Некорректная ссылка zguard://"))
            }

            val endpoint = decoded.getString("endpoint")
            val port = decoded.getInt("port")
            val transport = decoded.optString("transport", "udp_wgobfs")
            val address = decoded.optString("address", "10.66.66.2")
            val vpnDns = decoded.optString("vpn_dns", "1.1.1.1").ifBlank { "1.1.1.1" }
            val mtu = decoded.optInt("mtu", 1360).coerceIn(1280, 1420)

            val resolvedIp = resolveIpv4(endpoint)
                ?: throw IllegalStateException("Не удалось определить IP для $endpoint")

            TunnelState.endpointInfo = "$endpoint:$port ($transport)"
            TunnelState.notifyChanged()

            if (!running.get()) return

            val builder = Builder()
                .setSession("Z-Guard")
                .addAddress(address, 32)
                .setMtu(mtu)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(if (isIpv4(vpnDns)) vpnDns else "1.1.1.1")

            for (pkg in excluded) {
                if (pkg.isNotBlank() && pkg != packageName) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (e: Exception) {
                        Log.w("ZGuard", "skip disallow $pkg: ${e.message}")
                    }
                }
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса")
            val fd = pfd.detachFd()

            val handle = ZGuardNative.startTunnel(this, fd, link, resolvedIp)
            if (handle == 0L) {
                val err = ZGuardNative.lastError().ifBlank { "Ошибка запуска туннеля" }
                throw IllegalStateException(err)
            }
            nativeHandle.set(handle)

            while (running.get()) {
                val raw = ZGuardNative.pollState(handle)
                if (raw.isNotBlank()) {
                    val st = JSONObject(raw)
                    val ok = st.optBoolean("connected", false)
                    TunnelState.state = if (ok) "connected" else "connecting"
                    TunnelState.pingMs = st.optLong("ping_ms", -1)
                    TunnelState.rxBytes = st.optLong("rx_bytes", 0)
                    TunnelState.txBytes = st.optLong("tx_bytes", 0)
                    TunnelState.logs = st.optString("logs", "")
                    TunnelState.notifyChanged()
                    val pingText = if (TunnelState.pingMs >= 0) " • ${TunnelState.pingMs} мс" else ""
                    updateNotification("Подключён$pingText")
                }
                Thread.sleep(1000)
            }
        } catch (e: InterruptedException) {
        } catch (e: Exception) {
            if (running.get()) {
                TunnelState.state = "error"
                TunnelState.error = e.message ?: e.toString()
                TunnelState.notifyChanged()
            }
            stopVpnInternal()
        }
    }

    private fun resolveIpv4(host: String): String? {
        if (isIpv4(host)) return host
        val addrs = InetAddress.getAllByName(host)
        return addrs.firstOrNull { it is Inet4Address }?.hostAddress
    }

    private fun isIpv4(s: String): Boolean {
        val parts = s.trim().split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }

    private fun stopWorkerOnly() {
        running.set(false)
        workerThread?.interrupt()
        workerThread = null
        val h = nativeHandle.getAndSet(0L)
        if (h != 0L) {
            ZGuardNative.stopTunnel(h)
        }
    }

    private fun stopVpnInternal() {
        stopWorkerOnly()
        if (TunnelState.state != "error") {
            TunnelState.state = "disconnected"
        }
        TunnelState.pingMs = -1
        TunnelState.notifyChanged()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    private fun stopVpn() {
        Thread({ stopVpnInternal() }, "zguard-vpn-stop").start()
    }

    override fun onRevoke() {
        TunnelState.error = "VPN остановлен системой"
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopWorkerOnly()
        super.onDestroy()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(CHANNEL_ID, "Z-Guard VPN", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ZGuardVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Z-Guard")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Отключить", stopIntent)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}