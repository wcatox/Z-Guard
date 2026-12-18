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
import ru.zguard.app.ZGuardTileService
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
    @Volatile var rxSpeedBps: Long = 0
    @Volatile var txSpeedBps: Long = 0
    @Volatile var fakeIpCount: Int = 0
    @Volatile var vpnDomains: Int = 0
    @Volatile var directDomains: Int = 0
    @Volatile var smartDomains: Int = 0
    @Volatile var autoDomains: Int = 0
    @Volatile var syncedSubnets: List<String> = emptyList()
    @Volatile var logs: String = ""
    @Volatile var endpointInfo: String = ""
    @Volatile var effectiveTransport: String = ""
    @Volatile var effectiveRouting: String = ""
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
        private const val CHANNEL_ID = "zguard_vpn"
        private const val NOTIF_ID = 1001
    }

    private val running = AtomicBoolean(false)
    private val nativeHandle = AtomicLong(0L)
    // pollState и stopTunnel не должны выполняться одновременно: stopTunnel освобождает handle.
    private val nativeLock = Any()
    private var workerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        val prefs = ZGuardPrefs(this)
        val link = intent?.getStringExtra(EXTRA_LINK)?.trim().orEmpty().ifBlank { prefs.activeLink }
        if (link.isEmpty()) {
            TunnelState.state = "error"
            TunnelState.error = "Не указана ссылка zguard://"
            TunnelState.notifyChanged()
            stopSelf()
            return START_NOT_STICKY
        }

        ensureChannel()
        startForeground(NOTIF_ID, buildNotification("Подключение к Z-Guard…"))

        stopWorkerOnly()
        running.set(true)
        TunnelState.state = "connecting"
        TunnelState.error = ""
        TunnelState.pingMs = -1
        TunnelState.rxBytes = 0
        TunnelState.txBytes = 0
        TunnelState.rxSpeedBps = 0
        TunnelState.txSpeedBps = 0
        TunnelState.notifyChanged()
        ZGuardTileService.requestUpdate(this)

        workerThread = Thread({
            runTunnel(link, prefs)
        }, "zguard-vpn-worker").apply { start() }

        return START_STICKY
    }

    private fun runTunnel(link: String, prefs: ZGuardPrefs) {
        try {
            val decoded = JSONObject(ZGuardNative.decodeProfile(link))
            if (!decoded.optBoolean("ok", false)) {
                throw IllegalStateException(decoded.optString("error", "Некорректная ссылка zguard://"))
            }

            val endpoint = decoded.getString("endpoint")
            val port = decoded.getInt("port")
            val profileTransport = decoded.optString("transport", "icmp_cgnat")
            val effectiveTransport = prefs.transportOverride.ifBlank { profileTransport }
            val address = decoded.optString("address", "10.66.66.2")
            val routingMode = prefs.routingMode
            val vpnDns = prefs.vpnDns.ifBlank {
                decoded.optString("vpn_dns", "1.1.1.1").ifBlank { "1.1.1.1" }
            }
            val mtu = decoded.optInt("mtu", 1360).coerceIn(1280, 1420)

            val resolvedIp = resolveIpv4(endpoint)
                ?: throw IllegalStateException("Не удалось определить IP для $endpoint")

            TunnelState.endpointInfo = "$endpoint:$port"
            TunnelState.effectiveTransport = effectiveTransport
            TunnelState.effectiveRouting = routingMode
            TunnelState.notifyChanged()

            if (!running.get()) return

            // Подгружаем кэш списков для стартовых подсетей
            val summaryJson = ZGuardNative.getListsSummary(filesDir.absolutePath)
            val cachedSubnets = mutableListOf<String>()
            val sumObj = try { JSONObject(summaryJson) } catch (_: Exception) { null }
            if (sumObj != null && sumObj.optBoolean("ok", false)) {
                TunnelState.vpnDomains = sumObj.optInt("vpn_domains", 0)
                TunnelState.directDomains = sumObj.optInt("direct_domains", 0)
                TunnelState.smartDomains = sumObj.optInt("smart_domains", 0)
                TunnelState.autoDomains = sumObj.optInt("auto_domains", 0)
                val arr = sumObj.optJSONArray("subnets")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        cachedSubnets += arr.optString(i)
                    }
                }
            }

            val builder = Builder()
                .setSession("Z-Guard")
                .addAddress(address, 32)
                .setMtu(mtu)

            val cleanVpnDns = if (isIpv4(vpnDns)) vpnDns else "1.1.1.1"
            if (routingMode == "full") {
                builder.addRoute("0.0.0.0", 0)
                builder.addDnsServer(cleanVpnDns)
            } else {
                // Умный Split-режим: перехват DNS внутри TUN + Fake-IP (198.18.0.0/15) + подсети
                val subnetParts = address.split('.')
                val vpnSubnet = if (subnetParts.size == 4) "${subnetParts[0]}.${subnetParts[1]}.${subnetParts[2]}.0" else "10.66.66.0"
                builder.addDnsServer("10.66.66.254")
                builder.addRoute("10.66.66.254", 32)
                builder.addRoute(vpnSubnet, 24)
                builder.addRoute("198.18.0.0", 15)
                builder.addRoute(cleanVpnDns, 32)
                for ((netIp, prefix) in prefs.allSubnets(cachedSubnets)) {
                    try {
                        builder.addRoute(netIp, prefix)
                    } catch (e: Exception) {
                        Log.w("ZGuard", "skip route $netIp/$prefix: ${e.message}")
                    }
                }
            }

            val selectedApps = prefs.appPackages
            if (prefs.appSplitMode == "only" && selectedApps.isNotEmpty()) {
                for (pkg in selectedApps) {
                    if (pkg.isNotBlank() && pkg != packageName) {
                        try {
                            builder.addAllowedApplication(pkg)
                        } catch (e: Exception) {
                            Log.w("ZGuard", "skip allow $pkg: ${e.message}")
                        }
                    }
                }
            } else {
                for (pkg in selectedApps) {
                    if (pkg.isNotBlank() && pkg != packageName) {
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (e: Exception) {
                            Log.w("ZGuard", "skip disallow $pkg: ${e.message}")
                        }
                    }
                }
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса")
            val fd = pfd.detachFd()

            val optionsJson = JSONObject().apply {
                put("routing_mode", routingMode)
                put("transport_override", prefs.transportOverride)
                put("smart_dns", prefs.smartDns)
                put("vpn_dns", cleanVpnDns)
                put("custom_vpn", prefs.customVpnDomains)
                put("custom_direct", prefs.customDirectDomains)
                put("cloud_sync", prefs.cloudSync)
                put("data_dir", filesDir.absolutePath)
            }.toString()

            val handle = ZGuardNative.startTunnel(
                this,
                fd,
                link,
                resolvedIp,
                optionsJson,
                prefs.autohostlistEnabled
            )
            if (handle == 0L) {
                val err = ZGuardNative.lastError().ifBlank { "Ошибка запуска туннеля" }
                throw IllegalStateException(err)
            }
            nativeHandle.set(handle)

            var prevRx = 0L
            var prevTx = 0L

            while (running.get()) {
                val raw = synchronized(nativeLock) {
                    if (running.get()) ZGuardNative.pollState(handle) else ""
                }
                if (raw.isNotBlank()) {
                    val st = JSONObject(raw)
                    val ok = st.optBoolean("connected", false)
                    val rx = st.optLong("rx_bytes", 0)
                    val tx = st.optLong("tx_bytes", 0)
                    val prevState = TunnelState.state
                    TunnelState.state = if (ok) "connected" else "connecting"
                    if (prevState != "connected" && TunnelState.state == "connected") {
                        ZGuardTileService.requestUpdate(this)
                    }
                    TunnelState.pingMs = st.optLong("ping_ms", -1)
                    TunnelState.rxSpeedBps = (rx - prevRx).coerceAtLeast(0L)
                    TunnelState.txSpeedBps = (tx - prevTx).coerceAtLeast(0L)
                    prevRx = rx
                    prevTx = tx
                    TunnelState.rxBytes = rx
                    TunnelState.txBytes = tx
                    TunnelState.fakeIpCount = st.optInt("fake_ips", 0)
                    TunnelState.vpnDomains = st.optInt("vpn_domains", TunnelState.vpnDomains)
                    TunnelState.directDomains = st.optInt("direct_domains", TunnelState.directDomains)
                    TunnelState.smartDomains = st.optInt("smart_domains", TunnelState.smartDomains)
                    TunnelState.autoDomains = st.optInt("auto_domains", TunnelState.autoDomains)
                    TunnelState.logs = st.optString("logs", "")

                    val sArr = st.optJSONArray("synced_subnets")
                    if (sArr != null) {
                        val list = mutableListOf<String>()
                        for (i in 0 until sArr.length()) list += sArr.optString(i)
                        TunnelState.syncedSubnets = list
                    }
                    TunnelState.notifyChanged()

                    val pingText = if (TunnelState.pingMs >= 0) " • ${TunnelState.pingMs} мс" else ""
                    val modeTag = if (routingMode == "full") "Весь трафик" else "Умная"
                    updateNotification("$modeTag$pingText")
                }
                Thread.sleep(1000)
            }
        } catch (_: InterruptedException) {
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
        val prev = workerThread
        workerThread = null
        prev?.interrupt()
        if (prev != null && prev !== Thread.currentThread()) {
            try {
                prev.join(2500)
            } catch (_: InterruptedException) {
            }
        }
        synchronized(nativeLock) {
            val h = nativeHandle.getAndSet(0L)
            if (h != 0L) {
                ZGuardNative.stopTunnel(h)
            }
        }
    }

    private fun stopVpnInternal() {
        stopWorkerOnly()
        if (TunnelState.state != "error") {
            TunnelState.state = "disconnected"
        }
        TunnelState.pingMs = -1
        TunnelState.rxSpeedBps = 0
        TunnelState.txSpeedBps = 0
        TunnelState.notifyChanged()
        ZGuardTileService.requestUpdate(this)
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
            .setSmallIcon(R.drawable.ic_zguard_notif)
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