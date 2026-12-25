package ru.zguard.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import ru.zguard.app.ZGuardTileService
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object TunnelState {
    @Volatile var state: String = "disconnected"
    @Volatile var connectedSinceMs: Long = 0L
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
    @Volatile var activeMode: String = "vps"
    @Volatile var activeNoise: String = ""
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
        const val ACTION_START_WARP = "ru.zguard.app.START_WARP"
        const val ACTION_RESTART = "ru.zguard.app.RESTART"
        const val ACTION_STOP = "ru.zguard.app.STOP"
        const val EXTRA_LINK = "link"
        const val EXTRA_EXCLUDE_ENDPOINTS = "exclude_endpoints"
        const val EXTRA_FAILOVER_ATTEMPT = "failover_attempt"
        private const val CHANNEL_ID = "zguard_vpn"
        private const val NOTIF_ID = 1001
        private const val MAX_WARP_AUTO_FAILOVERS = 5
        private const val WARP_DEAD_SECONDS_THRESHOLD = 18
        private const val WARP_STABLE_SECONDS_RESET = 30

        @Volatile private var activeServiceRef: java.lang.ref.WeakReference<ZGuardVpnService>? = null
        fun currentInstance(): ZGuardVpnService? = activeServiceRef?.get()

        // Process-wide lifecycle coordination prevents destroyed/new VpnService instances
        // from racing on TUN fd, TUNNEL_STORE, or TunnelState during rapid mode switches.
        private val lifecycleLock = Any()
        private val globalLifecycleSeq = AtomicLong(0L)
        private val globalNativeHandle = AtomicLong(0L)
        // pollState and stopTunnel must never run concurrently on the same native handle.
        private val globalNativeLock = Any()
        private val globalWorker: ExecutorService = Executors.newSingleThreadExecutor { r ->
            Thread(r, "zguard-vpn-worker").apply { isDaemon = true }
        }
        @Volatile private var activeWorkerThread: Thread? = null
        @Volatile private var lastNativeLifecycleGen: Long = 0L

        private fun nextLifecycleSeq(): Long = synchronized(lifecycleLock) {
            val seq = globalLifecycleSeq.incrementAndGet()
            try {
                lastNativeLifecycleGen = ZGuardNative.setLifecycleGen(seq)
            } catch (_: Throwable) {
                lastNativeLifecycleGen = 0L
            }
            activeWorkerThread?.interrupt()
            seq
        }

        private fun nativeAttemptGenFor(runToken: Long): Long =
            if (lastNativeLifecycleGen == runToken) runToken else 0L

        private fun stopGlobalNativeHandle() {
            synchronized(globalNativeLock) {
                val h = globalNativeHandle.getAndSet(0L)
                if (h != 0L) {
                    try {
                        ZGuardNative.stopTunnel(h)
                    } catch (_: Throwable) {
                    }
                }
            }
        }
    }

    private val running = AtomicBoolean(false)
    @Volatile private var lastServiceSeq: Long = 0L
    private val dnsExec = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "zguard-dns-resolve").apply { isDaemon = true }
    }
    @Volatile private var lastNotifText: String = ""

    private fun safeSubmit(exec: ExecutorService, task: () -> Unit): Boolean {
        if (exec.isShutdown || exec.isTerminated) return false
        return try {
            exec.execute(task)
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeServiceRef = java.lang.ref.WeakReference(this)
        if (intent == null) {
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        if (intent.action == ACTION_STOP) {
            val seq = nextLifecycleSeq()
            lastServiceSeq = seq
            running.set(false)
            // Keep service alive until globalWorker finishes tearing down any in-flight TUN fd.
            safeSubmit(globalWorker) { stopVpnInternal(startId, seq, clearError = true) }
            return START_NOT_STICKY
        }

        val prefs = ZGuardPrefs(this)
        val useWarp = intent.action == ACTION_START_WARP ||
            (intent.action == ACTION_RESTART && prefs.warpMode)
        ensureChannel()
        if (useWarp) {
            val excludeEndpoints = intent.getStringArrayListExtra(EXTRA_EXCLUDE_ENDPOINTS)
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                .orEmpty()
            val failoverAttempt = intent.getIntExtra(EXTRA_FAILOVER_ATTEMPT, 0).coerceAtLeast(0)
            lastNotifText = if (failoverAttempt > 0) {
                "Смена порта/endpoint WARP ($failoverAttempt/$MAX_WARP_AUTO_FAILOVERS)…"
            } else {
                "Подключение к WARP…"
            }
            startForeground(NOTIF_ID, buildNotification(lastNotifText))

            val runToken = nextLifecycleSeq()
            lastServiceSeq = runToken
            running.set(false)

            TunnelState.state = "connecting"
            TunnelState.activeMode = "warp"
            TunnelState.activeNoise = ""
            TunnelState.error = ""
            TunnelState.pingMs = -1
            TunnelState.rxBytes = 0
            TunnelState.txBytes = 0
            TunnelState.rxSpeedBps = 0
            TunnelState.txSpeedBps = 0
            TunnelState.notifyChanged()
            ZGuardTileService.requestUpdate(this)

            safeSubmit(globalWorker) {
                stopGlobalNativeHandle()
                if (globalLifecycleSeq.get() != runToken) return@safeSubmit
                running.set(true)
                activeWorkerThread = Thread.currentThread()
                try {
                    runWarpTunnel(prefs, runToken, excludeEndpoints, failoverAttempt)
                } finally {
                    if (activeWorkerThread === Thread.currentThread()) {
                        activeWorkerThread = null
                    }
                }
            }
            return START_NOT_STICKY
        }

        val link = intent.getStringExtra(EXTRA_LINK)?.trim().orEmpty().ifBlank { prefs.activeLink }
        if (link.isEmpty()) {
            startForeground(NOTIF_ID, buildNotification("Нет активного профиля"))
            val seq = nextLifecycleSeq()
            lastServiceSeq = seq
            running.set(false)
            TunnelState.state = "error"
            TunnelState.error = "Не указана ссылка zguard://"
            TunnelState.notifyChanged()
            if (!safeSubmit(globalWorker) { stopVpnInternal(startId, seq, clearError = false) }) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }

        lastNotifText = "Подключение к Z-Guard…"
        startForeground(NOTIF_ID, buildNotification(lastNotifText))

        val runToken = nextLifecycleSeq()
        lastServiceSeq = runToken
        running.set(false)

        TunnelState.state = "connecting"
        TunnelState.activeMode = "vps"
        TunnelState.activeNoise = ""
        TunnelState.error = ""
        TunnelState.pingMs = -1
        TunnelState.rxBytes = 0
        TunnelState.txBytes = 0
        TunnelState.rxSpeedBps = 0
        TunnelState.txSpeedBps = 0
        TunnelState.notifyChanged()
        ZGuardTileService.requestUpdate(this)

        safeSubmit(globalWorker) {
            stopGlobalNativeHandle()
            if (globalLifecycleSeq.get() != runToken) return@safeSubmit
            running.set(true)
            activeWorkerThread = Thread.currentThread()
            try {
                runTunnel(link, prefs, runToken)
            } finally {
                if (activeWorkerThread === Thread.currentThread()) {
                    activeWorkerThread = null
                }
            }
        }

        return START_NOT_STICKY
    }

    private fun hasActiveInternet(): Boolean = try {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        val net = cm?.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
    } catch (_: Throwable) {
        true
    }

    private fun scheduleWarpFailover(
        runToken: Long,
        excludeEndpoints: List<String>,
        nextAttempt: Int,
        backoffMs: Long
    ): Boolean {
        if (!running.get() || globalLifecycleSeq.get() != runToken) return false
        if (nextAttempt > MAX_WARP_AUTO_FAILOVERS || !hasActiveInternet()) return false
        if (backoffMs > 0L) {
            try {
                Thread.sleep(backoffMs)
            } catch (_: InterruptedException) {
                return false
            }
        }
        if (!running.get() || globalLifecycleSeq.get() != runToken) return false
        return try {
            startForegroundService(Intent(this, ZGuardVpnService::class.java).apply {
                action = ACTION_START_WARP
                putStringArrayListExtra(EXTRA_EXCLUDE_ENDPOINTS, ArrayList(excludeEndpoints))
                putExtra(EXTRA_FAILOVER_ATTEMPT, nextAttempt)
            })
            true
        } catch (e: Exception) {
            Log.w("ZGuard", "failed to trigger WARP failover: ${e.message}")
            false
        }
    }

    private fun runWarpTunnel(
        prefs: ZGuardPrefs,
        runToken: Long,
        excludeEndpoints: List<String>,
        failoverAttempt: Int
    ) {
        try {
            var profileJson = prefs.warpProfileJson
            if (profileJson.isBlank()) {
                updateNotification("Регистрация Cloudflare WARP…")
                val regRaw = ZGuardNative.warpRegister().orEmpty()
                val regObj = try { JSONObject(regRaw) } catch (_: Exception) { null }
                if (regObj == null || !regObj.optBoolean("ok", false)) {
                    throw IllegalStateException(
                        regObj?.optString("error", "Не удалось зарегистрировать WARP")
                            ?: "Не удалось зарегистрировать WARP"
                    )
                }
                profileJson = regObj.getJSONObject("profile").toString()
                prefs.warpProfileJson = profileJson
            }
            if (!running.get() || globalLifecycleSeq.get() != runToken) return

            val profObj = JSONObject(profileJson)
            val addrV4 = profObj.optString("address_v4", "172.16.0.2")
                .substringBefore('/')
                .ifBlank { "172.16.0.2" }
            val rawOverride = prefs.warpEndpointOverride
            // Temporarily bypass a dead override during automatic watchdog rotation without erasing user preference.
            val epOverride = if (excludeEndpoints.contains(rawOverride)) "" else rawOverride
            val profEndpoint = profObj.optString("endpoint", "engage.cloudflareclient.com:2408")
            val displayEp = epOverride.ifBlank { profEndpoint }
            val routingMode = prefs.routingMode
            val mtu = prefs.warpMtu.coerceIn(1280, 1420)
            val smartOn = prefs.warpSmartDnsEnabled && prefs.warpSmartDns.isNotBlank()
            val cleanVpnDns = "1.1.1.1"
            val savedEps = prefs.savedWarpEndpointList()

            // Resolve non-IP hostnames BEFORE builder.establish() so full-mode catch-all routes
            // cannot blackhole DNS queries during startup.
            val resolvedHosts = JSONObject()
            for (epCandidate in (listOf(epOverride, profEndpoint, "engage.cloudflareclient.com:2408") + savedEps)) {
                val host = epCandidate.trim().substringBeforeLast(':').trim()
                if (host.isEmpty() || isIpv4(host) || resolvedHosts.has(host)) continue
                if (globalLifecycleSeq.get() != runToken) return
                val ip = resolveIpv4(host)
                if (ip != null) {
                    resolvedHosts.put(host, ip)
                }
            }
            if (!running.get() || globalLifecycleSeq.get() != runToken) return

            TunnelState.endpointInfo = displayEp
            TunnelState.activeMode = "warp"
            TunnelState.effectiveTransport = "warp_udp"
            TunnelState.effectiveRouting = routingMode
            TunnelState.notifyChanged()

            val builder = Builder()
                .setSession("Z-Guard Easy (WARP)")
                .addAddress(addrV4, 32)
                .setMtu(mtu)

            if (routingMode == "full") {
                builder.addRoute("0.0.0.0", 0)
                try {
                    builder.addAddress("fd66:66::2", 128)
                    builder.addRoute("::", 0)
                } catch (e: Exception) {
                    Log.w("ZGuard", "skip IPv6 catch-all: ${e.message}")
                }
                if (smartOn) {
                    builder.addDnsServer("10.66.66.254")
                    builder.addRoute("10.66.66.254", 32)
                } else {
                    builder.addDnsServer(cleanVpnDns)
                }
            } else {
                val summaryJson = ZGuardNative.getListsSummary(filesDir.absolutePath).orEmpty()
                val cachedSubnets = mutableListOf<String>()
                val sumObj = try { JSONObject(summaryJson) } catch (_: Exception) { null }
                if (sumObj != null && sumObj.optBoolean("ok", false)) {
                    val arr = sumObj.optJSONArray("subnets")
                    if (arr != null) {
                        for (i in 0 until arr.length()) cachedSubnets += arr.optString(i)
                    }
                }
                builder.addDnsServer("10.66.66.254")
                builder.addRoute("10.66.66.254", 32)
                builder.addRoute("198.18.0.0", 15)
                builder.addRoute(cleanVpnDns, 32)
                for ((netIp, prefix) in prefs.allSubnets(cachedSubnets)) {
                    try {
                        builder.addRoute(netIp, prefix)
                    } catch (e: Exception) {
                        Log.w("ZGuard", "skip warp route $netIp/$prefix: ${e.message}")
                    }
                }
            }

            applyAppSplitRules(builder, prefs)
            if (!running.get() || globalLifecycleSeq.get() != runToken) return

            val pfd = builder.establish()
                ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса")
            val fd = pfd.detachFd()
            val handle = try {
                val savedArr = org.json.JSONArray().apply { savedEps.forEach { put(it) } }
                val excludeArr = org.json.JSONArray().apply { excludeEndpoints.forEach { put(it) } }
                val optionsJson = JSONObject().apply {
                    put("routing_mode", routingMode)
                    put("endpoint_override", epOverride)
                    put("mtu", mtu)
                    put("use_reserved", prefs.warpUseReserved)
                    put("noise_mode", prefs.warpNoiseMode)
                    put("preferred_noise", prefs.warpLastWorkingNoise)
                    put("saved_endpoints", savedArr)
                    put("exclude_endpoints", excludeArr)
                    put("vpn_dns", cleanVpnDns)
                    put("smart_dns_enabled", smartOn)
                    put("smart_dns", prefs.warpSmartDns)
                    put("custom_vpn", prefs.customVpnDomains)
                    put("custom_direct", prefs.customDirectDomains)
                    put("data_dir", filesDir.absolutePath)
                    put("attempt_gen", nativeAttemptGenFor(runToken))
                    put("resolved_hosts", resolvedHosts)
                }.toString()
                ZGuardNative.startWarpTunnel(
                    this,
                    fd,
                    profileJson,
                    optionsJson,
                    prefs.autohostlistEnabled
                )
            } catch (t: Throwable) {
                try {
                    ParcelFileDescriptor.adoptFd(fd).close()
                } catch (_: Throwable) {
                }
                throw t
            }
            if (handle == 0L) {
                if (globalLifecycleSeq.get() != runToken) return
                val err = ZGuardNative.lastError().orEmpty().ifBlank { "Ошибка запуска WARP" }
                throw IllegalStateException(err)
            }
            val discarded = synchronized(globalNativeLock) {
                if (!running.get() || globalLifecycleSeq.get() != runToken) {
                    ZGuardNative.stopTunnel(handle)
                    true
                } else {
                    globalNativeHandle.set(handle)
                    false
                }
            }
            if (discarded) return

            pollNativeLoop(
                handle,
                runToken,
                routingMode,
                isWarp = true,
                appliedSubnets = emptySet(),
                restartLink = "",
                prefs = prefs,
                excludeEndpoints = excludeEndpoints,
                failoverAttempt = failoverAttempt
            )
        } catch (_: InterruptedException) {
        } catch (e: Exception) {
            if (running.get() && globalLifecycleSeq.get() == runToken) {
                if (failoverAttempt in 1 until MAX_WARP_AUTO_FAILOVERS) {
                    val backoffMs = when (failoverAttempt) {
                        1 -> 6_000L
                        2 -> 14_000L
                        else -> 25_000L
                    }
                    updateNotification("Повтор WARP (${failoverAttempt + 1}/$MAX_WARP_AUTO_FAILOVERS)…")
                    if (scheduleWarpFailover(runToken, excludeEndpoints, failoverAttempt + 1, backoffMs)) {
                        return
                    }
                }
                TunnelState.state = "error"
                TunnelState.error = e.message ?: e.toString()
                TunnelState.notifyChanged()
                stopVpnInternal(null, runToken, clearError = false)
            }
        }
    }

    private fun applyAppSplitRules(builder: Builder, prefs: ZGuardPrefs) {
        val selectedApps = prefs.appPackages
        if (prefs.appSplitMode == "only" && selectedApps.isNotEmpty()) {
            try {
                builder.addAllowedApplication(packageName)
            } catch (e: Exception) {
                Log.w("ZGuard", "skip allow self: ${e.message}")
            }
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
    }

    private fun pollNativeLoop(
        handle: Long,
        runToken: Long,
        routingMode: String,
        isWarp: Boolean,
        appliedSubnets: Set<String>,
        restartLink: String,
        prefs: ZGuardPrefs? = null,
        excludeEndpoints: List<String> = emptyList(),
        failoverAttempt: Int = 0
    ) {
        var prevRx = 0L
        var prevTx = 0L
        var deadSeconds = 0
        var healthySeconds = 0
        var currentFailoverAttempt = failoverAttempt
        var savedActiveEp = ""
        var savedActiveNoise = ""
        while (running.get() && globalLifecycleSeq.get() == runToken) {
            val raw = synchronized(globalNativeLock) {
                if (running.get() && globalLifecycleSeq.get() == runToken) {
                    ZGuardNative.pollState(handle).orEmpty()
                } else {
                    ""
                }
            }
            if (raw.isNotBlank()) {
                val st = JSONObject(raw)
                val ok = st.optBoolean("connected", false)
                if (!ok) {
                    if (globalLifecycleSeq.get() != runToken) return
                    TunnelState.state = "error"
                    TunnelState.error = "Соединение потеряно"
                    TunnelState.notifyChanged()
                    stopVpnInternal(null, runToken, clearError = false)
                    return
                }
                val rx = st.optLong("rx_bytes", 0)
                val tx = st.optLong("tx_bytes", 0)
                val pingVal = st.optLong("ping_ms", -1)
                val prevState = TunnelState.state
                TunnelState.state = "connected"
                if (prevState != "connected") {
                    TunnelState.connectedSinceMs = android.os.SystemClock.elapsedRealtime()
                    ZGuardTileService.requestUpdate(this)
                }
                TunnelState.pingMs = pingVal
                TunnelState.rxSpeedBps = (rx - prevRx).coerceAtLeast(0L)
                TunnelState.txSpeedBps = (tx - prevTx).coerceAtLeast(0L)
                val rxAdvanced = rx > prevRx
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

                if (isWarp) {
                    val epNow = st.optString("endpoint", "").trim()
                    val noiseNow = st.optString("noise_mode", "").trim()
                    if (epNow.isNotEmpty()) {
                        TunnelState.endpointInfo = epNow
                        if (epNow != savedActiveEp) {
                            savedActiveEp = epNow
                            prefs?.rememberWorkingWarpEndpoint(epNow)
                        }
                    }
                    if (noiseNow.isNotEmpty()) {
                        TunnelState.activeNoise = noiseNow
                        if (noiseNow != savedActiveNoise) {
                            savedActiveNoise = noiseNow
                            prefs?.warpLastWorkingNoise = noiseNow
                        }
                    }
                    if (rxAdvanced || pingVal >= 0) {
                        deadSeconds = 0
                        healthySeconds++
                        if (healthySeconds >= WARP_STABLE_SECONDS_RESET) {
                            currentFailoverAttempt = 0
                        }
                    } else {
                        healthySeconds = 0
                        deadSeconds++
                        if (deadSeconds >= WARP_DEAD_SECONDS_THRESHOLD &&
                            currentFailoverAttempt < MAX_WARP_AUTO_FAILOVERS &&
                            hasActiveInternet()
                        ) {
                            val nextExclude = (excludeEndpoints + listOfNotNull(savedActiveEp.takeIf { it.isNotBlank() }))
                                .distinct()
                                .takeLast(6)
                            val nextAttempt = currentFailoverAttempt + 1
                            val backoffMs = when (nextAttempt) {
                                1 -> 0L
                                2 -> 6_000L
                                3 -> 14_000L
                                else -> 25_000L
                            }
                            Log.w(
                                "ZGuard",
                                "WARP dead link (${deadSeconds}s, ep=$savedActiveEp), rotating attempt=$nextAttempt"
                            )
                            updateNotification("Смена порта/endpoint WARP ($nextAttempt/$MAX_WARP_AUTO_FAILOVERS)…")
                            if (scheduleWarpFailover(runToken, nextExclude, nextAttempt, backoffMs)) {
                                return
                            }
                            deadSeconds = 0
                        }
                    }
                } else {
                    val sArr = st.optJSONArray("synced_subnets")
                    if (sArr != null) {
                        val list = mutableListOf<String>()
                        for (i in 0 until sArr.length()) list += sArr.optString(i)
                        TunnelState.syncedSubnets = list
                        if (routingMode != "full" && ok && list.toSet() != appliedSubnets) {
                            Log.i("ZGuard", "synced subnets changed (${appliedSubnets.size} -> ${list.size}), rebuilding VPN routes")
                            TunnelState.notifyChanged()
                            val restarted = try {
                                startForegroundService(Intent(this, ZGuardVpnService::class.java).apply {
                                    action = ACTION_RESTART
                                    putExtra(EXTRA_LINK, restartLink)
                                })
                                true
                            } catch (e: Exception) {
                                Log.w("ZGuard", "failed to trigger route rebuild: ${e.message}")
                                false
                            }
                            if (restarted) return
                        }
                    }
                }
                TunnelState.notifyChanged()

                val pingText = if (TunnelState.pingMs >= 0) " • ${TunnelState.pingMs} мс" else ""
                val modeTag = if (routingMode == "full") "Весь трафик" else "Умная"
                val prefix = if (isWarp) {
                    val nTag = if (savedActiveNoise.isNotBlank() && savedActiveNoise != "off") {
                        "/${savedActiveNoise.uppercase()}"
                    } else ""
                    "WARP$nTag • "
                } else ""
                updateNotification("$prefix$modeTag$pingText")
            }
            Thread.sleep(1000)
        }
    }

    private fun runTunnel(link: String, prefs: ZGuardPrefs, runToken: Long) {
        try {
            val decoded = JSONObject(ZGuardNative.decodeProfile(link).orEmpty())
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

            if (!running.get() || globalLifecycleSeq.get() != runToken) return

            // Подгружаем кэш списков для стартовых подсетей
            val summaryJson = ZGuardNative.getListsSummary(filesDir.absolutePath).orEmpty()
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
            val appliedSubnets = cachedSubnets.toSet()
            TunnelState.syncedSubnets = cachedSubnets.toList()
            if (routingMode == "full") {
                builder.addRoute("0.0.0.0", 0)
                try {
                    builder.addAddress("fd66:66::2", 128)
                    builder.addRoute("::", 0)
                } catch (e: Exception) {
                    Log.w("ZGuard", "skip IPv6 catch-all: ${e.message}")
                }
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

            applyAppSplitRules(builder, prefs)
            if (!running.get() || globalLifecycleSeq.get() != runToken) return

            val pfd = builder.establish()
                ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса")
            val fd = pfd.detachFd()
            val handle = try {
                val optionsJson = JSONObject().apply {
                    put("routing_mode", routingMode)
                    put("transport_override", prefs.transportOverride)
                    put("smart_dns", prefs.smartDns)
                    put("vpn_dns", cleanVpnDns)
                    put("custom_vpn", prefs.customVpnDomains)
                    put("custom_direct", prefs.customDirectDomains)
                    put("cloud_sync", prefs.cloudSync)
                    put("use_ai_cloud_sync", prefs.getAIConfig().useCloudSync)
                    put("data_dir", filesDir.absolutePath)
                    put("attempt_gen", nativeAttemptGenFor(runToken))
                }.toString()

                ZGuardNative.startTunnel(
                    this,
                    fd,
                    link,
                    resolvedIp,
                    optionsJson,
                    prefs.autohostlistEnabled
                )
            } catch (t: Throwable) {
                try {
                    ParcelFileDescriptor.adoptFd(fd).close()
                } catch (_: Throwable) {
                }
                throw t
            }
            if (handle == 0L) {
                if (globalLifecycleSeq.get() != runToken) return
                val err = ZGuardNative.lastError().orEmpty().ifBlank { "Ошибка запуска туннеля" }
                throw IllegalStateException(err)
            }
            val discarded = synchronized(globalNativeLock) {
                if (!running.get() || globalLifecycleSeq.get() != runToken) {
                    ZGuardNative.stopTunnel(handle)
                    true
                } else {
                    globalNativeHandle.set(handle)
                    false
                }
            }
            if (discarded) return

            pollNativeLoop(handle, runToken, routingMode, isWarp = false, appliedSubnets = appliedSubnets, restartLink = link)
        } catch (_: InterruptedException) {
        } catch (e: Exception) {
            if (running.get() && globalLifecycleSeq.get() == runToken) {
                TunnelState.state = "error"
                TunnelState.error = e.message ?: e.toString()
                TunnelState.notifyChanged()
                stopVpnInternal(null, runToken, clearError = false)
            }
        }
    }

    private fun resolveIpv4(host: String): String? {
        if (isIpv4(host)) return host
        if (dnsExec.isShutdown || dnsExec.isTerminated) return null
        val fut = try {
            dnsExec.submit<String?> {
                val addrs = InetAddress.getAllByName(host)
                addrs.firstOrNull { it is Inet4Address }?.hostAddress
            }
        } catch (_: RejectedExecutionException) {
            return null
        }
        return try {
            fut.get(5, TimeUnit.SECONDS)
        } catch (_: Exception) {
            fut.cancel(true)
            null
        }
    }

    private fun isIpv4(s: String): Boolean {
        val parts = s.trim().split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }

    private fun stopVpnInternal(startId: Int?, seq: Long, clearError: Boolean) {
        if (globalLifecycleSeq.get() != seq) {
            return
        }
        stopGlobalNativeHandle()
        if (globalLifecycleSeq.get() != seq) {
            return
        }
        running.set(false)
        lastNotifText = ""
        if (clearError) {
            TunnelState.error = ""
            TunnelState.state = "disconnected"
        } else if (TunnelState.state != "error") {
            TunnelState.state = "disconnected"
        }
        TunnelState.pingMs = -1
        TunnelState.connectedSinceMs = 0L
        TunnelState.activeNoise = ""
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
        if (startId != null) {
            stopSelfResult(startId)
        } else {
            stopSelf()
        }
    }

    private fun stopVpn() {
        val seq = nextLifecycleSeq()
        lastServiceSeq = seq
        running.set(false)
        safeSubmit(globalWorker) { stopVpnInternal(null, seq, clearError = false) }
    }

    override fun onRevoke() {
        if (lastServiceSeq == globalLifecycleSeq.get()) {
            TunnelState.state = "error"
            TunnelState.error = "VPN остановлен системой"
            TunnelState.notifyChanged()
            stopVpn()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeServiceRef?.get() === this) {
            activeServiceRef = null
        }
        running.set(false)
        lastNotifText = ""
        // Only tear down the global tunnel if this destroyed instance still owns the active token;
        // otherwise a newer VpnService instance is already taking over.
        if (lastServiceSeq != 0L && globalLifecycleSeq.get() == lastServiceSeq) {
            val seq = nextLifecycleSeq()
            if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
                TunnelState.state = "disconnected"
                TunnelState.connectedSinceMs = 0L
                TunnelState.activeNoise = ""
                TunnelState.pingMs = -1
                TunnelState.rxSpeedBps = 0
                TunnelState.txSpeedBps = 0
                TunnelState.notifyChanged()
                ZGuardTileService.requestUpdate(this)
            }
            safeSubmit(globalWorker) {
                if (globalLifecycleSeq.get() == seq) {
                    stopGlobalNativeHandle()
                }
            }
        }
        dnsExec.shutdownNow()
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
        if (text == lastNotifText) return
        lastNotifText = text
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}