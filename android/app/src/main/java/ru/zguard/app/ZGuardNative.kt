package ru.zguard.app

import android.net.VpnService

object ZGuardNative {
    init {
        System.loadLibrary("zguard_android")
    }

    external fun decodeProfile(link: String): String
    external fun lastError(): String
    external fun startTunnel(
        vpnService: VpnService,
        tunFd: Int,
        link: String,
        resolvedIp: String,
        optionsJson: String
    ): Long
    external fun syncListsNow(listsUrl: String, dataDir: String): String
    external fun getListsSummary(dataDir: String): String
    external fun pollState(handle: Long): String
    external fun stopTunnel(handle: Long)
}