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
        resolvedIp: String
    ): Long
    external fun pollState(handle: Long): String
    external fun stopTunnel(handle: Long)
}