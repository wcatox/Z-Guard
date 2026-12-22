package ru.zguard.app

import android.net.VpnService

object ZGuardNative {
    init {
        System.loadLibrary("zguard_android")
    }

    external fun decodeProfile(link: String): String?
    external fun lastError(): String?
    external fun startTunnel(
        vpnService: VpnService,
        tunFd: Int,
        link: String,
        resolvedIp: String,
        optionsJson: String,
        autohostlistEnabled: Boolean
    ): Long
    external fun syncListsNow(listsUrl: String, dataDir: String, useAiCloudSync: Boolean): String?
    external fun getListsSummary(dataDir: String): String?
    external fun getAutoDomains(dataDir: String): String?
    external fun clearAutoDomains(dataDir: String): String?
    external fun removeAutoDomain(dataDir: String, domain: String): String?
    external fun moveAutoDomain(dataDir: String, domain: String, target: String): String?
    external fun pollState(handle: Long): String?
    external fun stopTunnel(handle: Long)

    // AI JNI methods (graceful fallback if .so is older)
    external fun aiDefaultConfigJson(): String?
    external fun aiFetchModels(cfgJson: String): String?
    external fun aiTestConnection(cfgJson: String): String?
    external fun aiResolveTail(cfgJson: String, query: String, dataDir: String): String?
    external fun aiDiagnose(cfgJson: String, diagJson: String): String?
    external fun aiGetConfig(dataDir: String): String?
    external fun aiSaveConfig(dataDir: String, cfgJson: String): String?
}