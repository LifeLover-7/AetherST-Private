package io.github.immaghzbad.aetherst.shared.model

import kotlinx.serialization.Serializable

@Serializable
data class DnsBenchmarkBackup(
    val includeIpv6: Boolean = true,
    val customDns: String = "",
    val enabledIds: Set<String> = emptySet()
)

@Serializable
data class AetherFullBackup(
    val backupVersion: Int = 2,
    val activeConfig: AetherConfig = AetherConfig(),
    val manualConfig: AetherConfig? = null,
    val protocolConfigs: Map<String, AetherConfig> = emptyMap(),
    val speedTestConfig: SpeedTestConfig? = null,
    val dnsBenchmark: DnsBenchmarkBackup? = null,
    val appTheme: String = "default",
    val psiphonEgressRegions: List<String> = emptyList()
)
