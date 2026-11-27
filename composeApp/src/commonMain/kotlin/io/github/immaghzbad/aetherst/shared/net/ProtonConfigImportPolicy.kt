package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig

data class ProfileMergeResult(
    val profiles: List<CustomWireGuardConfig>,
    val activeConfig: CustomWireGuardConfig,
    val inserted: Boolean,
    val duplicateReplaced: Boolean,
    val totalCount: Int
)

/**
 * Pure multi-config deduplication and safe diagnostic redaction policy for Proton / Custom WireGuard profiles.
 */
object ProtonConfigImportPolicy {

    fun mergeConfig(
        existingProfiles: List<CustomWireGuardConfig>,
        incoming: CustomWireGuardConfig
    ): ProfileMergeResult? {
        if (!incoming.isValid()) return null

        val normPub = incoming.publicKey.trim()
        val normEndpoint = incoming.endpoint.trim().lowercase()
        val normId = incoming.id.trim()
        val normAddr = incoming.addressV4.trim()

        val existingIndex = existingProfiles.indexOfFirst { existing ->
            val ePub = existing.publicKey.trim()
            val eEp = existing.endpoint.trim().lowercase()
            val eId = existing.id.trim()
            when {
                normPub.isNotEmpty() && ePub.isNotEmpty() && eEp == normEndpoint && ePub == normPub -> true
                normId.isNotEmpty() && eId == normId -> true
                normEndpoint.isNotEmpty() && eEp == normEndpoint && existing.addressV4.trim() == normAddr -> true
                else -> false
            }
        }

        val stableId = when {
            existingIndex >= 0 && existingProfiles[existingIndex].id.isNotBlank() -> existingProfiles[existingIndex].id
            normId.isNotBlank() -> normId
            else -> buildDeterministicId(normEndpoint, normPub)
        }

        val suggestedName = when {
            incoming.name.isNotBlank() -> incoming.name.trim()
            existingIndex >= 0 && existingProfiles[existingIndex].name.isNotBlank() -> existingProfiles[existingIndex].name
            else -> {
                val epHost = incoming.endpoint.substringBefore(':').trim()
                val nextNum = if (existingIndex >= 0) existingIndex + 1 else existingProfiles.size + 1
                if (epHost.isNotEmpty()) "Proton #$nextNum ($epHost)" else "Proton #$nextNum"
            }
        }

        val normalized = incoming.copy(
            id = stableId,
            name = suggestedName
        )

        val updated = if (existingIndex >= 0) {
            existingProfiles.toMutableList().apply { set(existingIndex, normalized) }
        } else {
            existingProfiles + normalized
        }

        return ProfileMergeResult(
            profiles = updated,
            activeConfig = normalized,
            inserted = existingIndex < 0,
            duplicateReplaced = existingIndex >= 0,
            totalCount = updated.size
        )
    }

    fun sanitizeForLog(cfg: CustomWireGuardConfig): String {
        val pubPreview = cfg.publicKey.trim().let {
            if (it.length > 10) "${it.take(6)}...${it.takeLast(4)}" else if (it.isEmpty()) "none" else "***"
        }
        return "name='${cfg.displayName}' endpoint='${cfg.endpoint}' mtu=${cfg.mtu} addr4='${cfg.addressV4}' addr6='${cfg.addressV6}' pub=$pubPreview priv=[REDACTED]"
    }

    fun isBackgroundProtonSaveAllowed(
        oldConfig: AetherConfig,
        newConfig: AetherConfig
    ): Boolean {
        if (oldConfig.exitNodeMode != newConfig.exitNodeMode) return false
        return oldConfig.copy(
            customWgConfig = newConfig.customWgConfig,
            customWgProfiles = newConfig.customWgProfiles,
            customWgAutoSelect = newConfig.customWgAutoSelect
        ) == newConfig
    }

    private fun buildDeterministicId(endpointLower: String, publicKey: String): String {
        val h = "$endpointLower|$publicKey".hashCode().toUInt().toString(16)
        return "wg_$h"
    }
}
