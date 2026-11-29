package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.ProtonProfileSortOrder

data class ProfileMergeResult(
    val profiles: List<CustomWireGuardConfig>,
    val activeConfig: CustomWireGuardConfig,
    val inserted: Boolean,
    val duplicateReplaced: Boolean,
    val totalCount: Int
)

/**
 * Pure multi-config deduplication, sorting, favorites, manual ordering and safe diagnostic redaction policy
 * for Proton / Custom WireGuard profiles.
 */
object ProtonConfigImportPolicy {

    fun findDuplicateIndex(
        existingProfiles: List<CustomWireGuardConfig>,
        incoming: CustomWireGuardConfig
    ): Int {
        val normPub = incoming.publicKey.trim()
        val normEndpoint = incoming.endpoint.trim().lowercase()
        val normId = incoming.id.trim()
        val normAddr = incoming.addressV4.trim()
        return existingProfiles.indexOfFirst { existing ->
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
    }

    fun mergeConfig(
        existingProfiles: List<CustomWireGuardConfig>,
        incoming: CustomWireGuardConfig,
        nowMs: Long = System.currentTimeMillis()
    ): ProfileMergeResult? {
        if (!incoming.isValid()) return null

        val normPub = incoming.publicKey.trim()
        val normEndpoint = incoming.endpoint.trim().lowercase()
        val normId = incoming.id.trim()

        val existingIndex = findDuplicateIndex(existingProfiles, incoming)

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

        val existingItem = if (existingIndex >= 0) existingProfiles[existingIndex] else null
        val resolvedCreatedAt = when {
            existingIndex >= 0 -> if (existingItem!!.createdAtMs > 0L) existingItem.createdAtMs else incoming.createdAtMs
            incoming.createdAtMs > 0L -> incoming.createdAtMs
            else -> nowMs
        }
        val resolvedFavorite = if (existingIndex >= 0) (existingItem!!.isFavorite || incoming.isFavorite) else incoming.isFavorite
        val resolvedOrder = if (existingIndex >= 0) existingItem!!.manualOrder else ((existingProfiles.maxOfOrNull { it.manualOrder } ?: -1) + 1)

        val normalized = incoming.copy(
            id = stableId,
            name = suggestedName,
            createdAtMs = resolvedCreatedAt,
            isFavorite = resolvedFavorite,
            manualOrder = resolvedOrder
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

    fun sortableLabel(cfg: CustomWireGuardConfig): String {
        val raw = cfg.displayName.trim()
        val sb = StringBuilder()
        var i = 0
        var skippingPrefix = true
        while (i < raw.length) {
            val cp = raw.codePointAt(i)
            val charCount = Character.charCount(cp)
            val isEmojiOrSymbol = cp > 0x1F000 || cp == 0xFE0F || cp == 0x200D
            if (skippingPrefix && (isEmojiOrSymbol || Character.isWhitespace(cp))) {
                i += charCount
                continue
            }
            skippingPrefix = false
            sb.appendCodePoint(cp)
            i += charCount
        }
        return sb.toString().ifBlank { raw }.lowercase()
    }

    fun sortProfiles(
        profiles: List<CustomWireGuardConfig>,
        sortOrder: ProtonProfileSortOrder,
        favoritesOnly: Boolean = false
    ): List<CustomWireGuardConfig> {
        val indexed = profiles.withIndex().toList()
        val filtered = if (favoritesOnly) indexed.filter { it.value.isFavorite } else indexed
        val sorted = when (sortOrder) {
            ProtonProfileSortOrder.MANUAL -> filtered.sortedWith(
                compareBy<IndexedValue<CustomWireGuardConfig>> { it.value.manualOrder }.thenBy { it.index }
            )
            ProtonProfileSortOrder.NAME_ASC -> filtered.sortedWith(
                compareBy<IndexedValue<CustomWireGuardConfig>> { sortableLabel(it.value) }
                    .thenBy { it.value.endpoint.lowercase() }
                    .thenBy { it.index }
            )
            ProtonProfileSortOrder.NAME_DESC -> filtered.sortedWith(
                compareByDescending<IndexedValue<CustomWireGuardConfig>> { sortableLabel(it.value) }
                    .thenByDescending { it.value.endpoint.lowercase() }
                    .thenBy { it.index }
            )
            ProtonProfileSortOrder.NEWEST_FIRST -> filtered.sortedWith { a, b ->
                val ta = a.value.createdAtMs
                val tb = b.value.createdAtMs
                when {
                    ta > 0L && tb > 0L -> tb.compareTo(ta).let { if (it != 0) it else b.index.compareTo(a.index) }
                    ta > 0L -> -1
                    tb > 0L -> 1
                    else -> a.value.manualOrder.compareTo(b.value.manualOrder).let { if (it != 0) it else a.index.compareTo(b.index) }
                }
            }
            ProtonProfileSortOrder.FAVORITES_FIRST -> filtered.sortedWith(
                compareByDescending<IndexedValue<CustomWireGuardConfig>> { it.value.isFavorite }
                    .thenBy { it.value.manualOrder }
                    .thenBy { it.index }
            )
        }
        return sorted.map { it.value }
    }

    fun toggleFavorite(
        profiles: List<CustomWireGuardConfig>,
        target: CustomWireGuardConfig
    ): List<CustomWireGuardConfig> {
        return profiles.map { item ->
            val match = (target.id.isNotBlank() && item.id == target.id) ||
                (item.endpoint == target.endpoint && item.publicKey == target.publicKey)
            if (match) item.copy(isFavorite = !item.isFavorite) else item
        }
    }

    fun reorderManual(
        profiles: List<CustomWireGuardConfig>,
        fromKey: String,
        toKey: String,
        visibleOrder: List<CustomWireGuardConfig> = profiles
    ): List<CustomWireGuardConfig> {
        // Drag indices come from the currently displayed order (which may be A-Z,
        // newest-first, or favorites-only), not necessarily the persisted manual order.
        val visible = visibleOrder.toMutableList()
        val fromIdx = visible.indexOfFirst { identityKey(it) == fromKey }
        val toIdx = visible.indexOfFirst { identityKey(it) == toKey }
        if (fromIdx < 0 || toIdx < 0 || fromIdx == toIdx) return profiles

        val moved = visible.removeAt(fromIdx)
        visible.add(toIdx, moved)

        // Preserve hidden/non-favorite profiles in their existing manual slots.
        val base = profiles.withIndex()
            .sortedWith(compareBy<IndexedValue<CustomWireGuardConfig>> { it.value.manualOrder }.thenBy { it.index })
            .map { it.value }
            .toMutableList()
        val visibleKeys = visibleOrder.mapTo(HashSet()) { identityKey(it) }
        val slots = base.indices.filter { identityKey(base[it]) in visibleKeys }
        if (slots.size != visible.size) return profiles
        slots.forEachIndexed { index, slot -> base[slot] = visible[index] }
        return base.mapIndexed { index, item -> item.copy(manualOrder = index) }
    }

    fun identityKey(cfg: CustomWireGuardConfig): String =
        cfg.id.ifBlank { "${cfg.endpoint}|${cfg.publicKey}" }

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
            customWgAutoSelect = newConfig.customWgAutoSelect,
            customWgSortOrder = newConfig.customWgSortOrder,
            customWgFavoritesOnly = newConfig.customWgFavoritesOnly
        ) == newConfig
    }

    /**
     * Allows saving Firefox VPN credentials / exit preferences in the background while another VPN
     * protocol is active (e.g. WARP Direct, Proton WireGuard, Psiphon), or refreshing Firefox session
     * tokens without disrupting active connections.
     */
    fun isBackgroundCredentialOrProfileSaveAllowed(
        oldConfig: AetherConfig,
        newConfig: AetherConfig
    ): Boolean {
        if (isBackgroundProtonSaveAllowed(oldConfig, newConfig)) return true
        if (oldConfig.exitNodeMode != newConfig.exitNodeMode) return false
        if (oldConfig.exitNodeMode != ExitNodeMode.FIREFOX_VPN) {
            return oldConfig.copy(
                firefoxVpnAccount = newConfig.firefoxVpnAccount,
                firefoxVpnToken = newConfig.firefoxVpnToken,
                firefoxVpnCountry = newConfig.firefoxVpnCountry,
                firefoxVpnPort = newConfig.firefoxVpnPort
            ) == newConfig
        }
        // When Firefox VPN itself is active, allow token/account metadata refresh if server/port did not change.
        return oldConfig.copy(
            firefoxVpnAccount = newConfig.firefoxVpnAccount,
            firefoxVpnToken = newConfig.firefoxVpnToken
        ) == newConfig
    }

    private fun buildDeterministicId(endpointLower: String, publicKey: String): String {
        val h = "$endpointLower|$publicKey".hashCode().toUInt().toString(16)
        return "wg_$h"
    }
}
