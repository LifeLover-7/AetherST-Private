package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import io.github.immaghzbad.aetherst.shared.net.RoutingMatchType
import io.github.immaghzbad.aetherst.shared.net.SharedRoutingDecision
import io.github.immaghzbad.aetherst.shared.net.SharedRoutingEngine
import java.io.InputStream

typealias MatchType = RoutingMatchType
typealias RoutingDecision = SharedRoutingDecision

class RoutingEngine(
    rules: List<RoutingRule>,
    bypassIran: Boolean = false,
    streamOpener: ((String) -> InputStream?)? = null
) {
    private val delegate = SharedRoutingEngine(
        rules = rules,
        bypassIran = bypassIran,
        streamOpener = streamOpener
    )

    fun hasDomainRules(): Boolean = delegate.hasDomainRules()

    fun resolve(
        destinationIp: String,
        destinationPort: Int,
        resolvedDomain: String?,
        tlsSni: String?,
        httpHost: String?
    ): RoutingDecision = delegate.resolve(destinationIp, destinationPort, resolvedDomain, tlsSni, httpHost)

    fun clearCache() = delegate.clearCache()
}
