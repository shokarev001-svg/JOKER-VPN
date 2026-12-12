package com.v2ray.ang.joker.shield

/**
 * Pure node selection policy. Only pass nodes authorized by a verified,
 * unexpired configuration. All observations must belong to the current
 * network session and configuration generation. No network I/O here.
 */
object NodeSelectionPolicy {
    enum class Health { UNKNOWN, TCP_ONLY, TUNNEL_VERIFIED, FAILED, AUTH_REJECTED }
    enum class Action { KEEP, VERIFY_CANDIDATE, WAIT, STOP }
    data class Node(
        val id: String,
        val priority: Int,
        val health: Health,
        val observedAtMs: Long,
        val cooldownUntilMs: Long = 0
    )
    data class Decision(val action: Action, val nodeId: String? = null)

    private const val MAX_NODES = 32
    private const val MAX_AGE_MS = 30_000L

    fun decide(
        nodes: List<Node>, currentId: String?, nowMs: Long,
        networkAvailable: Boolean, configurationValid: Boolean,
        userRequestedStop: Boolean
    ): Decision {
        require(nowMs >= 0)
        require(nodes.size <= MAX_NODES)
        require(nodes.map { it.id }.distinct().size == nodes.size)
        require(nodes.all {
            it.id.matches(Regex("[A-Za-z0-9_-]{1,48}")) &&
                it.priority in 0..1000 && it.observedAtMs >= 0 &&
                it.observedAtMs <= nowMs && it.cooldownUntilMs >= 0
        })
        if (userRequestedStop || !configurationValid) return Decision(Action.STOP)
        if (!networkAvailable) return Decision(Action.WAIT)
        fun fresh(n: Node) = nowMs - n.observedAtMs <= MAX_AGE_MS
        val current = nodes.firstOrNull { it.id == currentId }
        if (current != null && current.cooldownUntilMs <= nowMs &&
            fresh(current) && current.health == Health.TUNNEL_VERIFIED) {
            return Decision(Action.KEEP, current.id)
        }
        // Auth rejection requires an explicit new authorized configuration;
        // it must not be retried on the basis of elapsed time alone.
        if (current?.health == Health.AUTH_REJECTED) return Decision(Action.STOP)
        val candidate = nodes.asSequence()
            .filter { it.cooldownUntilMs <= nowMs && it.health != Health.AUTH_REJECTED }
            .filter { it.health != Health.FAILED || !fresh(it) }
            .sortedWith(compareBy<Node> {
                when {
                    fresh(it) && it.health == Health.TUNNEL_VERIFIED -> 0
                    fresh(it) && it.health == Health.TCP_ONLY -> 1
                    else -> 2
                }
            }.thenBy { it.priority }.thenBy { it.id })
            .firstOrNull()
        // Candidate must complete an authenticated tunnel check before use.
        return candidate?.let { Decision(Action.VERIFY_CANDIDATE, it.id) }
            ?: Decision(Action.WAIT)
    }
}
