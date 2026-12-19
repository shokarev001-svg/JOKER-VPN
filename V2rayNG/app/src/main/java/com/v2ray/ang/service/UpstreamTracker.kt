package com.v2ray.ang.service

/** Tracks the current upstream without retaining a lost network as active. */
internal class UpstreamTracker<T : Any> {
    private var current: T? = null
    private var seen = false
    private var generation = 0L

    @Synchronized fun available(network: T): Boolean {
        val reconnect = seen && current != network
        if (current != network) generation++
        current = network
        seen = true
        return reconnect
    }

    @Synchronized fun lost(network: T): Boolean {
        if (current != network) return false
        generation++
        current = null
        return true
    }

    @Synchronized fun isCurrent(network: T): Boolean = current == network

    @Synchronized fun snapshot(): Pair<T, Long>? = current?.let { it to generation }

    @Synchronized fun ticket(network: T): Long? = if (current == network) generation else null

    @Synchronized fun isCurrent(network: T, ticket: Long): Boolean =
        current == network && generation == ticket

    @Synchronized fun reset() {
        generation++
        current = null
        seen = false
    }
}
