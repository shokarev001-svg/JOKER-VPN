package com.v2ray.ang.joker.shield

fun main() {
    val p = NodeSelectionPolicy
    val now = 100000L
    var checks = 0
    fun verify(ok: Boolean) { check(ok); checks++ }
    fun node(id: String, health: NodeSelectionPolicy.Health, priority: Int = 1,
             at: Long = now, cooldown: Long = 0) =
        NodeSelectionPolicy.Node(id, priority, health, at, cooldown)
    fun choose(nodes: List<NodeSelectionPolicy.Node>, current: String? = null,
               online: Boolean = true, valid: Boolean = true, stop: Boolean = false) =
        p.decide(nodes, current, now, online, valid, stop)
    val good = node("a", NodeSelectionPolicy.Health.TUNNEL_VERIFIED)
    val tcp = node("b", NodeSelectionPolicy.Health.TCP_ONLY)
    val failed = node("c", NodeSelectionPolicy.Health.FAILED)
    val denied = node("d", NodeSelectionPolicy.Health.AUTH_REJECTED)
    val unknown = node("e", NodeSelectionPolicy.Health.UNKNOWN)
    verify(choose(listOf(good), "a") == NodeSelectionPolicy.Decision(NodeSelectionPolicy.Action.KEEP, "a"))
    verify(choose(listOf(good, tcp), "b").nodeId == "a")
    verify(choose(listOf(good)).action == NodeSelectionPolicy.Action.VERIFY_CANDIDATE)
    verify(choose(listOf(tcp)).action == NodeSelectionPolicy.Action.VERIFY_CANDIDATE)
    verify(choose(listOf(unknown)).action == NodeSelectionPolicy.Action.VERIFY_CANDIDATE)
    verify(choose(listOf(failed, tcp), "c").nodeId == "b")
    verify(choose(listOf(denied, good), "d").action == NodeSelectionPolicy.Action.STOP)
    verify(choose(listOf(denied)).action == NodeSelectionPolicy.Action.WAIT)
    verify(choose(listOf(failed)).action == NodeSelectionPolicy.Action.WAIT)
    verify(choose(emptyList()).action == NodeSelectionPolicy.Action.WAIT)
    verify(choose(listOf(good), online = false).action == NodeSelectionPolicy.Action.WAIT)
    verify(choose(listOf(good), valid = false).action == NodeSelectionPolicy.Action.STOP)
    verify(choose(listOf(good), stop = true).action == NodeSelectionPolicy.Action.STOP)
    verify(choose(listOf(good.copy(observedAtMs = now - 30001)), "a").action == NodeSelectionPolicy.Action.VERIFY_CANDIDATE)
    verify(choose(listOf(good.copy(observedAtMs = now - 30000)), "a").action == NodeSelectionPolicy.Action.KEEP)
    verify(choose(listOf(good.copy(cooldownUntilMs = now + 1), tcp)).nodeId == "b")
    verify(choose(listOf(good.copy(cooldownUntilMs = now + 1), tcp), "a") == NodeSelectionPolicy.Decision(NodeSelectionPolicy.Action.VERIFY_CANDIDATE, "b"))
    verify(choose(listOf(good.copy(cooldownUntilMs = now + 1)), "a").action == NodeSelectionPolicy.Action.WAIT)
    verify(choose(listOf(good.copy(cooldownUntilMs = now)), "a").action == NodeSelectionPolicy.Action.KEEP)
    verify(choose(listOf(failed.copy(observedAtMs = now - 30001))).nodeId == "c")
    verify(choose(listOf(good, node("z", NodeSelectionPolicy.Health.TUNNEL_VERIFIED, 0))).nodeId == "z")
    verify(choose(listOf(node("z", NodeSelectionPolicy.Health.TCP_ONLY), tcp)).nodeId == "b")
    verify(runCatching { choose(listOf(good, good)) }.isFailure)
    verify(runCatching { choose(listOf(good.copy(observedAtMs = now + 1))) }.isFailure)
    verify(runCatching { choose(listOf(good.copy(priority = -1))) }.isFailure)
    verify(runCatching { choose(listOf(good.copy(id = "bad id"))) }.isFailure)
    verify(runCatching { choose((1..33).map { node("n$it", NodeSelectionPolicy.Health.UNKNOWN) }) }.isFailure)
    println("NodeSelectionPolicy: $checks checks passed")
}
