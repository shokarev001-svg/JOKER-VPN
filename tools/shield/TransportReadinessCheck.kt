package com.v2ray.ang.joker.shield

fun main() {
    val p = TransportReadiness
    var checks = 0
    fun verify(type: String, security: String?, insecure: Boolean?, endpoint: Boolean,
               credential: Boolean, peer: Boolean, expected: TransportReadiness.State) {
        check(p.assess(type, security, insecure, endpoint, credential, peer).state == expected)
        checks++
    }
    val ready = TransportReadiness.State.CHECK_REQUIRED
    val incomplete = TransportReadiness.State.INCOMPLETE
    val unsafe = TransportReadiness.State.INSECURE_SETTING
    verify("VLESS", "tls", false, true, true, false, ready)
    verify("VLESS", "reality", false, true, true, true, ready)
    verify("VLESS", "reality", false, true, true, false, incomplete)
    verify("VLESS", null, false, true, true, true, incomplete)
    verify("VLESS", "tls", true, true, true, true, unsafe)
    verify("VLESS", "tls", false, false, true, true, incomplete)
    verify("VLESS", "tls", false, true, false, true, incomplete)
    verify("HYSTERIA2", "tls", false, true, true, false, ready)
    verify("HYSTERIA2", "tls", true, true, true, false, unsafe)
    verify("HYSTERIA2", "reality", false, true, true, true, incomplete)
    verify("WIREGUARD", null, false, true, true, true, ready)
    verify("WIREGUARD", null, false, true, true, false, incomplete)
    verify("WIREGUARD", null, false, true, false, true, incomplete)
    verify("CUSTOM", null, false, true, true, true, TransportReadiness.State.NOT_EVALUATED)
    for (type in listOf("VLESS", "HYSTERIA2", "WIREGUARD"))
        verify(type, "tls", true, true, true, true, unsafe)
    println("TransportReadiness: $checks scenarios passed")
}
