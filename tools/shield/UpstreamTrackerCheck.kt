package com.v2ray.ang.service

fun main() {
    val upstream = UpstreamTracker<String>()
    var checks = 0
    fun verify(value: Boolean) { check(value); checks++ }
    verify(!upstream.available("wifi"))
    val first = checkNotNull(upstream.ticket("wifi"))
    verify(upstream.isCurrent("wifi", first))
    verify(!upstream.available("wifi"))
    verify(upstream.isCurrent("wifi", first))
    verify(upstream.available("cell"))
    val second = checkNotNull(upstream.ticket("cell"))
    verify(!upstream.isCurrent("wifi", first))
    verify(!upstream.lost("wifi"))
    verify(upstream.isCurrent("cell", second))
    verify(upstream.available("wifi"))
    val third = checkNotNull(upstream.ticket("wifi"))
    verify(!upstream.isCurrent("wifi", first))
    verify(upstream.isCurrent("wifi", third))
    verify(upstream.lost("wifi"))
    verify(upstream.ticket("wifi") == null)
    verify(!upstream.isCurrent("wifi", third))
    verify(upstream.available("wifi"))
    val fourth = checkNotNull(upstream.ticket("wifi"))
    verify(!upstream.isCurrent("wifi", third))
    verify(upstream.isCurrent("wifi", fourth))
    upstream.reset()
    verify(!upstream.isCurrent("wifi", fourth))
    verify(!upstream.available("wifi"))
    verify(!upstream.isCurrent("wifi", fourth))
    verify(upstream.isCurrent("wifi", checkNotNull(upstream.ticket("wifi"))))
    println("UpstreamTracker: $checks checks passed")
}
