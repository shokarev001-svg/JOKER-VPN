package com.v2ray.ang.joker.shield

fun main() {
    val pairs = List(20) { i ->
        val start = i * 240000L
        ForecastQuality.Pairing(start, start + 180000L, 40, 58, 60)
    }
    var checks = 0
    fun verify(p: List<ForecastQuality.Pairing>, state: ForecastQuality.State) {
        check(ForecastQuality.evaluate(p).state == state)
        checks++
    }
    val insufficient = ForecastQuality.State.INSUFFICIENT
    val below = ForecastQuality.State.BELOW_BASELINE
    verify(pairs, ForecastQuality.State.ADVISORY_ONLY)
    check(ForecastQuality.evaluate(pairs).forecastMae == 2.0); checks++
    check(ForecastQuality.evaluate(pairs).baselineMae == 20.0); checks++
    verify(pairs.map { it.copy(predicted = 40) }, below)
    verify(pairs.map { it.copy(predicted = 0) }, below)
    verify(pairs.map { it.copy(baseline = 60, predicted = 60) }, below)
    verify(pairs.map { it.copy(predicted = 48) }, below)
    verify(pairs.take(19), insufficient)
    verify(emptyList(), insufficient)
    verify(pairs.reversed(), insufficient)
    verify(pairs.map { it.copy(issuedAtMs = 0, measuredAtMs = 180000) }, insufficient)
    verify(pairs.map { it.copy(predicted = 101) }, insufficient)
    verify(pairs.map { it.copy(actual = -1) }, insufficient)
    verify(pairs.map { it.copy(baseline = -1) }, insufficient)
    verify(pairs.map { it.copy(measuredAtMs = it.issuedAtMs + 179999) }, insufficient)
    verify(pairs.map { it.copy(measuredAtMs = it.issuedAtMs + 195001) }, insufficient)
    verify(pairs.map { it.copy(measuredAtMs = it.issuedAtMs + 195000) }, ForecastQuality.State.ADVISORY_ONLY)
    verify(pairs.map { it.copy(issuedAtMs = -1) }, insufficient)
    verify(pairs.dropLast(1) + pairs.last().copy(actual = 85, predicted = 79), below)
    verify(pairs.dropLast(1) + pairs.last().copy(actual = 85, predicted = 80), ForecastQuality.State.ADVISORY_ONLY)
    verify(pairs.dropLast(1) + pairs.last().copy(actual = 84, predicted = 79), ForecastQuality.State.ADVISORY_ONLY)
    println("ForecastQuality: $checks scenarios passed")
}
