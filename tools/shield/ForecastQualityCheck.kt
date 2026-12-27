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
    val quiet = ForecastQuality.evaluate(pairs)
    check(quiet.observedPressure == 0 && quiet.missedPressure == 0 && quiet.falseWarnings == 0); checks++
    val missed = ForecastQuality.evaluate(pairs.dropLast(1) + pairs.last().copy(actual = 85, predicted = 79))
    check(missed.observedPressure == 1 && missed.missedPressure == 1 && missed.falseWarnings == 0); checks++
    val warned = ForecastQuality.evaluate(pairs.dropLast(1) + pairs.last().copy(actual = 85, predicted = 80))
    check(warned.observedPressure == 1 && warned.missedPressure == 0 && warned.falseWarnings == 0); checks++
    val falseAlarm = ForecastQuality.evaluate(pairs.dropLast(1) + pairs.last().copy(actual = 79, predicted = 80))
    check(falseAlarm.observedPressure == 0 && falseAlarm.missedPressure == 0 && falseAlarm.falseWarnings == 1); checks++
    check(falseAlarm.state == below); checks++
    val noisyPairs = pairs.map { it.copy(predicted = 80, actual = 79) }
    val noisy = ForecastQuality.evaluate(noisyPairs)
    check(noisy.state == below && noisy.forecastMae == 1.0 && noisy.baselineMae == 39.0 &&
        noisy.falseWarnings == noisyPairs.size); checks++
    verify(noisyPairs.map { it.copy(predicted = 79) }, ForecastQuality.State.ADVISORY_ONLY)
    verify(noisyPairs.map { it.copy(baseline = 99) }, ForecastQuality.State.ADVISORY_ONLY)
    val borderline = ForecastQuality.evaluate(pairs.dropLast(1) + pairs.last().copy(actual = 80, predicted = 80))
    check(borderline.falseWarnings == 0); checks++
    check(quiet.pressureEvidence == ForecastQuality.PressureEvidence.NO_EVENTS); checks++
    check(missed.pressureEvidence == ForecastQuality.PressureEvidence.MISSED_EVENTS); checks++
    check(warned.pressureEvidence == ForecastQuality.PressureEvidence.OBSERVED_WITHOUT_MISSES); checks++
    check(ForecastQuality.evaluate(emptyList()).pressureEvidence == ForecastQuality.PressureEvidence.NOT_EVALUATED); checks++
    val multiple = ForecastQuality.evaluate(pairs.mapIndexed { i, p ->
        if (i % 2 == 0) p.copy(actual = 90, predicted = 85) else p
    })
    check(multiple.observedPressure == 10 && multiple.missedPressure == 0 &&
        multiple.pressureEvidence == ForecastQuality.PressureEvidence.OBSERVED_WITHOUT_MISSES); checks++
    val later = pairs.map { it.copy(issuedAtMs = it.issuedAtMs + 5_000_000,
        measuredAtMs = it.measuredAtMs + 5_000_000) }
    val calibration = ForecastQuality.assessCalibration(pairs, later)
    check(calibration?.proposedOffset == 2 && calibration.originalMae == 2.0 &&
        calibration.adjustedMae == 0.0); checks++
    check(ForecastQuality.assessCalibration(pairs, pairs) == null); checks++
    check(ForecastQuality.assessCalibration(pairs.take(19), later) == null); checks++
    check(ForecastQuality.assessCalibration(pairs, later.map { it.copy(predicted = 60) }) == null); checks++
    check(ForecastQuality.assessCalibration(pairs.map { it.copy(predicted = 60) }, later) == null); checks++
    val capped = ForecastQuality.assessCalibration(pairs.map { it.copy(predicted = 45) },
        later.map { it.copy(predicted = 55) })
    check(capped?.proposedOffset == 5); checks++
    val negative = ForecastQuality.assessCalibration(pairs.map { it.copy(predicted = 63) },
        later.map { it.copy(predicted = 63) })
    check(negative?.proposedOffset == -3); checks++
    val falseWarningHoldout = later.dropLast(1) + later.last().copy(actual = 79, predicted = 79)
    check(ForecastQuality.assessCalibration(pairs, falseWarningHoldout) == null); checks++
    val stale = later.map { it.copy(issuedAtMs = it.issuedAtMs + 900_000,
        measuredAtMs = it.measuredAtMs + 900_000) }
    check(ForecastQuality.assessCalibration(pairs, stale) == null); checks++
    val exactGap = later.map { it.copy(issuedAtMs = it.issuedAtMs + 640_000,
        measuredAtMs = it.measuredAtMs + 640_000) }
    check(ForecastQuality.assessCalibration(pairs, exactGap)?.proposedOffset == 2); checks++
    val shifted = later.mapIndexed { i, p ->
        p.copy(predicted = if (i < 14) 50 else 60)
    }
    check(ForecastQuality.assessCalibration(pairs.map { it.copy(predicted = 55) }, shifted) == null); checks++
    val stable = later.mapIndexed { i, p ->
        p.copy(predicted = if (i < 10) 55 else 57)
    }
    check(ForecastQuality.assessCalibration(pairs, stable)?.proposedOffset == 2); checks++
    val journal = ForecastQuality.Journal()
    check(!journal.observe(180000, 60)); checks++
    check(!journal.begin(-1, 40, 58)); checks++
    check(!journal.begin(0, 101, 58)); checks++
    check(journal.begin(0, 40, 58)); checks++
    check(!journal.begin(1, 40, 59)); checks++
    check(!journal.observe(179999, 60)); checks++
    check(!journal.observe(180000, 101)); checks++
    check(journal.observe(180000, 60)); checks++
    check(!journal.observe(180001, 60) && !journal.begin(180000, 40, 58)); checks++
    check(journal.snapshot() == pairs.take(1)); checks++
    check(journal.begin(240000, 40, 58) && !journal.observe(435001, 60)); checks++
    check(journal.snapshot().size == 1 && !journal.begin(435001, 40, 58)); checks++
    check(journal.begin(480000, 40, 58) && journal.begin(675001, 40, 58)); checks++
    check(journal.observe(870001, 60)); checks++
    val bounded = ForecastQuality.Journal()
    repeat(121) { i ->
        val time = i * 240000L
        check(bounded.begin(time, 40, 58) && bounded.observe(time + 180000, 60))
    }
    check(bounded.snapshot().size == 120 && bounded.snapshot().first().issuedAtMs == 240000L); checks++
    check(ForecastQuality.evaluate(bounded.snapshot()).state == ForecastQuality.State.ADVISORY_ONLY); checks++
    val streams = ForecastQuality.ResourceJournals()
    val primary = ForecastQuality.ServerSlot.PRIMARY
    val reserve = ForecastQuality.ServerSlot.RESERVE
    val cpu = ForecastQuality.Resource.CPU
    val memory = ForecastQuality.Resource.MEMORY
    check(streams.begin(primary, cpu, 0, 40, 58)); checks++
    check(!streams.observe(reserve, cpu, 180000, 60)); checks++
    check(!streams.observe(primary, memory, 180000, 60)); checks++
    check(streams.begin(reserve, cpu, 0, 20, 30)); checks++
    check(streams.begin(primary, memory, 0, 50, 65)); checks++
    check(streams.begin(reserve, memory, 0, 70, 75)); checks++
    check(streams.observe(primary, cpu, 180000, 60)); checks++
    check(streams.observe(reserve, cpu, 180000, 32)); checks++
    check(streams.observe(primary, memory, 180000, 66)); checks++
    check(streams.observe(reserve, memory, 180000, 77)); checks++
    check(streams.snapshot(primary, cpu).single().actual == 60 &&
        streams.snapshot(reserve, cpu).single().actual == 32 &&
        streams.snapshot(primary, memory).single().actual == 66 &&
        streams.snapshot(reserve, memory).single().actual == 77); checks++
    for (i in 1..19) {
        val time = i * 240000L
        check(streams.begin(primary, cpu, time, 40, 58))
        check(streams.observe(primary, cpu, time + 180000, 60))
    }
    check(streams.quality(primary, cpu).state == ForecastQuality.State.ADVISORY_ONLY); checks++
    check(streams.quality(reserve, cpu).state == insufficient &&
        streams.quality(primary, memory).state == insufficient &&
        streams.quality(reserve, memory).state == insufficient); checks++
    check(streams.calibration(primary, cpu, 5_000_000) == null); checks++
    for (i in 20..39) {
        val time = i * 240000L
        check(streams.begin(primary, cpu, time, 40, 58))
        check(streams.observe(primary, cpu, time + 180000, 60))
    }
    val lastTime = 39 * 240000L + 180000L
    check(streams.calibration(primary, cpu, lastTime)?.proposedOffset == 2); checks++
    check(streams.calibration(primary, cpu, lastTime - 1) == null); checks++
    check(streams.calibration(primary, cpu, lastTime + 900001) == null); checks++
    check(streams.calibration(primary, cpu, lastTime + 900000)?.proposedOffset == 2); checks++
    check(streams.calibration(reserve, cpu, lastTime) == null); checks++
    check(streams.calibration(primary, memory, lastTime) == null); checks++
    val sparse = ForecastQuality.ResourceJournals()
    repeat(40) { i ->
        val time = i * 1_200_000L
        check(sparse.begin(primary, cpu, time, 40, 58))
        check(sparse.observe(primary, cpu, time + 180000, 60))
    }
    check(sparse.calibration(primary, cpu, 39 * 1_200_000L + 180000L) == null); checks++
    // Offline end-to-end replay using the actual capacity estimator.
    val replay = ForecastQuality.ResourceJournals()
    repeat(20) { i ->
        val start = i * 480000L
        val samples = List(5) { j ->
            CapacityAdvisor.Sample(start + j * 60000L, 30 + j * 5, 40)
        }
        val issued = samples.last().timeMs
        val prediction = CapacityAdvisor.assess(issued, samples)
        check(prediction.projectedCpu == 60 && prediction.projectedMemory == 40)
        check(replay.begin(primary, cpu, issued, samples.last().cpuPercent,
            requireNotNull(prediction.projectedCpu)))
        check(replay.begin(primary, memory, issued, samples.last().memoryPercent,
            requireNotNull(prediction.projectedMemory)))
        check(replay.observe(primary, cpu, issued + 180000L, 65))
        check(replay.observe(primary, memory, issued + 180000L, 40))
    }
    val replayCpu = replay.quality(primary, cpu)
    check(replayCpu.state == ForecastQuality.State.ADVISORY_ONLY &&
        replayCpu.forecastMae == 5.0 && replayCpu.baselineMae == 15.0); checks++
    val replayMemory = replay.quality(primary, memory)
    check(replayMemory.state == below && replayMemory.forecastMae == 0.0 &&
        replayMemory.baselineMae == 0.0); checks++
    check(replay.quality(reserve, cpu).state == insufficient); checks++
    println("ForecastQuality: $checks scenarios passed")
}
