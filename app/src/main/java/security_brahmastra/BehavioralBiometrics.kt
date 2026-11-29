package security_brahmastra

import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.ln

/**
 * 3. `security_brahmastra/BehavioralBiometrics.kt`
 * Keystroke Dwell-Time, Flight-Time & Touch/Pointer Entropy Profiler.
 *
 * Builds a behavioral baseline during the initial window and detects >35% rhythm deviation
 * without interrupting the exam UI or allocating unbounded buffers on budget devices.
 */
class BehavioralBiometrics(
    private val deviationThresholdRatio: Double = 0.35
) {
    data class BehavioralVector(
        val meanDwellMs: Double,
        val meanFlightMs: Double,
        val pointerEntropy: Double
    )

    data class BehavioralAnomalyEvent(
        val deviationRatio: Double,
        val baseline: BehavioralVector,
        val current: BehavioralVector,
        val timestampEpochMs: Long,
        val reason: String
    )

    private val sampleLock = Any()
    private val dwellSamplesMs = ArrayDeque<Long>(MAX_SAMPLES)
    private val flightSamplesMs = ArrayDeque<Long>(MAX_SAMPLES)
    private val pointerStepDistances = ArrayDeque<Double>(MAX_SAMPLES)
    private val anomalyEvents = ArrayDeque<BehavioralAnomalyEvent>(MAX_ANOMALY_EVENTS)

    @Volatile
    private var lastKeyDownMs: Long = 0L
    @Volatile
    private var lastKeyUpMs: Long = 0L
    @Volatile
    private var lastPointerX: Float = Float.NaN
    @Volatile
    private var lastPointerY: Float = Float.NaN
    @Volatile
    private var baselineVector: BehavioralVector? = null

    fun recordKeyDown(timestampMs: Long = System.currentTimeMillis()) {
        if (timestampMs <= 0L) return
        synchronized(sampleLock) {
            if (lastKeyUpMs > 0L && timestampMs >= lastKeyUpMs) {
                appendBounded(flightSamplesMs, (timestampMs - lastKeyUpMs).coerceAtMost(5_000L), MAX_SAMPLES)
            }
            lastKeyDownMs = timestampMs
        }
    }

    fun recordKeyUp(timestampMs: Long = System.currentTimeMillis()) {
        if (timestampMs <= 0L) return
        synchronized(sampleLock) {
            if (lastKeyDownMs > 0L && timestampMs >= lastKeyDownMs) {
                appendBounded(dwellSamplesMs, (timestampMs - lastKeyDownMs).coerceAtMost(2_000L), MAX_SAMPLES)
            }
            lastKeyUpMs = timestampMs
        }
    }

    fun recordPointerMove(x: Float, y: Float) {
        if (!x.isFinite() || !y.isFinite()) return
        synchronized(sampleLock) {
            if (!lastPointerX.isNaN() && !lastPointerY.isNaN()) {
                val dist = hypot((x - lastPointerX).toDouble(), (y - lastPointerY).toDouble())
                if (dist.isFinite() && dist > 0.0) {
                    appendBounded(pointerStepDistances, dist, MAX_SAMPLES)
                }
            }
            lastPointerX = x
            lastPointerY = y
        }
    }

    fun lockBaselineFromCurrentSamples(): BehavioralVector {
        val vector = computeCurrentVector()
        baselineVector = vector
        return vector
    }

    fun computeCurrentVector(): BehavioralVector = synchronized(sampleLock) {
        val meanDwell = if (dwellSamplesMs.isEmpty()) 95.0 else dwellSamplesMs.average()
        val meanFlight = if (flightSamplesMs.isEmpty()) 140.0 else flightSamplesMs.average()
        val entropy = computeShannonEntropy(pointerStepDistances.toList())
        BehavioralVector(
            meanDwellMs = if (meanDwell.isFinite()) meanDwell else 95.0,
            meanFlightMs = if (meanFlight.isFinite()) meanFlight else 140.0,
            pointerEntropy = if (entropy.isFinite()) entropy else 1.0
        )
    }

    fun evaluateRhythmDeviation(
        candidateVector: BehavioralVector = computeCurrentVector()
    ): BehavioralAnomalyEvent? {
        val base = baselineVector ?: lockBaselineFromCurrentSamples()
        if (!candidateVector.meanDwellMs.isFinite() ||
            !candidateVector.meanFlightMs.isFinite() ||
            !candidateVector.pointerEntropy.isFinite()
        ) {
            val event = BehavioralAnomalyEvent(
                deviationRatio = 1.0,
                baseline = base,
                current = candidateVector,
                timestampEpochMs = System.currentTimeMillis(),
                reason = "INVALID_NON_FINITE_BEHAVIORAL_VECTOR"
            )
            synchronized(sampleLock) { appendBounded(anomalyEvents, event, MAX_ANOMALY_EVENTS) }
            return event
        }

        val dwellDiff = abs(candidateVector.meanDwellMs - base.meanDwellMs) / base.meanDwellMs.coerceAtLeast(1.0)
        val flightDiff = abs(candidateVector.meanFlightMs - base.meanFlightMs) / base.meanFlightMs.coerceAtLeast(1.0)
        val combinedRatio = (dwellDiff * 0.5) + (flightDiff * 0.5)

        if (combinedRatio.isFinite() && combinedRatio > deviationThresholdRatio) {
            val event = BehavioralAnomalyEvent(
                deviationRatio = combinedRatio,
                baseline = base,
                current = candidateVector,
                timestampEpochMs = System.currentTimeMillis(),
                reason = "TYPING_RHYTHM_DEVIATION_${(combinedRatio * 100).toInt()}PCT"
            )
            synchronized(sampleLock) { appendBounded(anomalyEvents, event, MAX_ANOMALY_EVENTS) }
            return event
        }
        return null
    }

    fun getAnomalyEvents(): List<BehavioralAnomalyEvent> = synchronized(sampleLock) {
        anomalyEvents.toList()
    }

    private fun computeShannonEntropy(distances: List<Double>): Double {
        val finite = distances.filter { it.isFinite() && it >= 0.0 }
        if (finite.isEmpty()) return 1.0
        val buckets = IntArray(8)
        for (d in finite) {
            val idx = (d / 25.0).toInt().coerceIn(0, 7)
            buckets[idx]++
        }
        val total = finite.size.toDouble()
        var entropy = 0.0
        for (count in buckets) {
            if (count > 0) {
                val p = count / total
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return if (entropy.isFinite()) entropy else 0.0
    }

    private fun <T> appendBounded(queue: ArrayDeque<T>, item: T, maxCapacity: Int) {
        if (queue.size >= maxCapacity) {
            queue.removeFirst()
        }
        queue.addLast(item)
    }

    private companion object {
        const val MAX_SAMPLES = 256
        const val MAX_ANOMALY_EVENTS = 100
    }
}
