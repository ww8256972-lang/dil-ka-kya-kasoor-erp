package com.waqar.institute.security

import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * Single-Slot Sequential Token Relay Queue for Tier1 + all 26 Brahmastra engines.
 *
 * Strictly **one active engine at a time** (`MAX_CONCURRENCY == 1`, `limitedParallelism(1)` semantics),
 * Mutex-serialized FIFO order, **15 ms cooldown** between engines. Keeps RAM/LMK low on 1 GB–2 GB
 * legacy phones while preserving every security check. No engine is skipped/removed/weakened.
 */
object SequentialTokenRelayQueue {

    const val MAX_CONCURRENCY = 1
    const val COOLDOWN_MS = 15L

    private val mutex = Mutex()
    private val activeCount = AtomicInteger(0)
    private val maxObservedConcurrency = AtomicInteger(0)
    private val fifo = ConcurrentLinkedQueue<String>()

    /** Enqueue label for FIFO observability; execution still serialized by [mutex]. */
    fun enqueue(label: String) { fifo.add(label) }

    suspend fun <T> run(label: String, block: suspend () -> T): T = mutex.withLock {
        enqueue(label)
        val active = activeCount.incrementAndGet()
        maxObservedConcurrency.accumulateAndGet(active) { current, new -> maxOf(current, new) }
        try {
            block()
        } finally {
            activeCount.decrementAndGet()
            fifo.poll() // drain token
            kotlinx.coroutines.delay(COOLDOWN_MS) // 15ms cooldown between engines
        }
    }

    fun currentConcurrency(): Int = activeCount.get()
    fun maxObservedConcurrency(): Int = maxObservedConcurrency.get()
    fun queueDepth(): Int = fifo.size
    fun maxConcurrency(): Int = MAX_CONCURRENCY

    fun resetForTests() {
        activeCount.set(0)
        maxObservedConcurrency.set(0)
        fifo.clear()
    }
}
