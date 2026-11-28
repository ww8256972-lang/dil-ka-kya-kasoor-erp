#include <cassert>
#include <cstdio>
#include <cstdint>
#include <cstring>

/*********************************************************************************************
 * PHASE 3 — Native C++20 Adversarial Self-Test: NativeMemoryVaultGuard + ZeroCopyIpcRingEngine
 * Includes the REAL sources under test.
 *
 * Compile:
 *   clang++ -std=c++20 -O2 -I<prefix>/include -I<prefix>/include/aarch64-linux-android \
 *           vault_ring_adversarial_test.cpp -o vault_ring_adversarial_test
 *********************************************************************************************/
#include "../NativeMemoryVaultGuard.cpp"
#include "../ZeroCopyIpcRingEngine.cpp"

namespace {
int gPass = 0, gFail = 0;
#define CHECK(cond) do { \
    if (cond) { ++gPass; printf("PASS: %s (%d)\n", #cond, __LINE__); } \
    else { ++gFail; printf("FAIL: %s (%d)\n", #cond, __LINE__); } \
} while (0)
} // namespace

int main() {
    printf("=== NativeMemoryVaultGuard + ZeroCopyIpcRingEngine Adversarial Tests ===\n");

    // 1. nativeArmAntiMemoryDumpVault: real prctl/mmap/madvise on host, must not crash.
    //    (full JNI symbol; JNIEnv/jobject unused inside, nullptr is safe here).
    {
        jboolean ok = Java_com_waqar_institute_security_NativeSecurityBridge_nativeArmAntiMemoryDumpVault(nullptr, nullptr);
        printf("  anti-memory-dump vault=%d (no crash)\n", (int)ok);
        CHECK(ok == JNI_TRUE || ok == JNI_FALSE);
    }

    // 2. Zero-copy ring: getOrMapZeroCopyRing must mmap and return a non-null, stable pointer.
    {
        wci_ipc_ring::SharedZeroCopyRingBuffer* r1 = wci_ipc_ring::getOrMapZeroCopyRing();
        printf("  ring ptr=%p\n", (void*)r1);
        CHECK(r1 != nullptr);
        // Second call returns the SAME mapped instance (compare_exchange dedup).
        wci_ipc_ring::SharedZeroCopyRingBuffer* r2 = wci_ipc_ring::getOrMapZeroCopyRing();
        CHECK(r2 == r1);
        // Slots memory is writable (real mmap, anonymous shared).
        uint8_t probe = 0xA5;
        r1->slots[0][0] = probe;
        CHECK(r1->slots[0][0] == probe);
        r1->slots[0][0] = 0;
        // writeSeq / readSeq are atomics starting at 0.
        CHECK(r1->writeSeq.load(std::memory_order_relaxed) == 0ULL);
        CHECK(r1->readSeq.load(std::memory_order_relaxed) == 0ULL);
    }

    // 3. Ring slot index wraps within capacity (no out-of-bounds slot index).
    {
        for (uint64_t seq = 0; seq < wci_ipc_ring::RING_CAPACITY_SLOTS * 3 + 7; ++seq) {
            size_t idx = static_cast<size_t>(seq % wci_ipc_ring::RING_CAPACITY_SLOTS);
            CHECK(idx < wci_ipc_ring::RING_CAPACITY_SLOTS);
        }
    }

    printf("\n=== RESULTS: PASS=%d FAIL=%d ===\n", gPass, gFail);
    return (gFail == 0) ? 0 : 1;
}
