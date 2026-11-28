#include <cassert>
#include <cstdio>
#include <cmath>
#include <cstdint>
#include <vector>
#include <array>

/*********************************************************************************************
 * PHASE 3 — Native C++20 Adversarial Self-Test: MobileFaceNetCosineMatcher
 * Includes the REAL MobileFaceNetCosineMatcher.cpp under test.
 *
 * Compile:
 *   clang++ -std=c++20 -O2 -I<prefix>/include -I<prefix>/include/aarch64-linux-android \
 *           cosine_adversarial_test.cpp -o cosine_adversarial_test
 *********************************************************************************************/
#include "../MobileFaceNetCosineMatcher.cpp"

namespace {
int gPass = 0, gFail = 0;
#define CHECK(cond) do { \
    if (cond) { ++gPass; printf("PASS: %s (%d)\n", #cond, __LINE__); } \
    else { ++gFail; printf("FAIL: %s (%d)\n", #cond, __LINE__); } \
} while (0)
} // namespace

int main() {
    printf("=== MobileFaceNetCosineMatcher Adversarial Tests ===\n");

    // 1. Identical normalized vectors -> cosine ~1.0 (genuine match accepted).
    {
        std::vector<float> a(128, 0.5f);
        std::vector<float> b(128, 0.5f);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        printf("  identical cosine=%.6f\n", c);
        CHECK(c > 0.999f && c <= 1.0f);
    }

    // 2. Zero vector A vs nonzero B -> denom < 1e-12 -> fail-closed low similarity (0.0).
    {
        std::vector<float> a(128, 0.0f);
        std::vector<float> b(128, 0.3f);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        printf("  zero-vs-nonzero cosine=%.6f\n", c);
        CHECK(c == 0.0f);
    }

    // 3. Both zero vectors -> 0.0 (no divide-by-zero crash).
    {
        std::vector<float> a(128, 0.0f);
        std::vector<float> b(128, 0.0f);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        CHECK(c == 0.0f);
    }

    // 4. Orthogonal vectors -> cosine ~0.0 (low similarity, fail-closed).
    {
        std::vector<float> a(128, 0.0f); a[0] = 1.0f;
        std::vector<float> b(128, 0.0f); b[1] = 1.0f;
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        printf("  orthogonal cosine=%.6f\n", c);
        CHECK(c < 0.01f);
    }

    // 5. Opposite vectors -> cosine ~-1.0.
    {
        std::vector<float> a(128, 1.0f);
        std::vector<float> b(128, -1.0f);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        printf("  opposite cosine=%.6f\n", c);
        CHECK(c < -0.99f && c >= -1.0f);
    }

    // 6. NaN input must NOT be accepted as a high-similarity match (fail-closed).
    {
        std::vector<float> a(128, 1.0f);
        std::vector<float> b(128, NAN);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 128);
        printf("  NaN-input cosine=%.6f (must not be >0.9)\n", c);
        CHECK(!(c > 0.9f));
    }

    // 7. L2 normalization of a zero vector -> stays zero (no crash, no NaN).
    {
        std::vector<float> v(128, 0.0f);
        wci_biometric_cpp::normalizeL2Vector(v.data(), 128);
        bool allZero = true;
        for (float f : v) if (f != 0.0f || std::isnan(f)) allZero = false;
        printf("  normalize zero-vector allZero=%d\n", allZero ? 1 : 0);
        CHECK(allZero);
    }

    // 8. L2 normalization of nonzero vector -> unit length.
    {
        std::vector<float> v(128, 3.0f);
        wci_biometric_cpp::normalizeL2Vector(v.data(), 128);
        double sumSq = 0.0;
        for (float f : v) sumSq += double(f) * double(f);
        printf("  normalize norm^2=%.6f (expect ~1.0)\n", sumSq);
        CHECK(std::fabs(sumSq - 1.0) < 1e-4);
    }

    // 9. Mismatched lengths -> uses min length, no out-of-bounds crash.
    {
        std::vector<float> a(128, 0.5f);
        std::vector<float> b(64, 0.5f);
        float c = wci_biometric_cpp::computeCosineSimilarity128D(a.data(), b.data(), 64);
        CHECK(c > 0.999f && c <= 1.0f);
    }

    // 10. Null / zero length -> 0.0, no crash.
    {
        float c = wci_biometric_cpp::computeCosineSimilarity128D(nullptr, nullptr, 0);
        CHECK(c == 0.0f);
        float c2 = wci_biometric_cpp::computeCosineSimilarity128D(nullptr, nullptr, 5);
        CHECK(c2 == 0.0f);
    }

    printf("\n=== RESULTS: PASS=%d FAIL=%d ===\n", gPass, gFail);
    return (gFail == 0) ? 0 : 1;
}
