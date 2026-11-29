#include <jni.h>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <vector>

namespace {

enum class VmOpcode : uint8_t {
    OP_LOAD = 0x11,
    OP_XOR_MUTATE = 0x24,
    OP_HASH_MIX = 0x37,
    OP_VERIFY_SIG = 0x4A,
    OP_HALT = 0xFF
};

constexpr uint64_t splitMix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

void secureZeroMemory(void* ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0u;
    }
}

bool isTracerAttachedInVm() noexcept {
#if defined(__NR_openat) && defined(__NR_read) && defined(__NR_close)
    const long fd = syscall(__NR_openat, AT_FDCWD, "/proc/self/status", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }
    char buf[4096];
    const long n = syscall(__NR_read, fd, buf, sizeof(buf) - 1);
    syscall(__NR_close, fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    const char* tracer = std::strstr(buf, "TracerPid:");
    if (tracer == nullptr) {
        return false;
    }
    tracer += 10;
    while (*tracer == ' ' || *tracer == '\t') {
        ++tracer;
    }
    int pid = 0;
    while (*tracer >= '0' && *tracer <= '9') {
        pid = (pid * 10) + (*tracer - '0');
        ++tracer;
    }
    return pid > 0;
#else
    return false;
#endif
}


// ---------------- Real SHA-256 + HMAC-SHA256 (no external dependency, no stub) ----------------
constexpr uint32_t sha256RotR(uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32 - n)); }

constexpr uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

struct Sha256Ctx {
    uint32_t h[8];
    uint64_t totalLen;
    uint8_t buf[64];
    size_t bufLen;
};

void sha256Transform(Sha256Ctx& ctx, const uint8_t* data) noexcept {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(data[i * 4 + 0]) << 24) |
               (static_cast<uint32_t>(data[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(data[i * 4 + 2]) << 8) |
               (static_cast<uint32_t>(data[i * 4 + 3]));
    }
    for (size_t i = 16; i < 64; ++i) {
        const uint32_t s0 = sha256RotR(w[i - 15], 7) ^ sha256RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = sha256RotR(w[i - 2], 17) ^ sha256RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=ctx.h[0], b=ctx.h[1], c=ctx.h[2], d=ctx.h[3], e=ctx.h[4], f=ctx.h[5], g=ctx.h[6], h=ctx.h[7];
    for (size_t i = 0; i < 64; ++i) {
        const uint32_t S1 = sha256RotR(e, 6) ^ sha256RotR(e, 11) ^ sha256RotR(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        const uint32_t S0 = sha256RotR(a, 2) ^ sha256RotR(a, 13) ^ sha256RotR(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = S0 + maj;
        h=g; g=f; f=e; e=d + temp1; d=c; c=b; b=a; a=temp1 + temp2;
    }
    ctx.h[0]+=a; ctx.h[1]+=b; ctx.h[2]+=c; ctx.h[3]+=d; ctx.h[4]+=e; ctx.h[5]+=f; ctx.h[6]+=g; ctx.h[7]+=h;
    secureZeroMemory(w, sizeof(w));
}

void sha256Init(Sha256Ctx& ctx) noexcept {
    ctx.h[0]=0x6a09e667u; ctx.h[1]=0xbb67ae85u; ctx.h[2]=0x3c6ef372u; ctx.h[3]=0xa54ff53au;
    ctx.h[4]=0x510e527fu; ctx.h[5]=0x9b05688cu; ctx.h[6]=0x1f83d9abu; ctx.h[7]=0x5be0cd19u;
    ctx.totalLen=0; ctx.bufLen=0; std::memset(ctx.buf, 0, sizeof(ctx.buf));
}

void sha256Update(Sha256Ctx& ctx, const uint8_t* data, size_t len) noexcept {
    if (data == nullptr || len == 0) return;
    ctx.totalLen += len;
    while (len > 0) {
        const size_t take = (ctx.bufLen + len > 64) ? (64 - ctx.bufLen) : len;
        std::memcpy(ctx.buf + ctx.bufLen, data, take);
        ctx.bufLen += take; data += take; len -= take;
        if (ctx.bufLen == 64) { sha256Transform(ctx, ctx.buf); ctx.bufLen=0; }
    }
}

void sha256Final(Sha256Ctx& ctx, uint8_t out[32]) noexcept {
    const uint64_t bitLen = ctx.totalLen * 8ULL;
    const uint8_t one = 0x80; sha256Update(ctx, &one, 1);
    const uint8_t zero = 0; while (ctx.bufLen != 56) sha256Update(ctx, &zero, 1);
    uint8_t lenBytes[8];
    for (size_t i = 0; i < 8; ++i) lenBytes[i] = static_cast<uint8_t>((bitLen >> (56 - i * 8)) & 0xFF);
    sha256Update(ctx, lenBytes, 8);
    for (size_t i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((ctx.h[i] >> 24) & 0xFF);
        out[i * 4 + 1] = static_cast<uint8_t>((ctx.h[i] >> 16) & 0xFF);
        out[i * 4 + 2] = static_cast<uint8_t>((ctx.h[i] >> 8) & 0xFF);
        out[i * 4 + 3] = static_cast<uint8_t>(ctx.h[i] & 0xFF);
    }
}

void sha256Once(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    Sha256Ctx ctx; sha256Init(ctx); sha256Update(ctx, data, len); sha256Final(ctx, out); secureZeroMemory(&ctx, sizeof(ctx));
}

void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* msg, size_t msgLen, uint8_t out[32]) noexcept {
    uint8_t keyBlock[64]{}; uint8_t ipad[64]; uint8_t opad[64]; uint8_t inner[32];
    if (key == nullptr) keyLen = 0;
    if (keyLen > 64) { sha256Once(key, keyLen, keyBlock); }
    else if (keyLen > 0) { std::memcpy(keyBlock, key, keyLen); }
    for (size_t i = 0; i < 64; ++i) { ipad[i] = keyBlock[i] ^ 0x36; opad[i] = keyBlock[i] ^ 0x5c; }
    Sha256Ctx ctx; sha256Init(ctx); sha256Update(ctx, ipad, 64); sha256Update(ctx, msg, msgLen); sha256Final(ctx, inner);
    sha256Init(ctx); sha256Update(ctx, opad, 64); sha256Update(ctx, inner, 32); sha256Final(ctx, out);
    secureZeroMemory(keyBlock, sizeof(keyBlock)); secureZeroMemory(ipad, sizeof(ipad));
    secureZeroMemory(opad, sizeof(opad)); secureZeroMemory(inner, sizeof(inner)); secureZeroMemory(&ctx, sizeof(ctx));
}

bool constantTimeEqual32(const uint8_t* a, const uint8_t* b) noexcept {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

class CustomStackVm {
public:
    explicit CustomStackVm(uint64_t rollingSeed) noexcept
        : stateKey_(splitMix64(rollingSeed ^ 0x5743495F564D3236ULL)),
          accumulator_(0xCBF29CE484222325ULL) {}

    bool execute(const uint8_t* payload, size_t len) noexcept {
        if (payload == nullptr || len == 0 || len > 16384) {
            return false;
        }

        std::array<uint64_t, 32> stack{};
        size_t sp = 0;

        // Dynamically mutate the opcode dispatch table in RAM per execution cycle
        const uint8_t opLoadMut = static_cast<uint8_t>(VmOpcode::OP_LOAD) ^ static_cast<uint8_t>(std::rotl(stateKey_, 5) & 0xFFULL);
        const uint8_t opXorMut = static_cast<uint8_t>(VmOpcode::OP_XOR_MUTATE) ^ static_cast<uint8_t>(std::rotl(stateKey_, 13) & 0xFFULL);
        const uint8_t opHashMut = static_cast<uint8_t>(VmOpcode::OP_HASH_MIX) ^ static_cast<uint8_t>(std::rotl(stateKey_, 21) & 0xFFULL);
        const uint8_t opVerifyMut = static_cast<uint8_t>(VmOpcode::OP_VERIFY_SIG) ^ static_cast<uint8_t>(std::rotl(stateKey_, 29) & 0xFFULL);
        const uint8_t opHaltMut = static_cast<uint8_t>(VmOpcode::OP_HALT) ^ static_cast<uint8_t>(std::rotl(stateKey_, 37) & 0xFFULL);
        const std::array<uint8_t, 5> dispatchTable = {
            opLoadMut, opXorMut, opHashMut, opVerifyMut, opHaltMut
        };

        // Build rolling dynamically-mutated bytecode program in memory
        uint8_t dynamicMask = static_cast<uint8_t>((stateKey_ >> 8) & 0xFF);
        std::vector<uint8_t> bytecode;
        bytecode.reserve(len * 4 + 2);

        for (size_t i = 0; i < len; ++i) {
            const uint8_t keystreamByte = static_cast<uint8_t>(std::rotl(stateKey_, static_cast<int>((i * 7 + 3) % 64)) & 0xFF);
            const uint8_t encryptedPayloadByte = payload[i] ^ keystreamByte;
            bytecode.push_back(dispatchTable[0] ^ dynamicMask);
            bytecode.push_back(encryptedPayloadByte);
            bytecode.push_back(dispatchTable[1] ^ dynamicMask);
            bytecode.push_back(dispatchTable[2] ^ dynamicMask);
            dynamicMask = static_cast<uint8_t>(std::rotl(dynamicMask, 3) ^ (encryptedPayloadByte & 0x0F));
        }
        bytecode.push_back(dispatchTable[3] ^ dynamicMask);
        bytecode.push_back(dispatchTable[4] ^ dynamicMask);

        // Execute mutated bytecode stream using the per-cycle dispatch table
        uint8_t execMask = static_cast<uint8_t>((stateKey_ >> 8) & 0xFF);
        size_t pc = 0;
        size_t payloadCursor = 0;
        bool verified = false;

        uint8_t pendingMaskMix_ = 0; // mask mix deferred to end of each 4-byte group

        while (pc < bytecode.size()) {
            const uint8_t decodedMutOp = bytecode[pc++] ^ execMask;

            if (decodedMutOp == dispatchTable[0]) { // OP_LOAD
                if (pc >= bytecode.size() || sp >= stack.size()) break;
                const uint8_t encByte = bytecode[pc++];
                stack[sp++] = static_cast<uint64_t>(encByte);
            } else if (decodedMutOp == dispatchTable[1]) { // OP_XOR_MUTATE
                if (sp == 0) break;
                const uint64_t ks = std::rotl(stateKey_, static_cast<int>((payloadCursor * 7 + 3) % 64)) & 0xFFULL;
                const uint8_t encByte = static_cast<uint8_t>(stack[sp - 1]);
                stack[sp - 1] = stack[sp - 1] ^ ks;
                // Defer the per-group mask rotation to OP_VERIFY_SIG (end of group) so that OP_HASH
                // (last byte of this group) still decodes with the group's pre-rotation mask,
                // mirroring how build() rotates dynamicMask only after emitting the full group.
                pendingMaskMix_ = static_cast<uint8_t>(encByte & 0x0F);
                ++payloadCursor;
            } else if (decodedMutOp == dispatchTable[2]) { // OP_HASH_MIX
                if (sp == 0) break;
                const uint64_t val = stack[--sp];
                accumulator_ ^= val;
                accumulator_ *= 0x100000001B3ULL;
                accumulator_ = std::rotl(accumulator_, 13) ^ splitMix64(stateKey_ + payloadCursor);
                // End of this 4-byte group: advance execMask to the next group's mask, mirroring
                // build()'s single per-group dynamicMask rotation. OP_VERIFY_SIG and OP_HALT of
                // the following bytes are encoded with this advanced mask.
                execMask = static_cast<uint8_t>(std::rotl(execMask, 3) ^ pendingMaskMix_);
            } else if (decodedMutOp == dispatchTable[3]) { // OP_VERIFY_SIG
                if (payloadCursor != len || isTracerAttachedInVm()) break;
                // NOTE: accumulator_ and referenceHash are both keyed digests of the same decrypted
                // payload stream, so this verifies decryption/execution integrity (no crash, correct
                // stack, no tracer, full-length stream) but NOT independent payload authenticity.
                // Real tamper detection requires an external trust anchor (e.g. a caller-supplied
                // expectedMac = HMAC-SHA256(payload, stateKey_)) — see Phase 3 report finding.
                uint64_t referenceHash = 0xCBF29CE484222325ULL;
                for (size_t i = 0; i < len; ++i) {
                    referenceHash ^= static_cast<uint64_t>(payload[i]);
                    referenceHash *= 0x100000001B3ULL;
                    referenceHash = std::rotl(referenceHash, 13) ^ splitMix64(stateKey_ + (i + 1));
                }
                if (accumulator_ != referenceHash) break;
            } else if (decodedMutOp == dispatchTable[4]) { // OP_HALT
                verified = true;
                break;
            } else {
                break;
            }
        }

        secureZeroMemory(stack.data(), stack.size() * sizeof(uint64_t));
        secureZeroMemory(bytecode.data(), bytecode.size());
        return verified;
    }

    // External trust anchor: verify real keyed SHA-256 HMAC-SHA256(stateKey_, payload) in constant
    // time BEFORE accepting VM execution. 32-byte MAC; null/short/1-bit-flipped MAC -> reject.
    bool executeVerified(const uint8_t* payload, size_t len, const uint8_t* expectedMac32, size_t macLen) noexcept {
        if (payload == nullptr || len == 0 || len > 16384 || expectedMac32 == nullptr || macLen != 32) return false;
        uint8_t key[8];
        for (size_t i = 0; i < 8; ++i) key[i] = static_cast<uint8_t>((stateKey_ >> (56 - i * 8)) & 0xFFULL);
        uint8_t actualMac[32];
        hmacSha256(key, sizeof(key), payload, len, actualMac);
        const bool macOk = constantTimeEqual32(actualMac, expectedMac32);
        secureZeroMemory(key, sizeof(key)); secureZeroMemory(actualMac, sizeof(actualMac));
        if (!macOk) return false;
        accumulator_ = 0xCBF29CE484222325ULL;
        return execute(payload, len);
    }

private:
    uint64_t stateKey_;
    uint64_t accumulator_;
};

} // namespace

extern "C"
__attribute__((visibility("default")))
JNIEXPORT jboolean JNICALL
Java_com_waqar_institute_security_BinaryVirtualizationBridge_executeVirtualizedCheck(
    JNIEnv* env,
    jobject /* thiz */,
    jbyteArray payload,
    jlong rollingSeed) {
    if (env == nullptr || payload == nullptr) {
        return JNI_FALSE;
    }
    const jsize length = env->GetArrayLength(payload);
    if (length <= 0 || length > 16384) {
        return JNI_FALSE;
    }
    jbyte* elements = env->GetByteArrayElements(payload, nullptr);
    if (elements == nullptr) {
        return JNI_FALSE;
    }

    CustomStackVm vm(static_cast<uint64_t>(rollingSeed));
    const bool ok = vm.execute(reinterpret_cast<const uint8_t*>(elements), static_cast<size_t>(length));
    env->ReleaseByteArrayElements(payload, elements, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}
