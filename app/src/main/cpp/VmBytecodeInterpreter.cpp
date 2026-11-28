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
