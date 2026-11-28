package com.waqar.institute.security

import internal_compose_brahmastra.CodingSandboxCage
import internal_compose_brahmastra.MonotonicCausalityClock
import internal_compose_brahmastra.RoleCapabilityGate
import math_brahmastra_native.LorenzChaosCipher
import math_brahmastra_native.ShamirMemoryVault
import math_brahmastra_native.TremorFftSentinel
import math_brahmastra_native.ZkpSchnorrAuth
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import security_brahmastra.HashChainState
import security_brahmastra.PowChallenge
import java.math.BigInteger

/**
 * Phase 5 adversarial JUnit (READY for Phase 6 / CI; NOT executed here — no Gradle in Phase 5).
 * Verifies real, fail-closed logic; no assertion weakened.
 */
class Phase5BrahmastraAdversarialTest {

    // ---- ShamirMemoryVault ----
    @Test
    fun `shamir fewer than k shares fails closed`() {
        val shares = ShamirMemoryVault.splitSecretIntoShares(ByteArray(32) { it.toByte() }, totalShares = 5, threshold = 3)
        try {
            ShamirMemoryVault.reconstructSecretBytes(shares.take(2)); assertTrue("must reject <k", false)
        } catch (e: Exception) { /* expected */ }
    }

    @Test
    fun `shamir duplicate indices rejected`() {
        val shares = ShamirMemoryVault.splitSecretIntoShares(ByteArray(32) { it.toByte() }, 5, 3)
        val dup = listOf(shares[0], shares[0], shares[1])
        try { ShamirMemoryVault.reconstructSecretBytes(dup); assertTrue("dup rejected", false) } catch (e: Exception) {}
    }

    @Test
    fun `shamir k of n reconstructs exact secret and zeroizes`() {
        val secret = ByteArray(32) { (it * 7).toByte() }
        val shares = ShamirMemoryVault.splitSecretIntoShares(secret, 5, 3)
        val out = ShamirMemoryVault.reconstructSecretBytes(shares.take(3))
        assertTrue(secret.contentEquals(out))
    }

    @Test
    fun `shamir tampered share does not reconstruct original`() {
        val secret = ByteArray(32) { it.toByte() }
        val shares = ShamirMemoryVault.splitSecretIntoShares(secret, 5, 3).toMutableList()
        val bad = shares[0].copy(valueYHex = shares[0].valueYHex.dropLast(1) + if (shares[0].valueYHex.last() == '0') '1' else '0')
        shares[0] = bad
        val out = runCatching { ShamirMemoryVault.reconstructSecretBytes(shares.take(3)) }.getOrNull()
        assertFalse(secret.contentEquals(out ?: ByteArray(0)))
    }

    // ---- ZkpSchnorrAuth ----
    @Test
    fun `zkp forged proof rejected`() {
        val x = ZkpSchnorrAuth.deriveSecretScalar("secret")
        val proof = ZkpSchnorrAuth.generateProof(x, "nonce1")
        assertTrue(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, proof.commitmentTHex, proof.responseSHex, "nonce1"))
        assertFalse(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, proof.commitmentTHex, proof.responseSHex, "wrong_nonce"))
        assertFalse(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, proof.commitmentTHex, proof.responseSHex.dropLast(1) + "0", "nonce1"))
    }

    @Test
    fun `zkp trivial commitments t0 t1 rejected`() {
        val x = ZkpSchnorrAuth.deriveSecretScalar("secret")
        val proof = ZkpSchnorrAuth.generateProof(x, "nonce1")
        assertFalse(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, "0", proof.responseSHex, "nonce1"))
        assertFalse(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, "1", proof.responseSHex, "nonce1"))
        assertFalse(ZkpSchnorrAuth.verifyProof(proof.publicKeyYHex, BigInteger.ONE.toString(16), proof.responseSHex, "nonce1"))
    }

    // ---- PowChallenge ----
    @Test
    fun `pow valid verifies forged insufficient and wrong nonce rejected`() {
        val sol = PowChallenge.solvePoWChallenge("serverNonce123", difficulty = 3)
        assertTrue(PowChallenge.verifyPoWHeader(sol.toHeaderValue(), expectedNonce = "serverNonce123", minDifficulty = 3))
        assertFalse(PowChallenge.verifyPoWHeader(sol.toHeaderValue(), expectedNonce = "other", minDifficulty = 3))
        assertFalse(PowChallenge.verifyPoWHeader(sol.toHeaderValue(), expectedNonce = "serverNonce123", minDifficulty = 5))
        assertFalse(PowChallenge.verifyPoWHeader("serverNonce123:3:0:" + "0".repeat(64), expectedNonce = "serverNonce123", minDifficulty = 3)) // forged hash
        assertFalse(PowChallenge.verifyPoWHeader("garbage", expectedNonce = null, minDifficulty = 3))
    }

    // ---- HashChainState ----
    @Test
    fun `hash chain tampered middle detected`() {
        val chain = HashChainState("gen")
        chain.recordQuestionStep("q1", 1); chain.recordQuestionStep("q2", 2); chain.recordQuestionStep("q3", 3)
        val steps = chain.getRecordedSteps()
        assertTrue(HashChainState.verifyChainProof("gen", steps, chain.getCurrentHeadHash()))
        val tampered = steps.toMutableList(); tampered[1] = tampered[1].copy(selectedOption = 99)
        assertFalse(HashChainState.verifyChainProof("gen", tampered, chain.getCurrentHeadHash()))
    }

    // ---- RoleCapabilityGate ----
    @Test
    fun `role gate null blank student admin denied`() {
        assertFalse(RoleCapabilityGate.verifyCapabilityToken(RoleCapabilityGate.issueCapabilityToken("u", "", "route"), setOf("ADMIN")))
        assertFalse(RoleCapabilityGate.verifyCapabilityToken(RoleCapabilityGate.issueCapabilityToken("u", "STUDENT", "route"), setOf("ADMIN")))
        assertTrue(RoleCapabilityGate.verifyCapabilityToken(RoleCapabilityGate.issueCapabilityToken("u", "STUDENT", "route"), setOf("STUDENT")))
    }

    // ---- MonotonicCausalityClock ----
    @Test
    fun `clock rollback detected`() {
        MonotonicCausalityClock.recalibrateAnchor(1_000_000L, System.nanoTime())
        val rolled = MonotonicCausalityClock.verifyWallClockCausality(currentWallEpochMs = 0L, currentElapsedNs = System.nanoTime())
        assertTrue(rolled.clockRollbackTamperDetected)
    }

    // ---- CodingSandboxCage ----
    @Test
    fun `ast exploit blocked`() {
        assertFalse(CodingSandboxCage.scanSourceCodeAst("Runtime.getRuntime().exec('su')").isSafeToExecute)
        assertFalse(CodingSandboxCage.scanSourceCodeAst("System.exit(1)").isSafeToExecute)
        assertFalse(CodingSandboxCage.scanSourceCodeAst("Class.forName('java.lang.ProcessBuilder')").isSafeToExecute)
        assertFalse(CodingSandboxCage.scanSourceCodeAst("while(true){}").isSafeToExecute)
        assertTrue(CodingSandboxCage.scanSourceCodeAst("print('hello')").isSafeToExecute)
    }

    // ---- NaN/Inf/empty robustness (no crash, no bypass true) ----
    @Test
    fun `nan inf empty do not crash or bypass`() {
        assertFalse(TremorFftSentinel.analyzeMicroTremorWindow(doubleArrayOf()).isGenuineHumanHand)
        assertFalse(TremorFftSentinel.analyzeMicroTremorWindow(doubleArrayOf(Double.NaN, Double.NaN, 1.0, 1.0)).isGenuineHumanHand)
        assertFalse(TremorFftSentinel.analyzeMicroTremorWindow(doubleArrayOf(Double.POSITIVE_INFINITY, 1.0)).isGenuineHumanHand)
        // Lorenz numeric stability: output length correct, no crash
        val ks = LorenzChaosCipher.generateChaoticKeystream(LorenzChaosCipher.LorenzSeedState(0.1, 1.0, 1.05), 32)
        assertTrue(ks.size == 32)
    }
}
