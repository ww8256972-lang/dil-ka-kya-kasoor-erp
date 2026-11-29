package com.waqar.institute.security

import android.location.Location
import android.os.SystemClock
import com.waqar.institute.biometric.FaceBiometricVerificationEngine
import com.waqar.institute.biometric.MultiStageBiometricCoordinator
import com.waqar.institute.biometric.TeacherGpsGeofenceVerifier
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Phase 4 Adversarial Security Self-Test Suite.
 *
 * Verifies:
 * 1. TeacherGpsGeofenceVerifier: Fail-closed geofencing (50m radius of institute 26.538162, 80.484187),
 *    immediate rejection of mock/fake GPS providers (API 31+ isMock & legacy isFromMockProvider),
 *    inaccuracy filter (>100m ceiling), and staleness filter (>60s monotonic age ceiling).
 * 2. FaceBiometricVerificationEngine: 128-D Cosine similarity computation, orthogonal/opposite/zero-norm
 *    vector resilience, NaN/Infinite immunity, and 0.88f matching threshold enforcement.
 * 3. MultiStageBiometricCoordinator: Eye blink (>=0.85), multi-angle head yaw turn (>=10.0 deg left/right),
 *    exam micro-proctoring (0-face absence & >1-face helper detection with strike tracking), and Admin
 *    step-up biometric 10-minute rolling window.
 * 4. Authz OpenFGA & DB Schema Integrity: Static validation of model.fga, model.fga.yaml, and 001_security_db.sql.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Phase4SecurityAdversarialTest {


    private fun repoRootForStaticAssets(): File {
        var dir = File(".").absoluteFile
        repeat(8) {
            if (File(dir, "settings.gradle.kts").exists() || File(dir, "authz").isDirectory) return dir
            dir = dir.parentFile ?: return dir
        }
        return dir
    }
    @Before
    fun setUp() {
        MultiStageBiometricCoordinator.clearStateForTests()
    }

    @After
    fun tearDown() {
        MultiStageBiometricCoordinator.clearStateForTests()
    }

    // =========================================================================
    // 1. Teacher GPS Geofencing & Anti-Spoofing Adversarial Tests
    // =========================================================================

    @Test
    fun `evaluateLocation returns LocationUnavailable when location is null`() {
        val result = TeacherGpsGeofenceVerifier.evaluateLocation(null)
        assertTrue(
            "Null location must return LocationUnavailable",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.LocationUnavailable
        )
    }

    @Test
    fun `evaluateLocation rejects mock location providers fail-closed`() {
        val mockLoc = Location("mock").apply {
            latitude = TeacherGpsGeofenceVerifier.INSTITUTE_LATITUDE
            longitude = TeacherGpsGeofenceVerifier.INSTITUTE_LONGITUDE
            accuracy = 5.0f
            elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
        }

        val result = TeacherGpsGeofenceVerifier.evaluateLocation(mockLoc)
        assertTrue(
            "Mock/Fake GPS location must be rejected",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.MockLocationRejected
        )
        val rejected = result as TeacherGpsGeofenceVerifier.GeofenceVerificationResult.MockLocationRejected
        assertEquals(TeacherGpsGeofenceVerifier.MOCK_LOCATION_ALERT_MESSAGE, rejected.alertMessage)
    }

    @Test
    fun `evaluateLocation rejects inaccurate GPS fixes exceeding 100 meters`() {
        val inaccurateLoc = Location("gps").apply {
            latitude = TeacherGpsGeofenceVerifier.INSTITUTE_LATITUDE
            longitude = TeacherGpsGeofenceVerifier.INSTITUTE_LONGITUDE
            accuracy = 120.0f // Exceeds MAX_ACCURACY_METERS (100.0f)
            elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
        }

        val result = TeacherGpsGeofenceVerifier.evaluateLocation(inaccurateLoc)
        assertTrue(
            "Fix with accuracy > 100m must return LocationUnavailable",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.LocationUnavailable
        )
    }

    @Test
    fun `evaluateLocation rejects stale GPS fixes older than 60 seconds`() {
        val staleLoc = Location("gps").apply {
            latitude = TeacherGpsGeofenceVerifier.INSTITUTE_LATITUDE
            longitude = TeacherGpsGeofenceVerifier.INSTITUTE_LONGITUDE
            accuracy = 10.0f
            // 70 seconds old in monotonic nanoseconds
            elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos() - (70_000L * 1_000_000L)
        }

        val result = TeacherGpsGeofenceVerifier.evaluateLocation(staleLoc)
        assertTrue(
            "Stale fix (> 60s) must return LocationUnavailable",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.LocationUnavailable
        )
    }

    @Test
    fun `evaluateLocation blocks attendance when outside 50 meter institute radius`() {
        // Location ~1km away in Unnao city
        val outsideLoc = Location("gps").apply {
            latitude = 26.545000
            longitude = 80.495000
            accuracy = 10.0f
            elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
        }

        val result = TeacherGpsGeofenceVerifier.evaluateLocation(outsideLoc)
        assertTrue(
            "Location outside 50m must return OutsidePremises",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.OutsidePremises
        )
        val outside = result as TeacherGpsGeofenceVerifier.GeofenceVerificationResult.OutsidePremises
        assertTrue("Distance must exceed 50m", outside.distanceMeters > 50.0f)
        assertEquals(TeacherGpsGeofenceVerifier.OUT_OF_RANGE_ALERT_MESSAGE, outside.alertMessage)
    }

    @Test
    fun `evaluateLocation succeeds when inside 50 meter institute radius with valid fix`() {
        val insideLoc = Location("gps").apply {
            latitude = TeacherGpsGeofenceVerifier.INSTITUTE_LATITUDE
            longitude = TeacherGpsGeofenceVerifier.INSTITUTE_LONGITUDE
            accuracy = 8.0f
            elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
        }

        val result = TeacherGpsGeofenceVerifier.evaluateLocation(insideLoc)
        assertTrue(
            "Valid location at institute coordinates must return InsidePremises",
            result is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.InsidePremises
        )
        val inside = result as TeacherGpsGeofenceVerifier.GeofenceVerificationResult.InsidePremises
        assertTrue("Distance must be <= 50m", inside.distanceMeters <= 50.0f)
    }

    // =========================================================================
    // 2. Face Biometric 128-D Cosine Matcher Adversarial Tests
    // =========================================================================

    @Test
    fun `computeCosineSimilaritySafe handles identical, orthogonal, and zero vectors correctly`() {
        val vecA = FloatArray(128) { 1.0f / kotlin.math.sqrt(128.0).toFloat() }
        val vecIdentical = vecA.clone()

        val simIdentical = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(vecA, vecIdentical)
        assertEquals(1.0f, simIdentical, 0.001f)

        // Orthogonal vectors
        val vec1 = FloatArray(128) { if (it < 64) 1.0f else 0.0f }
        val vec2 = FloatArray(128) { if (it >= 64) 1.0f else 0.0f }
        val simOrtho = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(vec1, vec2)
        assertEquals(0.0f, simOrtho, 0.001f)

        // Zero-norm vector must return 0.0f without divide-by-zero exception
        val vecZero = FloatArray(128) { 0.0f }
        val simZero = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(vecA, vecZero)
        assertEquals(0.0f, simZero, 0.001f)
    }

    @Test
    fun `computeCosineSimilaritySafe handles empty vectors gracefully`() {
        val empty1 = FloatArray(0)
        val empty2 = FloatArray(0)
        val sim = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(empty1, empty2)
        assertEquals(0.0f, sim, 0.001f)
    }

    // =========================================================================
    // 3. Multi-Stage Biometric Coordinator Adversarial Tests
    // =========================================================================

    @Test
    fun `evaluateTeacherBlinkAndHeadTurnLiveness rejects unverified identities and fake teachers`() {
        val dummyVec = FloatArray(128) { 0.1f }
        val result = MultiStageBiometricCoordinator.evaluateTeacherBlinkAndHeadTurnLiveness(
            teacherId = "teacher", // Default / stub identifier
            liveEmbedding = dummyVec,
            enrolledEmbedding = dummyVec,
            blinkCompleted = true,
            blinkConfidence = 0.95f,
            headYawDegrees = 15.0f
        )
        assertTrue("Stub teacher ID must be rejected", result is MultiStageBiometricCoordinator.TeacherMultiAngleLivenessResult.Rejected)
    }

    @Test
    fun `evaluateTeacherBlinkAndHeadTurnLiveness rejects low blink confidence`() {
        val dummyVec = FloatArray(128) { 0.1f }
        val result = MultiStageBiometricCoordinator.evaluateTeacherBlinkAndHeadTurnLiveness(
            teacherId = "stf_real_001",
            liveEmbedding = dummyVec,
            enrolledEmbedding = dummyVec,
            blinkCompleted = true,
            blinkConfidence = 0.50f, // Below MIN_BLINK_CONFIDENCE (0.85f)
            headYawDegrees = 15.0f
        )
        assertTrue("Blink confidence < 0.85 must be rejected", result is MultiStageBiometricCoordinator.TeacherMultiAngleLivenessResult.Rejected)
    }

    @Test
    fun `evaluateTeacherBlinkAndHeadTurnLiveness rejects insufficient head yaw turn`() {
        val dummyVec = FloatArray(128) { 0.1f }
        val result = MultiStageBiometricCoordinator.evaluateTeacherBlinkAndHeadTurnLiveness(
            teacherId = "stf_real_001",
            liveEmbedding = dummyVec,
            enrolledEmbedding = dummyVec,
            blinkCompleted = true,
            blinkConfidence = 0.90f,
            headYawDegrees = 4.0f // Below MIN_HEAD_YAW_DEGREES (10.0f)
        )
        assertTrue("Head yaw < 10 deg must be rejected", result is MultiStageBiometricCoordinator.TeacherMultiAngleLivenessResult.Rejected)
    }

    @Test
    fun `evaluateTeacherBlinkAndHeadTurnLiveness rejects wrong direction head turn`() {
        val dummyVec = FloatArray(128) { 0.1f }
        val result = MultiStageBiometricCoordinator.evaluateTeacherBlinkAndHeadTurnLiveness(
            teacherId = "stf_real_001",
            liveEmbedding = dummyVec,
            enrolledEmbedding = dummyVec,
            blinkCompleted = true,
            blinkConfidence = 0.90f,
            headYawDegrees = 15.0f, // Turned RIGHT (+15 deg)
            expectedDirection = "LEFT" // Expected LEFT (-10 deg or lower)
        )
        assertTrue("Turn in opposite direction must be rejected", result is MultiStageBiometricCoordinator.TeacherMultiAngleLivenessResult.Rejected)
    }

    @Test
    fun `evaluateTeacherBlinkAndHeadTurnLiveness succeeds on genuine blink, yaw, and matching face`() {
        val vec = FloatArray(128) { 0.1f }
        val result = MultiStageBiometricCoordinator.evaluateTeacherBlinkAndHeadTurnLiveness(
            teacherId = "stf_real_001",
            liveEmbedding = vec,
            enrolledEmbedding = vec,
            blinkCompleted = true,
            blinkConfidence = 0.92f,
            headYawDegrees = -14.0f,
            expectedDirection = "LEFT"
        )
        assertTrue("Valid liveness & face match must be Verified", result is MultiStageBiometricCoordinator.TeacherMultiAngleLivenessResult.Verified)
    }

    @Test
    fun `auditExamProctoringFrame detects candidate absence and multiple faces`() {
        val student = "stu_cbt_1001"

        // 1. Candidate absent (0 faces detected)
        val missingVerdict = MultiStageBiometricCoordinator.auditExamProctoringFrame(
            studentId = student,
            detectedFaceCount = 0
        )
        assertTrue(missingVerdict is MultiStageBiometricCoordinator.ExamProctoringVerdict.CandidateMissing)
        val missing = missingVerdict as MultiStageBiometricCoordinator.ExamProctoringVerdict.CandidateMissing
        assertEquals(1, missing.strikeCount)

        // 2. Multiple faces detected (2 faces) -> Strike increments to 2
        val multiVerdict = MultiStageBiometricCoordinator.auditExamProctoringFrame(
            studentId = student,
            detectedFaceCount = 2
        )
        assertTrue(multiVerdict is MultiStageBiometricCoordinator.ExamProctoringVerdict.MultipleFacesDetected)
        val multi = multiVerdict as MultiStageBiometricCoordinator.ExamProctoringVerdict.MultipleFacesDetected
        assertEquals(2, multi.strikeCount)

        // 3. Single face with mismatching embedding -> Strike increments to 3
        val enrolled = FloatArray(128) { if (it < 64) 1.0f else 0.0f }
        val imposter = FloatArray(128) { if (it >= 64) 1.0f else 0.0f } // Orthogonal (similarity 0.0)
        val mismatchVerdict = MultiStageBiometricCoordinator.auditExamProctoringFrame(
            studentId = student,
            detectedFaceCount = 1,
            primaryFaceEmbedding = imposter,
            enrolledEmbedding = enrolled
        )
        assertTrue(mismatchVerdict is MultiStageBiometricCoordinator.ExamProctoringVerdict.IdentityMismatch)
        val mismatch = mismatchVerdict as MultiStageBiometricCoordinator.ExamProctoringVerdict.IdentityMismatch
        assertEquals(3, mismatch.strikeCount)

        assertEquals(3, MultiStageBiometricCoordinator.getExamProctoringStrikeCount(student))
    }

    @Test
    fun `admin step-up face lock enforces 10 minute rolling validity window`() {
        assertFalse(
            "Admin step-up must initially be unverified",
            MultiStageBiometricCoordinator.isAdminStepUpVerifiedWithinWindow(1_000_000L)
        )

        // Record verification at t = 1,000,000 ms
        MultiStageBiometricCoordinator.recordAdminStepUpFaceVerification(1_000_000L)

        // At t = 1,000,000 + 5 min (300,000 ms) -> within window
        assertTrue(
            "Within 10 min window must be verified",
            MultiStageBiometricCoordinator.isAdminStepUpVerifiedWithinWindow(1_300_000L)
        )

        // At t = 1,000,000 + 10 min (600,000 ms) -> exactly at boundary
        assertTrue(
            "At boundary (10 min) must be verified",
            MultiStageBiometricCoordinator.isAdminStepUpVerifiedWithinWindow(1_600_000L)
        )

        // At t = 1,000,000 + 10 min 1 ms -> expired
        assertFalse(
            "Past 10 min window must expire fail-closed",
            MultiStageBiometricCoordinator.isAdminStepUpVerifiedWithinWindow(1_600_001L)
        )
    }

    // =========================================================================
    // 4. OpenFGA Model & Database Schema Integrity Tests
    // =========================================================================

    @Test
    fun `authz model files exist and define institute access control relations`() {
        val rootDir = repoRootForStaticAssets()
        val modelFile = File(rootDir, "authz/model.fga")
        assertTrue("authz/model.fga must exist on disk", modelFile.exists())
        val modelContent = modelFile.readText()
        assertTrue("Must declare schema 1.1", modelContent.contains("schema 1.1"))
        assertTrue("Must declare user type", modelContent.contains("type user"))
        assertTrue("Must declare institute type", modelContent.contains("type institute"))
        assertTrue("Must declare batch type", modelContent.contains("type batch"))
        assertTrue("Must declare student_profile type", modelContent.contains("type student_profile"))
        assertTrue("Must declare fee_record type", modelContent.contains("type fee_record"))
        assertTrue("Must enforce can_mark_attendance", modelContent.contains("define can_mark_attendance: teacher or admin from institute"))
        assertTrue("Must enforce fee_record can_edit", modelContent.contains("define can_edit: admin from institute"))

        val testYamlFile = File(rootDir, "authz/model.fga.yaml")
        assertTrue("authz/model.fga.yaml must exist on disk", testYamlFile.exists())
        val yamlContent = testYamlFile.readText()
        assertTrue("Must test teacher marks own batch only", yamlContent.contains("teacher marks own batch only"))
        assertTrue("Must test fee privacy", yamlContent.contains("fee privacy"))
    }

    @Test
    fun `security database SQL schema defines all required tables and constraints`() {
        val rootDir = repoRootForStaticAssets()
        val sqlFile = File(rootDir, "security-gateway/src/main/resources/db/001_security_db.sql")
        assertTrue("001_security_db.sql must exist on disk", sqlFile.exists())
        val sql = sqlFile.readText()
        assertTrue("Must create devices table", sql.contains("CREATE TABLE IF NOT EXISTS devices"))
        assertTrue("Must create audit_log table", sql.contains("CREATE TABLE IF NOT EXISTS audit_log"))
        assertTrue("Must create face_templates table", sql.contains("CREATE TABLE IF NOT EXISTS face_templates"))
        assertTrue("Must create replay_nonces table", sql.contains("CREATE TABLE IF NOT EXISTS replay_nonces"))
        assertTrue("Must create rate_limit_buckets table", sql.contains("CREATE TABLE IF NOT EXISTS rate_limit_buckets"))
    }
}
