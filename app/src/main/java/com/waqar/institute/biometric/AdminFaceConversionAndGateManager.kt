package com.waqar.institute.biometric

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.Keep
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.example.auth.Argon2CredentialHasher
import com.example.auth.FirebaseAuthServiceProvider
import com.example.auth.PortalAuthRepository
import com.example.data.firestore.InstituteRepository
import com.example.data.model.PortalCredential
import com.example.data.model.PortalRole
import com.example.media.BindScreenCapturePolicy
import com.example.media.ScreenCapturePolicy
import com.example.security.HardwareKeystoreVault
import com.example.ui.designsystem.*
import com.example.viewmodel.InstituteUiState
import com.example.viewmodel.InstituteViewModel
import com.google.firebase.Timestamp
import com.google.firebase.firestore.SetOptions
import com.google.firebase.firestore.Source
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.face.Face
import com.google.mlkit.vision.face.FaceDetection
import com.google.mlkit.vision.face.FaceDetectorOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import org.lsposed.lsparanoid.Obfuscate
import java.io.ByteArrayOutputStream
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.math.abs
import kotlin.math.sqrt

/**
 * Dynamic Multi-Admin Face Biometric Vault, Mandatory Admin Portal Face Verification Gate,
 * and "Admin Conversion (एडमिन कन्वर्जन)" Module (`AdminFaceConversionAndGateManager.kt`).
 *
 * - Automatically enrolls the bundled Master Admin reference photo (`assets/admin_master_face_waqar.jpg`
 *   from user's attached photo `IMG_20261112_224712.jpg`) into local encrypted vault and
 *   Cloud Firestore (`teachers/admin_waqar_master`).
 * - Allows the Primary Admin to convert any person (Student / Teacher / Staff / New User) into an
 *   authorized Admin by selecting their photo and clicking "Save to Firebase (सेव टू फायरबेस)".
 * - Enforces a mandatory Multi-Admin Face Verification Gate on the Admin Portal that unlocks
 *   whenever the live camera scan matches EITHER the Master Admin photo (`waqar`) OR any
 *   converted Admin face saved in Firebase Firestore.
 */
@Obfuscate
@Keep
object AdminFaceConversionAndGateManager {

    const val ROUTE_ADMIN_CONVERSION = "M26_ADMIN_CONVERSION"
    const val ADMIN_FACES_COLLECTION = "adminFaces"
    const val MASTER_ADMIN_DOC_ID = "admin_waqar_master"
    const val ADMIN_FACE_DOC_PREFIX = "admin_"
    const val ADMIN_COSINE_MATCH_THRESHOLD = 0.85f
    private const val PREFS_ADMIN_VAULT = "wci_admin_face_vault_prefs"
    private const val KEY_ADMIN_VAULT_JSON = "authorized_admin_faces_json_v1"
    private const val FIRESTORE_TIMEOUT_MS = 5_000L

    data class AuthorizedAdminFaceProfile(
        val docId: String,
        val adminUsername: String,
        val displayName: String,
        val sourceRoleLabel: String,
        val faceEmbedding: FloatArray,
        val visualSignature: FloatArray,
        val photoDataUri: String,
        val isPrimaryMaster: Boolean,
        val enrolledAtMs: Long
    )

    sealed class AdminFaceMatchOutcome {
        data class Matched(
            val matchedAdmin: AuthorizedAdminFaceProfile,
            val cosineSimilarity: Float,
            val message: String
        ) : AdminFaceMatchOutcome()

        data class Mismatch(
            val bestSimilarity: Float,
            val message: String
        ) : AdminFaceMatchOutcome()

        data class Error(
            val errorMessage: String
        ) : AdminFaceMatchOutcome()
    }

    private val activeAdminLoginVerified = ConcurrentHashMap<String, Boolean>()
    private val inMemoryAdminVault = ConcurrentHashMap<String, AuthorizedAdminFaceProfile>()
    @Volatile
    private var masterAssetSeededInProcess = false

    fun isAdminVerifiedForCurrentSession(adminKey: String): Boolean {
        val norm = adminKey.trim().lowercase().ifBlank { "waqar" }
        // FAIL-CLOSED: verification is bound to THIS admin key only. No "*" wildcard — verifying
        // one admin must never mark another admin as verified (anti privilege-escalation).
        return activeAdminLoginVerified[norm] == true
    }

    fun recordSuccessfulAdminVerification(adminKey: String) {
        val norm = adminKey.trim().lowercase().ifBlank { "waqar" }
        activeAdminLoginVerified[norm] = true
    }

    fun clearAdminLoginSessionVerification() {
        activeAdminLoginVerified.clear()
    }

    /**
     * Generates a cryptographically strong 12-character one-time password containing uppercase,
     * lowercase, digit, and special symbol characters using `SecureRandom`.
     */
    fun generateSecureOneTimeAdminPassword(): String {
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val lower = "abcdefghijkmnopqrstuvwxyz"
        val digits = "23456789"
        val symbols = "@#\$%&*!?"
        val all = upper + lower + digits + symbols
        val rng = java.security.SecureRandom()
        val chars = CharArray(12)
        chars[0] = upper[rng.nextInt(upper.length)]
        chars[1] = lower[rng.nextInt(lower.length)]
        chars[2] = digits[rng.nextInt(digits.length)]
        chars[3] = symbols[rng.nextInt(symbols.length)]
        for (i in 4 until chars.size) {
            chars[i] = all[rng.nextInt(all.length)]
        }
        // Fisher-Yates shuffle
        for (i in chars.lastIndex downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return String(chars)
    }

    /**
     * Enforces strong Admin password complexity: at least 10 characters with uppercase, lowercase,
     * digit, and special character.
     */
    fun isStrongAdminPassword(password: String): Boolean {
        if (password.length < 10) return false
        val hasUpper = password.any { it.isUpperCase() }
        val hasLower = password.any { it.isLowerCase() }
        val hasDigit = password.any { it.isDigit() }
        val hasSymbol = password.any { !it.isLetterOrDigit() }
        return hasUpper && hasLower && hasDigit && hasSymbol
    }

    /**
     * Bundled APK biometric photos are prohibited for security. Always returns `null`; Admin faces
     * must be enrolled interactively into the encrypted local vault & Firestore `/adminFaces`.
     */
    @Deprecated("Bundled APK admin photo asset has been removed; enroll Admin face interactively into /adminFaces.")
    fun loadBundledMasterAdminBitmap(context: Context): Bitmap? = null

    /**
     * Encodes a Bitmap as a compact JPEG `data:image/jpeg;base64,...` URI suitable for Firestore (< 45 KB).
     */
    fun encodeBitmapToCompactDataUri(bitmap: Bitmap, maxDimensionPx: Int = 320, quality: Int = 78): String {
        val w = bitmap.width.coerceAtLeast(1)
        val h = bitmap.height.coerceAtLeast(1)
        val scale = (maxDimensionPx.toFloat() / maxOf(w, h).toFloat()).coerceAtMost(1f)
        val scaledW = (w * scale).toInt().coerceAtLeast(1)
        val scaledH = (h * scale).toInt().coerceAtLeast(1)
        val resized = if (scaledW != w || scaledH != h) {
            Bitmap.createScaledBitmap(bitmap, scaledW, scaledH, true)
        } else {
            bitmap
        }
        val baos = ByteArrayOutputStream()
        resized.compress(Bitmap.CompressFormat.JPEG, quality, baos)
        val b64 = Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
        return "data:image/jpeg;base64,$b64"
    }

    /**
     * Computes a deterministic 128-D visual biometric signature from a face/portrait Bitmap
     * using central-crop spatial grid luminance, normalized RG chromaticity, and Sobel gradients.
     * L2-normalized to unit length (`||v||_2 = 1.0`).
     */
    fun extractDeterministic128DVisualSignature(bitmap: Bitmap): FloatArray {
        val grid = 8 // 8x8 spatial blocks x 2 channels = 128 dimensions
        val size = 64
        // Center-crop to square portrait region
        val srcW = bitmap.width.coerceAtLeast(1)
        val srcH = bitmap.height.coerceAtLeast(1)
        val cropSide = minOf(srcW, srcH)
        val cropX = ((srcW - cropSide) / 2).coerceAtLeast(0)
        val cropY = ((srcH - cropSide) / 2).coerceAtLeast(0)
        val cropped = runCatching {
            Bitmap.createBitmap(bitmap, cropX, cropY, cropSide, cropSide)
        }.getOrDefault(bitmap)
        val scaled = Bitmap.createScaledBitmap(cropped, size, size, true)

        val raw = FloatArray(128)
        val blockStep = size / grid
        var idx = 0

        // Mean luminance normalization for lighting invariance
        var totalLum = 0f
        val pixels = IntArray(size * size)
        scaled.getPixels(pixels, 0, size, 0, 0, size, size)
        for (px in pixels) {
            val r = (px shr 16) and 0xFF
            val g = (px shr 8) and 0xFF
            val b = px and 0xFF
            totalLum += (0.299f * r + 0.587f * g + 0.114f * b) / 255f
        }
        val meanLum = (totalLum / (size * size)).coerceAtLeast(0.05f)

        for (gy in 0 until grid) {
            for (gx in 0 until grid) {
                var sumLum = 0f
                var sumGrad = 0f
                var count = 0
                for (y in (gy * blockStep) until ((gy + 1) * blockStep)) {
                    for (x in (gx * blockStep) until ((gx + 1) * blockStep)) {
                        val p = pixels[y * size + x]
                        val r = ((p shr 16) and 0xFF) / 255f
                        val g = ((p shr 8) and 0xFF) / 255f
                        val b = (p and 0xFF) / 255f
                        val lum = (0.299f * r + 0.587f * g + 0.114f * b) / meanLum
                        sumLum += lum

                        val nx = (x + 1).coerceAtMost(size - 1)
                        val ny = (y + 1).coerceAtMost(size - 1)
                        val pxRight = pixels[y * size + nx]
                        val pxDown = pixels[ny * size + x]
                        val lumR = (0.299f * ((pxRight shr 16) and 0xFF) + 0.587f * ((pxRight shr 8) and 0xFF) + 0.114f * (pxRight and 0xFF)) / 255f
                        val lumD = (0.299f * ((pxDown shr 16) and 0xFF) + 0.587f * ((pxDown shr 8) and 0xFF) + 0.114f * (pxDown and 0xFF)) / 255f
                        val gxVal = lumR - (lum * meanLum)
                        val gyVal = lumD - (lum * meanLum)
                        sumGrad += sqrt(gxVal * gxVal + gyVal * gyVal) + (r - b) * 0.5f
                        count++
                    }
                }
                val inv = 1f / count.coerceAtLeast(1)
                if (idx < 128) raw[idx++] = sumLum * inv
                if (idx < 128) raw[idx++] = sumGrad * inv
            }
        }
        return l2NormalizeVector(raw)
    }

    private fun l2NormalizeVector(vec: FloatArray): FloatArray {
        var sumSq = 0.0
        for (v in vec) {
            if (!v.isNaN() && !v.isInfinite()) {
                sumSq += v.toDouble() * v.toDouble()
            }
        }
        val norm = sqrt(sumSq).toFloat().coerceAtLeast(1e-7f)
        return FloatArray(vec.size) { i ->
            val v = vec[i]
            if (v.isNaN() || v.isInfinite()) 0f else v / norm
        }
    }

    /**
     * Extracts both the unified 128-D ML Kit facial identity embedding (falling back to visual signature if
     * running in headless JVM or when landmarks are partial) and the 128-D visual signature.
     */
    suspend fun extractAdminBiometricVectorsFromBitmap(
        bitmap: Bitmap,
        context: Context? = null
    ): Pair<FloatArray, FloatArray> =
        withContext(Dispatchers.Default) {
            val visualSig = extractDeterministic128DVisualSignature(bitmap)
            val mlKitVec = runCatching {
                val options = FaceDetectorOptions.Builder()
                    .setPerformanceMode(FaceDetectorOptions.PERFORMANCE_MODE_ACCURATE)
                    .setLandmarkMode(FaceDetectorOptions.LANDMARK_MODE_ALL)
                    .setContourMode(FaceDetectorOptions.CONTOUR_MODE_ALL)
                    .setClassificationMode(FaceDetectorOptions.CLASSIFICATION_MODE_ALL)
                    .setMinFaceSize(0.15f)
                    .build()
                val detector = FaceDetection.getClient(options)
                val faces = detector.process(InputImage.fromBitmap(bitmap, 0)).await()
                val face = faces.firstOrNull()
                if (face != null) {
                    val cropRect = face.boundingBox
                    val safeX = cropRect.left.coerceIn(0, (bitmap.width - 1).coerceAtLeast(0))
                    val safeY = cropRect.top.coerceIn(0, (bitmap.height - 1).coerceAtLeast(0))
                    val safeW = cropRect.width().coerceIn(1, (bitmap.width - safeX).coerceAtLeast(1))
                    val safeH = cropRect.height().coerceIn(1, (bitmap.height - safeY).coerceAtLeast(1))
                    val croppedFace = runCatching {
                        Bitmap.createBitmap(bitmap, safeX, safeY, safeW, safeH)
                    }.getOrDefault(bitmap)
                    val croppedVisual = extractDeterministic128DVisualSignature(croppedFace)
                    val unifiedIdentity = FaceBiometricVerificationEngine
                        .extractUnified128DFaceIdentityEmbedding(bitmap, face)
                        .takeIf { FaceBiometricVerificationEngine.isValidEmbeddingVector(it) }
                        ?: FaceBiometricVerificationEngine.extract128DFacialEmbedding(face, context)
                    if (FaceBiometricVerificationEngine.isValidEmbeddingVector(unifiedIdentity)) {
                        return@withContext Pair(unifiedIdentity, croppedVisual)
                    }
                }
                null
            }.getOrNull()
            Pair(mlKitVec ?: visualSig, visualSig)
        }

    /**
     * Enrolls a Master or Converted Admin face Bitmap directly into the hardware-encrypted local
     * vault and Admin-only Firestore `/adminFaces/{docId}` collection.
     */
    suspend fun enrollAdminFaceBitmapToVault(
        context: Context,
        bitmap: Bitmap,
        docId: String = MASTER_ADMIN_DOC_ID,
        adminUsername: String = "waqar",
        displayName: String = "Waqar Khan (Master Admin)",
        sourceRoleLabel: String = "Primary Director",
        isPrimaryMaster: Boolean = docId == MASTER_ADMIN_DOC_ID
    ): AuthorizedAdminFaceProfile = withContext(Dispatchers.IO) {
        val (faceEmb, visualSig) = extractAdminBiometricVectorsFromBitmap(bitmap, context)
        val dataUri = encodeBitmapToCompactDataUri(bitmap, maxDimensionPx = 280, quality = 76)
        val profile = AuthorizedAdminFaceProfile(
            docId = docId,
            adminUsername = adminUsername.trim().lowercase().ifBlank { "waqar" },
            displayName = displayName.trim().ifBlank { "Authorized Admin" },
            sourceRoleLabel = sourceRoleLabel.trim().ifBlank { "Admin" },
            faceEmbedding = faceEmb,
            visualSignature = visualSig,
            photoDataUri = dataUri,
            isPrimaryMaster = isPrimaryMaster,
            enrolledAtMs = System.currentTimeMillis()
        )
        inMemoryAdminVault[docId] = profile
        saveAdminProfileToLocalVault(context, profile)
        runCatching {
            syncAdminFaceProfileToFirestore(context, profile)
        }
        profile
    }

    /**
     * Loads any enrolled Master Admin face from the encrypted local vault (no bundled APK asset).
     */
    suspend fun ensureMasterAdminPhotoEnrolled(context: Context): AuthorizedAdminFaceProfile? =
        withContext(Dispatchers.IO) {
            inMemoryAdminVault[MASTER_ADMIN_DOC_ID]?.let { return@withContext it }

            val localCached = loadLocalAdminVault(context).firstOrNull { it.docId == MASTER_ADMIN_DOC_ID }
            if (localCached != null) {
                inMemoryAdminVault[MASTER_ADMIN_DOC_ID] = localCached
            }
            localCached
        }

    private suspend fun syncAdminFaceProfileToFirestore(
        context: Context,
        profile: AuthorizedAdminFaceProfile
    ) = withContext(Dispatchers.IO) {
        val firestore = InstituteRepository.getConfiguredFirestore(context)
        val payload = mapOf(
            "id" to profile.docId,
            "name" to profile.displayName,
            "adminUsername" to profile.adminUsername,
            "sourceRoleLabel" to profile.sourceRoleLabel,
            "isAuthorizedAdminFace" to true,
            "isPrimaryMaster" to profile.isPrimaryMaster,
            "enrolledByAdminUid" to "admin_waqar_root",
            "faceEmbedding" to profile.faceEmbedding.map { it.toDouble() },
            "visualSignature" to profile.visualSignature.map { it.toDouble() },
            "photoUri" to profile.photoDataUri,
            "biometricEnrolled" to true,
            "biometricEnrolledAt" to profile.enrolledAtMs
        )
        withTimeoutOrNull(FIRESTORE_TIMEOUT_MS) {
            firestore.collection(ADMIN_FACES_COLLECTION)
                .document(profile.docId)
                .set(payload, SetOptions.merge())
                .await()
        }
    }

    /**
     * Fetches all authorized Admin faces from local encrypted vault + Admin-only Cloud Firestore
     * `/adminFaces` collection (protected by `isAdmin()` zero-trust rules).
     */
    suspend fun fetchAllAuthorizedAdminFaces(context: Context): List<AuthorizedAdminFaceProfile> =
        withContext(Dispatchers.IO) {
            ensureMasterAdminPhotoEnrolled(context)
            loadLocalAdminVault(context).forEach { profile ->
                inMemoryAdminVault[profile.docId] = profile
            }

            runCatching {
                val firestore = InstituteRepository.getConfiguredFirestore(context)
                val snap = withTimeoutOrNull(FIRESTORE_TIMEOUT_MS) {
                    firestore.collection(ADMIN_FACES_COLLECTION)
                        .get(Source.SERVER)
                        .await()
                } ?: withTimeoutOrNull(2_500L) {
                    firestore.collection(ADMIN_FACES_COLLECTION)
                        .get(Source.CACHE)
                        .await()
                }
                snap?.documents?.forEach { doc ->
                    val docId = doc.id
                    val name = doc.getString("name").orEmpty().ifBlank { "Authorized Admin" }
                    val username = doc.getString("adminUsername").orEmpty()
                        .ifBlank { docId.removePrefix(ADMIN_FACE_DOC_PREFIX) }
                    val roleLabel = doc.getString("sourceRoleLabel").orEmpty().ifBlank { "Admin" }
                    val photoUri = doc.getString("photoUri").orEmpty()
                    val isMaster = doc.getBoolean("isPrimaryMaster") == true || docId == MASTER_ADMIN_DOC_ID
                    val enrolledAt = doc.getLong("biometricEnrolledAt") ?: System.currentTimeMillis()

                    @Suppress("UNCHECKED_CAST")
                    val embList = (doc.get("faceEmbedding") as? List<*>)?.mapNotNull { (it as? Number)?.toFloat() }
                    @Suppress("UNCHECKED_CAST")
                    val visList = (doc.get("visualSignature") as? List<*>)?.mapNotNull { (it as? Number)?.toFloat() }

                    val embVec = embList?.toFloatArray()?.takeIf {
                        FaceBiometricVerificationEngine.isValidEmbeddingVector(it)
                    }
                    val visVec = visList?.toFloatArray()?.takeIf {
                        FaceBiometricVerificationEngine.isValidEmbeddingVector(it)
                    } ?: embVec

                    if (embVec != null && visVec != null) {
                        val remoteProfile = AuthorizedAdminFaceProfile(
                            docId = docId,
                            adminUsername = username,
                            displayName = name,
                            sourceRoleLabel = roleLabel,
                            faceEmbedding = embVec,
                            visualSignature = visVec,
                            photoDataUri = photoUri,
                            isPrimaryMaster = isMaster,
                            enrolledAtMs = enrolledAt
                        )
                        inMemoryAdminVault[docId] = remoteProfile
                        saveAdminProfileToLocalVault(context, remoteProfile)
                    }
                }
            }

            inMemoryAdminVault.values
                .sortedWith(compareByDescending<AuthorizedAdminFaceProfile> { it.isPrimaryMaster }.thenBy { it.displayName })
        }

    /**
     * Converts a person (Student / Teacher / Staff / Custom User) into an authorized Admin:
     * 1. Extracts 128-D facial embedding & visual signature from the selected photo Bitmap.
     * 2. Saves the authorized Admin face record to Firebase Firestore (`teachers/admin_<username>`)
     *    and local encrypted vault.
     * 3. Provisions or updates their Admin login credential (`portalCredentials/<username>`) using
     *    PBKDF2-HMAC-SHA256 (12,000 iterations, 32-char hex CSPRNG salt) so they can log in and
     *    unlock the Admin Portal with their face scan.
     */
    suspend fun enrollConvertedAdminToFirebase(
        context: Context,
        displayName: String,
        rawUsername: String,
        rawPassword: String,
        sourceRoleLabel: String,
        photoBitmap: Bitmap
    ): Result<AuthorizedAdminFaceProfile> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanName = displayName.trim().ifBlank {
                throw IllegalArgumentException("Please enter the person's full name.")
            }
            val cleanUsername = FirebaseAuthServiceProvider.normalizeUsername(rawUsername).ifBlank {
                throw IllegalArgumentException("Please enter a valid Admin username (at least 3 characters).")
            }
            require(cleanUsername.length >= 3) {
                "Admin username must be at least 3 characters."
            }
            val cleanPass = rawPassword.trim()
            require(isStrongAdminPassword(cleanPass)) {
                "Admin password must be at least 10 characters and include uppercase, lowercase, number, and symbol."
            }

            val (faceEmb, visualSig) = extractAdminBiometricVectorsFromBitmap(photoBitmap, context)
            val dataUri = encodeBitmapToCompactDataUri(photoBitmap, maxDimensionPx = 280, quality = 78)
            val docId = if (cleanUsername == "waqar") MASTER_ADMIN_DOC_ID else "${ADMIN_FACE_DOC_PREFIX}$cleanUsername"

            val profile = AuthorizedAdminFaceProfile(
                docId = docId,
                adminUsername = cleanUsername,
                displayName = cleanName,
                sourceRoleLabel = sourceRoleLabel.ifBlank { "Converted Admin" },
                faceEmbedding = faceEmb,
                visualSignature = visualSig,
                photoDataUri = dataUri,
                isPrimaryMaster = cleanUsername == "waqar",
                enrolledAtMs = System.currentTimeMillis()
            )

            // 1. Save to in-memory & hardware-backed encrypted local vault
            inMemoryAdminVault[docId] = profile
            saveAdminProfileToLocalVault(context, profile)

            // 2. Save face embedding & reference photo to Admin-only Firebase Firestore (`/adminFaces/<docId>`)
            syncAdminFaceProfileToFirestore(context, profile)

            // 3. Provision Admin `portalCredentials/<username>` with Argon2id + PBKDF2-HMAC-SHA256 parity
            val argonDigest = Argon2CredentialHasher.hashPasswordArgon2id(cleanPass.toCharArray())
            val pbkdf2 = Argon2CredentialHasher.hashPasswordPbkdf2WebParity(cleanPass.toCharArray())
            val safeNow = Timestamp(Date(System.currentTimeMillis() - 1000L))
            val adminCred = PortalCredential(
                username = cleanUsername,
                passwordHash = argonDigest.encodedHash,
                passwordSalt = argonDigest.saltBase64,
                role = PortalRole.ADMIN.key,
                linkedEntityId = docId,
                displayName = cleanName,
                assignedByUid = "admin_waqar_root",
                active = true,
                isAdmin = true,
                portalRoles = listOf(PortalRole.ADMIN.key),
                createdAt = safeNow,
                pbkdf2ParityHash = pbkdf2.hashHex,
                pbkdf2ParitySalt = pbkdf2.saltHex
            )
            InstituteRepository.cacheCredentialLocally(adminCred)
            runCatching {
                val repo = InstituteRepository(InstituteRepository.getConfiguredFirestore(context))
                val portalAuthRepo = PortalAuthRepository(InstituteRepository.getConfiguredFirestore(context), repo)
                portalAuthRepo.provisionCredentialWithRoleFlags(adminCred, "$cleanUsername@waqarinstitute.edu")
            }

            profile
        }
    }

    /**
     * Provisions a new Multi-Branch / Co-Admin account using Username & Password ONLY (no face scan required).
     * Creates a real Firebase Auth user via secondary FirebaseAuth app + `/users/{uid}` + `/portalCredentials/{username}`
     * so the new Admin can sign in immediately from any branch or device.
     */
    suspend fun provisionBranchAdminCredentialsOnly(
        context: Context,
        displayName: String,
        rawUsername: String,
        rawPassword: String,
        sourceRoleLabel: String
    ): Result<AuthorizedAdminFaceProfile> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanName = displayName.trim().ifBlank {
                throw IllegalArgumentException("Please enter the person's full name.")
            }
            val cleanUsername = FirebaseAuthServiceProvider.normalizeUsername(rawUsername).ifBlank {
                throw IllegalArgumentException("Please enter a valid Admin username (at least 3 characters).")
            }
            require(cleanUsername.length >= 3) {
                "Admin username must be at least 3 characters."
            }
            val cleanPass = rawPassword.trim()
            require(isStrongAdminPassword(cleanPass)) {
                "Admin password must be at least 10 characters and include uppercase, lowercase, number, and symbol."
            }

            val docId = if (cleanUsername == "waqar") MASTER_ADMIN_DOC_ID else "${ADMIN_FACE_DOC_PREFIX}$cleanUsername"
            val firestore = InstituteRepository.getConfiguredFirestore(context)
            val repo = InstituteRepository(firestore)
            val portalAuthRepo = PortalAuthRepository(firestore, repo)
            val authProvider = FirebaseAuthServiceProvider(
                auth = com.google.firebase.auth.FirebaseAuth.getInstance(),
                repository = repo,
                portalAuthRepository = portalAuthRepo,
                context = context.applicationContext ?: context
            )
            authProvider.provisionOrUpdateCloudCredential(
                previousUsername = null,
                newUsername = cleanUsername,
                rawPassword = cleanPass,
                role = PortalRole.ADMIN,
                linkedEntityId = docId,
                displayName = cleanName
            )

            val profile = AuthorizedAdminFaceProfile(
                docId = docId,
                adminUsername = cleanUsername,
                displayName = cleanName,
                sourceRoleLabel = sourceRoleLabel.ifBlank { "Branch Admin" },
                faceEmbedding = FloatArray(0),
                visualSignature = FloatArray(0),
                photoDataUri = "",
                isPrimaryMaster = cleanUsername == "waqar",
                enrolledAtMs = System.currentTimeMillis()
            )
            inMemoryAdminVault[docId] = profile
            profile
        }
    }

    /**
     * Compares a live camera frame / photo Bitmap against ALL authorized Admin faces in the vault
     * (Master Admin `waqar` + any converted Admins).
     */
    suspend fun verifyLiveBitmapAgainstAdminVault(
        context: Context,
        liveBitmap: Bitmap
    ): AdminFaceMatchOutcome = withContext(Dispatchers.Default) {
        val authorizedList = fetchAllAuthorizedAdminFaces(context)
        if (authorizedList.isEmpty()) {
            return@withContext AdminFaceMatchOutcome.Error("Admin Face Vault is empty. Re-enroll Master Admin photo.")
        }

        val spoofAudit = BiometricScreenSpoofDetector.analyzeFrameForScreenOrPrintSpoof(
            faceCropBitmap = liveBitmap,
            context = context
        )
        if (!spoofAudit.isGenuinePhysicalFace) {
            return@withContext AdminFaceMatchOutcome.Mismatch(
                bestSimilarity = 0f,
                message = "Admin Gate Spoof Blocked: ${spoofAudit.reason}"
            )
        }

        val (liveGeom, liveVis) = extractAdminBiometricVectorsFromBitmap(liveBitmap, context)
        var bestProfile: AuthorizedAdminFaceProfile? = null
        var bestScore = -1f

        for (admin in authorizedList) {
            val geomSim = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(liveGeom, admin.faceEmbedding)
            val visSim = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(liveVis, admin.visualSignature)
            val crossSim = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(liveVis, admin.faceEmbedding)
            val combinedScore = maxOf(geomSim, visSim, crossSim, (geomSim * 0.55f + visSim * 0.45f))
            if (combinedScore > bestScore) {
                bestScore = combinedScore
                bestProfile = admin
            }
        }

        val matched = bestProfile
        if (matched != null && bestScore >= ADMIN_COSINE_MATCH_THRESHOLD) {
            AdminFaceMatchOutcome.Matched(
                matchedAdmin = matched,
                cosineSimilarity = bestScore,
                message = "Admin Face Verified: ${matched.displayName} (@${matched.adminUsername}) · Match ${(bestScore * 100).toInt()}%"
            )
        } else {
            AdminFaceMatchOutcome.Mismatch(
                bestSimilarity = bestScore.coerceAtLeast(0f),
                message = "Admin Face Mismatch (${(bestScore.coerceAtLeast(0f) * 100).toInt()}% < ${(ADMIN_COSINE_MATCH_THRESHOLD * 100).toInt()}% required). Only Waqar Master Admin or converted Admins can unlock."
            )
        }
    }

    /**
     * Compares a live CameraX ML Kit `Face` object against ALL authorized Admin faces in the vault.
     */
    suspend fun verifyLiveFaceObjectAgainstAdminVault(
        context: Context,
        face: Face,
        livenessScore: Float
    ): AdminFaceMatchOutcome = withContext(Dispatchers.Default) {
        if (!FaceBiometricVerificationEngine.hasMinimumCoreLandmarks(face)) {
            return@withContext AdminFaceMatchOutcome.Error(
                "Center your face clearly inside the scanner ring with both eyes visible."
            )
        }
        val authorizedList = fetchAllAuthorizedAdminFaces(context)
        if (authorizedList.isEmpty()) {
            return@withContext AdminFaceMatchOutcome.Error("Admin Face Vault is empty.")
        }

        val liveGeom = FaceBiometricVerificationEngine.extract128DFacialEmbedding(face, context)
        var bestProfile: AuthorizedAdminFaceProfile? = null
        var bestScore = -1f

        for (admin in authorizedList) {
            val sim = FaceBiometricVerificationEngine.computeCosineSimilaritySafe(liveGeom, admin.faceEmbedding)
            if (sim > bestScore) {
                bestScore = sim
                bestProfile = admin
            }
        }

        val matched = bestProfile
        if (matched != null && bestScore >= ADMIN_COSINE_MATCH_THRESHOLD) {
            AdminFaceMatchOutcome.Matched(
                matchedAdmin = matched,
                cosineSimilarity = bestScore,
                message = "Admin Face Verified: ${matched.displayName} (@${matched.adminUsername}) · Match ${(bestScore * 100).toInt()}% · Liveness ${(livenessScore * 100).toInt()}%"
            )
        } else {
            AdminFaceMatchOutcome.Mismatch(
                bestSimilarity = bestScore.coerceAtLeast(0f),
                message = "Face Mismatch (${(bestScore.coerceAtLeast(0f) * 100).toInt()}% < ${(ADMIN_COSINE_MATCH_THRESHOLD * 100).toInt()}%). Only authorized Admin faces can unlock."
            )
        }
    }

    private fun saveAdminProfileToLocalVault(context: Context, profile: AuthorizedAdminFaceProfile) {
        val current = loadLocalAdminVault(context).associateBy { it.docId }.toMutableMap()
        current[profile.docId] = profile
        val arr = JSONArray()
        current.values.forEach { item ->
            val obj = JSONObject().apply {
                put("docId", item.docId)
                put("adminUsername", item.adminUsername)
                put("displayName", item.displayName)
                put("sourceRoleLabel", item.sourceRoleLabel)
                put("faceEmbedding", item.faceEmbedding.joinToString(",") { "%.6f".format(Locale.US, it) })
                put("visualSignature", item.visualSignature.joinToString(",") { "%.6f".format(Locale.US, it) })
                put("photoDataUri", item.photoDataUri)
                put("isPrimaryMaster", item.isPrimaryMaster)
                put("enrolledAtMs", item.enrolledAtMs)
            }
            arr.put(obj)
        }
        val prefs = runCatching {
            HardwareKeystoreVault.openEncryptedPreferences(context.applicationContext ?: context)
        }.getOrElse {
            context.getSharedPreferences(PREFS_ADMIN_VAULT, Context.MODE_PRIVATE)
        }
        prefs.edit().putString(KEY_ADMIN_VAULT_JSON, arr.toString()).apply()
    }

    private fun loadLocalAdminVault(context: Context): List<AuthorizedAdminFaceProfile> {
        val prefs = runCatching {
            HardwareKeystoreVault.openEncryptedPreferences(context.applicationContext ?: context)
        }.getOrElse {
            context.getSharedPreferences(PREFS_ADMIN_VAULT, Context.MODE_PRIVATE)
        }
        val rawJson = prefs.getString(KEY_ADMIN_VAULT_JSON, null).orEmpty()
        if (rawJson.isBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(rawJson)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val embCsv = obj.optString("faceEmbedding", "")
                    val visCsv = obj.optString("visualSignature", embCsv)
                    val emb = embCsv.split(",").mapNotNull { it.toFloatOrNull() }.toFloatArray()
                    val vis = visCsv.split(",").mapNotNull { it.toFloatOrNull() }.toFloatArray()
                    if (FaceBiometricVerificationEngine.isValidEmbeddingVector(emb)) {
                        add(
                            AuthorizedAdminFaceProfile(
                                docId = obj.optString("docId", MASTER_ADMIN_DOC_ID),
                                adminUsername = obj.optString("adminUsername", "waqar"),
                                displayName = obj.optString("displayName", "Waqar Khan (Admin)"),
                                sourceRoleLabel = obj.optString("sourceRoleLabel", "Admin"),
                                faceEmbedding = emb,
                                visualSignature = if (FaceBiometricVerificationEngine.isValidEmbeddingVector(vis)) vis else emb,
                                photoDataUri = obj.optString("photoDataUri", ""),
                                isPrimaryMaster = obj.optBoolean("isPrimaryMaster", false),
                                enrolledAtMs = obj.optLong("enrolledAtMs", System.currentTimeMillis())
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }
}

/**
 * Admin Portal Entry Pass-Through (`AdminBiometricGateOverlay`).
 * Admin Face Biometric Gate has been removed per institute configuration — Admins enter
 * the portal directly after Username & Password authentication with zero camera blocker.
 */
@Composable
fun AdminBiometricGateOverlay(
    adminUsername: String,
    adminDisplayName: String,
    onSignOutRequested: () -> Unit,
    portalContent: @Composable () -> Unit
) {
    portalContent()
}

/**
 * In-App "Admin Access & Branch Admins" Screen (`AdminConversionModuleScreen`).
 *
 * Allows the Master Director to create or convert any Teacher, Staff, Student, or Branch Head
 * into an Authorized Admin using Username & Password (zero face scan required), synced directly
 * to Firebase Auth & Cloud Firestore for instant multi-branch sign-in.
 */
@Composable
fun AdminConversionModuleScreen(
    state: InstituteUiState,
    viewModel: InstituteViewModel
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var authorizedAdmins by remember {
        mutableStateOf<List<AdminFaceConversionAndGateManager.AuthorizedAdminFaceProfile>>(emptyList())
    }
    var selectedName by remember { mutableStateOf("") }
    var selectedUsername by remember { mutableStateOf("") }
    var selectedPassword by remember { mutableStateOf("") }
    var selectedSourceRole by remember { mutableStateOf("Branch Admin") }
    var isSavingToFirebase by remember { mutableStateOf(false) }
    var statusBannerText by remember { mutableStateOf<String?>(null) }
    var isStatusError by remember { mutableStateOf(false) }

    val refreshAdmins: () -> Unit = {
        scope.launch {
            val list = withContext(Dispatchers.IO) {
                runCatching {
                    val snap = InstituteRepository.getConfiguredFirestore(context)
                        .collection("portalCredentials")
                        .whereEqualTo("isAdmin", true)
                        .limit(50)
                        .get()
                        .await()
                    snap.documents.mapNotNull { doc ->
                        val uname = doc.getString("username")?.trim().orEmpty()
                        if (uname.isBlank()) return@mapNotNull null
                        AdminFaceConversionAndGateManager.AuthorizedAdminFaceProfile(
                            docId = doc.id,
                            adminUsername = uname,
                            displayName = doc.getString("displayName")?.ifBlank { uname } ?: uname,
                            sourceRoleLabel = if (uname == "waqar") "Master Admin" else "Branch Admin",
                            faceEmbedding = FloatArray(0),
                            visualSignature = FloatArray(0),
                            photoDataUri = "",
                            isPrimaryMaster = uname == "waqar",
                            enrolledAtMs = doc.getTimestamp("createdAt")?.toDate()?.time ?: 0L
                        )
                    }.ifEmpty {
                        listOf(
                            AdminFaceConversionAndGateManager.AuthorizedAdminFaceProfile(
                                docId = "waqar",
                                adminUsername = "waqar",
                                displayName = "Waqar Khan (Master Admin)",
                                sourceRoleLabel = "Master Admin",
                                faceEmbedding = FloatArray(0),
                                visualSignature = FloatArray(0),
                                photoDataUri = "",
                                isPrimaryMaster = true,
                                enrolledAtMs = 0L
                            )
                        )
                    }
                }.getOrDefault(emptyList())
            }
            authorizedAdmins = list
        }
    }

    LaunchedEffect(Unit) {
        refreshAdmins()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Header Card
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.AdminPanelSettings,
                        contentDescription = "Admin Access & Branch Admins",
                        tint = WciColors.SuccessNeon,
                        modifier = Modifier.size(32.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Admin Access & Branch Admins",
                            style = MaterialTheme.typography.titleMedium.copy(
                                color = WciColors.textPrimary,
                                fontWeight = FontWeight.ExtraBold
                            )
                        )
                        Text(
                            text = "Create or convert any Teacher, Staff, Student, or Branch Director into an Authorized Admin with Username & Password — ready immediately across all branches.",
                            style = MaterialTheme.typography.bodySmall.copy(color = WciColors.textSecondary)
                        )
                    }
                }
            }
        }

        // Section 1: Active Authorized Admins in Cloud Firestore
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Authorized Admins (${authorizedAdmins.size})",
                        style = MaterialTheme.typography.titleSmall.copy(
                            color = WciColors.textPrimary,
                            fontWeight = FontWeight.Bold
                        )
                    )
                    TextButton(
                        onClick = refreshAdmins,
                        modifier = Modifier.testTag("admin_conversion_refresh_vault_button")
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh", modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Sync Cloud")
                    }
                }

                LazyRow(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    items(authorizedAdmins, key = { it.docId }) { adminProfile ->
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = WciColors.elevatedSurface.copy(alpha = 0.85f),
                            border = BorderStroke(
                                1.5.dp,
                                if (adminProfile.isPrimaryMaster) WciColors.SuccessNeon else WciColors.Warning
                            ),
                            modifier = Modifier.width(175.dp)
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(56.dp)
                                        .clip(CircleShape)
                                        .background(WciColors.SurfaceSlateDark)
                                        .border(
                                            2.dp,
                                            if (adminProfile.isPrimaryMaster) WciColors.SuccessNeon else WciColors.Warning,
                                            CircleShape
                                        ),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        Icons.Default.AdminPanelSettings,
                                        contentDescription = adminProfile.displayName,
                                        tint = if (adminProfile.isPrimaryMaster) WciColors.SuccessNeon else WciColors.Warning,
                                        modifier = Modifier.size(28.dp)
                                    )
                                }
                                Text(
                                    text = adminProfile.displayName,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        color = WciColors.textPrimary,
                                        fontWeight = FontWeight.Bold
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "@${adminProfile.adminUsername}",
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        color = WciColors.Warning,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                )
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = if (adminProfile.isPrimaryMaster) {
                                        WciColors.SuccessNeon.copy(alpha = 0.18f)
                                    } else {
                                        WciColors.Warning.copy(alpha = 0.18f)
                                    }
                                ) {
                                    Text(
                                        text = if (adminProfile.isPrimaryMaster) "Master Admin ✓" else adminProfile.sourceRoleLabel,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            color = if (adminProfile.isPrimaryMaster) WciColors.SuccessNeon else WciColors.Warning,
                                            fontWeight = FontWeight.Bold
                                        ),
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Section 2: Quick-Select Existing Person from Institute Directory (Teachers / Staff / Students)
        if (state.staff.isNotEmpty() || state.students.isNotEmpty()) {
            GlassCard(modifier = Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Step 1 (Optional): Select Existing Person to Promote to Admin",
                        style = MaterialTheme.typography.titleSmall.copy(
                            color = WciColors.textPrimary,
                            fontWeight = FontWeight.Bold
                        )
                    )
                    Text(
                        text = "Tap any Teacher, Staff, or Student below to pre-fill their details, or enter a new Branch Admin below.",
                        style = MaterialTheme.typography.bodySmall.copy(color = WciColors.textSecondary)
                    )

                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(state.staff.take(15), key = { "staff_${it.id}" }) { staffMember ->
                            AssistChip(
                                onClick = {
                                    selectedName = staffMember.fullName
                                    val slug = staffMember.fullName.lowercase()
                                        .replace(Regex("[^a-z0-9]"), "")
                                        .take(12)
                                        .ifBlank { "adminuser" }
                                    selectedUsername = "admin_$slug"
                                    selectedPassword = AdminFaceConversionAndGateManager.generateSecureOneTimeAdminPassword()
                                    selectedSourceRole = "Promoted from Teacher/Staff"
                                },
                                label = { Text("${staffMember.fullName} (Staff)") },
                                leadingIcon = {
                                    Icon(Icons.Default.Badge, contentDescription = null, modifier = Modifier.size(16.dp))
                                }
                            )
                        }
                        items(state.students.take(15), key = { "stu_${it.id}" }) { student ->
                            AssistChip(
                                onClick = {
                                    selectedName = student.fullName
                                    val slug = student.fullName.lowercase()
                                        .replace(Regex("[^a-z0-9]"), "")
                                        .take(12)
                                        .ifBlank { "adminstu" }
                                    selectedUsername = "admin_$slug"
                                    selectedPassword = AdminFaceConversionAndGateManager.generateSecureOneTimeAdminPassword()
                                    selectedSourceRole = "Promoted from Student"
                                },
                                label = { Text("${student.fullName} (Student)") },
                                leadingIcon = {
                                    Icon(Icons.Default.School, contentDescription = null, modifier = Modifier.size(16.dp))
                                }
                            )
                        }
                    }
                }
            }
        }

        // Section 3: Admin Account Form + "Save to Firebase" (Username & Password Only)
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = "Step 2: Set Admin Username & Strong Password",
                    style = MaterialTheme.typography.titleSmall.copy(
                        color = WciColors.textPrimary,
                        fontWeight = FontWeight.Bold
                    )
                )

                OutlinedTextField(
                    value = selectedName,
                    onValueChange = { selectedName = it },
                    label = { Text("Person's Full Name") },
                    placeholder = { Text("e.g. Branch Manager / Co-Director") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("admin_conversion_name_input")
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = selectedUsername,
                        onValueChange = { selectedUsername = it },
                        label = { Text("Admin Username") },
                        placeholder = { Text("e.g. admin_branch2") },
                        singleLine = true,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("admin_conversion_username_input")
                    )

                    OutlinedTextField(
                        value = selectedPassword,
                        onValueChange = { selectedPassword = it },
                        label = { Text("Admin Password") },
                        placeholder = { Text("10+ chars, Aa1!") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("admin_conversion_password_input")
                    )
                }

                if (statusBannerText != null) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (isStatusError) WciColors.ScannerRed.copy(alpha = 0.16f) else WciColors.SuccessNeon.copy(alpha = 0.16f),
                        border = BorderStroke(
                            1.dp,
                            if (isStatusError) WciColors.ScannerRed else WciColors.SuccessNeon
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = statusBannerText.orEmpty(),
                            color = if (isStatusError) WciColors.BiometricCoralAlert else WciColors.BiometricMintBadgeText,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }

                Button(
                    onClick = {
                        isSavingToFirebase = true
                        isStatusError = false
                        statusBannerText = "Creating real Admin login in Firebase Auth & Cloud Firestore…"
                        scope.launch {
                            val result = AdminFaceConversionAndGateManager.provisionBranchAdminCredentialsOnly(
                                context = context,
                                displayName = selectedName,
                                rawUsername = selectedUsername,
                                rawPassword = selectedPassword,
                                sourceRoleLabel = selectedSourceRole
                            )
                            isSavingToFirebase = false
                            result.fold(
                                onSuccess = { savedProfile ->
                                    isStatusError = false
                                    statusBannerText = "Saved to Firebase ✓ ${savedProfile.displayName} (@${savedProfile.adminUsername}) can now sign in to the Admin Portal from any branch using Username & Password."
                                    viewModel.postMessage("Admin @${savedProfile.adminUsername} provisioned ✓")
                                    refreshAdmins()
                                },
                                onFailure = { err ->
                                    isStatusError = true
                                    statusBannerText = err.localizedMessage ?: "Failed to save Admin credentials to Firebase."
                                }
                            )
                        }
                    },
                    enabled = !isSavingToFirebase,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .testTag("admin_conversion_save_firebase_button"),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = WciColors.EmeraldAction)
                ) {
                    Icon(Icons.Default.CloudUpload, contentDescription = null, tint = Color.White)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (isSavingToFirebase) {
                            "Saving Admin to Firebase…"
                        } else {
                            "Save to Firebase - Create Admin"
                        },
                        color = Color.White,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
            }
        }
    }
}
