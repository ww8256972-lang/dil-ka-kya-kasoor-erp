package com.example.data.firestore

import android.util.Log
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.firestore.FirebaseFirestoreException
import org.json.JSONArray
import org.json.JSONObject

enum class OperationType {
    CREATE, UPDATE, DELETE, LIST, GET, WRITE
}

data class FirestoreErrorInfo(
    val error: String,
    val operationType: String,
    val path: String?,
    val authInfo: AuthInfo
) {
    data class AuthInfo(
        val userId: String?,
        val email: String?,
        val emailVerified: Boolean?,
        val isAnonymous: Boolean?,
        val tenantId: String?,
        val providerInfo: List<ProviderInfo>
    )

    data class ProviderInfo(
        val providerId: String,
        val displayName: String?,
        val email: String?,
        val photoUrl: String?
    )

    fun toJsonString(): String {
        // PII-safe structured log: no email, display name, photo, uid, tenant, or provider identity.
        return JSONObject().apply {
            put("error", error.take(500))
            put("operationType", operationType)
            put("path", (path ?: "").take(300).ifBlank { JSONObject.NULL })
            put("authInfo", JSONObject().apply {
                put("userId", JSONObject.NULL)
                put("email", JSONObject.NULL)
                put("emailVerified", authInfo.emailVerified ?: JSONObject.NULL)
                put("isAnonymous", authInfo.isAnonymous ?: JSONObject.NULL)
                put("tenantId", JSONObject.NULL)
                put("providerInfo", JSONArray())
            })
        }.toString()
    }
}

class FirestoreOperationException(message: String, cause: Throwable) : Exception(message, cause)

fun handleFirestoreError(
    error: Throwable,
    operationType: OperationType,
    path: String?,
    auth: FirebaseAuth = FirebaseAuth.getInstance()
): Nothing {
    val currentUser = auth.currentUser
    val errorInfo = FirestoreErrorInfo(
        error = error.message ?: error.toString(),
        operationType = operationType.name.lowercase(),
        path = path,
        authInfo = FirestoreErrorInfo.AuthInfo(
            userId = currentUser?.uid,
            email = null, // redacted: never leak user email to logs/exceptions
            emailVerified = currentUser?.isEmailVerified,
            isAnonymous = currentUser?.isAnonymous,
            tenantId = currentUser?.tenantId,
            providerInfo = currentUser?.providerData?.map { profile ->
                FirestoreErrorInfo.ProviderInfo(
                    providerId = profile.providerId,
                    displayName = null, // redacted
                    email = null, // redacted
                    photoUrl = null // redacted
                )
            } ?: emptyList()
        )
    )

    val jsonPayload = errorInfo.toJsonString()
    Log.e("FirestoreError", jsonPayload)
    throw FirestoreOperationException(jsonPayload, error)
}

fun Throwable.isPermissionDenied(): Boolean {
    var curr: Throwable? = this
    while (curr != null) {
        if ((curr as? FirebaseFirestoreException)?.code ==
            FirebaseFirestoreException.Code.PERMISSION_DENIED
        ) {
            return true
        }
        curr = curr.cause
    }
    return false
}
