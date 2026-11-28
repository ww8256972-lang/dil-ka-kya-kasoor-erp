package com.example.security

import android.content.Context
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.functions.FirebaseFunctions
import kotlinx.coroutines.tasks.await

/**
 * Client for the server-authoritative 12-digit Student Registration Number allocator.
 * Always calls the Cloud Function; never generates numbers locally.
 */
object StudentRegistrationNumberClient {
    private const val FUNCTION_NAME = "issueStudentRegistrationNumber"

    suspend fun allocate(context: Context): String {
        val functions = FirebaseFunctions.getInstance("asia-east1")
        val result = functions
            .getHttpsCallable(FUNCTION_NAME)
            .call(emptyMap<String, Any>())
            .await()
        val data = result.data as? Map<*, *> ?: throw IllegalStateException("Empty response")
        val regNo = data["registrationNumber"]?.toString()?.trim().orEmpty()
        require(regNo.matches(Regex("^\\d{12}$"))) {
            "Server returned invalid registration number: $regNo"
        }
        return regNo
    }
}
