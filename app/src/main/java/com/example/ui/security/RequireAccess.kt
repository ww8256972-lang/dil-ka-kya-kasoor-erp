package com.example.ui.security

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.institute.security.SecurityKit

/**
 * Deterministic Role-Based Access Control (RBAC) & OpenFGA policy evaluation engine.
 * Pure-logic core for fail-closed authorization checks and adversarial testability.
 */
object RequireAccessPolicy {

    fun evaluateAccess(
        userRole: String?,
        requiredRole: String?,
        isSessionActive: Boolean = true,
        isRevoked: Boolean = false,
        openFgaAllowed: Boolean? = null
    ): Boolean {
        // 1. Unauthenticated, expired, or revoked sessions ALWAYS fail closed
        if (!isSessionActive || isRevoked) return false
        if (userRole.isNullOrBlank()) return false

        val cleanUserRole = userRole.trim().lowercase()
        val cleanReqRole = requiredRole?.trim()?.lowercase()

        // 2. OpenFGA policy evaluation when provided
        if (openFgaAllowed != null && !openFgaAllowed) {
            return false // Denied by OpenFGA gateway
        }

        // 3. Admin has institutional superuser access
        if (cleanUserRole == "admin") {
            return openFgaAllowed ?: true
        }

        // 4. Specific role matching
        if (!cleanReqRole.isNullOrBlank()) {
            return cleanUserRole == cleanReqRole && (openFgaAllowed ?: true)
        }

        // 5. Default fail-closed if no requiredRole and no OpenFGA confirmation
        return openFgaAllowed ?: false
    }
}

/**
 * Fail-Closed Jetpack Compose UI authorization gate.
 * Ensures UI affordances cannot be bypassed by default-true flags, null roles, or revoked sessions.
 */
@Composable
fun RequireAccess(
    relation: String,
    obj: String,
    userRole: String? = null,
    isSessionActive: Boolean = true,
    denied: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    var allowed by remember(relation, obj, userRole, isSessionActive) { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(relation, obj, userRole, isSessionActive) {
        if (!isSessionActive || (userRole != null && userRole.isBlank())) {
            allowed = false
            return@LaunchedEffect
        }
        val fgaResult = if (SecurityKit.isInitialized()) {
            runCatching { SecurityKit.authz.can(relation, obj) }.getOrDefault(false)
        } else {
            false
        }
        allowed = RequireAccessPolicy.evaluateAccess(
            userRole = userRole,
            requiredRole = null,
            isSessionActive = isSessionActive,
            isRevoked = false,
            openFgaAllowed = fgaResult
        )
    }
    when (allowed) {
        true -> content()
        false -> denied()
        null -> denied() // FAIL-CLOSED while evaluating
    }
}
