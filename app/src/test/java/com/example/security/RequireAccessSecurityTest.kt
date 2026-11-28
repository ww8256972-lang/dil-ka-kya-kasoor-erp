package com.example.security

import com.example.ui.security.RequireAccessPolicy
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Adversarial defensive security tests for RequireAccess & role-based access control.
 * Verifies:
 * 1. Unauthenticated user (null/empty userRole) MUST be denied access.
 * 2. Wrong role (student trying to access admin resource) MUST be denied access.
 * 3. Revoked or expired session (isSessionActive = false, isRevoked = true) MUST be denied access.
 * 4. OpenFGA negative result (openFgaAllowed = false) MUST be denied access.
 * 5. Admin superuser receives institutional command access when session is active.
 * 6. Explicit role match allows access when active and authorized.
 */
class RequireAccessSecurityTest {

    @Test
    fun `unauthenticated access attempt fails closed`() {
        // Null role
        assertFalse("Null role must deny access",
            RequireAccessPolicy.evaluateAccess(
                userRole = null,
                requiredRole = "admin",
                isSessionActive = true
            )
        )

        // Blank role
        assertFalse("Blank role must deny access",
            RequireAccessPolicy.evaluateAccess(
                userRole = "   ",
                requiredRole = "student",
                isSessionActive = true
            )
        )

        // Empty string
        assertFalse("Empty string role must deny access",
            RequireAccessPolicy.evaluateAccess(
                userRole = "",
                requiredRole = "teacher",
                isSessionActive = true
            )
        )
    }

    @Test
    fun `wrong role access attempt fails closed`() {
        // Student attempting Admin resource
        assertFalse("Student attempting Admin access must be denied",
            RequireAccessPolicy.evaluateAccess(
                userRole = "student",
                requiredRole = "admin",
                isSessionActive = true
            )
        )

        // Parent attempting Teacher classroom
        assertFalse("Parent attempting Teacher access must be denied",
            RequireAccessPolicy.evaluateAccess(
                userRole = "parent",
                requiredRole = "teacher",
                isSessionActive = true
            )
        )

        // Student attempting Teacher grading
        assertFalse("Student attempting Teacher access must be denied",
            RequireAccessPolicy.evaluateAccess(
                userRole = "student",
                requiredRole = "teacher",
                isSessionActive = true
            )
        )
    }

    @Test
    fun `revoked or inactive session fails closed even with admin role`() {
        // Admin with inactive session
        assertFalse("Inactive session must deny access even for Admin",
            RequireAccessPolicy.evaluateAccess(
                userRole = "admin",
                requiredRole = "admin",
                isSessionActive = false
            )
        )

        // Admin with revoked session
        assertFalse("Revoked session must deny access even for Admin",
            RequireAccessPolicy.evaluateAccess(
                userRole = "admin",
                requiredRole = "admin",
                isSessionActive = true,
                isRevoked = true
            )
        )

        // Student with revoked session
        assertFalse("Revoked student session must deny access",
            RequireAccessPolicy.evaluateAccess(
                userRole = "student",
                requiredRole = "student",
                isSessionActive = true,
                isRevoked = true
            )
        )
    }

    @Test
    fun `OpenFGA denial overrides role match`() {
        // Teacher has teacher role, but OpenFGA says false for this specific classroom
        assertFalse("OpenFGA denial must override role match",
            RequireAccessPolicy.evaluateAccess(
                userRole = "teacher",
                requiredRole = "teacher",
                isSessionActive = true,
                isRevoked = false,
                openFgaAllowed = false
            )
        )

        // Admin with explicit OpenFGA denial
        assertFalse("Explicit OpenFGA denial must deny Admin",
            RequireAccessPolicy.evaluateAccess(
                userRole = "admin",
                requiredRole = "admin",
                isSessionActive = true,
                isRevoked = false,
                openFgaAllowed = false
            )
        )
    }

    @Test
    fun `authorized matching role with active session succeeds`() {
        assertTrue("Active student accessing student portal must succeed",
            RequireAccessPolicy.evaluateAccess(
                userRole = "student",
                requiredRole = "student",
                isSessionActive = true,
                isRevoked = false
            )
        )

        assertTrue("Active teacher accessing teacher portal must succeed",
            RequireAccessPolicy.evaluateAccess(
                userRole = "teacher",
                requiredRole = "teacher",
                isSessionActive = true,
                isRevoked = false
            )
        )

        assertTrue("Active admin accessing admin portal must succeed",
            RequireAccessPolicy.evaluateAccess(
                userRole = "admin",
                requiredRole = "admin",
                isSessionActive = true,
                isRevoked = false
            )
        )
    }
}
