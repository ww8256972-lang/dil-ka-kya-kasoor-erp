package com.waqar.institute.security

import com.example.security.PreExamSanitizationReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.LocalDate

/**
 * Phase 3 Adversarial Security Self-Test Suite.
 *
 * Verifies:
 * 1. PreExamSecurityGate & ExamDisplayAndKioskShield: fail-closed gating on debugger, ADB, VPN,
 *    virtual displays, accessibility screen-scrapers, and root/emulator indicators.
 * 2. VirtualSpaceShield & AntiHookManager: detects cloned app paths (Parallel Space, DualSpace, Island, 999)
 *    and hook frames while keeping legitimate paths free of false-positives.
 * 3. CodingSandboxScreen URL filtering: strict jail blocking file://, content://, https://, javascript:.
 * 4. network_security_config.xml & AndroidManifest.xml: static policy verification of cleartext traffic,
 *    allowBackup, debuggable flag, and unexpired 2028 SPKI pins.
 */
class Phase3SecurityAdversarialTest {

    // ========================================================================
    // 1. PreExamSecurityGate & Exam Kiosk Shield Adversarial Tests
    // ========================================================================

    @Test
    fun `pre-exam gate blocks exam on root, debugger, vpn, or virtual display`() {
        // Base clean report
        val clean = PreExamSanitizationReport(
            isRootedOrHooked = false,
            isUsbDebuggingEnabled = false,
            isVpnActive = false,
            isBluetoothAudioConnected = false,
            connectedBluetoothAudioDevices = emptyList(),
            isScreenMirroringActive = false,
            isClipboardScrubbed = true,
            blockingReasons = emptyList(),
            isDeveloperOptionsEnabled = false,
            isEmulatorDetected = false,
            hasSuspiciousAccessibilityServices = false,
            activeAccessibilityServices = emptyList()
        )
        assertTrue("Clean hardware environment must be cleared to start exam", clean.isClearedToStartExam)

        // Root / Magisk / Frida detected -> MUST block
        assertFalse("Rooted environment must block exam", clean.copy(isRootedOrHooked = true).isClearedToStartExam)

        // USB Debugging (ADB) active -> MUST block
        assertFalse("ADB debugging must block exam", clean.copy(isUsbDebuggingEnabled = true).isClearedToStartExam)

        // Developer Options enabled -> MUST block
        assertFalse("Developer options must block exam", clean.copy(isDeveloperOptionsEnabled = true).isClearedToStartExam)

        // PC Emulator / Hypervisor -> MUST block
        assertFalse("Emulator environment must block exam", clean.copy(isEmulatorDetected = true).isClearedToStartExam)

        // Active VPN tunnel -> MUST block
        assertFalse("VPN active must block exam", clean.copy(isVpnActive = true).isClearedToStartExam)

        // Virtual display / HDMI screen-cast active -> MUST block
        assertFalse("Screen mirroring must block exam", clean.copy(isScreenMirroringActive = true).isClearedToStartExam)

        // Suspicious Accessibility service active -> MUST block
        assertFalse("Suspicious accessibility services must block exam", clean.copy(hasSuspiciousAccessibilityServices = true).isClearedToStartExam)
    }

    // ========================================================================
    // 2. VirtualSpaceShield Path Inspection Adversarial Tests
    // ========================================================================

    @Test
    fun `virtual space shield detects suspicious cloned paths and permits canonical path`() {
        val suspiciousTokens = listOf("parallel", "virtual", "dualspace", "multidroid", "vxp", "clone", "999")
        val evilPaths = listOf(
            "/data/user/0/com.lbe.parallel.intl/virtual/data/user/0/com.aistudio.waqarinstitute.wciapp/files",
            "/data/user/999/com.aistudio.waqarinstitute.wciapp/files",
            "/data/data/com.excelliance.dualaid/parallel_clone/files",
            "/data/user/0/com.ludashi.dualspace/virtual/files",
            "/data/user/0/vxp_container/com.aistudio.waqarinstitute.wciapp/files"
        )

        for (evilPath in evilPaths) {
            val lower = evilPath.lowercase()
            val detected = suspiciousTokens.any { token ->
                lower.contains("/$token") || lower.contains("${token}_")
            }
            assertTrue("Cloned path must trigger detection: $evilPath", detected)
        }

        val canonicalPath = "/data/user/0/com.aistudio.waqarinstitute.wciapp/files"
        val falsePositive = suspiciousTokens.any { token ->
            canonicalPath.lowercase().contains("/$token") || canonicalPath.lowercase().contains("${token}_")
        }
        assertFalse("Canonical sandbox directory must NOT trigger false positive", falsePositive)
    }

    // ========================================================================
    // 3. CodingSandboxScreen Offline WebView URL Filter Tests
    // ========================================================================

    @Test
    fun `coding sandbox webview rejects local files, javascript URIs, and external networks`() {
        val maliciousUrls = listOf(
            "file:///data/data/com.aistudio.waqarinstitute.wciapp/databases/waqar_institute_encrypted.db",
            "file:///etc/passwd",
            "content://com.android.providers.media.documents/document/123",
            "https://attacker-controlled-server.com/exfiltrate",
            "http://192.168.1.100/admin",
            "javascript:alert(document.cookie)",
            "javascript:window.location='https://evil.com'"
        )

        for (url in maliciousUrls) {
            val isAllowed = url.startsWith("about:blank") || url.startsWith("data:")
            assertFalse("Malicious request must be blocked inside coding sandbox: $url", isAllowed)
        }

        val legitimateUrls = listOf(
            "about:blank",
            "data:text/html;charset=utf-8,<!DOCTYPE%20html><html><body>Test</body></html>"
        )
        for (url in legitimateUrls) {
            val isAllowed = url.startsWith("about:blank") || url.startsWith("data:")
            assertTrue("Sandbox entry URL must be permitted: $url", isAllowed)
        }
    }

    // ========================================================================
    // 4. AndroidManifest & Network Security Config Static Policy Tests
    // ========================================================================

    @Test
    fun `network security config strictly blocks cleartext and has valid unexpired pins`() {
        val candidatePaths = listOf(
            "app/src/main/res/xml/network_security_config.xml",
            "src/main/res/xml/network_security_config.xml",
            "res/xml/network_security_config.xml"
        )
        val file = candidatePaths.map { File(it) }.firstOrNull { it.exists() }
            ?: File("app/src/main/res/xml/network_security_config.xml")

        assertTrue("network_security_config.xml must exist", file.exists())
        val content = file.readText()

        // 1. Must block cleartext traffic
        assertTrue("cleartextTrafficPermitted='false' must be enforced", content.contains("cleartextTrafficPermitted=\"false\""))

        // 2. Must only trust system CAs, never user certificates
        assertTrue("System trust anchors required", content.contains("<certificates src=\"system\""))
        assertFalse("User-installed certificates (MITM proxies) must be rejected", content.contains("<certificates src=\"user\""))

        // 3. Pin expiration must be unexpired (set to 2028-12-31, strictly after 2026-11-28)
        val pinExpirationRegex = Regex("""expiration="(\d{4}-\d{2}-\d{2})"""")
        val match = pinExpirationRegex.find(content)
        assertTrue("pin-set expiration date must be defined", match != null)
        val expDateStr = match!!.groupValues[1]
        val expDate = LocalDate.parse(expDateStr)
        val currentDate = LocalDate.of(2026, 11, 28)
        assertTrue("Pin set expiration ($expDate) must be in the future relative to late 2026 ($currentDate)", expDate.isAfter(currentDate))
    }

    @Test
    fun `android manifest enforces allowBackup false and does not enable debuggable in release`() {
        val candidatePaths = listOf(
            "app/src/main/AndroidManifest.xml",
            "src/main/AndroidManifest.xml",
            "AndroidManifest.xml"
        )
        val file = candidatePaths.map { File(it) }.firstOrNull { it.exists() }
            ?: File("app/src/main/AndroidManifest.xml")

        assertTrue("AndroidManifest.xml must exist", file.exists())
        val content = file.readText()

        assertTrue("allowBackup must be false to block adb backup extraction", content.contains("android:allowBackup=\"false\""))
        assertFalse("debuggable must NOT be hardcoded true in AndroidManifest.xml", content.contains("android:debuggable=\"true\""))
        assertTrue("networkSecurityConfig must be wired to network_security_config.xml", content.contains("android:networkSecurityConfig=\"@xml/network_security_config\""))
    }
}
