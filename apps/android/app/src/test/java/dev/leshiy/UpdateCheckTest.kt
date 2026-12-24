package dev.leshiy

import dev.leshiy.update.compareVersions
import dev.leshiy.update.offerUpdate
import dev.leshiy.update.parseAndroidTag
import dev.leshiy.update.parseSha256Sums
import dev.leshiy.update.pickLatestAndroidRelease
import dev.leshiy.update.selectApkAsset
import dev.leshiy.update.shouldAutoCheck
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateCheckTest {
    // --- tag parsing ---

    @Test
    fun `android tag parses to version`() {
        assertEquals("1.7.0", parseAndroidTag("android-v1.7.0"))
    }

    @Test
    fun `server and malformed tags are rejected`() {
        assertNull(parseAndroidTag("v1.7.0"))
        assertNull(parseAndroidTag("android-v1.7"))
        assertNull(parseAndroidTag("android-v1.7.0-rc1"))
        assertNull(parseAndroidTag("desktop-v1.7.0"))
    }

    // --- version compare ---

    @Test
    fun `numeric compare not lexicographic`() {
        assertTrue(compareVersions("1.10.0", "1.9.0") > 0)
        assertTrue(compareVersions("1.6.4", "1.7.0") < 0)
        assertEquals(0, compareVersions("1.7.0", "1.7.0"))
    }

    @Test
    fun `semver prerelease precedence orders below stable`() {
        assertTrue(compareVersions("2.0.0", "2.0.0-beta.1") > 0)
        assertTrue(compareVersions("2.0.0-beta.1", "2.0.0") < 0)
        assertTrue(compareVersions("2.0.0-beta.2", "2.0.0-beta.1") > 0)
        assertTrue(compareVersions("2.0.0-beta.10", "2.0.0-beta.2") > 0)
        assertTrue(compareVersions("2.0.0-rc.1", "2.0.0-beta.9") > 0)
        assertTrue(compareVersions("2.0.0-alpha.1", "2.0.0-beta.1") < 0)
        assertTrue(compareVersions("2.0.0-alpha", "2.0.0-alpha.1") < 0)
        assertTrue(compareVersions("2.0.0-1", "2.0.0-alpha") < 0)
        assertEquals(0, compareVersions("2.0.0-beta.1", "2.0.0-beta.1"))
        assertTrue(offerUpdate(current = "2.0.0-beta.1", candidate = "2.0.0", dismissed = null))
    }

    // --- asset selection ---

    @Test
    fun `prefers new naming, skips unsigned, falls back to legacy`() {
        assertEquals(
            "leshiy_v1.7.0.apk",
            selectApkAsset(listOf("SHA256SUMS", "leshiy_v1.7.0.apk"), "1.7.0"),
        )
        assertNull(selectApkAsset(listOf("SHA256SUMS", "leshiy_v1.7.0-unsigned.apk"), "1.7.0"))
        assertEquals(
            "app-release.apk",
            selectApkAsset(listOf("SHA256SUMS", "app-release.apk"), "1.7.0"),
        )
        assertNull(selectApkAsset(listOf("SHA256SUMS", "app-release-unsigned.apk"), "1.7.0"))
    }

    private val split = listOf(
        "SHA256SUMS",
        "leshiy_v1.14.0.apk",
        "leshiy_v1.14.0-arm64-v8a.apk",
        "leshiy_v1.14.0-armeabi-v7a.apk",
        "leshiy_v1.14.0-x86_64.apk",
    )

    @Test
    fun `picks the split apk for the device's preferred abi`() {
        assertEquals(
            "leshiy_v1.14.0-arm64-v8a.apk",
            selectApkAsset(split, "1.14.0", listOf("arm64-v8a", "armeabi-v7a", "armeabi")),
        )
        assertEquals("leshiy_v1.14.0-x86_64.apk", selectApkAsset(split, "1.14.0", listOf("x86_64", "x86")))
    }

    @Test
    fun `falls back to the universal apk, never another abi's split`() {
        assertEquals("leshiy_v1.14.0.apk", selectApkAsset(split, "1.14.0", listOf("riscv64")))
        assertEquals("leshiy_v1.14.0.apk", selectApkAsset(split, "1.14.0"))
        assertNull(selectApkAsset(split - "leshiy_v1.14.0.apk", "1.14.0", listOf("riscv64")))
        assertNull(selectApkAsset(listOf("leshiy_v1.14.0-arm64-v8a-unsigned.apk"), "1.14.0", listOf("arm64-v8a")))
    }

    // --- release list parsing ---

    private fun release(
        tag: String,
        draft: Boolean = false,
        prerelease: Boolean = false,
        assets: List<String> = listOf("leshiy_${tag.removePrefix("android-")}.apk", "SHA256SUMS"),
    ): String {
        val assetsJson = assets.joinToString(",") {
            """{"name":"$it","browser_download_url":"https://example.com/$tag/$it"}"""
        }
        return """{"tag_name":"$tag","draft":$draft,"prerelease":$prerelease,"assets":[$assetsJson]}"""
    }

    @Test
    fun `picks newest android release, ignoring server releases drafts and prereleases`() {
        val json = "[" + listOf(
            release("v1.8.0"), // server train — the shared "latest" scenario
            release("android-v1.8.0", draft = true),
            release("android-v1.7.1", prerelease = true),
            release("android-v1.6.4"),
            release("android-v1.7.0"),
        ).joinToString(",") + "]"
        val c = pickLatestAndroidRelease(json)!!
        assertEquals("1.7.0", c.version)
        assertEquals("leshiy_v1.7.0.apk", c.apkName)
        assertEquals("https://example.com/android-v1.7.0/leshiy_v1.7.0.apk", c.apkUrl)
        assertEquals("https://example.com/android-v1.7.0/SHA256SUMS", c.sumsUrl)
    }

    @Test
    fun `no android release or no usable asset yields null`() {
        assertNull(pickLatestAndroidRelease("[]"))
        assertNull(pickLatestAndroidRelease("[" + release("v1.8.0") + "]"))
        assertNull(
            pickLatestAndroidRelease("[" + release("android-v1.7.0", assets = listOf("SHA256SUMS")) + "]"),
        )
    }

    @Test
    fun `picks up the checksum signature when published`() {
        val signed = release("android-v1.7.0", assets = listOf("leshiy_v1.7.0.apk", "SHA256SUMS", "SHA256SUMS.minisig"))
        assertEquals(
            "https://example.com/android-v1.7.0/SHA256SUMS.minisig",
            pickLatestAndroidRelease("[$signed]")!!.sigUrl,
        )
        assertNull(pickLatestAndroidRelease("[" + release("android-v1.7.0") + "]")!!.sigUrl)
    }

    @Test
    fun `legacy asset naming still resolves`() {
        val json = "[" + release("android-v1.6.4", assets = listOf("app-release.apk", "SHA256SUMS")) + "]"
        assertEquals("app-release.apk", pickLatestAndroidRelease(json)!!.apkName)
    }

    // --- SHA256SUMS parsing ---

    @Test
    fun `sha256sums lines parse, junk ignored`() {
        val digest = "a".repeat(64)
        val sums = parseSha256Sums("$digest  leshiy_v1.7.0.apk\nnot a sums line\n${"B".repeat(64)} *other.apk\n")
        assertEquals(digest, sums["leshiy_v1.7.0.apk"])
        assertEquals("b".repeat(64), sums["other.apk"])
        assertEquals(2, sums.size)
    }

    // --- throttle + offer ---

    @Test
    fun `auto check gated to 24h`() {
        val day = 24L * 60 * 60 * 1000
        assertTrue(shouldAutoCheck(nowMs = day + 1, lastCheckMs = 1))
        assertFalse(shouldAutoCheck(nowMs = day, lastCheckMs = 1))
        assertTrue(shouldAutoCheck(nowMs = 0, lastCheckMs = 0)) // fresh install: never checked
    }

    @Test
    fun `offer only newer non-dismissed versions`() {
        assertTrue(offerUpdate(current = "1.6.4", candidate = "1.7.0", dismissed = null))
        assertFalse(offerUpdate(current = "1.7.0", candidate = "1.7.0", dismissed = null))
        assertFalse(offerUpdate(current = "1.7.0", candidate = "1.6.4", dismissed = null))
        assertFalse(offerUpdate(current = "1.6.4", candidate = "1.7.0", dismissed = "1.7.0"))
        assertTrue(offerUpdate(current = "1.6.4", candidate = "1.7.1", dismissed = "1.7.0"))
    }

    // --- Leshiy-AEGIS upstream decoupling ---

    @Test
    fun `update manager targets leshiy-aegis repository and exposes build source metadata`() {
        assertEquals("Leshiy-AEGIS", dev.leshiy.update.UpdateManager.BRAND_NAME)
        assertEquals("nIzE-666/leshiy-aegis", dev.leshiy.update.UpdateManager.REPOSITORY)
        assertEquals(
            "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases?per_page=30",
            dev.leshiy.update.UpdateManager.RELEASES_URL,
        )
        assertFalse(dev.leshiy.update.UpdateManager.RELEASES_URL.contains("bigunmd", ignoreCase = true))

        val meta = dev.leshiy.update.UpdateManager.buildSource
        assertEquals("Leshiy-AEGIS", meta.brandName)
        assertEquals("nIzE-666/leshiy-aegis", meta.repository)
        assertEquals(dev.leshiy.update.UpdateManager.RELEASES_URL, meta.releasesUrl)
    }

    @Test
    fun `update check queries only leshiy-aegis and never falls back to upstream on error`() {
        val requestedUrls = mutableListOf<String>()
        val json = "[" + release("android-v1.18.0") + "]"
        val candidate = dev.leshiy.update.UpdateManager.fetchLatestRelease(listOf("arm64-v8a")) { url ->
            requestedUrls += url
            json
        }
        assertEquals(listOf(dev.leshiy.update.UpdateManager.RELEASES_URL), requestedUrls)
        assertEquals("1.18.0", candidate?.version)

        val failedUrls = mutableListOf<String>()
        var threw = false
        try {
            dev.leshiy.update.UpdateManager.fetchLatestRelease(listOf("arm64-v8a")) { url ->
                failedUrls += url
                throw java.io.IOException("HTTP 503")
            }
        } catch (_: java.io.IOException) {
            threw = true
        }
        assertTrue("release fetch failure must propagate", threw)
        assertEquals(
            "must query only Leshiy-AEGIS with zero silent upstream fallback",
            listOf(dev.leshiy.update.UpdateManager.RELEASES_URL),
            failedUrls,
        )
        assertTrue(failedUrls.none { it.contains("bigunmd", ignoreCase = true) })
    }

    // --- Independent Android applicationId & FileProvider authority (Problem #9) ---

    @Test
    fun `applicationId is dev_leshiy_aegis and fileprovider authority matches for side-by-side install`() {
        assertEquals("dev.leshiy.aegis", BuildConfig.APPLICATION_ID)
        assertEquals(
            "dev.leshiy.aegis.fileprovider",
            dev.leshiy.update.UpdateManager.FILE_PROVIDER_AUTHORITY,
        )
    }

    // --- Private-repository update clarity & scoped token authorization (Problem #9) ---

    @Test
    fun `returns PrivateRepoAuthRequired on HTTP 401 403 404 without token`() {
        for (code in listOf(401, 403, 404)) {
            val capturedHeaders = mutableListOf<Map<String, String>>()
            val res = dev.leshiy.update.UpdateManager.checkLatestRelease(
                abis = listOf("arm64-v8a"),
                githubToken = null,
            ) { url, headers ->
                assertEquals(dev.leshiy.update.UpdateManager.RELEASES_URL, url)
                capturedHeaders += headers
                dev.leshiy.update.HttpFetchResponse(statusCode = code, body = "")
            }
            assertEquals(
                dev.leshiy.update.UpdateCheckResult.Failure(
                    dev.leshiy.update.UpdateError.PrivateRepoAuthRequired(code),
                ),
                res,
            )
            assertFalse(
                "unauthenticated check must not send Authorization header",
                capturedHeaders.single().containsKey("Authorization"),
            )
        }

        // Clear localized EN and RU messages must explain private-repo auth instead of generic failure.
        assertTrue(dev.leshiy.ui.i18n.EnStrings.updPrivateRepo.contains("GitHub", ignoreCase = true))
        assertTrue(dev.leshiy.ui.i18n.EnStrings.updatePrivateRepoSnack.contains("private", ignoreCase = true))
        assertTrue(dev.leshiy.ui.i18n.RuStrings.updPrivateRepo.contains("GitHub", ignoreCase = true))
        assertTrue(dev.leshiy.ui.i18n.RuStrings.updatePrivateRepoSnack.contains("приватн", ignoreCase = true))
    }

    @Test
    fun `token-authorized fetch sends Bearer token to api_github_com and parses release`() {
        val json = "[" + release("android-v1.19.0") + "]"
        var seenUrl: String? = null
        var seenHeaders: Map<String, String> = emptyMap()

        val res = dev.leshiy.update.UpdateManager.checkLatestRelease(
            abis = listOf("arm64-v8a"),
            githubToken = "  ghp_test_token_12345  ",
        ) { url, headers ->
            seenUrl = url
            seenHeaders = headers
            dev.leshiy.update.HttpFetchResponse(statusCode = 200, body = json)
        }

        assertEquals(dev.leshiy.update.UpdateManager.RELEASES_URL, seenUrl)
        assertEquals("Bearer ghp_test_token_12345", seenHeaders["Authorization"])
        assertEquals("application/vnd.github+json", seenHeaders["Accept"])
        assertTrue(res is dev.leshiy.update.UpdateCheckResult.ReleaseFound)
        assertEquals(
            "1.19.0",
            (res as dev.leshiy.update.UpdateCheckResult.ReleaseFound).candidate.version,
        )
    }

    @Test
    fun `authorization header is sent strictly to https api_github_com only`() {
        val token = "ghp_secret_value"
        assertEquals(
            "Bearer $token",
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases",
                token,
            ),
        )
        assertNull(
            "must never send token over plaintext HTTP",
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "http://api.github.com/repos/nIzE-666/leshiy-aegis/releases",
                token,
            ),
        )
        assertNull(
            "must never send token to github.com web host",
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "https://github.com/nIzE-666/leshiy-aegis/releases/download/android-v1.0.0/app.apk",
                token,
            ),
        )
        assertNull(
            "must never send token to CDN asset host",
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "https://objects.githubusercontent.com/github-production-release-asset/123",
                token,
            ),
        )
        assertNull(
            "must never send token to lookalike subdomain",
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "https://api.github.com.evil.example/repos/x",
                token,
            ),
        )
        assertNull(
            dev.leshiy.update.UpdateManager.authorizationHeaderFor(
                "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases",
                "   ",
            ),
        )
    }
}
