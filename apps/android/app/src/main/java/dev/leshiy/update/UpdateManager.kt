package dev.leshiy.update

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import dev.leshiy.BuildConfig
import dev.leshiy.data.AppPrefs
import dev.leshiy.data.UiEvents
import dev.leshiy.data.UiMessage
import dev.leshiy.ui.i18n.LangState
import dev.leshiy.ui.i18n.stringsFor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import uniffi.leshiy_mobile.isReleaseSigningConfigured
import uniffi.leshiy_mobile.verifyReleaseChecksums
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** Structured failure reasons for GitHub release checks. */
sealed interface UpdateError {
    /**
     * GitHub returned HTTP 401/403/404 without a configured access token — the typical response
     * when querying a private repository's `/releases` endpoint unauthenticated.
     */
    data class PrivateRepoAuthRequired(val httpCode: Int) : UpdateError

    /** Network failure, unexpected HTTP status, or malformed payload. */
    data class NetworkOrHttp(val reason: String, val httpCode: Int? = null) : UpdateError
}

/** Pure outcome of querying [UpdateManager.RELEASES_URL]. */
sealed interface UpdateCheckResult {
    data class ReleaseFound(val candidate: ReleaseCandidate) : UpdateCheckResult
    data object NoReleaseFound : UpdateCheckResult
    data class Failure(val error: UpdateError) : UpdateCheckResult
}

/** Raw HTTP response tuple used by the testable fetch seam. */
internal data class HttpFetchResponse(
    val statusCode: Int,
    val body: String = "",
)

/** What the update UI (Connect card + Settings row) renders. Single source of truth. */
sealed interface UpdateUi {
    data object Idle : UpdateUi
    data object Checking : UpdateUi
    data object UpToDate : UpdateUi
    data class Available(val candidate: ReleaseCandidate) : UpdateUi
    data class Downloading(val candidate: ReleaseCandidate, val progress: Float?) : UpdateUi
    data class Verifying(val candidate: ReleaseCandidate) : UpdateUi
    data class ReadyToInstall(val candidate: ReleaseCandidate, val file: File) : UpdateUi
    data class PrivateRepoAuthRequired(val httpCode: Int = 404) : UpdateUi
    data object Failed : UpdateUi
}

/** Build distribution metadata exposed for diagnostics, UI, and unit tests. */
data class BuildSourceMetadata(
    val brandName: String,
    val repository: String,
    val releasesUrl: String,
)

/**
 * Checks GitHub Releases for a newer `android-v*` build, downloads it, and hands it to the
 * platform installer — but only once `SHA256SUMS` verifies against the project's minisign release
 * key and the APK matches its entry there. A checksum file from the same release on its own only
 * proves the download is intact, not who published it.
 *
 * These requests never ride the tunnel: the app is excluded from its own VPN (routing-loop
 * avoidance), so they go straight to GitHub. Best-effort by design: when GitHub is unreachable,
 * launch checks fail silently and never fall back to any third-party or upstream repository.
 */
object UpdateManager {
    const val BRAND_NAME = "Leshiy-AEGIS"
    const val REPOSITORY = "nIzE-666/leshiy-aegis"
    const val RELEASES_URL =
        "https://api.github.com/repos/$REPOSITORY/releases?per_page=30"

    /** Matches `AndroidManifest.xml`'s `${applicationId}.fileprovider` for side-by-side install. */
    const val FILE_PROVIDER_AUTHORITY = "${BuildConfig.APPLICATION_ID}.fileprovider"

    private const val GITHUB_API_HOST = "api.github.com"
    private const val MAX_REDIRECTS = 5
    private val PRIVATE_REPO_HTTP_CODES = setOf(401, 403, 404)

    /** Authoritative distribution metadata for this Leshiy-AEGIS build. */
    val buildSource: BuildSourceMetadata = BuildSourceMetadata(
        brandName = BRAND_NAME,
        repository = REPOSITORY,
        releasesUrl = RELEASES_URL,
    )

    private const val TIMEOUT_MS = 8_000

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow<UpdateUi>(UpdateUi.Idle)
    val state: StateFlow<UpdateUi> = _state

    /**
     * Build an `Authorization: Bearer <token>` header ONLY when [url] targets `https://api.github.com`
     * and [githubToken] is non-blank. Never attaches credentials to plain HTTP, `github.com`, CDN
     * redirect hosts (`objects.githubusercontent.com`), or third-party domains.
     */
    internal fun authorizationHeaderFor(url: String, githubToken: String?): String? {
        val token = githubToken?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parsed = runCatching { URL(url) }.getOrNull() ?: return null
        if (!parsed.protocol.equals("https", ignoreCase = true)) return null
        if (!parsed.host.equals(GITHUB_API_HOST, ignoreCase = true)) return null
        return "Bearer $token"
    }

    /**
     * Fetch and parse the latest Android release from [RELEASES_URL] using [fetch].
     *
     * Pure helper for unit tests: invokes [fetch] exactly once with [RELEASES_URL] and propagates
     * any error directly — never silently falling back to an upstream repository.
     */
    internal fun fetchLatestRelease(
        abis: List<String>,
        fetch: (String) -> String,
    ): ReleaseCandidate? {
        val body = fetch(RELEASES_URL)
        return pickLatestAndroidRelease(body, abis)
    }

    /**
     * Query [RELEASES_URL] with optional [githubToken] (sent ONLY to `https://api.github.com`) and
     * classify the result explicitly — surfacing [UpdateError.PrivateRepoAuthRequired] when GitHub
     * returns HTTP 401/403/404 without a token instead of a generic failure.
     */
    internal fun checkLatestRelease(
        abis: List<String>,
        githubToken: String? = null,
        fetch: (url: String, headers: Map<String, String>) -> HttpFetchResponse = { url, headers ->
            fetchHttpResponse(url, headers)
        },
    ): UpdateCheckResult {
        val normalizedToken = githubToken?.trim()?.takeIf { it.isNotEmpty() }
        val headers = buildMap {
            put("Accept", "application/vnd.github+json")
            authorizationHeaderFor(RELEASES_URL, normalizedToken)?.let {
                put("Authorization", it)
            }
        }
        val response = try {
            fetch(RELEASES_URL, headers)
        } catch (e: Exception) {
            return UpdateCheckResult.Failure(
                UpdateError.NetworkOrHttp(e.message ?: e.javaClass.simpleName),
            )
        }
        return when {
            response.statusCode == 200 -> try {
                val candidate = pickLatestAndroidRelease(response.body, abis)
                if (candidate != null) {
                    UpdateCheckResult.ReleaseFound(candidate)
                } else {
                    UpdateCheckResult.NoReleaseFound
                }
            } catch (e: Exception) {
                UpdateCheckResult.Failure(
                    UpdateError.NetworkOrHttp(e.message ?: e.javaClass.simpleName, 200),
                )
            }
            response.statusCode in PRIVATE_REPO_HTTP_CODES && normalizedToken == null ->
                UpdateCheckResult.Failure(UpdateError.PrivateRepoAuthRequired(response.statusCode))
            else ->
                UpdateCheckResult.Failure(
                    UpdateError.NetworkOrHttp("HTTP ${response.statusCode}", response.statusCode),
                )
        }
    }

    /** Silent launch check: release builds only, at most once per 24h, never surfaces errors. */
    fun autoCheck(context: Context, githubToken: String? = null) {
        if (BuildConfig.DEBUG) return
        val app = context.applicationContext
        if (!shouldAutoCheck(System.currentTimeMillis(), AppPrefs.lastUpdateCheck(app))) return
        val token = githubToken?.trim()?.takeIf { it.isNotEmpty() } ?: AppPrefs.githubUpdateToken(app)
        scope.launch { runCheck(app, manual = false, githubToken = token) }
    }

    fun manualCheck(context: Context, githubToken: String? = null) {
        val app = context.applicationContext
        val token = githubToken?.trim()?.takeIf { it.isNotEmpty() } ?: AppPrefs.githubUpdateToken(app)
        scope.launch { runCheck(app, manual = true, githubToken = token) }
    }

    /** Hide the card for this version until a strictly newer one appears (or a manual check). */
    fun dismiss(context: Context) {
        val candidate = when (val s = _state.value) {
            is UpdateUi.Available -> s.candidate
            is UpdateUi.ReadyToInstall -> s.candidate
            else -> return
        }
        AppPrefs.setDismissedUpdateVersion(context.applicationContext, candidate.version)
        _state.value = UpdateUi.Idle
    }

    fun download(context: Context, githubToken: String? = null) {
        val candidate = (state.value as? UpdateUi.Available)?.candidate ?: return
        val app = context.applicationContext
        val token = githubToken?.trim()?.takeIf { it.isNotEmpty() } ?: AppPrefs.githubUpdateToken(app)
        scope.launch {
            _state.value = UpdateUi.Downloading(candidate, null)
            try {
                val dir = File(app.cacheDir, "updates").apply {
                    deleteRecursively() // drop stale APKs from earlier update rounds
                    mkdirs()
                }
                if (!isReleaseSigningConfigured()) error("AEGIS release signing key not configured in this build")
                val sumsUrl = candidate.sumsUrl ?: error("release has no SHA256SUMS")
                val sigUrl = candidate.sigUrl ?: error("release has no SHA256SUMS signature")
                val sumsBytes = fetchBytes(sumsUrl, token)
                if (!verifyReleaseChecksums(sumsBytes, fetchText(sigUrl, token))) error("bad SHA256SUMS signature")
                val sums = parseSha256Sums(sumsBytes.toString(Charsets.UTF_8))
                val expected = sums[candidate.apkName] ?: error("no checksum for ${candidate.apkName}")
                val apk = File(dir, candidate.apkName)
                fetchFile(candidate.apkUrl, apk, token) { done, total ->
                    _state.value = UpdateUi.Downloading(candidate, total?.let { done.toFloat() / it })
                }
                _state.value = UpdateUi.Verifying(candidate)
                if (sha256Hex(apk) != expected) {
                    apk.delete()
                    error("checksum mismatch")
                }
                _state.value = UpdateUi.ReadyToInstall(candidate, apk)
            } catch (_: Exception) {
                _state.value = UpdateUi.Failed
                UiEvents.emit(UiMessage(stringsFor(LangState.lang.value).updateFailedSnack))
            }
        }
    }

    /** The platform re-verifies the signature; a wrong signing key can't install over us. */
    fun install(context: Context, file: File) {
        val uri = FileProvider.getUriForFile(context, FILE_PROVIDER_AUTHORITY, file)
        context.startActivity(
            Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            },
        )
    }

    private fun runCheck(app: Context, manual: Boolean, githubToken: String?) {
        when (_state.value) {
            is UpdateUi.Downloading, is UpdateUi.Verifying -> return // don't clobber a download
            else -> {}
        }
        if (manual) _state.value = UpdateUi.Checking
        when (val result = checkLatestRelease(Build.SUPPORTED_ABIS.toList(), githubToken)) {
            is UpdateCheckResult.ReleaseFound -> {
                AppPrefs.setLastUpdateCheck(app, System.currentTimeMillis())
                val current = BuildConfig.VERSION_NAME
                val candidate = result.candidate
                _state.value = when {
                    compareVersions(candidate.version, current) <= 0 ->
                        if (manual) UpdateUi.UpToDate else UpdateUi.Idle
                    // Manual checks resurface even a dismissed version; launch checks don't.
                    manual || offerUpdate(current, candidate.version, AppPrefs.dismissedUpdateVersion(app)) ->
                        UpdateUi.Available(candidate)
                    else -> UpdateUi.Idle
                }
            }
            UpdateCheckResult.NoReleaseFound -> {
                AppPrefs.setLastUpdateCheck(app, System.currentTimeMillis())
                _state.value = if (manual) UpdateUi.UpToDate else UpdateUi.Idle
            }
            is UpdateCheckResult.Failure -> {
                // Never silently fall back to upstream bigunmd/leshiy on failure.
                val s = stringsFor(LangState.lang.value)
                when (val err = result.error) {
                    is UpdateError.PrivateRepoAuthRequired -> {
                        _state.value = if (manual) UpdateUi.PrivateRepoAuthRequired(err.httpCode) else UpdateUi.Idle
                        if (manual) UiEvents.emit(UiMessage(s.updatePrivateRepoSnack))
                    }
                    is UpdateError.NetworkOrHttp -> {
                        _state.value = if (manual) UpdateUi.Failed else UpdateUi.Idle
                        if (manual) UiEvents.emit(UiMessage(s.updateFailedSnack))
                    }
                }
            }
        }
    }

    private fun openFollowingSafeRedirects(
        initialUrl: String,
        githubToken: String?,
        extraHeaders: Map<String, String> = emptyMap(),
    ): HttpURLConnection {
        var currentUrl = initialUrl
        repeat(MAX_REDIRECTS + 1) {
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                // Handle redirects explicitly so Authorization is NEVER forwarded to non-API hosts.
                instanceFollowRedirects = false
                setRequestProperty("Accept", extraHeaders["Accept"] ?: "application/vnd.github+json")
                extraHeaders.forEach { (k, v) ->
                    if (!k.equals("Authorization", ignoreCase = true) && !k.equals("Accept", ignoreCase = true)) {
                        setRequestProperty(k, v)
                    }
                }
                authorizationHeaderFor(currentUrl, githubToken)?.let { auth ->
                    setRequestProperty("Authorization", auth)
                }
            }
            val code = conn.responseCode
            if (code in setOf(301, 302, 303, 307, 308)) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (location.isNullOrBlank()) throw IOException("HTTP $code missing Location")
                currentUrl = URL(URL(currentUrl), location).toString()
            } else {
                return conn
            }
        }
        throw IOException("too many redirects")
    }

    private fun fetchHttpResponse(url: String, headers: Map<String, String>): HttpFetchResponse {
        val token = headers["Authorization"]?.removePrefix("Bearer ")?.trim()
        val conn = openFollowingSafeRedirects(url, token, headers)
        try {
            val code = conn.responseCode
            val body = if (code in 200..299) {
                conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            } else {
                ""
            }
            return HttpFetchResponse(statusCode = code, body = body)
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchText(url: String, githubToken: String? = null): String =
        fetchBytes(url, githubToken).toString(Charsets.UTF_8)

    /** The exact bytes — a signature covers bytes, not decoded text. */
    private fun fetchBytes(url: String, githubToken: String? = null): ByteArray {
        val conn = openFollowingSafeRedirects(url, githubToken)
        try {
            check(conn.responseCode == 200) { "HTTP ${conn.responseCode}" }
            return conn.inputStream.use { it.readBytes() }
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchFile(
        url: String,
        dest: File,
        githubToken: String? = null,
        onProgress: (Long, Long?) -> Unit,
    ) {
        val conn = openFollowingSafeRedirects(url, githubToken)
        try {
            check(conn.responseCode == 200) { "HTTP ${conn.responseCode}" }
            val total = conn.contentLengthLong.takeIf { it > 0 }
            conn.inputStream.use { input ->
                dest.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var done = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        onProgress(done, total)
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun sha256Hex(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}
