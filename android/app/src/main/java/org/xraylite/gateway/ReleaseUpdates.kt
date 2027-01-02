package org.xraylite.gateway

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.security.MessageDigest

internal data class Release(val version: String, val code: Long, val apk: String, val checksum: String)
private const val base = "https://github.com/ttanga/xray-lite-gateway/releases/download/"
private fun connection(url: String): HttpsURLConnection {
    require(url.startsWith("https://"))
    return (URL(url).openConnection() as HttpsURLConnection).apply {
        connectTimeout = 15000
        readTimeout = 30000
        setRequestProperty("User-Agent", "XrayLiteGateway")
    }
}
private fun readSmall(url: String): String {
    val c = connection(url)
    try {
        // InputStream.readNBytes(int) requires API 33, while minSdk is lower.
        val limit = 1024 * 1024
        val body = ByteArrayOutputStream()
        c.inputStream.use { input ->
            val buffer = ByteArray(8192)
            while (body.size() < limit) {
                val n = input.read(buffer, 0, minOf(buffer.size, limit - body.size()))
                if (n < 0) break
                body.write(buffer, 0, n)
            }
        }
        return String(body.toByteArray(), Charsets.UTF_8)
    } finally { c.disconnect() }
}
private fun latest(): Release {
    val json = JSONObject(readSmall("https://api.github.com/repos/ttanga/xray-lite-gateway/releases/latest"))
    val tag = json.getString("tag_name")
    require(tag.matches(Regex("v(0|[1-9][0-9]{0,3})\\.(0|[1-9][0-9]?)\\.(0|[1-9][0-9]?)"))) { "Unsupported release version" }
    val v = tag.drop(1).split(".").map { it.toLong() }
    val code = v[0]*1000000 + v[1]*10000 + v[2]*100
    val assets = json.getJSONArray("assets")
    fun asset(name: String): String {
        for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            if (a.getString("name") == name) {
                val url = a.getString("browser_download_url")
                require(url == base + tag + "/" + name)
                return url
            }
        }
        error("Release asset missing: $name")
    }
    return Release(tag.drop(1), code, asset("xray-lite-gateway.apk"), asset("xray-lite-gateway.apk.sha256"))
}
@Suppress("DEPRECATION")
private fun download(context: Context, release: Release): File {
    val expected = readSmall(release.checksum).trim().substringBefore(" ")
    require(expected.matches(Regex("[a-fA-F0-9]{64}"))) { "Invalid checksum" }
    val dir = File(context.cacheDir, "updates").apply { mkdirs() }
    val file = File(dir, "gateway.apk")
    val temp = File(dir, "gateway.tmp")
    val digest = MessageDigest.getInstance("SHA-256")
    val c = connection(release.apk)
    try {
        c.inputStream.use { input -> temp.outputStream().use { out ->
            val buffer = ByteArray(65536)
            var total = 0L
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                require(total <= 150L * 1024 * 1024) { "APK too large" }
                digest.update(buffer, 0, n)
                out.write(buffer, 0, n)
            }
        } }
        require(digest.digest().joinToString("") { "%02x".format(it) }.equals(expected, true)) { "APK checksum mismatch" }
        val pm = context.packageManager
        val flags = PackageManager.GET_SIGNING_CERTIFICATES
        val installed = pm.getPackageInfo(context.packageName, flags)
        val candidate = pm.getPackageArchiveInfo(temp.absolutePath, flags) ?: error("Invalid APK")
        require(candidate.packageName == context.packageName && candidate.longVersionCode == release.code && candidate.longVersionCode > installed.longVersionCode && candidate.versionName == release.version) { "APK version or package mismatch" }
        fun signatures(info: android.content.pm.PackageInfo) = info.signingInfo?.apkContentsSigners?.map { it.toCharsString() }?.toSet().orEmpty()
        require(signatures(installed).isNotEmpty() && signatures(installed) == signatures(candidate)) { "APK signature mismatch" }
        require(temp.renameTo(file)) { "Cannot save APK" }
        return file
    } finally { c.disconnect(); temp.delete() }
}
internal class ReleaseMonitor(context: Context) {
    val installed = context.packageManager.getPackageInfo(context.packageName, 0)
    var release by mutableStateOf<Release?>(null)
        private set
    var checking by mutableStateOf(false)
        private set
    var message by mutableStateOf("")
        private set
    private var lastAttempt = -1L
    val available: Boolean get() = (release?.code ?: 0) > installed.longVersionCode

    suspend fun check(force: Boolean = false) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (checking || (!force && lastAttempt >= 0 && now - lastAttempt < 30 * 60 * 1000L)) return
        checking = true
        lastAttempt = now
        try {
            release = withContext(Dispatchers.IO) { latest() }
            message = if (available) "Update available" else "Application is up to date"
        } catch (e: kotlinx.coroutines.CancellationException) {
            lastAttempt = -1L
            throw e
        } catch (e: Exception) {
            message = e.message ?: "Update check failed"
        } finally { checking = false }
    }
}

@Composable
internal fun ReleaseUpdates(monitor: ReleaseMonitor) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val installed = monitor.installed
    val release = monitor.release
    var downloading by remember { mutableStateOf(false) }
    val busy = downloading || monitor.checking
    var confirm by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    Text("Application updates", style = MaterialTheme.typography.titleLarge)
    Text("Installed: ${installed.versionName}")
    Text("Latest: ${release?.version ?: "Unknown"}")
    if (monitor.message.isNotBlank()) Text(monitor.message)
    if (message.isNotBlank()) Text(message)
    if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
    OutlinedButton(onClick = { scope.launch { monitor.check(force = true) } }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Check for updates") }
    val next = release
    if (next != null && next.code > installed.longVersionCode) {
        Button(onClick = { confirm = true }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Install ${next.version}") }
        if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Install ${next.version}?") },
            text = { Text("Update from ${installed.versionName} to ${next.version}. Gateway components are updated separately.") },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
            confirmButton = { TextButton(onClick = {
                confirm = false
                if (!context.packageManager.canRequestPackageInstalls()) {
                    message = "Allow installs from this app, then tap Install again."
                    context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}")))
                } else {
                    downloading = true
                    scope.launch {
                        try {
                            message = "Downloading ${next.version}…"
                            val file = withContext(Dispatchers.IO) { download(context, next) }
                            val uri = FileProvider.getUriForFile(context, context.packageName + ".updates", file)
                            context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
                            message = "Confirm installation in Android."
                        } catch (e: Exception) { message = e.message ?: "Update failed" }
                        finally { downloading = false }
                    }
                }
            }) { Text("Download & install") } })
    }
}
