package org.xraylite.gateway

import android.content.Context
import android.os.Build
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

private const val controller = "/data/adb/xray-lite/product/bin/xray-lite"
private val tokenPattern = Regex("[0-9a-f]{64}")
private val errorPattern = Regex("XLG_ERROR ([a-z_]+) ([0-9]+)")

internal enum class Action(val endpoint: String = "") {
    STATUS("status"), DIAGNOSTICS("diagnostics"), START("start"), STOP("stop"), RESTART("restart"), CHECK("check"),
    CONFIGURE("settings"), IMPORT("import"), SELECT("select"), SAVE_CHAIN("chains"), DELETE("delete"), PROBE("probe"), READ_PROFILE("profile"),
    INITIALIZE, RETRY_SETUP, LINK, RECOVER, UPDATE
}

internal data class ScreenState(
    val state: String = "unknown",
    val status: JSONObject? = null,
    val message: String = "",
    val retryUpdate: Boolean = false,
)

internal class RootClient private constructor(context: Context) {
    private val assets = context.assets
    private val store = AtomicFile(File(context.noBackupFilesDir, "controller-token"))
    @Volatile private var token: String? = runCatching {
        store.readFully().decodeToString().takeIf(tokenPattern::matches)
    }.getOrNull()

    private var initialSetup: ScreenState? = null

    private val bundledController = assetText("controller-version").trim()
    private val bundledXray = assetText("xray-version").trim()

    fun hasToken(): Boolean = token != null

    fun updateAvailable(status: JSONObject?): Boolean =
        status != null && (status.optString("gateway_version") != bundledController ||
            status.optString("xray_version") != bundledXray)

    @Synchronized
    fun perform(action: Action, data: JSONObject? = null): ScreenState {
        if ("arm64-v8a" !in Build.SUPPORTED_ABIS) {
            return ScreenState("unsupported", message = "This package requires ARM64 Android.")
        }
        return when (action) {
            Action.INITIALIZE, Action.RETRY_SETUP -> {
                if (hasToken()) api(Action.STATUS)
                else if (action == Action.INITIALIZE && initialSetup != null) initialSetup!!
                else install("initialize").also { initialSetup = it }
            }
            Action.UPDATE -> install("update").let {
                if (it.status == null) it.copy(retryUpdate = true) else it
            }
            Action.LINK -> rootOperation("$controller _bootstrap", "Link to controller", true)
            Action.RECOVER -> rootOperation("$controller status --json", "Start controller", false)
            else -> api(action, data)
        }
    }

    private fun api(action: Action, data: JSONObject? = null): ScreenState {
        val key = token ?: return ScreenState("link_required", message = "Link the app to the controller through Magisk.")
        return ControllerApi(key).request(action, data)
    }

    private fun install(mode: String): ScreenState {
        val installer = assetText("install.sh")
        return rootOperation("set -- $mode\n$installer", "Components", true) { output ->
            assets.open("components.tar").use { it.copyTo(output) }
        }
    }

    private fun rootOperation(
        command: String,
        operation: String,
        readToken: Boolean,
        send: (OutputStream) -> Unit = {},
    ): ScreenState {
        val result = runCatching { su(command, send) }.getOrElse {
            return ScreenState("no_root", message = "Magisk root is unavailable. Grant access and retry.")
        }
        if (result.exit != 0) {
            val error = result.output.lineSequence().mapNotNull(errorPattern::matchEntire).firstOrNull()
            if (!result.output.lineSequence().any { it == "XLG_ROOT_OK" } && result.exit != 124) {
                return ScreenState("no_root", message = "Magisk root was denied or is unavailable (exit ${result.exit}).")
            }
            val step = error?.groupValues?.get(1) ?: if (result.exit == 124) "timeout" else "controller_start"
            val code = error?.groupValues?.get(2) ?: result.exit.toString()
            val detail = if (step == "install_lock") " Another install is active or an interrupted install left its lock." else ""
            return ScreenState("setup_failed", message = "$operation failed during $step (exit $code).$detail")
        }
        val payload = result.output.lineSequence().filterNot { it == "XLG_ROOT_OK" }.joinToString("\n").trim()
        when (payload) {
            "legacy" -> return ScreenState("incompatible", message = "The installed controller does not support the local API.")
            "repair" -> return ScreenState("repair", message = "The installed Xray executable is missing or unsafe.")
            "link_required" -> return ScreenState("link_required", message = "Confirm linking the existing controller through Magisk.")
        }
        if (readToken) {
            val key = result.output.lineSequence().singleOrNull { it.startsWith("XLG_TOKEN ") }
                ?.removePrefix("XLG_TOKEN ")?.takeIf(tokenPattern::matches)
                ?: return ScreenState("setup_failed", message = "$operation did not return a valid link credential.")
            if (runCatching { saveToken(key) }.isFailure) {
                return ScreenState("setup_failed", message = "Could not save the credential in private app storage.")
            }
            token = key
        } else {
            val status = runCatching { JSONObject(payload) }.getOrNull()
            if (status == null || status.optInt("api_version") != 1) {
                return ScreenState("incompatible", message = "The installed controller does not support this API version.")
            }
            if (!status.optBoolean("api_listening")) {
                return ScreenState("unavailable", message = "Controller is running, but could not bind the local API port.")
            }
        }
        return api(Action.STATUS)
    }

    private fun saveToken(key: String) {
        val file = store.startWrite()
        try {
            file.write(key.encodeToByteArray())
            store.finishWrite(file)
        } catch (failure: Exception) {
            store.failWrite(file)
            throw failure
        }
    }

    private fun assetText(name: String) = assets.open(name).bufferedReader().use { it.readText() }

    private data class Result(val exit: Int, val output: String)

    private fun su(command: String, send: (OutputStream) -> Unit): Result {
        // Keep all output private and discard it after parsing the fixed protocol.
        val process = ProcessBuilder("su", "-c", "if [ \"\$(id -u)\" != 0 ]; then exit 77; fi\nprintf 'XLG_ROOT_OK\\n'\n$command")
            .redirectErrorStream(true).start()
        val captured = AtomicReference("")
        val reader = thread(isDaemon = true) {
            runCatching {
                process.inputStream.use { input ->
                    val output = ByteArray(16_384)
                    var offset = 0
                    while (offset < output.size) {
                        val count = input.read(output, offset, output.size - offset)
                        if (count < 0) break
                        offset += count
                    }
                    captured.set(output.decodeToString(endIndex = offset))
                }
            }
        }
        val writer = thread(isDaemon = true) { runCatching { process.outputStream.use(send) } }
        try {
            if (!process.waitFor(160, TimeUnit.SECONDS)) return Result(124, "")
            reader.join(1_000)
            writer.join(1_000)
            return Result(process.exitValue(), captured.get())
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    companion object {
        private var instance: RootClient? = null

        @Synchronized
        fun forApp(context: Context): RootClient =
            instance ?: RootClient(context.applicationContext).also { instance = it }
    }

}
