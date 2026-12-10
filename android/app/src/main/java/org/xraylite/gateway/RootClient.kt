package org.xraylite.gateway

import android.content.res.AssetManager
import android.os.Build
import org.json.JSONObject
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

private const val controller = "/data/adb/xray-lite/product/bin/xray-lite"

internal enum class Action(val cli: String) {
    STATUS("status"), START("start"), STOP("stop"), RESTART("restart"), CHECK("check"),
    CONFIGURE("configure"), IMPORT("import"), SELECT("select"), INSTALL("")
}

internal data class ScreenState(
    val state: String = "unknown",
    val status: JSONObject? = null,
    val message: String = "",
)

internal class RootClient(private val assets: AssetManager) {
    fun perform(action: Action, data: JSONObject? = null): ScreenState {
        if ("arm64-v8a" !in Build.SUPPORTED_ABIS) {
            return ScreenState("error", message = "This package requires ARM64 Android.")
        }
        val root = runCatching { su("id -u") }.getOrNull()
        if (root?.exit != 0 || root.output.trim() != "0") {
            return ScreenState("no_root", message = "Grant root access in Magisk and refresh.")
        }
        return runCatching {
            if (action == Action.INSTALL) {
                val installer = assets.open("install.sh").bufferedReader().use { it.readText() }
                val install = su(installer, timeout = 75) { output ->
                    assets.open("components.tar").use { it.copyTo(output) }
                }
                if (install.exit != 0) {
                    return ScreenState("not_installed", message = "Installation failed. Check Magisk and the private product directory.")
                }
            }
            if (su("test -x $controller").exit != 0) {
                return ScreenState("not_installed", message = "Install the bundled Gateway and Xray components.")
            }
            val command = if (action == Action.INSTALL) Action.STATUS else action
            val result = su("$controller ${command.cli} --json", timeout = 160) { output ->
                data?.let { output.write(it.toString().toByteArray(Charsets.UTF_8)) }
            }
            val json = JSONObject(result.output)
            require(json.getInt("schema") == 1)
            ScreenState(json.getString("state"), json, json.optString("message"))
        }.getOrElse {
            ScreenState("unknown", message = "The controller did not return a status. Refresh or check Magisk.")
        }
    }

    private data class Result(val exit: Int, val output: String)

    private fun su(command: String, timeout: Long = 15, send: (OutputStream) -> Unit = {}): Result {
        val process = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
        val captured = AtomicReference("")
        val reader = thread(isDaemon = true) {
            runCatching { process.inputStream.bufferedReader().use { captured.set(it.readText()) } }
        }
        val writer = thread(isDaemon = true) {
            runCatching { process.outputStream.use(send) }
        }
        try {
            if (!process.waitFor(timeout, TimeUnit.SECONDS)) {
                return Result(124, "")
            }
            reader.join(1_000)
            writer.join(1_000)
            return Result(process.exitValue(), captured.get())
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }
}
