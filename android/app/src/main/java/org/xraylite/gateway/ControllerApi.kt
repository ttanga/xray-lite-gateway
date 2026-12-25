package org.xraylite.gateway

import android.security.NetworkSecurityPolicy
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val host = "127.0.0.1"
private const val port = 18739

internal class ControllerApi(private val token: String) {
    fun request(action: Action, data: JSONObject?): ScreenState = try {
        require(NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host))
        Socket(Proxy.NO_PROXY).use { socket ->
            socket.connect(InetSocketAddress(host, port), 1_500)
            val input = BufferedInputStream(socket.getInputStream())
            val nonce = ByteArray(32).also(random::nextBytes).hex()
            // Only a keyed proof goes to an unverified listener. The real bearer
            // and profile data follow on this exact, authenticated connection.
            send(socket, "GET", "identity", proof("client", nonce), nonce = nonce)
            val identity = response(socket, input, 3_000)
            if (identity.code != 200 || !MessageDigest.isEqual(
                    proof("server", nonce).encodeToByteArray(),
                    identity.json()?.optString("proof").orEmpty().encodeToByteArray()
                )
            ) {
                return@use ScreenState("unauthorized", message = "Controller identity could not be verified. Link again through Magisk.")
            }
            val method = if (action == Action.STATUS || action == Action.DIAGNOSTICS) "GET" else "POST"
            send(socket, method, action.endpoint, token, data?.toString(), close = true)
            val reply = response(socket, input, if (action == Action.DIAGNOSTICS) 15_000 else if (method == "GET") 5_000 else 145_000)
            when (reply.code) {
                401 -> ScreenState("unauthorized", message = "Controller authorization failed. Link again through Magisk.")
                503 -> ScreenState("unavailable", message = "Controller is busy. Try again shortly.")
                200 -> {
                    val status = reply.json() ?: throw IOException()
                    if (status.optInt("schema") != 1 || status.optInt("api_version") != 1) {
                        ScreenState("incompatible", message = "Controller returned an incompatible API version.")
                    } else {
                        ScreenState(status.getString("state"), status, status.optString("message"))
                    }
                }
                else -> ScreenState("unavailable", message = "Controller rejected the request (HTTP ${reply.code}).")
            }
        }
    } catch (_: Exception) {
        ScreenState("unavailable", message = "Local controller API is unavailable.")
    }

    private fun send(
        socket: Socket, method: String, path: String, credential: String,
        data: String? = null, nonce: String? = null, close: Boolean = false,
    ) {
        val body = data?.encodeToByteArray() ?: ByteArray(0)
        val headers = buildString {
            append("$method /v1/$path HTTP/1.1\r\nHost: $host:$port\r\n")
            append("Authorization: Bearer $credential\r\n")
            if (nonce != null) append("X-XLG-Nonce: $nonce\r\n")
            if (close) append("Connection: close\r\n")
            if (data != null) append("Content-Type: application/json\r\n")
            append("Content-Length: ${body.size}\r\n\r\n")
        }
        socket.getOutputStream().apply {
            write(headers.encodeToByteArray())
            write(body)
            flush()
        }
    }

    private data class Reply(val code: Int, val body: ByteArray) {
        fun json(): JSONObject? = runCatching { JSONObject(body.decodeToString()) }.getOrNull()
    }

    private fun response(socket: Socket, input: BufferedInputStream, timeout: Int): Reply {
        val deadline = System.nanoTime() + timeout * 1_000_000L
        fun setReadTimeout() {
            val millis = (deadline - System.nanoTime()) / 1_000_000L
            if (millis <= 0) throw IOException()
            socket.soTimeout = millis.toInt()
        }
        var left = 4_096
        fun line(): String = buildString {
            while (true) {
                setReadTimeout()
                val byte = input.read()
                if (--left < 0 || byte < 0) throw IOException()
                if (byte == 10) break
                append(byte.toChar())
            }
        }.removeSuffix("\r")

        val start = line().split(' ', limit = 3)
        if (start.firstOrNull() != "HTTP/1.1") throw IOException()
        val code = start.getOrNull(1)?.toIntOrNull() ?: throw IOException()
        var length = 0
        while (true) {
            val header = line()
            if (header.isEmpty()) break
            if (header.substringBefore(':').equals("Content-Length", ignoreCase = true)) {
                length = header.substringAfter(':').trim().toIntOrNull() ?: throw IOException()
            }
        }
        if (length !in 0..(8 * 1024 * 1024)) throw IOException()
        val body = ByteArray(length)
        var offset = 0
        while (offset < length) {
            setReadTimeout()
            val read = input.read(body, offset, length - offset)
            if (read < 0) throw IOException()
            offset += read
        }
        return Reply(code, body)
    }

    private fun proof(role: String, nonce: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        val key = ByteArray(32) { token.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal("$role:$nonce".encodeToByteArray()).hex()
    }

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it.toInt() and 255) }

    private companion object {
        val random = SecureRandom()
    }
}
