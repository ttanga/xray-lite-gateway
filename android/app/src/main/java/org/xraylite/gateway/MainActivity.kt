package org.xraylite.gateway

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = RootClient(assets)
        setContent { MaterialTheme { GatewayScreen(root) } }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GatewayScreen(root: RootClient) {
    var screen by remember { mutableStateOf(ScreenState()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateFlow.collectAsState()

    fun run(action: Action, data: JSONObject? = null, done: (ScreenState) -> Unit = {}) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                screen = withContext(Dispatchers.IO) { root.perform(action, data) }
                done(screen)
            } finally {
                busy = false
            }
        }
    }

    LaunchedEffect(Unit) { run(Action.STATUS) }
    LaunchedEffect(screen.state, lifecycle) {
        if (screen.state == "running" && lifecycle.isAtLeast(Lifecycle.State.STARTED)) {
            while (true) {
                delay(7_000)
                run(Action.STATUS)
            }
        }
    }

    Column(
        modifier = Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text("Xray Lite Gateway", style = MaterialTheme.typography.headlineSmall)
        val state = when (screen.state) {
            "no_root" -> "Root unavailable"
            "not_installed" -> "Gateway not installed"
            "stopped" -> "Gateway stopped"
            "running" -> "Gateway running"
            "error" -> "Gateway error"
            else -> "Gateway state unknown"
        }
        Text(state, style = MaterialTheme.typography.titleMedium)
        screen.status?.let { status ->
            val active = status.optString("active_profile").ifBlank { "None" }
            val running = status.optString("running_profile")
            Text("Gateway Core  ${status.optString("gateway_version").ifBlank { "—" }}")
            Text("Xray Core  ${status.optString("xray_version").ifBlank { "—" }}")
            Text("Active VPN profile  $active")
            if (running.isNotBlank() && running != active) Text("Running profile  $running")
            status.optJSONObject("lan")?.let {
                Text("LAN  ${it.optString("interface")} · ${it.optString("address")} · ${it.optString("subnet")}")
            }
            Text("Transit blocked  IPv4 ${flag(status, "guard_ipv4")} · IPv6 ${flag(status, "guard_ipv6")}")
            Text("TPROXY ${flag(status, "capture")} · Xray listeners ${flag(status, "listeners")}")
            Text("Wi-Fi Low Latency  ${status.optString("low_latency").replace('_', ' ')}")
        }
        if (busy) Text("Working…")
        if (screen.message.isNotBlank()) Text(screen.message)

        val installed = screen.status != null && screen.state in setOf("running", "stopped", "error")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy) { Text("Refresh") }
            if (screen.state == "not_installed") {
                Button(onClick = { run(Action.INSTALL) }, enabled = !busy) { Text("Install components") }
            }
            if (installed) {
                Button(onClick = { run(Action.START) }, enabled = !busy) { Text("Start") }
                OutlinedButton(onClick = { run(Action.STOP) }, enabled = !busy) { Text("Stop") }
                OutlinedButton(onClick = { run(Action.RESTART) }, enabled = !busy) { Text("Restart") }
                OutlinedButton(onClick = { run(Action.CHECK) }, enabled = !busy) { Text("Check") }
            }
        }
        val status = screen.status
        if (installed && status != null) {
            Profiles(status, !busy, ::run)
            NetworkSettings(status, !busy) { run(Action.CONFIGURE, it) }
        }
    }
}

private fun flag(status: JSONObject, name: String) = if (status.optBoolean(name)) "✓" else "—"

@Composable
private fun Profiles(
    status: JSONObject,
    enabled: Boolean,
    submit: (Action, JSONObject?, (ScreenState) -> Unit) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var link by remember { mutableStateOf("") }
    var expanded by remember { mutableStateOf(false) }
    val profiles = status.optJSONArray("profiles")
    if (profiles != null && profiles.length() > 0) {
        Column {
            OutlinedButton(onClick = { expanded = true }, enabled = enabled) { Text("Select profile") }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                for (index in 0 until profiles.length()) {
                    val profile = profiles.getString(index)
                    DropdownMenuItem(text = { Text(profile) }, onClick = {
                        expanded = false
                        submit(Action.SELECT, JSONObject().put("name", profile)) {}
                    })
                }
            }
        }
    }
    OutlinedTextField(name, { name = it }, label = { Text("Profile name") }, enabled = enabled,
        singleLine = true, modifier = Modifier.fillMaxWidth())
    OutlinedTextField(link, { link = it }, label = { Text("VLESS URL") }, enabled = enabled,
        singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
    Button(onClick = {
        val data = JSONObject().put("name", name.trim()).put("link", link)
        submit(Action.IMPORT, data) { next ->
            if (next.status?.optBoolean("ok") == true) {
                name = ""
                link = ""
            }
        }
    }, enabled = enabled && name.isNotBlank() && link.isNotBlank()) { Text("Import and select") }
}

@Composable
private fun NetworkSettings(status: JSONObject, enabled: Boolean, submit: (JSONObject) -> Unit) {
    val saved = status.optJSONObject("settings")
    val lan = saved?.optJSONObject("lan")
    val config = saved?.toString()
    var show by remember { mutableStateOf(false) }
    var iface by remember(config) { mutableStateOf(lan?.optString("interface").orEmpty()) }
    var source by remember(config) { mutableStateOf(lan?.optString("source").orEmpty()) }
    var destination by remember(config) { mutableStateOf(lan?.optString("destination").orEmpty()) }
    var lowLatency by remember(config) { mutableStateOf(saved?.optBoolean("low_latency") == true) }
    OutlinedButton(onClick = { show = !show }, enabled = enabled) { Text("LAN settings") }
    if (show) {
        OutlinedTextField(iface, { iface = it }, label = { Text("LAN interface (blank for Wi-Fi)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(source, { source = it }, label = { Text("Source IPv4 CIDR (optional)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(destination, { destination = it }, label = { Text("Destination IPv4 CIDR (optional)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Switch(checked = lowLatency, onCheckedChange = { lowLatency = it }, enabled = enabled)
            Text("Force Wi-Fi Low Latency")
        }
        Button(onClick = {
            submit(JSONObject().put("schema", 1).put("low_latency", lowLatency).put(
                "lan", JSONObject().put("interface", iface.trim()).put("source", source.trim())
                    .put("destination", destination.trim()).put("port", lan?.optInt("port", 15080) ?: 15080)
            ))
        }, enabled = enabled) { Text("Save LAN settings") }
    }
}
