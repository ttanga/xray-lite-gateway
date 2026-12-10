package org.xraylite.gateway

import android.os.Bundle
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GatewayScreen(root: RootClient) {
    var screen by remember { mutableStateOf(ScreenState()) }
    var busy by remember { mutableStateOf(false) }
    var page by remember { mutableStateOf("Home") }
    var menu by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateFlow.collectAsState()

    fun run(action: Action, data: JSONObject? = null, done: (ScreenState) -> Unit = {}) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                screen = withContext(Dispatchers.IO) { root.perform(action, data) }
                done(screen)
            } finally { busy = false }
        }
    }
    LaunchedEffect(Unit) { run(Action.STATUS) }
    LaunchedEffect(screen.state, lifecycle) {
        if (screen.state == "running" && lifecycle.isAtLeast(Lifecycle.State.STARTED)) {
            while (true) { delay(7_000); run(Action.STATUS) }
        }
    }
    val status = screen.status
    val installed = status != null && screen.state in setOf("running", "stopped", "error")
    val running = screen.state == "running"
    val active = status?.optString("active_profile").orEmpty()
    val actual = status?.optString("running_profile").orEmpty()
    val state = when (screen.state) {
        "running" -> "Gateway running"
        "stopped" -> "Gateway stopped"
        "error" -> "Gateway error"
        "no_root" -> "Root unavailable"
        "not_installed" -> "Gateway not installed"
        else -> "Gateway state unknown"
    }
    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Xray Lite Gateway") }, navigationIcon = {
                Box {
                    IconButton(onClick = { menu = true }) { Text("☰", style = MaterialTheme.typography.headlineSmall) }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        for (item in listOf("Diagnostics", "Check for updates", "About")) {
                            DropdownMenuItem(text = { Text(item) }, onClick = { menu = false; page = item })
                        }
                    }
                }
            })
        },
        bottomBar = {
            NavigationBar {
                for ((item, symbol) in listOf("Home" to "⌂", "Profiles" to "◇", "Settings" to "⚙")) {
                    NavigationBarItem(selected = page == item, onClick = { page = item },
                        icon = { Text(symbol, style = MaterialTheme.typography.titleLarge) }, label = { Text(item) })
                }
            }
        }
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)) {
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (screen.message.isNotBlank()) Text(screen.message)
            when (page) {
                "Home" -> {
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(onClick = { run(if (running) Action.STOP else Action.START) },
                            enabled = installed && !busy, shape = CircleShape, modifier = Modifier.size(120.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = if (running) androidx.compose.ui.graphics.Color(0xFF237D59) else MaterialTheme.colorScheme.primary)) {
                            Text("⏻", style = MaterialTheme.typography.displayMedium)
                        }
                        Text(state, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                        if (installed) Text(if (running) "Tap to stop gateway" else "Tap to start gateway")
                    }
                    if (screen.state == "not_installed") Button(onClick = { run(Action.INSTALL) }, enabled = !busy) { Text("Install components") }
                    if (installed && status != null) {
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Active VPN profile", style = MaterialTheme.typography.labelLarge)
                                Text(active.ifBlank { "None" }, style = MaterialTheme.typography.titleLarge)
                                Text("Server address: not reported by controller")
                                if (actual.isNotBlank() && actual != active) Text("Running profile: $actual (restart to apply selection)")
                                status.optJSONObject("lan")?.let { Text("LAN: ${it.optString("address")}") }
                            }
                        }
                        if (running) OutlinedButton(onClick = { run(Action.RESTART) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Restart Gateway") }
                    }
                    OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Refresh") }
                }
                "Profiles" -> if (installed && status != null) Profiles(status, !busy, ::run) else Text("Install gateway components first.")
                "Settings" -> if (installed && status != null) NetworkSettings(status, !busy) { run(Action.CONFIGURE, it) } else Text("Install gateway components first.")
                "Diagnostics" -> {
                    Text(state, style = MaterialTheme.typography.titleLarge)
                    status?.let {
                        it.optJSONObject("lan")?.let { lan -> Text("LAN: ${lan.optString("interface")} · ${lan.optString("address")} · ${lan.optString("subnet")}") }
                        for ((label, key) in listOf("IPv4 guard" to "guard_ipv4", "IPv6 guard" to "guard_ipv6", "Listener guard" to "listener_guard", "TPROXY" to "capture", "Policy routing" to "policy_routing", "Xray listeners" to "listeners")) {
                            Text("$label: " + if (it.optBoolean(key)) "Active" else "Inactive")
                        }
                        Text("Wi-Fi Low Latency: ${it.optString("low_latency")}")
                    }
                    Button(onClick = { run(Action.CHECK) }, enabled = installed && !busy) { Text("Check") }
                    OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy) { Text("Refresh") }
                }
                "About" -> {
                    Text("Xray Lite Gateway", style = MaterialTheme.typography.headlineSmall)
                    Text("App: " + (LocalContext.current.packageManager.getPackageInfo(LocalContext.current.packageName, 0).versionName ?: "Unknown"))
                    Text("Gateway Core: ${status?.optString("gateway_version").orEmpty().ifBlank { "Unknown" }}")
                    Text("Xray Core: ${status?.optString("xray_version").orEmpty().ifBlank { "Unknown" }}")
                }
                "Check for updates" -> {
                    Text("App updates", style = MaterialTheme.typography.titleLarge)
                    Text("GitHub release checking and installation are not implemented yet.")
                }
            }
        }
    }
}

@Composable
private fun Profiles(status: JSONObject, enabled: Boolean, submit: (Action, JSONObject?, (ScreenState) -> Unit) -> Unit) {
    var name by remember { mutableStateOf("") }
    var link by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    val active = status.optString("active_profile")
    val running = status.optString("running_profile")
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        val value = result.contents?.trim()
        if (value != null) {
            if (value.startsWith("vless://") && value.length <= 8192) {
                link = value
                error = ""
                if (name.isBlank()) name = Uri.parse(value).fragment.orEmpty().replace(Regex("[^A-Za-z0-9_-]"), "-").take(64)
            } else error = "QR code must contain a VLESS URL."
        }
    }
    Text("VPN profiles", style = MaterialTheme.typography.headlineSmall)
    val profiles = status.optJSONArray("profiles")
    for (index in 0 until (profiles?.length() ?: 0)) {
        val profile = profiles!!.getString(index)
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp)) {
                Text(profile, style = MaterialTheme.typography.titleMedium)
                if (profile == active) Text("Selected")
                if (profile == running) Text("Running")
                if (profile != active) OutlinedButton(onClick = {
                    submit(Action.SELECT, JSONObject().put("name", profile)) {}
                }, enabled = enabled) { Text("Select") }
            }
        }
    }
    if (running.isNotBlank() && running != active) Text("Restart gateway to apply the selected profile.")
    HorizontalDivider()
    Text("Import profile", style = MaterialTheme.typography.titleLarge)
    OutlinedButton(onClick = {
        scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan VLESS QR code").setBeepEnabled(false).setOrientationLocked(false))
    }, enabled = enabled, modifier = Modifier.fillMaxWidth()) { Text("Scan QR code") }
    if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
    OutlinedTextField(name, { name = it }, label = { Text("Profile name") }, enabled = enabled,
        singleLine = true, modifier = Modifier.fillMaxWidth())
    OutlinedTextField(link, { link = it }, label = { Text("VLESS URL") }, enabled = enabled,
        singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
    Button(onClick = {
        submit(Action.IMPORT, JSONObject().put("name", name.trim()).put("link", link.trim())) { next ->
            if (next.status?.optBoolean("ok") == true) { name = ""; link = ""; error = "" }
        }
    }, enabled = enabled && name.trim().matches(Regex("[A-Za-z0-9_-]{1,64}")) && link.trim().startsWith("vless://"),
        modifier = Modifier.fillMaxWidth()) { Text("Import and select") }
}

@Composable
private fun NetworkSettings(status: JSONObject, enabled: Boolean, submit: (JSONObject) -> Unit) {
    val saved = status.optJSONObject("settings")
    val lan = saved?.optJSONObject("lan")
    val config = saved?.toString()
    
    var iface by remember(config) { mutableStateOf(lan?.optString("interface").orEmpty()) }
    var source by remember(config) { mutableStateOf(lan?.optString("source").orEmpty()) }
    var destination by remember(config) { mutableStateOf(lan?.optString("destination").orEmpty()) }
    var lowLatency by remember(config) { mutableStateOf(saved?.optBoolean("low_latency") == true) }
    Text("LAN settings", style = MaterialTheme.typography.headlineSmall)
    run {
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
