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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = RootClient.forApp(applicationContext)
        setContent { MaterialTheme { GatewayScreen(root) } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GatewayScreen(root: RootClient) {
    var screen by remember { mutableStateOf(ScreenState()) }
    var busy by remember { mutableStateOf(false) }
    var initialized by remember { mutableStateOf(false) }
    var confirmation by remember { mutableStateOf<Action?>(null) }
    var page by remember { mutableStateOf("Home") }
    var menu by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateFlow.collectAsState()
    val requests = remember { Mutex() }

    fun run(action: Action, data: JSONObject? = null, done: (ScreenState) -> Unit = {}) {
        if (busy) return
        val showProgress = action != Action.STATUS && (action != Action.INITIALIZE || !root.hasToken())
        busy = showProgress
        scope.launch {
            try {
                requests.withLock {
                    screen = withContext(Dispatchers.IO) { root.perform(action, data) }
                    done(screen)
                }
            } finally { if (showProgress) busy = false }
        }
    }

    LaunchedEffect(lifecycle, page) {
        if (!lifecycle.isAtLeast(Lifecycle.State.STARTED)) return@LaunchedEffect
        if (!initialized) {
            initialized = true
            run(Action.INITIALIZE)
            delay(7_000)
        }
        while (true) {
            if (!busy) requests.withLock {
                if (!busy && root.hasToken() && screen.state !in setOf("setup_failed", "incompatible", "repair", "no_root")) {
                    screen = withContext(Dispatchers.IO) { root.perform(Action.STATUS) }
                }
            }
            delay(7_000)
        }
    }
    val status = screen.status
    val installed = status != null
    val running = screen.state == "running"
    val desired = status?.optBoolean("desired_running") == true
    val active = status?.optString("active_profile").orEmpty()
    val actual = status?.optString("running_profile").orEmpty()
    val state = when (screen.state) {
        "running" -> "Gateway running"
        "stopped" -> "Gateway stopped"
        "waiting_network" -> "Waiting for LAN"
        "recovering" -> "Gateway recovering"
        "error" -> "Gateway error"
        "no_root" -> "Root unavailable"
        "incompatible" -> "Controller update required"
        "repair" -> "Components need repair"
        "unauthorized", "link_required" -> "Controller authorization required"
        "unavailable" -> "Controller API unavailable"
        "setup_failed" -> "Component setup failed"
        else -> "Gateway state unknown"
    }
    confirmation?.let { action ->
        AlertDialog(
            onDismissRequest = { confirmation = null },
            title = { Text(if (action == Action.UPDATE) "Update bundled components?" else "Link to controller?") },
            text = { Text(if (action == Action.UPDATE)
                "The update may briefly interrupt VPN connections. Profiles, settings and authorization are kept."
            else "Confirm root access in Magisk to link this app to the existing local controller.") },
            confirmButton = {
                TextButton(onClick = { confirmation = null; run(action) }) {
                    Text(if (action == Action.UPDATE) "Update" else "Link")
                }
            },
            dismissButton = { TextButton(onClick = { confirmation = null }) { Text("Cancel") } },
        )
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
            if (screen.message.isNotBlank()) SelectionContainer { Text(screen.message) }
            if (!busy) when (screen.state) {
                "setup_failed", "no_root" -> OutlinedButton(onClick = {
                    if (screen.retryUpdate) confirmation = Action.UPDATE
                    else run(if (root.hasToken()) Action.RECOVER else Action.RETRY_SETUP)
                }) { Text(if (screen.retryUpdate) "Retry component update" else "Retry setup") }
                "unavailable" -> OutlinedButton(onClick = {
                    run(if (root.hasToken()) Action.RECOVER else Action.RETRY_SETUP)
                }) { Text("Recover controller through Magisk") }
                "unauthorized", "link_required" -> OutlinedButton(onClick = { confirmation = Action.LINK }) {
                    Text("Link through Magisk")
                }
                "incompatible", "repair" -> OutlinedButton(onClick = { confirmation = Action.UPDATE }) {
                    Text("Update bundled components")
                }
            }
            when (page) {
                "Home" -> {
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(onClick = { run(if (running || desired) Action.STOP else Action.START) },
                            enabled = installed && !busy, shape = CircleShape, modifier = Modifier.size(120.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = if (running) androidx.compose.ui.graphics.Color(0xFF237D59) else MaterialTheme.colorScheme.primary)) {
                            Text("⏻", style = MaterialTheme.typography.displayMedium)
                        }
                        Text(state, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                        if (installed) Text(if (running || desired) "Tap to stop gateway" else "Tap to start gateway")
                    }
                    if (status != null) {
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Active VPN profile", style = MaterialTheme.typography.labelLarge)
                                Text(active.ifBlank { "None" }, style = MaterialTheme.typography.titleLarge)
                                if (actual.isNotBlank() && actual != active) Text("Running profile: $actual (restart to apply selection)")
                                status.optJSONObject("lan")?.let { Text("LAN: ${it.optString("address")}") }
                            }
                        }
                        if (running) OutlinedButton(onClick = { run(Action.RESTART) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Restart Gateway") }
                    }
                    OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy && root.hasToken(), modifier = Modifier.fillMaxWidth()) { Text("Refresh") }
                }
                "Profiles" -> if (status != null) Profiles(status, !busy, ::run) else Text("Connect to the local controller to continue.")
                "Settings" -> if (status != null) NetworkSettings(status, !busy) { run(Action.CONFIGURE, it) } else Text("Connect to the local controller to continue.")
                "Diagnostics" -> {
                    Text(state, style = MaterialTheme.typography.titleLarge)
                    status?.let {
                        it.optJSONObject("lan")?.let { lan -> Text("LAN: ${lan.optString("interface")} · ${lan.optString("address")} · ${lan.optString("subnet")}") }
                        for ((label, key) in listOf("IPv4 guard" to "guard_ipv4", "IPv6 guard" to "guard_ipv6", "Listener guard" to "listener_guard", "TPROXY" to "capture", "Policy routing" to "policy_routing", "Xray listeners" to "listeners")) {
                            Text("$label: " + if (it.optBoolean(key)) "Active" else "Inactive")
                        }
                        val settings = it.optJSONObject("settings")
                        Text("Wi-Fi Low Latency: ${it.optString("low_latency")} · requested: ${settings?.optBoolean("low_latency") == true}")
                        it.optString("low_latency_error").takeIf(String::isNotBlank)?.let { detail -> Text(detail) }
                        Text("Autostart: ${if (settings?.optBoolean("autostart") == true) "Enabled" else "Disabled"}")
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
                    if (root.updateAvailable(status)) {
                        Text("Bundled component versions differ from the installed versions.")
                        OutlinedButton(onClick = { confirmation = Action.UPDATE }, enabled = !busy) {
                            Text("Update bundled components")
                        }
                    } else if (installed) {
                        Text("Bundled components are installed.")
                    } else {
                        Text("Component versions are unavailable.")
                        if (screen.state in setOf("unavailable", "setup_failed", "incompatible", "repair")) {
                            OutlinedButton(onClick = { confirmation = Action.UPDATE }, enabled = !busy) {
                                Text("Update bundled components")
                            }
                        }
                    }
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
    var autostart by remember(config) { mutableStateOf(saved?.optBoolean("autostart") == true) }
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
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Switch(checked = autostart, onCheckedChange = { autostart = it }, enabled = enabled)
            Text("Autostart with Magisk")
        }
        Button(onClick = {
            submit(JSONObject().put("schema", 1).put("low_latency", lowLatency).put("autostart", autostart).put(
                "lan", JSONObject().put("interface", iface.trim()).put("source", source.trim())
                    .put("destination", destination.trim()).put("port", lan?.optInt("port", 15080) ?: 15080)
            ))
        }, enabled = enabled) { Text("Save LAN settings") }
    }
}
