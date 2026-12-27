package org.xraylite.gateway

import android.os.Bundle
import androidx.compose.foundation.clickable
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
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
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = RootClient.forApp(applicationContext)
        val preferences = getSharedPreferences("appearance", MODE_PRIVATE)
        setContent {
            var dark by remember { mutableStateOf(preferences.getBoolean("dark_theme", true)) }
            MaterialTheme(colorScheme = if (dark) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    GatewayScreen(root, dark) {
                        dark = it
                        preferences.edit().putBoolean("dark_theme", it).apply()
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GatewayScreen(root: RootClient, dark: Boolean, onThemeChange: (Boolean) -> Unit) {
    var screen by remember { mutableStateOf(ScreenState()) }
    var busy by remember { mutableStateOf(false) }
    var initialized by remember { mutableStateOf(false) }
    var confirmation by remember { mutableStateOf<Action?>(null) }
    var page by remember { mutableStateOf("Home") }
    val drawer = rememberDrawerState(DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateFlow.collectAsState()
    val requests = remember { Mutex() }
    val updateContext = LocalContext.current.applicationContext
    val releaseMonitor = remember(updateContext) { ReleaseMonitor(updateContext) }
    LaunchedEffect(lifecycle) {
        if (!lifecycle.isAtLeast(Lifecycle.State.STARTED)) return@LaunchedEffect
        while (true) {
            releaseMonitor.check()
            delay(30 * 60 * 1000L)
        }
    }

    val switching = screen.status?.optBoolean("switching") == true

    fun run(action: Action, data: JSONObject? = null, done: (ScreenState) -> Unit = {}) {
        if (busy) return
        val showProgress = action != Action.STATUS && (action != Action.INITIALIZE || !root.hasToken())
        busy = showProgress
        val liveSelect = action == Action.SELECT && screen.status?.has("switching") == true
        if (liveSelect) data?.put("apply", true)
        scope.launch {
            try {
                requests.withLock {
                    screen = withContext(Dispatchers.IO) { root.perform(action, data) }
                    if (action == Action.SELECT && !liveSelect && screen.status?.optBoolean("ok") == true && screen.status?.optBoolean("desired_running") == true && screen.status?.optBoolean("selection_pending") == true) {
                        screen = withContext(Dispatchers.IO) { root.perform(Action.RESTART) }
                    }
                    done(screen)
                }
            } finally { if (showProgress) busy = false }
        }
    }

    LaunchedEffect(lifecycle, page, switching) {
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
            delay(if (switching) 400L else 2_000L)
        }
    }
    val status = screen.status
    val installed = status != null
    val updatesAvailable = root.updateAvailable(status)
    val anyUpdatesAvailable = updatesAvailable || releaseMonitor.available
    val running = screen.state == "running"
    val desired = status?.optBoolean("desired_running") == true
    val active = status?.optString("active_profile").orEmpty()
    val actual = status?.optString("running_profile").orEmpty()
    val activeChain = status?.optString("active_chain").orEmpty()
    val runningChain = status?.optString("running_chain").orEmpty()
    val selectionPending = status?.optBoolean("selection_pending", actual.isNotBlank() && actual != active) == true
    val state = when (screen.state) {
        "running" -> "Gateway running"
        "stopped" -> "Gateway stopped"
        "waiting_network" -> "Waiting for LAN"
        "waiting_vpn" -> "Waiting for an available VPN profile"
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
    ModalNavigationDrawer(drawerState = drawer, drawerContent = {
        ModalDrawerSheet(modifier = Modifier.width((androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp * 0.55f).dp)) {
            Spacer(Modifier.height(24.dp))
            for (item in listOf("Diagnostics", "Statistics", "Updates", "About")) {
                NavigationDrawerItem(label = { Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { Text(item); if (item == "Updates" && anyUpdatesAvailable) UpdateDot() } }, selected = page == item, onClick = { page = item; scope.launch { drawer.close() } })
            }
        }
    }) {
    Scaffold(
        topBar = {
            TopAppBar(title = { Text(if (page == "Home") "Xray Lite Gateway" else page) }, navigationIcon = {
                Box {
                    IconButton(onClick = { scope.launch { drawer.open() } }) {
                        Box {
                            Text("☰", style = MaterialTheme.typography.headlineSmall)
                            if (anyUpdatesAvailable) Box(Modifier.align(Alignment.TopEnd).offset(x = 5.dp, y = (-2).dp)) { UpdateDot() }
                        }
                    }

                }
            })
        },
        bottomBar = {
            NavigationBar {
                for (item in listOf("Home", "Profiles", "Settings")) {
                    NavigationBarItem(selected = page == item, onClick = { page = item },
                        icon = { Icon(androidx.compose.ui.res.painterResource(when(item) { "Home" -> R.drawable.ic_material_home; "Profiles" -> R.drawable.ic_material_dns; else -> R.drawable.ic_material_settings }), contentDescription = null, modifier = Modifier.size(28.dp)) }, label = { Text(item) })
                }
            }
        }
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(if (page == "Profiles") 12.dp else 20.dp),
            verticalArrangement = Arrangement.spacedBy(if (page == "Profiles") 6.dp else 14.dp)) {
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
                    val green = androidx.compose.ui.graphics.Color(0xFF48B981)
                    val powerColor by animateColorAsState(
                        targetValue = if (running) green else MaterialTheme.colorScheme.onSurfaceVariant,
                        label = "Power state")
                    val powerSize by animateDpAsState(
                        targetValue = if (busy) 166.dp else 184.dp, label = "Power press")
                    Column(Modifier.fillMaxWidth().padding(vertical = 24.dp), horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        Box(Modifier.size(192.dp), contentAlignment = Alignment.Center) {
                            OutlinedButton(onClick = { run(if (running || desired) Action.STOP else Action.START) },
                                enabled = installed && !busy, shape = CircleShape, modifier = Modifier.size(powerSize),
                                border = androidx.compose.foundation.BorderStroke(3.dp, powerColor),
                                colors = ButtonDefaults.outlinedButtonColors(containerColor = powerColor.copy(alpha = 0.09f))) {
                                androidx.compose.foundation.Canvas(Modifier.size(82.dp).semantics {
                                    contentDescription = if (running || desired) "Stop gateway" else "Start gateway"
                                }) {
                                    val stroke = androidx.compose.ui.graphics.drawscope.Stroke(width = 7.dp.toPx(), cap = androidx.compose.ui.graphics.StrokeCap.Round)
                                    val inset = 8.dp.toPx()
                                    drawArc(powerColor, startAngle = -48f, sweepAngle = 276f, useCenter = false,
                                        topLeft = androidx.compose.ui.geometry.Offset(inset, inset),
                                        size = androidx.compose.ui.geometry.Size(size.width - 2 * inset, size.height - 2 * inset), style = stroke)
                                    drawLine(powerColor, androidx.compose.ui.geometry.Offset(size.width / 2, 2.dp.toPx()),
                                        androidx.compose.ui.geometry.Offset(size.width / 2, size.height * 0.48f),
                                        strokeWidth = 7.dp.toPx(), cap = androidx.compose.ui.graphics.StrokeCap.Round)
                                }
                            }
                        }
                        Text(state, color = if (running) green else MaterialTheme.colorScheme.onSurface,
                            style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                        if (switching) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            val amber = androidx.compose.ui.graphics.Color(0xFFE0A040)
                            CircularProgressIndicator(Modifier.size(18.dp), color = amber, strokeWidth = 2.dp)
                            Text("Gateway switching", color = amber)
                        }
                    }
                    if (status != null) {
                        val shownChain = if (running) runningChain else activeChain
                        val shownProfile = if (running && actual.isNotBlank()) actual else active
                        var choice by remember(active, activeChain) { mutableStateOf<Pair<String, Boolean>?>(null) }
                        var picker by remember { mutableStateOf(false) }
                        OutlinedCard(Modifier.fillMaxWidth(), border = androidx.compose.foundation.BorderStroke(1.dp,
                            if (running) green else MaterialTheme.colorScheme.outlineVariant)) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Surface(
                                    onClick = { if (!switching) picker = true },
                                    enabled = !busy,
                                    shape = MaterialTheme.shapes.large,
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(choice?.first ?: shownChain.ifBlank { shownProfile }.ifBlank { "Choose VPN" }, modifier = Modifier.weight(1f, fill = false), style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onSurface)
                                            Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_expand_more), "Choose VPN", modifier = Modifier.size(28.dp))
                                        }
                                        Text(if (choice?.second ?: shownChain.isNotBlank()) "VPN chain" else "VPN profile", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                                if (picker) {
                                    ModalBottomSheet(onDismissRequest = { picker = false }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
                                        Column(Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                            Text("Choose VPN", style = MaterialTheme.typography.headlineSmall)
                                            Text("VPN profiles", style = MaterialTheme.typography.titleMedium)
                                            for (name in status.optJSONArray("profiles").strings()) {
                                                val selected = choice?.let { !it.second && it.first == name } ?: (activeChain.isBlank() && name == active)
                                                VpnChoiceCard(name, false, selected, status, listOf(name)) {
                                                    choice = if (activeChain.isBlank() && name == active) null else name to false
                                                    picker = false
                                                }
                                            }
                                            val chains = status.optJSONObject("chains")
                                            val chainNames = chains?.keys()?.asSequence()?.sorted()?.toList().orEmpty()
                                            if (chainNames.isNotEmpty()) {
                                                Spacer(Modifier.height(4.dp))
                                                Text("VPN chains", style = MaterialTheme.typography.titleMedium)
                                                for (name in chainNames) {
                                                    val selected = choice?.let { it.second && it.first == name } ?: (name == activeChain)
                                                    VpnChoiceCard(name, true, selected, status, chains?.optJSONArray(name).strings()) {
                                                        choice = if (name == activeChain) null else name to true
                                                        picker = false
                                                    }
                                                }
                                            }
                                            Spacer(Modifier.height(20.dp))
                                        }
                                    }
                                }
                                val previewChain = choice?.let { if (it.second) it.first else "" } ?: shownChain
                                val previewProfile = choice?.let { if (!it.second) it.first else "" } ?: shownProfile
                                val members = if (previewChain.isNotBlank()) status.optJSONObject("chains")?.optJSONArray(previewChain).strings() else listOf(previewProfile).filter { it.isNotBlank() }
                                for ((index, member) in members.withIndex()) {
                                    val inUse = running && member == actual && choice == null
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Box(Modifier.width(20.dp), contentAlignment = Alignment.CenterStart) {
                                            Text(if (inUse) "●" else if (index == 0) "○" else "→", color = if (inUse) green else MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.titleMedium)
                                        }
                                        Text(member, color = if (inUse) green else MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Start)
                                        Text(status.optJSONObject("profile_servers")?.optString(member).orEmpty(), modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Start)
                                        Box(Modifier.width(58.dp), contentAlignment = Alignment.CenterEnd) { if (inUse) ProfileLatency(status, member) }
                                    }
                                }
                                choice?.let { selected ->
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                        OutlinedButton(onClick = { choice = null }, enabled = !busy, modifier = Modifier.weight(1f)) { Text("Cancel") }
                                        Button(onClick = { run(Action.SELECT, JSONObject().put("name", selected.first).put("chain", selected.second)) { next -> if (next.status?.optBoolean("ok") == true) choice = null } }, enabled = !busy && !switching, modifier = Modifier.weight(1f)) { Text("Apply") }
                                    }
                                }
                                TrafficPanel(status, null)
                                if (selectionPending) Text("VPN selection changed. Apply to switch.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        if (desired && selectionPending && !switching) {
                            OutlinedButton(onClick = { run(Action.RESTART) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Apply VPN selection") }
                        }
                    }
                }
                "Profiles" -> if (status != null) Profiles(status, !busy && !switching, ::run) else Text("Connect to the local controller to continue.")
                "Settings" -> {
                    Text("Appearance", style = MaterialTheme.typography.titleLarge)
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text("Dark theme", modifier = Modifier.weight(1f))
                        Switch(checked = dark, onCheckedChange = onThemeChange)
                    }
                    HorizontalDivider()
                    if (status != null) NetworkSettings(status, !busy) { run(Action.CONFIGURE, it) }
                    else Text("Connect to the local controller to continue.")
                }
                "Statistics" -> if (status != null) {
                    TrafficPanel(status, null)
                    val events = status.optJSONArray("failover_events")
                    for (reason in listOf("failover", "failback")) {
                        val count = (0 until (events?.length() ?: 0)).count { events?.optJSONObject(it)?.optString("reason") == reason }
                        Text("$reason (recent events): $count")
                    }
                    for (name in status.optJSONArray("profiles").strings()) {
                        HorizontalDivider()
                        Text(name, style = MaterialTheme.typography.titleMedium)
                        TrafficPanel(status, name)
                    }
                } else Text("Statistics unavailable")
                "Diagnostics" -> {
                    val context = LocalContext.current
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Diagnostics", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                        IconButton(onClick = {
                            scope.launch {
                                val diagnostic = withContext(Dispatchers.IO) { root.perform(Action.DIAGNOSTICS) }
                                val payload = diagnostic.status?.let {
                                    JSONObject(it.toString()).apply { remove("edit_link") }.toString(2)
                                } ?: (state + "\\n" + screen.message + "\\n" + diagnostic.message + "\\n" +
                                    (status?.let { JSONObject(it.toString()).apply { remove("edit_link") }.toString(2) } ?: ""))
                                val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                                clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Diagnostics", payload))
                            }
                        }, modifier = Modifier.semantics { contentDescription = "Copy diagnostics" }) { Icon(androidx.compose.ui.res.painterResource(android.R.drawable.ic_menu_save), null) }
                    }
                    Button(onClick = { run(Action.CHECK) }, enabled = installed && !busy) { Text("Run network checks") }
                    OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy) { Text("Refresh status") }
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
                        FailoverEvents(it)
                        GatewayDiagnosticEvents(it)
                    }

                }
                "Updates" -> {
                    ReleaseUpdates(releaseMonitor)
                    HorizontalDivider()
                    Text("Component updates", style = MaterialTheme.typography.titleLarge)
                    if (updatesAvailable) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            UpdateDot()
                            Text("Bundled component update available")
                        }
                        Button(onClick = { confirmation = Action.UPDATE }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth()) { Text("Install component updates") }
                    } else if (installed) {
                        Text("Installed components match this APK.")
                    } else {
                        Text("Component versions are unavailable.")
                        if (screen.state in setOf("unavailable", "setup_failed", "incompatible", "repair")) {
                            OutlinedButton(onClick = { confirmation = Action.UPDATE }, enabled = !busy) {
                                Text("Update bundled components")
                            }
                        }
                    }
                    OutlinedButton(onClick = { run(Action.STATUS) }, enabled = !busy && root.hasToken(),
                        modifier = Modifier.fillMaxWidth()) { Text("Check component versions") }
                    Text("Checks the components bundled in this APK, not online releases.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                "About" -> {
                    val context = LocalContext.current
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        androidx.compose.foundation.Image(
                            painter = androidx.compose.ui.res.painterResource(R.drawable.ic_gateway),
                            contentDescription = null, modifier = Modifier.size(56.dp))
                        Text("Xray Lite Gateway", style = MaterialTheme.typography.headlineSmall)
                    }
                    Text("App: " + (context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "Unknown"))
                    Text("Gateway Core: ${status?.optString("gateway_version").orEmpty().ifBlank { "Unknown" }}")
                    Text("Xray Core: ${status?.optString("xray_version").orEmpty().ifBlank { "Unknown" }}")

                }
            }
        }
    }
    }
}

@Composable
private fun ProfileLatency(status: JSONObject, name: String) {
    val ms = status.optJSONObject("profile_latency_ms")?.optLong(name, 0L) ?: 0L
    if (ms > 0) Text("$ms ms", style = MaterialTheme.typography.labelMedium,
        color = androidx.compose.ui.graphics.Color(0xFF48B981),
        modifier = Modifier.semantics { contentDescription = "Last successful VPN HTTP check: $ms milliseconds" })
}

@Composable
private fun UpdateDot() {
    Surface(color = androidx.compose.ui.graphics.Color(0xFFE53935), shape = CircleShape,
        modifier = Modifier.size(9.dp).semantics { contentDescription = "Update available" }) {}
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Profiles(status: JSONObject, enabled: Boolean, submit: (Action, JSONObject?, (ScreenState) -> Unit) -> Unit) {
    var addMenu by remember { mutableStateOf(false) }
    var expandedProfiles by remember { mutableStateOf(setOf<String>()) }
    var expandedChains by remember { mutableStateOf(setOf<String>()) }
    var editProfile by remember { mutableStateOf<String?>(null) }
    var editLink by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf<String?>(null) }
    var editing by remember { mutableStateOf(false) }
    var link by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var editingChain by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val active = status.optString("active_profile")
    val running = status.optString("running_profile")
    val names = status.optJSONArray("profiles").strings()
    val chains = status.optJSONObject("chains")
    val savedChain = status.optString("active_chain")
    fun valid(value: String): Boolean = value.length <= 8192 && value.startsWith("vless://") &&
        runCatching { !Uri.parse(value).host.isNullOrBlank() }.getOrDefault(false)
    fun profileName(value: String): String {
        val uri = Uri.parse(value)
        fun clean(value: String) = value.replace(Regex("[^A-Za-z0-9_-]+"), "-").trim('-').take(64)
        val base = clean(uri.fragment.orEmpty()).ifBlank { clean(uri.host.orEmpty()) }.ifBlank { "vless" }
        var candidate = base
        var index = 2
        while (candidate in names) {
            val suffix = "-${index++}"
            candidate = base.take(64 - suffix.length) + suffix
        }
        return candidate
    }
    fun save(value: String) {
        link = value.trim()
        if (!valid(link)) {
            error = "Enter a valid VLESS URL."
            editing = true
            return
        }
        error = ""
        submit(Action.IMPORT, JSONObject().put("name", profileName(link)).put("link", link)) { next ->
            if (next.status?.optBoolean("ok") == true) {
                editing = false; link = ""; error = ""
            } else {
                error = next.message.ifBlank { "Import failed." }
                editing = true
            }
        }
    }
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { save(it) }
    }
    androidx.activity.compose.BackHandler(enabled = editing && enabled) {
        editing = false; link = ""; error = ""
    }
    editProfile?.let { original ->
        ProfileEditor(original, editLink, status, enabled, submit) { editProfile = null; editLink = "" }
        return
    }
    editingChain?.let { chain ->
        ChainEditor(chain, chains?.optJSONArray(chain).strings(), chains?.keys()?.asSequence()?.toSet().orEmpty(),
            names, enabled, { editingChain = null }, submit)
        return
    }
    if (editing) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = { editing = false; link = ""; error = "" }, enabled = enabled) { Text("‹ Back") }
            Text("Add VPN profile", style = MaterialTheme.typography.headlineSmall)
        }
        OutlinedTextField(link, { link = it; error = "" }, label = { Text("VLESS URL") },
            enabled = enabled, minLines = 6, maxLines = 12, modifier = Modifier.fillMaxWidth())
        if (valid(link.trim())) Text("Name: " + profileName(link.trim()))
        if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
        Button(onClick = { save(link) }, enabled = enabled && valid(link.trim()),
            modifier = Modifier.fillMaxWidth()) { Text("Save") }
        return
    }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("VPN profiles", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
        Box {
            IconButton(onClick = { addMenu = true }, enabled = enabled) {
                Text("+", style = MaterialTheme.typography.headlineMedium,
                    modifier = Modifier.semantics { contentDescription = "Add profile" })
            }
            DropdownMenu(expanded = addMenu, onDismissRequest = { addMenu = false }) {
                DropdownMenuItem(text = { Text("Scan QR code") }, onClick = {
                    addMenu = false
                    scanner.launch(ScanOptions()
                        .setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Position QR code inside the frame")
                        .setBeepEnabled(false).setOrientationLocked(true))
                })
                DropdownMenuItem(text = { Text("Import from clipboard") }, onClick = {
                    addMenu = false
                    val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                    val clip = clipboard.primaryClip
                    save(if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(context).toString() else "")
                })
                DropdownMenuItem(text = { Text("Enter VLESS link") }, onClick = {
                    addMenu = false; link = ""; error = ""; editing = true
                })
            }
        }
    }
    deleting?.let { name ->
        AlertDialog(onDismissRequest = { deleting = null }, title = { Text("Delete $name?") },
            text = { Text("Profiles used by a chain or running Gateway cannot be deleted.") },
            confirmButton = { TextButton(onClick = {
                deleting = null
                submit(Action.DELETE, JSONObject().put("name", name)) {}
            }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } })
    }
    val green = androidx.compose.ui.graphics.Color(0xFF48B981)
    for (profile in names) {
        val selected = savedChain.isBlank() && profile == active
        val isRunning = profile == running && status.optString("state") == "running"
        OutlinedCard(Modifier.fillMaxWidth().clickable { expandedProfiles = if (profile in expandedProfiles) expandedProfiles - profile else expandedProfiles + profile }, border = androidx.compose.foundation.BorderStroke(if (selected) 2.dp else 1.dp,
            if (selected) green else MaterialTheme.colorScheme.outlineVariant)) {
            Row(Modifier.padding(horizontal = 10.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                val health = status.optJSONObject("profile_health")?.optString(profile)
                val color = when (health) {
                    "available" -> green
                    "unavailable" -> MaterialTheme.colorScheme.error
                    "checking" -> androidx.compose.ui.graphics.Color(0xFFE0A040)
                    else -> MaterialTheme.colorScheme.outline
                }
                Surface(color = color, shape = CircleShape, modifier = Modifier.size(9.dp).semantics { contentDescription = health.orEmpty().ifBlank { "Not checked" } }) {}
                Column(Modifier.weight(1f).padding(start = 8.dp)) {
                    Text(profile, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    status.optJSONObject("profile_servers")?.optString(profile)?.takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
                Box(Modifier.width(64.dp), contentAlignment = Alignment.Center) { ProfileLatency(status, profile) }
                IconButton(onClick = { submit(Action.READ_PROFILE, JSONObject().put("name", profile)) { next -> if (next.status?.optBoolean("ok") == true) { editLink = next.status.optString("edit_link"); editProfile = profile } } }, enabled = enabled, modifier = Modifier.size(48.dp)) { Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_edit), "Edit profile") }
            }
            if (profile in expandedProfiles) Column(Modifier.padding(12.dp)) { TrafficPanel(status, profile) }
        }
    }
    if (names.isEmpty()) Text("No VPN profiles. Tap + to add one.")
    if (chains != null) {
        val activeChain = status.optString("active_chain")
        val chainNames = chains.keys().asSequence().sorted().toList()
        HorizontalDivider()
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("VPN chains", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = { editingChain = "" }, enabled = enabled && names.isNotEmpty() && chainNames.size < 32) {
                Text("Add chain")
            }
        }
        for (chain in chainNames) {
            val selected = chain == activeChain
            OutlinedCard(Modifier.fillMaxWidth().clickable { expandedChains = if (chain in expandedChains) expandedChains - chain else expandedChains + chain }, border = androidx.compose.foundation.BorderStroke(if (selected) 2.dp else 1.dp,
                if (selected) green else MaterialTheme.colorScheme.outlineVariant)) {
                Column(Modifier.padding(horizontal = 10.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) { Text(chain, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f)); Box(Modifier.width(80.dp), contentAlignment = Alignment.Center) { if (chain == status.optString("running_chain")) ProfileLatency(status, running) }; IconButton(onClick = { editingChain = chain }, enabled = enabled, modifier = Modifier.size(48.dp)) { Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_edit), "Edit chain") } }
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        chains.optJSONArray(chain).strings().forEachIndexed { index, member ->
                            Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (index > 0) Text("→")
                                Text(member, color = if (chain == status.optString("running_chain") && member == running && status.optString("state") == "running") green else MaterialTheme.colorScheme.onSurface)
                            }
                        }
                    }

                    if (chain in expandedChains) {
                        TrafficPanel(status, null, chains.optJSONArray(chain).strings())
                    }
                }
            }
        }
    }

}

private fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else
    (0 until length()).map { getString(it) }

@Composable
private fun ChainEditor(
    originalName: String,
    originalOrder: List<String>,
    existingNames: Set<String>,
    profiles: List<String>,
    enabled: Boolean,
    close: () -> Unit,
    submit: (Action, JSONObject?, (ScreenState) -> Unit) -> Unit,
) {
    var name by remember { mutableStateOf(originalName) }
    var order by remember { mutableStateOf(originalOrder) }
    var adding by remember { mutableStateOf(false) }
    val available = profiles.filterNot { it in order }
    val duplicate = name != originalName && name in existingNames
    androidx.activity.compose.BackHandler(enabled = enabled, onBack = close)
    Text(if (originalName.isBlank()) "Add VPN chain" else "Edit VPN chain",
        style = MaterialTheme.typography.headlineSmall)
    OutlinedTextField(name, { name = it }, label = { Text("Chain name") },
        supportingText = if (duplicate) ({ Text("This chain name already exists.") }) else null,
        enabled = enabled, isError = duplicate, singleLine = true, modifier = Modifier.fillMaxWidth())
    Text("First profile has the highest priority.")
    for ((index, profile) in order.withIndex()) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(profile, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
            for ((label, offset) in listOf("Move up" to -1, "Move down" to 1)) {
                val target = index + offset
                IconButton(onClick = {
                    order = order.toMutableList().apply { add(target, removeAt(index)) }
                }, enabled = enabled && target in order.indices,
                    modifier = Modifier.semantics { contentDescription = "$label: $profile" }) {
                    Text(if (offset < 0) "↑" else "↓")
                }
            }
            IconButton(onClick = { order = order - profile }, enabled = enabled,
                modifier = Modifier.semantics { contentDescription = "Remove $profile from chain" }) { Text("×") }
        }
    }
    Box {
        OutlinedButton(onClick = { adding = true }, enabled = enabled && available.isNotEmpty()) { Text("Add profile") }
        DropdownMenu(expanded = adding, onDismissRequest = { adding = false }) {
            for (profile in available) {
                DropdownMenuItem(text = { Text(profile) }, onClick = { order = order + profile; adding = false })
            }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Button(onClick = {
            submit(Action.SAVE_CHAIN, JSONObject().put("name", name.trim()).put("original_name", originalName).put("profiles", JSONArray(order))) { next ->
                if (next.status?.optBoolean("ok") == true) close()
            }
        }, enabled = enabled && !duplicate && name.trim().isNotEmpty() && name.trim().codePointCount(0, name.trim().length) <= 128 && name.none { it.isISOControl() } && order.isNotEmpty()) { Text("Save chain") }
        TextButton(onClick = close, enabled = enabled) { Text("Cancel") }
    }
}

@Composable
private fun GatewayDiagnosticEvents(status: JSONObject) {
    val events = status.optJSONArray("diagnostic_events")
    HorizontalDivider()
    Text("Gateway recovery log", style = MaterialTheme.typography.titleMedium)
    status.optString("diagnostics_error").takeIf(String::isNotBlank)?.let {
        Text("Log storage error: $it", color = MaterialTheme.colorScheme.error)
    }
    if (events == null || events.length() == 0) {
        Text("No gateway events recorded yet.", style = MaterialTheme.typography.bodySmall)
        return
    }
    Text("Persistent local history · newest events first. Copy Diagnostics includes the full retained event list.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    val clock = DateTimeFormatter.ofPattern("dd MMM HH:mm:ss").withZone(ZoneId.systemDefault())
    for (index in events.length() - 1 downTo maxOf(0, events.length() - 24)) {
        val event = events.optJSONObject(index) ?: continue
        val time = event.optString("time")
        val localTime = runCatching { clock.format(Instant.parse(time)) }.getOrDefault(time)
        val attempt = event.optLong("attempt")
        val heading = buildString {
            append(localTime)
            append(" · ")
            append(event.optString("level").uppercase())
            append(" · ")
            append(event.optString("event"))
            if (attempt > 0) append(" · attempt #$attempt")
            event.optString("stage").takeIf(String::isNotBlank)?.let { append(" · "); append(it) }
        }
        Text(heading, style = MaterialTheme.typography.bodyMedium)
        event.optString("message").takeIf(String::isNotBlank)?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        event.optJSONObject("network")?.let { network ->
            for ((label, key) in listOf(
                "Observed interface" to "interface",
                "Observed gateway" to "upstream",
                "Observed address" to "address",
                "Observed subnet" to "subnet",
                "IPv4 default routes" to "ipv4_default_routes",
                "LAN link" to "lan_link",
                "IPv4 addresses" to "ipv4_addresses",
                "Return route" to "return_route",
                "IPv4 forwarding" to "ipv4_forwarding_global",
                "Interface forwarding" to "ipv4_forwarding_interface",
                "IPv4 policy rules" to "ipv4_policy_rules",
                "Gateway route table" to "gateway_route_table",
                "IPv4 FORWARD hooks" to "ipv4_forward_hooks",
                "IPv4 gateway guard" to "ipv4_forward_chain",
                "IPv4 capture hooks" to "ipv4_capture_hooks",
                "IPv4 capture chain" to "ipv4_capture_chain",
                "IPv6 FORWARD hooks" to "ipv6_forward_hooks",
                "IPv6 gateway guard" to "ipv6_forward_chain",
            )) {
                network.optString(key).takeIf(String::isNotBlank)?.let {
                    Text("$label: $it", style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (index > maxOf(0, events.length() - 24)) HorizontalDivider()
    }
}

@Composable
private fun FailoverEvents(status: JSONObject) {
    val events = status.optJSONArray("failover_events") ?: return
    if (events.length() == 0) return
    HorizontalDivider()
    Text("VPN chain events", style = MaterialTheme.typography.titleMedium)
    val clock = DateTimeFormatter.ofPattern("dd MMM HH:mm:ss").withZone(ZoneId.systemDefault())
    for (index in events.length() - 1 downTo 0) {
        val event = events.getJSONObject(index)
        val profile = event.optString("profile")
        val reason = when (event.optString("reason")) {
            "started" -> "Started on $profile"
            "profile_failed" -> "$profile failed consecutive checks"
            "failover" -> "Switched to $profile"
            "failback" -> "Returned to $profile"
            "exhausted" -> "All profiles unavailable"
            "restored" -> "VPN restored on $profile"
            else -> event.optString("reason")
        }
        val time = event.optString("time")
        val localTime = runCatching { clock.format(Instant.parse(time)) }.getOrDefault(time)
        Text("$localTime · ${event.optString("chain")} · $reason")
    }
}

@Composable
private fun NetworkSettings(status: JSONObject, enabled: Boolean, submit: (JSONObject) -> Unit) {
    val saved = status.optJSONObject("settings")
    val lan = saved?.optJSONObject("lan")
    val config = lan?.toString()
    
    var iface by remember(config) { mutableStateOf(lan?.optString("interface").orEmpty()) }
    var source by remember(config) { mutableStateOf(lan?.optString("source").orEmpty()) }
    var destination by remember(config) { mutableStateOf(lan?.optString("destination").orEmpty()) }
    val autostart = saved?.optBoolean("autostart") == true
    val lowLatency = saved?.optBoolean("low_latency", true) ?: true
    val dirty = iface.trim() != lan?.optString("interface").orEmpty() || source.trim() != lan?.optString("source").orEmpty() || destination.trim() != lan?.optString("destination").orEmpty()
    fun saveSwitch(auto: Boolean, low: Boolean) { submit(JSONObject().put("schema", 1).put("autostart", auto).put("low_latency", low).put("lan", lan ?: JSONObject())) }
    Text("LAN settings", style = MaterialTheme.typography.headlineSmall)
    run {
        OutlinedTextField(iface, { iface = it }, label = { Text("LAN interface (blank for Wi-Fi)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(source, { source = it }, label = { Text("Source IPv4 CIDR (optional)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(destination, { destination = it }, label = { Text("Destination IPv4 CIDR (optional)") },
            singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth())
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Switch(checked = lowLatency, onCheckedChange = { saveSwitch(autostart, it) }, enabled = enabled)
            Text("Force Wi-Fi Low Latency")
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Switch(checked = autostart, onCheckedChange = { saveSwitch(it, lowLatency) }, enabled = enabled)
            Text("Autostart with Magisk")
        }
        Button(onClick = {
            submit(JSONObject().put("schema", 1).put("low_latency", lowLatency).put("autostart", autostart).put(
                "lan", JSONObject().put("interface", iface.trim()).put("source", source.trim())
                    .put("destination", destination.trim()).put("port", lan?.optInt("port", 15080) ?: 15080)
            ))
        }, enabled = enabled && dirty) { Text("Save LAN settings") }
    }
}

@Composable
private fun TrafficPanel(status: JSONObject, profile: String?, chainMembers: List<String>? = null) {
    val traffic = status.optJSONObject("traffic")
    val names = chainMembers?.distinct() ?: if (profile != null) listOf(profile) else traffic?.keys()?.asSequence()?.toList().orEmpty()
    fun total(key: String): Long = names.sumOf { traffic?.optJSONObject(it)?.optLong(key) ?: 0L }
    fun bytes(value: Long): String = when {
        value >= 1000000000L -> String.format(java.util.Locale.US, "%.2f GB", value / 1e9)
        value >= 1000000L -> String.format(java.util.Locale.US, "%.1f MB", value / 1e6)
        value >= 1000L -> String.format(java.util.Locale.US, "%.1f KB", value / 1e3)
        else -> "$value B"
    }
    fun speed(value: Long) = String.format(java.util.Locale.US, "%.2f Mbps", value * 8.0 / 1e6)
    HorizontalDivider()
    if (traffic == null || ((profile != null || chainMembers != null) && names.none { traffic.has(it) })) {
        Text("Traffic statistics unavailable", style = MaterialTheme.typography.bodySmall)
     } else Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Column(Modifier.weight(1f).fillMaxWidth(), horizontalAlignment = Alignment.Start) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_arrow_downward), null, modifier = Modifier.size(26.dp))
                Text("Download", style = MaterialTheme.typography.titleMedium)
            }
            Text(bytes(total("down")), style = MaterialTheme.typography.headlineSmall)
            Text(speed(total("down_rate")), style = MaterialTheme.typography.bodyLarge)
        }
        Column(Modifier.weight(1f).fillMaxWidth(), horizontalAlignment = Alignment.Start) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_arrow_upward), null, modifier = Modifier.size(26.dp))
                Text("Upload", style = MaterialTheme.typography.titleMedium)
            }
            Text(bytes(total("up")), style = MaterialTheme.typography.headlineSmall)
            Text(speed(total("up_rate")), style = MaterialTheme.typography.bodyLarge)
        }
    }
    if (profile == null && chainMembers == null) {
        val sec = status.optLong("uptime_seconds")
        Text("Uptime: " + String.format(java.util.Locale.US, "%02d:%02d:%02d", sec / 3600, sec / 60 % 60, sec % 60))
    } else {
        val checks = status.optJSONObject("checks")
        val samples = names.mapNotNull { checks?.optJSONObject(it) }
        if (samples.isNotEmpty()) {
            val ok = samples.sumOf { it.optLong("ok") }
            val failed = samples.sumOf { it.optLong("failed") }
            Text("Checks: $ok successful / $failed failed")
            if (ok > 0) Text("Average latency: ${samples.sumOf { it.optLong("total_ms") } / ok} ms")
        } else Text("Check statistics unavailable", style = MaterialTheme.typography.bodySmall)
        if (chainMembers != null) Text("Combined member statistics · not exclusive to this chain", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun VpnChoiceCard(name: String, chain: Boolean, selected: Boolean, status: JSONObject, members: List<String>, onClick: () -> Unit) {
    val green = androidx.compose.ui.graphics.Color(0xFF48B981)
    OutlinedCard(onClick = onClick, modifier = Modifier.fillMaxWidth(),
        border = androidx.compose.foundation.BorderStroke(if (selected) 2.dp else 1.dp, if (selected) green else MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(androidx.compose.ui.res.painterResource(if (chain) R.drawable.ic_material_link else R.drawable.ic_material_dns), null, tint = if (selected) green else MaterialTheme.colorScheme.onSurfaceVariant)
                Text(name, modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                if (selected) Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_check_circle), "Selected", tint = green)
            }
            for ((index, member) in members.withIndex()) {
                val health = status.optJSONObject("profile_health")?.optString(member)
                val color = when (health) {
                    "available" -> green
                    "unavailable" -> MaterialTheme.colorScheme.error
                    "checking" -> androidx.compose.ui.graphics.Color(0xFFE0A040)
                    else -> MaterialTheme.colorScheme.outline
                }
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(color = color, shape = CircleShape, modifier = Modifier.size(8.dp)) {}
                    Column(Modifier.weight(1f)) {
                        if (chain) Text("${index + 1}. $member", style = MaterialTheme.typography.bodyMedium)
                        Text(status.optJSONObject("profile_servers")?.optString(member).orEmpty(), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    ProfileLatency(status, member)
                }
            }
        }
    }
}

@Composable
private fun ProfileEditor(original: String, initialLink: String, status: JSONObject, enabled: Boolean,
    submit: (Action, JSONObject?, (ScreenState) -> Unit) -> Unit, close: () -> Unit) {
    var name by remember(original) { mutableStateOf(original) }
    var link by remember(original) { mutableStateOf(initialLink) }
    var confirm by remember { mutableStateOf(false) }
    var delete by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val context = LocalContext.current
    val chains = status.optJSONObject("chains")
    val loaded = status.optBoolean("desired_running") && (original == status.optString("running_profile") ||
        original in chains?.optJSONArray(status.optString("running_chain")).strings() ||
        original in chains?.optJSONArray(status.optString("active_chain")).strings() ||
        (status.optString("active_chain").isBlank() && original == status.optString("active_profile")))
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result -> result.contents?.let { link = it } }
    val valid = name.matches(Regex("[A-Za-z0-9_-]{1,64}")) && link.trim().startsWith("vless://") && link.trim().length <= 8192
    val changed = name != original || link.trim() != initialLink
    fun save(restart: Boolean) {
        submit(Action.IMPORT, JSONObject().put("original_name", original).put("name", name).put("link", link.trim()).put("restart", restart)) { next ->
            if (next.status?.optBoolean("ok") == true) close() else error = next.message.ifBlank { "Save failed" }
        }
    }
    androidx.activity.compose.BackHandler(enabled = enabled) { close() }
    Text("Edit VPN profile", style = MaterialTheme.typography.headlineSmall)
    OutlinedTextField(name, { name = it }, label = { Text("Profile name") }, enabled = enabled, modifier = Modifier.fillMaxWidth(), singleLine = true)
    OutlinedTextField(link, { link = it }, label = { Text("VLESS link") }, enabled = enabled, modifier = Modifier.fillMaxWidth(), minLines = 5, maxLines = 12)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        TextButton(onClick = {
            val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
            clipboard.primaryClip?.let { if (it.itemCount > 0) link = it.getItemAt(0).coerceToText(context).toString() }
        }, enabled = enabled) { Text("Paste link") }
        TextButton(onClick = { scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false).setOrientationLocked(true)) }, enabled = enabled) { Text("Scan QR") }
    }
    if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedButton(onClick = close, enabled = enabled, modifier = Modifier.weight(1f)) { Text("Cancel") }
        Button(onClick = { if (loaded) confirm = true else save(false) }, enabled = enabled && valid && changed, modifier = Modifier.weight(1f)) { Text("Save changes") }
    }
    Spacer(Modifier.height(24.dp))
    HorizontalDivider()
    TextButton(onClick = { delete = true }, enabled = enabled, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) {
        Icon(androidx.compose.ui.res.painterResource(R.drawable.ic_material_delete), null)
        Spacer(Modifier.width(8.dp))
        Text("Delete profile")
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Gateway restart required") },
        text = { Text("Your internet connection may be briefly interrupted.") },
        confirmButton = { TextButton(onClick = { confirm = false; save(true) }) { Text("Save & Restart") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
    if (delete) AlertDialog(onDismissRequest = { delete = false }, title = { Text("Delete $original?") },
        text = { Text("Profiles used by a chain or running Gateway cannot be deleted.") },
        confirmButton = { TextButton(onClick = { delete = false; submit(Action.DELETE, JSONObject().put("name", original)) { next -> if (next.status?.optBoolean("ok") == true) close() else error = next.message } }) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { delete = false }) { Text("Cancel") } })
}
