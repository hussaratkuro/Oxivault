package io.oxivault

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.oxivault.core.Passwords
import io.oxivault.core.Totp
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        enableEdgeToEdge()
        // Nothing of the vault in screenshots or the recent-apps picture.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        Phone.init(this)
        setContent {
            OxiTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Box(Modifier.fillMaxSize().safeDrawingPadding()) { App() }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        Phone.touch()
        Phone.sync()
    }

    override fun onPause() {
        super.onPause()
        Phone.touch(locking = false)
    }
}

/** The Oxi apps' dark colours (Catppuccin Mocha) as Material roles. */
@Composable
fun OxiTheme(content: @Composable () -> Unit) {
    val base = Color(0xff1e1e2e)
    val text = Color(0xffcdd6f4)
    val accent = Color(0xffcba6f7)
    val mantle = Color(0xff181825)
    val s0 = Color(0xff313244)
    val scheme = darkColorScheme().copy(
        primary = accent, onPrimary = base, primaryContainer = s0, onPrimaryContainer = text,
        secondary = accent, onSecondary = base, secondaryContainer = s0, onSecondaryContainer = text,
        tertiary = Color(0xffa6e3a1), onTertiary = base,
        background = base, onBackground = text,
        surface = base, onSurface = text, surfaceVariant = s0, onSurfaceVariant = Color(0xffa6adc8),
        surfaceContainerLowest = base, surfaceContainerLow = mantle, surfaceContainer = Color(0xff11111b), surfaceContainerHigh = mantle, surfaceContainerHighest = mantle,
        outline = Color(0xff7f849c), outlineVariant = Color(0xff45475a),
        error = Color(0xfff38ba8), onError = base,
    )
    MaterialTheme(colorScheme = scheme, content = content)
}

@Composable
fun Page(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).imePadding().padding(horizontal = 20.dp, vertical = 24.dp), verticalArrangement = Arrangement.spacedBy(16.dp), content = content)
}

@Composable
private fun Small(t: String, error: Boolean = false) = Text(t, style = MaterialTheme.typography.bodySmall, color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun App() {
    // While it's on screen, the PC's changes arrive without asking.
    LaunchedEffect(Unit) {
        while (true) {
            delay(15_000)
            Phone.sync()
        }
    }
    when {
        !Phone.paired -> Pairing()
        !Phone.has -> Page {
            Text("Waiting for your vault", style = MaterialTheme.typography.headlineSmall)
            Text("Open Oxivault on the PC and unlock it; the vault arrives here a few seconds later.")
            if (Phone.trouble.isNotEmpty()) Small(Phone.trouble, error = true)
            Button(onClick = { Phone.sync() }, enabled = !Phone.syncing) { Text(if (Phone.syncing) "Looking…" else "Look again") }
            TextButton(onClick = { Phone.forget() }) { Text("Pair again") }
        }
        Phone.data == null -> Locked()
        else -> VaultList()
    }
}

@Composable
private fun Pairing() {
    var scanning by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok -> if (ok) scanning = true else note = "Without the camera the code can't be read. Allow it in Android's settings for Oxivault" }
    Page {
        Text("Oxivault", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        Text("Your vault from the PC, on this phone. In Oxivault on the PC, open Settings, find Phone, and show the pairing code.")
        Button(onClick = { ask.launch(Manifest.permission.CAMERA) }, Modifier.fillMaxWidth()) { Text("Scan the code") }
        if (note.isNotEmpty()) Small(note, error = true)
        Small("The vault stays locked with your master password on the way and on this phone; the code only says where to fetch it.")
    }
    if (scanning) Scanner(found = { scanning = false; note = if (Phone.pair(it)) "" else "That isn't Oxivault's pairing code" }, close = { scanning = false })
}

@Composable
fun Locked() {
    val a = LocalActivity.current ?: return
    var pw by remember { mutableStateOf("") }
    // Straight to the fingerprint where there is one.
    LaunchedEffect(Phone.finger) { if (Phone.finger) Phone.unlockFinger(a) }
    Page {
        Text("Your vault is locked", style = MaterialTheme.typography.headlineSmall)
        if (Phone.finger) Button(onClick = { Phone.unlockFinger(a) }, Modifier.fillMaxWidth(), enabled = !Phone.busy) { Text("Unlock with fingerprint") }
        OutlinedTextField(pw, { pw = it }, Modifier.fillMaxWidth(), label = { Text("Master password") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), enabled = !Phone.busy)
        OutlinedButton(onClick = { Phone.unlockMaster(pw); pw = "" }, Modifier.fillMaxWidth(), enabled = pw.isNotEmpty() && !Phone.busy) { Text(if (Phone.busy) "Unlocking…" else "Unlock") }
        if (Phone.error.isNotEmpty()) Small(Phone.error, error = true)
        Small("The master password isn't kept on the phone. Unlocking with it once lets your fingerprint open the vault after.")
    }
}

fun JSONObject.s(k: String): String = optString(k)

fun matches(i: JSONObject, query: String): Boolean {
    val q = query.trim()
    return q.isEmpty() || listOf("name", "username", "folder", "notes").any { i.s(it).contains(q, true) } || i.optJSONArray("uris")?.toString()?.contains(q, true) == true
}

@Composable
private fun VaultList() {
    val ctx = LocalContext.current
    var query by rememberSaveable { mutableStateOf("") }
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    var editing by remember { mutableStateOf<JSONObject?>(null) }
    var menu by remember { mutableStateOf(false) }
    var unpair by remember { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000)
            now = System.currentTimeMillis()
        }
    }
    val items = Phone.items().filter { matches(it, query) }
    Column(Modifier.fillMaxSize().imePadding().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedTextField(query, { query = it }, Modifier.weight(1f), singleLine = true, placeholder = { Text("Search the vault") })
            FilledTonalButton(onClick = { editing = JSONObject().put("id", Phone.newId()).put("kind", "login").put("created", System.currentTimeMillis() / 1000) }) { Text("New") }
            Box {
                TextButton(onClick = { menu = true }) { Text("More") }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem({ Text("Lock") }, { menu = false; Phone.lock() })
                    DropdownMenuItem({ Text("Sync now") }, { menu = false; Phone.sync() })
                    DropdownMenuItem({ Text("Fill passwords in other apps") }, { menu = false; askToFill(ctx) })
                    if (Phone.pending) DropdownMenuItem({ Text("Take the PC's copy") }, { menu = false; Phone.takePcCopy() })
                    DropdownMenuItem({ Text("Unpair this phone") }, { menu = false; unpair = true })
                }
            }
        }
        when {
            Phone.error.isNotEmpty() -> Small(Phone.error, error = true)
            Phone.trouble.isNotEmpty() -> Small(Phone.trouble, error = true)
            Phone.pending -> Small("Changes made here wait for Oxivault on the PC to be open")
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(items, key = { it.s("id") }) { i ->
                Card(Modifier.fillMaxWidth().clickable { open = if (open == i.s("id")) null else i.s("id") }, shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text((if (i.optBoolean("favorite")) "★ " else "") + i.s("name").ifEmpty { "(no name)" }, fontWeight = FontWeight.Medium)
                        val sub = i.s("username").ifEmpty { i.s("kind").takeIf { it != "login" }.orEmpty() }
                        if (sub.isNotEmpty()) Small(sub)
                        Totp.parse(i.s("totp"))?.let { t ->
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                val code = t.code(now)
                                Text(code.chunked(3).joinToString(" "), fontFamily = FontFamily.Monospace, fontSize = 20.sp, color = MaterialTheme.colorScheme.primary)
                                Small("${t.left(now)} s")
                                TextButton(onClick = { copyText(ctx, "Code", code) }) { Text("Copy") }
                            }
                        }
                        if (open == i.s("id")) ItemDetails(i, ctx) { editing = JSONObject(i.toString()) }
                    }
                }
            }
            if (items.isEmpty()) item { Small(if (query.isBlank()) "Nothing in the vault yet" else "Nothing fits \"${query.trim()}\"") }
        }
    }
    editing?.let { e -> ItemEdit(e, { editing = null }) { Phone.put(it); editing = null } }
    if (unpair) AlertDialog(
        onDismissRequest = { unpair = false },
        title = { Text("Unpair this phone?") },
        text = { Text("The vault's copy here is removed. Changes the PC hasn't taken in yet are lost; the vault on the PC stays as it is.") },
        confirmButton = { Button(onClick = { unpair = false; Phone.forget() }) { Text("Unpair") } },
        dismissButton = { TextButton(onClick = { unpair = false }) { Text("Cancel") } },
    )
}

/** Android's own question: let Oxivault fill logins in other apps? */
private fun askToFill(c: Context) {
    val on = c.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
    if (on) {
        Phone.error = ""
        android.widget.Toast.makeText(c, "Oxivault already fills passwords on this phone", android.widget.Toast.LENGTH_LONG).show()
        return
    }
    runCatching { c.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${c.packageName}"))) }
        .onFailure { Phone.error = "Choose Oxivault under Passwords & autofill in Android's settings" }
}

@Composable
private fun Field(label: String, value: String, ctx: Context, secret: Boolean = false) {
    if (value.isEmpty()) return
    var shown by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(if (secret && !shown) "••••••••" else value, fontFamily = if (secret) FontFamily.Monospace else FontFamily.Default)
        }
        if (secret) TextButton(onClick = { shown = !shown }) { Text(if (shown) "Hide" else "Show") }
        TextButton(onClick = { copyText(ctx, label, value) }) { Text("Copy") }
    }
}

@Composable
private fun ItemDetails(i: JSONObject, ctx: Context, edit: () -> Unit) {
    Field("Username", i.s("username"), ctx)
    Field("Password", i.s("password"), ctx, secret = true)
    // Cards' and identities' own fields, and the ones added by hand.
    for (k in listOf("info", "custom")) i.optJSONArray(k)?.let { f ->
        for (n in 0 until f.length()) f.getJSONObject(n).let { Field(it.s("name").replace('_', ' ').replaceFirstChar(Char::uppercase), it.s("value"), ctx, secret = it.optBoolean("hidden")) }
    }
    i.optJSONArray("uris")?.let { u -> for (n in 0 until u.length()) Text(u.optString(n), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    if (i.s("notes").isNotEmpty()) Text(i.s("notes"), style = MaterialTheme.typography.bodySmall)
    TextButton(onClick = edit) { Text("Edit") }
}

@Composable
private fun ItemEdit(start: JSONObject, close: () -> Unit, save: (JSONObject) -> Unit) {
    val fresh = !start.has("name")
    val login = start.s("kind").ifEmpty { "login" } == "login"
    val fields = listOf("name" to "Name") + (if (login) listOf("username" to "Username", "password" to "Password", "site" to "Website", "totp" to "Two-step secret") else emptyList()) + listOf("notes" to "Notes")
    val values = remember { mutableStateMapOf<String, String>().apply { fields.forEach { (k, _) -> put(k, if (k == "site") start.optJSONArray("uris")?.optString(0).orEmpty() else start.s(k)) } } }
    AlertDialog(
        onDismissRequest = close,
        title = { Text(if (fresh) "New login" else "Edit") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                for ((k, label) in fields) {
                    OutlinedTextField(values[k].orEmpty(), { values[k] = it }, label = { Text(label) }, singleLine = k != "notes", modifier = Modifier.fillMaxWidth(), textStyle = if (k == "password") LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace) else LocalTextStyle.current)
                    if (k == "password") TextButton(onClick = { values[k] = Passwords.generate(20, digits = true, symbols = true) }) { Text("Make a strong one") }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    save(JSONObject(start.toString()).apply {
                        fields.forEach { (k, _) -> if (k != "site") put(k, values[k].orEmpty()) }
                        if (login) {
                            // The first address is the one edited here; the others stay.
                            val uris = optJSONArray("uris") ?: JSONArray()
                            val site = values["site"].orEmpty().trim()
                            if (uris.length() > 0) { if (site.isEmpty()) uris.remove(0) else uris.put(0, site) } else if (site.isNotEmpty()) uris.put(site)
                            put("uris", uris)
                        }
                    })
                },
                enabled = values["name"].orEmpty().isNotBlank(),
            ) { Text("Save") }
        },
        dismissButton = {
            Row {
                if (!fresh) TextButton(onClick = { save(JSONObject(start.toString()).put("deleted", System.currentTimeMillis() / 1000)) }) { Text("Move to trash") }
                TextButton(onClick = close) { Text("Cancel") }
            }
        },
    )
}
