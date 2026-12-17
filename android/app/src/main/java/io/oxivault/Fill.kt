// Fills logins in other apps and in browsers (Android's Autofill). A login
// saved for a site is offered on that site, one saved for an app in that
// app; anything else takes a tap on "Oxivault", which unlocks the vault if
// needed and lets a login be picked by hand.
package io.oxivault

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.IntentCompat
import io.oxivault.core.Match
import org.json.JSONArray
import org.json.JSONObject

/** The fields to fill, and whose they are: a page in a browser, or else the app. */
class Form(val user: AutofillId?, val pass: AutofillId?, val domain: String?, val pkg: String)

/**
 * Only these say truthfully which site a field belongs to. Any other app
 * naming a site is treated as the app it is, so it can't ask for a site's login.
 */
private val BROWSERS = setOf(
    "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome", "org.mozilla.firefox", "org.mozilla.firefox_beta",
    "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.fennec_fdroid", "io.github.forkmaintainers.iceraven", "org.ironfoxoss.ironfox", "us.spotco.fennec_dos",
    "com.brave.browser", "com.brave.browser_beta", "com.microsoft.emmx", "com.opera.browser", "com.opera.mini.native", "com.vivaldi.browser",
    "com.sec.android.app.sbrowser", "com.duckduckgo.mobile.android", "com.kiwibrowser.browser", "org.cromite.cromite", "app.vanadium.browser", "com.ecosia.android",
)

private fun findForm(s: AssistStructure): Form {
    var user: AutofillId? = null
    var pass: AutofillId? = null
    var domain: String? = null
    var before: AutofillId? = null
    fun walk(n: AssistStructure.ViewNode) {
        if (domain == null) domain = n.webDomain?.takeIf { it.isNotEmpty() }
        val id = n.autofillId
        if (id != null && n.autofillType == View.AUTOFILL_TYPE_TEXT && n.visibility == View.VISIBLE) {
            val hints = n.autofillHints.orEmpty().map { it.lowercase() }
            val html = n.htmlInfo?.attributes?.associate { it.first.lowercase() to it.second.orEmpty().lowercase() }.orEmpty()
            val words = listOf(n.idEntry, n.hint, html["name"], html["id"], html["autocomplete"]).joinToString(" ") { it.orEmpty().lowercase() }
            val text = n.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT
            val kind = n.inputType and InputType.TYPE_MASK_VARIATION
            val isPass = hints.any { "password" in it } || html["type"] == "password" ||
                (text && (kind == InputType.TYPE_TEXT_VARIATION_PASSWORD || kind == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))
            val isUser = !isPass && (hints.any { "username" in it || "email" in it } || html["type"] == "email" || listOf("user", "email", "login").any { it in words } ||
                (text && (kind == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || kind == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)))
            when {
                // Without a field marked for the name, it's the one just before the password.
                isPass && pass == null -> {
                    pass = id
                    if (user == null) user = before
                }
                isUser && user == null && pass == null -> user = id
            }
            if (!isPass) before = id
        }
        for (i in 0 until n.childCount) walk(n.getChildAt(i))
    }
    for (i in 0 until s.windowNodeCount) walk(s.getWindowNodeAt(i).rootViewNode)
    val pkg = s.activityComponent.packageName
    return Form(user, pass, domain.takeIf { pkg in BROWSERS }, pkg)
}

private fun row(c: Context, title: String, sub: String) = RemoteViews(c.packageName, R.layout.fill_row).apply {
    setTextViewText(R.id.title, title)
    setTextViewText(R.id.sub, sub)
}

@Suppress("DEPRECATION") // The builder that also exists before Android 13.
private fun dataset(c: Context, f: Form, item: JSONObject): Dataset {
    val b = Dataset.Builder(row(c, item.optString("name").ifEmpty { "(no name)" }, item.optString("username")))
    f.user?.let { b.setValue(it, AutofillValue.forText(item.optString("username"))) }
    f.pass?.let { b.setValue(it, AutofillValue.forText(item.optString("password"))) }
    return b.build()
}

class Fill : AutofillService() {
    private var code = 0

    @Suppress("DEPRECATION")
    override fun onFillRequest(request: FillRequest, cancel: CancellationSignal, callback: FillCallback) {
        val f = findForm(request.fillContexts.last().structure)
        if ((f.user == null && f.pass == null) || f.pkg == packageName) return callback.onSuccess(null)
        Phone.init(this)
        Phone.touch()
        val r = FillResponse.Builder()
        Phone.items().filter { it.optString("kind", "login") == "login" && Match.fits(it, f.domain, f.pkg) }.take(4).forEach { r.addDataset(dataset(this, f, it)) }
        // Always a way in: to unlock, or to pick a login that isn't tied to this app yet.
        val intent = Intent(this, FillActivity::class.java).putExtra("user", f.user).putExtra("pass", f.pass).putExtra("domain", f.domain).putExtra("pkg", f.pkg)
        val sender = PendingIntent.getActivity(this, code++, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
        val open = Dataset.Builder(row(this, "Oxivault", if (Phone.data == null) "Unlock to fill" else "Choose a login"))
        listOfNotNull(f.user, f.pass).forEach { open.setValue(it, null) }
        r.addDataset(open.setAuthentication(sender).build())
        callback.onSuccess(r.build())
    }

    // New logins are added in the app; nothing is saved from other apps' forms.
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()
}

class FillActivity : ComponentActivity() {
    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        enableEdgeToEdge()
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        Phone.init(this)
        Phone.touch()
        val f = Form(
            IntentCompat.getParcelableExtra(intent, "user", AutofillId::class.java),
            IntentCompat.getParcelableExtra(intent, "pass", AutofillId::class.java),
            intent.getStringExtra("domain"),
            intent.getStringExtra("pkg").orEmpty(),
        )
        if (f.user == null && f.pass == null) return finish()
        setContent {
            OxiTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                        when {
                            !Phone.has -> Page { Text("No vault on this phone yet. Open Oxivault and pair it with the PC first.") }
                            Phone.data == null -> Locked()
                            else -> Pick(f) { item, remember ->
                                if (remember && !Match.fits(item, f.domain, f.pkg)) {
                                    val uris = JSONArray((item.optJSONArray("uris") ?: JSONArray()).toString()).put(f.domain?.let { "https://$it" } ?: Match.app(f.pkg))
                                    Phone.put(JSONObject(item.toString()).put("uris", uris))
                                }
                                setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset(this@FillActivity, f, item)))
                                finish()
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onPause() {
        super.onPause()
        Phone.touch(locking = false)
    }
}

@Composable
private fun Pick(f: Form, done: (JSONObject, Boolean) -> Unit) {
    var query by remember { mutableStateOf("") }
    var remember by remember { mutableStateOf(true) }
    val where = f.domain ?: f.pkg
    // The ones saved for this place first.
    val items = Phone.items().filter { it.optString("kind", "login") == "login" && matches(it, query) }.sortedBy { !Match.fits(it, f.domain, f.pkg) }
    Column(Modifier.fillMaxSize().imePadding().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Fill in $where", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("Search the vault") })
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(remember, { remember = it })
            Text("Offer the login I pick here next time", style = MaterialTheme.typography.bodySmall)
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(items, key = { it.s("id") }) { i ->
                Card(Modifier.fillMaxWidth().clickable { done(i, remember) }, shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Column(Modifier.padding(12.dp)) {
                        Text(i.s("name").ifEmpty { "(no name)" }, fontWeight = FontWeight.Medium)
                        if (i.s("username").isNotEmpty()) Text(i.s("username"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}
