// The vault on the phone: a copy of the PC's file, still locked with the
// master password, opened here with that password or a fingerprint. Changes
// made here go back to the PC to merge (core/Copy.kt). The vault's key is
// kept only encrypted by an Android Keystore key that needs a fingerprint
// for each use; the master password is never kept.
package io.oxivault

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.edit
import io.oxivault.core.Copy
import io.oxivault.core.Pairing
import io.oxivault.core.VaultCrypto
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import kotlin.concurrent.thread

object Phone {
    private const val ALIAS = "oxivault-key"
    private const val RSA = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
    /** Out of sight this long, the vault locks itself. */
    private const val LOCK_AFTER_MS = 5 * 60_000L

    /** The open vault's contents; null while locked. */
    var data by mutableStateOf<JSONObject?>(null)
        private set
    private var key: ByteArray? = null
    var paired by mutableStateOf(false)
        private set
    var has by mutableStateOf(false)
        private set
    var finger by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf("")
    /** Why the last round with the relay failed; changes here the PC hasn't taken in yet. */
    var trouble by mutableStateOf("")
        private set
    var pending by mutableStateOf(false)
        private set
    var syncing by mutableStateOf(false)
        private set

    private lateinit var app: Context
    private lateinit var copy: Copy
    private var pairing: Pairing? = null
    private var used = 0L
    private val main = Handler(Looper.getMainLooper())

    private fun prefs() = app.getSharedPreferences("vault", Context.MODE_PRIVATE)

    fun init(c: Context) {
        if (::app.isInitialized) return
        app = c.applicationContext
        copy = Copy(app.filesDir)
        pairing = prefs().getString("pairing", null)?.let { Pairing.parse(it, "oxivault") }
        refresh()
    }

    private fun refresh() {
        paired = pairing != null
        has = copy.text() != null
        finger = prefs().contains("wrapped")
        pending = copy.unsent || copy.waiting
    }

    fun newId(): String = Pairing.hex(ByteArray(12).also { SecureRandom().nextBytes(it) })

    // ---------- The PC ----------

    /** The code scanned from Oxivault on the PC; false if it isn't one. */
    fun pair(code: String): Boolean {
        val p = Pairing.parse(code.trim(), "oxivault") ?: return false
        forget()
        prefs().edit { putString("pairing", p.uri()) }
        pairing = p
        refresh()
        sync()
        return true
    }

    /** Nothing of the vault or the pairing stays here. */
    fun forget() {
        lock()
        copy.wipe()
        prefs().edit { clear() }
        runCatching { store().deleteEntry(ALIAS) }
        pairing = null
        trouble = ""
        error = ""
        refresh()
    }

    /** One round with the relay, in the background. */
    fun sync() {
        val p = pairing ?: return
        if (syncing) return
        syncing = true
        val k = key?.copyOf()
        thread {
            val r = runCatching { copy.sync(p, k, ::newId) }
            k?.fill(0)
            main.post {
                syncing = false
                trouble = r.exceptionOrNull()?.let { it.message ?: it.toString() }.orEmpty()
                if (r.getOrDefault(false)) reopen()
                refresh()
            }
        }
    }

    /** Gives up what the PC hasn't taken in and shows its copy as it is. */
    fun takePcCopy() {
        copy.dropUnsent()
        trouble = ""
        sync()
    }

    private fun reopen() {
        val k = key ?: return
        val d = runCatching { VaultCrypto.open(copy.text()!!, k) }.getOrNull()
        if (d == null) {
            lock()
            dropFinger()
            error = "The vault has a new master password"
        } else data = d
    }

    // ---------- The key, behind a fingerprint ----------

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun keyPair() {
        if (store().containsAlias(ALIAS)) return
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").apply { initialize(spec.build()) }.generateKeyPair()
    }

    /** Encrypting needs no fingerprint (the public half); only taking it out does. */
    private fun wrap(raw: ByteArray) {
        keyPair()
        val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(store().getCertificate(ALIAS).publicKey.encoded))
        val ct = Cipher.getInstance(RSA).apply { init(Cipher.ENCRYPT_MODE, pub, OAEP) }.doFinal(raw)
        prefs().edit { putString("wrapped", VaultCrypto.b64(ct)) }
    }

    private fun dropFinger() {
        prefs().edit { remove("wrapped") }
        runCatching { store().deleteEntry(ALIAS) }
        finger = false
    }

    fun unlockFinger(a: Activity) {
        val wrapped = prefs().getString("wrapped", null)?.let { VaultCrypto.unbase64(it) } ?: return
        val cipher = try {
            Cipher.getInstance(RSA).apply { init(Cipher.DECRYPT_MODE, store().getKey(ALIAS, null) as PrivateKey, OAEP) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            // The fingerprints changed: the old key is gone for good.
            dropFinger()
            error = "Your fingerprints changed, so the vault needs its master password once"
            return
        } catch (e: Exception) {
            error = "The fingerprint key can't be used: ${e.message}"
            return
        }
        val b = BiometricPrompt.Builder(a).setTitle("Open your vault").setSubtitle("Oxivault").setNegativeButton("Use master password", a.mainExecutor) { _, _ -> }
        if (Build.VERSION.SDK_INT >= 30) b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        b.build().authenticate(BiometricPrompt.CryptoObject(cipher), CancellationSignal(), a.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                val k = runCatching { r.cryptoObject.cipher!!.doFinal(wrapped) }.getOrNull()
                val d = k?.let { runCatching { VaultCrypto.open(copy.text()!!, it) }.getOrNull() }
                if (d == null) {
                    // The master password changed on the PC since.
                    dropFinger()
                    error = "The fingerprint's key doesn't fit this vault any more: use your master password"
                } else opened(d, k)
            }

            override fun onAuthenticationError(code: Int, why: CharSequence) {
                if (code != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && code != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) error = why.toString()
            }
        })
    }

    // ---------- On the phone ----------

    private fun opened(d: JSONObject, k: ByteArray) {
        data = d
        key = k
        error = ""
        used = System.currentTimeMillis()
        // What waited for the key can merge now.
        sync()
    }

    fun unlockMaster(pw: String) {
        val f = copy.text() ?: return
        busy = true
        error = ""
        thread {
            val k = runCatching { VaultCrypto.derive(pw, f) }.getOrNull()
            val d = k?.let { runCatching { VaultCrypto.open(f, it) }.getOrNull() }
            // A fingerprint opens it next time, where the phone has one set up.
            val wrapErr = if (d != null) runCatching { wrap(k) }.exceptionOrNull() else null
            main.post {
                busy = false
                if (d == null) error = "Wrong master password" else {
                    opened(d, k)
                    if (wrapErr != null) dropFinger()
                }
                refresh()
            }
        }
    }

    fun lock() {
        data = null
        key?.fill(0)
        key = null
    }

    /** The app is seen or used now; after long enough out of sight it locks. */
    fun touch(locking: Boolean = true) {
        val now = System.currentTimeMillis()
        if (locking && key != null && now - used > LOCK_AFTER_MS) lock()
        used = now
    }

    /** The vault's items that aren't in the trash, favourites first. */
    fun items(): List<JSONObject> {
        val arr = data?.optJSONArray("items") ?: return emptyList()
        return (0 until arr.length()).map { arr.getJSONObject(it) }.filter { it.isNull("deleted") }
            .sortedWith(compareBy({ !it.optBoolean("favorite") }, { it.optString("name").lowercase() }))
    }

    /** Saves an item here and sends the vault to the PC to merge. */
    fun put(item: JSONObject) {
        val d = data ?: return
        val k = key ?: return
        val f = copy.text() ?: return
        val now = System.currentTimeMillis() / 1000
        item.put("updated", now)
        val items = d.optJSONArray("items") ?: JSONArray().also { d.put("items", it) }
        val at = (0 until items.length()).firstOrNull { items.getJSONObject(it).optString("id") == item.optString("id") }
        if (at != null) {
            // The password before this one stays in the item's history, as on the PC.
            val old = items.getJSONObject(at).optString("password")
            if (old.isNotEmpty() && old != item.optString("password")) {
                val h = item.optJSONArray("history") ?: JSONArray().also { item.put("history", it) }
                h.put(JSONObject().put("at", now).put("value", old))
            }
            items.put(at, item)
        } else items.put(item)
        try {
            copy.edited(VaultCrypto.seal(f, k, d))
        } catch (e: Exception) {
            error = e.message ?: "Couldn't save"
            return
        }
        data = JSONObject(d.toString())
        refresh()
        sync()
    }
}

fun copyText(c: Context, label: String, text: String) {
    val cm = c.getSystemService(ClipboardManager::class.java)
    val clip = ClipData.newPlainText(label, text)
    clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
    cm.setPrimaryClip(clip)
    // Gone again in 30 seconds, unless something else was copied since.
    Handler(Looper.getMainLooper()).postDelayed({ if (cm.primaryClip?.getItemAt(0)?.text == text) cm.clearPrimaryClip() }, 30_000)
}
