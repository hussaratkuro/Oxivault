// Oxivault's vault file, as the PC writes it: Argon2id turns the master
// password into a 256-bit key and XChaCha20-Poly1305 seals the contents.
// Also the two-step codes, new passwords, and taking in the PC's newer file
// without losing what was changed here.
package io.oxivault.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class VaultError(why: String) : Exception(why)

object VaultCrypto {
    private val AAD = "oxivault v1".toByteArray()
    private val b64 = Base64.getEncoder()
    private fun unb64(s: String): ByteArray = Base64.getMimeDecoder().decode(s)

    /** HChaCha20: the subkey XChaCha20 uses for this nonce. */
    fun hchacha20(key: ByteArray, nonce: ByteArray): ByteArray {
        val k = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
        val n = ByteBuffer.wrap(nonce, 0, 16).order(ByteOrder.LITTLE_ENDIAN)
        val s = IntArray(16)
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574
        for (i in 0 until 8) s[4 + i] = k.getInt(i * 4)
        for (i in 0 until 4) s[12 + i] = n.getInt(i * 4)
        fun q(a: Int, b: Int, c: Int, d: Int) {
            s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(16)
            s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(12)
            s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(8)
            s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(7)
        }
        repeat(10) {
            q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15)
            q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14)
        }
        val out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        for (i in intArrayOf(0, 1, 2, 3, 12, 13, 14, 15)) out.putInt(s[i])
        return out.array()
    }

    private fun xchacha(encrypt: Boolean, key: ByteArray, nonce: ByteArray, data: ByteArray): ByteArray {
        val iv = ByteArray(12).also { System.arraycopy(nonce, 16, it, 4, 8) }
        val c = ChaCha20Poly1305()
        c.init(encrypt, AEADParameters(KeyParameter(hchacha20(key, nonce)), 128, iv, AAD))
        val out = ByteArray(c.getOutputSize(data.size))
        val n = c.processBytes(data, 0, data.size, out, 0)
        return try {
            out.copyOf(n + c.doFinal(out, n))
        } catch (e: Exception) {
            throw VaultError("Wrong master password, or the vault changed its key")
        }
    }

    private fun parse(file: String): JSONObject {
        val f = runCatching { JSONObject(file) }.getOrNull()
        if (f?.optString("format") != "oxivault" || f.optString("kdf") != "argon2id") throw VaultError("That isn't an Oxivault vault")
        return f
    }

    /** The vault's contents (items, folders, settings…) with its key. */
    fun open(file: String, key: ByteArray): JSONObject {
        val f = parse(file)
        return JSONObject(String(xchacha(false, key, unb64(f.getString("nonce")), unb64(f.getString("data")))))
    }

    /** The same file with new contents, under a fresh nonce: it still opens with the master password. */
    fun seal(file: String, key: ByteArray, data: JSONObject): String {
        val f = parse(file)
        val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
        f.put("nonce", b64.encodeToString(nonce)).put("data", b64.encodeToString(xchacha(true, key, nonce, data.toString().toByteArray())))
        return f.toString()
    }

    /** The key from the master password, as the PC derives it. */
    fun derive(master: String, file: String): ByteArray {
        val f = parse(file)
        val k = f.getJSONObject("kdf_params")
        val p = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(unb64(f.getString("salt"))).withMemoryAsKB(k.getInt("m_kib")).withIterations(k.getInt("t")).withParallelism(k.getInt("p")).build()
        val out = ByteArray(32)
        Argon2BytesGenerator().apply { init(p) }.generateBytes(master.toByteArray(), out)
        return out
    }

    fun b64(key: ByteArray): String = b64.encodeToString(key)
    fun unbase64(s: String): ByteArray = unb64(s)
}

/** Two-step codes (RFC 6238) from a base32 secret or an otpauth:// link. */
class Totp(val secret: ByteArray, val digits: Int, val period: Int, val algo: String) {
    fun code(nowMs: Long): String {
        val m = Mac.getInstance(algo)
        m.init(SecretKeySpec(secret, algo))
        val h = m.doFinal(ByteBuffer.allocate(8).putLong(nowMs / 1000 / period).array())
        val o = h[h.size - 1].toInt() and 15
        val v = ((h[o].toInt() and 0x7f) shl 24) or ((h[o + 1].toInt() and 0xff) shl 16) or ((h[o + 2].toInt() and 0xff) shl 8) or (h[o + 3].toInt() and 0xff)
        var mod = 1
        repeat(digits) { mod *= 10 }
        return (v % mod).toString().padStart(digits, '0')
    }

    fun left(nowMs: Long): Int = period - ((nowMs / 1000) % period).toInt()

    companion object {
        fun base32(s: String): ByteArray? {
            var bits = 0
            var acc = 0L
            val out = java.io.ByteArrayOutputStream()
            for (c in s.uppercase().filter { !it.isWhitespace() && it != '-' && it != '=' }) {
                val v = when (c) {
                    in 'A'..'Z' -> c - 'A'
                    in '2'..'7' -> c - '2' + 26
                    else -> return null
                }
                acc = (acc shl 5) or v.toLong()
                bits += 5
                if (bits >= 8) {
                    bits -= 8
                    out.write((acc shr bits).toInt() and 0xff)
                }
            }
            return out.toByteArray().takeIf { it.isNotEmpty() }
        }

        fun parse(spec: String): Totp? {
            val t = spec.trim()
            if (t.isEmpty()) return null
            if (!t.startsWith("otpauth://", ignoreCase = true)) return base32(t)?.let { Totp(it, 6, 30, "HmacSHA1") }
            val q = t.substringAfter('?', "").split('&').associate { URLDecoder.decode(it.substringBefore('='), "UTF-8").lowercase() to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8") }
            val algo = when (q["algorithm"]?.uppercase()) {
                "SHA256" -> "HmacSHA256"
                "SHA512" -> "HmacSHA512"
                else -> "HmacSHA1"
            }
            return base32(q["secret"].orEmpty())?.let { Totp(it, q["digits"]?.toIntOrNull()?.coerceIn(6, 10) ?: 6, q["period"]?.toIntOrNull()?.coerceIn(1, 300) ?: 30, algo) }
        }
    }
}

object Passwords {
    private const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DIGITS = "23456789"
    private const val SYMBOLS = "!@#$%^&*-_=+?"

    /** A random password with at least one of each kind asked for (letters always). */
    fun generate(length: Int, digits: Boolean, symbols: Boolean, r: SecureRandom = SecureRandom()): String {
        val sets = listOfNotNull(LOWER, UPPER, DIGITS.takeIf { digits }, SYMBOLS.takeIf { symbols })
        val n = length.coerceIn(sets.size, 128)
        val all = sets.joinToString("")
        val out = (sets.map { it[r.nextInt(it.length)] } + List(n - sets.size) { all[r.nextInt(all.length)] }).toMutableList()
        for (i in out.indices.reversed()) {
            val j = r.nextInt(i + 1)
            out[i] = out[j].also { out[j] = out[i] }
        }
        return out.joinToString("")
    }
}

object Rebase {
    /** The same text for the same contents, whatever order the keys came in. */
    fun canon(v: Any?): String = when (v) {
        is JSONObject -> v.keys().asSequence().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canon(v.get(it)) }
        is JSONArray -> (0 until v.length()).joinToString(",", "[", "]") { canon(v.get(it)) }
        is String -> JSONObject.quote(v)
        null -> "null"
        else -> v.toString()
    }

    private fun byId(items: JSONArray?) = LinkedHashMap<String, JSONObject>().apply {
        if (items != null) for (i in 0 until items.length()) items.getJSONObject(i).let { put(it.optString("id"), it) }
    }

    /**
     * The PC's newer items with what was changed here since `seen` (the items
     * the PC last had from this phone) laid over them. An item changed on both
     * sides is kept twice, this side's as a copy with a new id, so the PC's
     * merge never meets a change it can't tell apart from its own.
     */
    fun items(seen: JSONArray?, mine: JSONArray?, theirs: JSONArray?, newId: () -> String): JSONArray {
        val (s, m, t) = Triple(byId(seen), byId(mine), byId(theirs))
        val out = JSONArray()
        for ((id, pc) in t) {
            val here = m[id]
            val was = s[id]?.let(::canon)
            when {
                here == null || canon(here) == was || canon(here) == canon(pc) -> out.put(pc)
                was != null && canon(pc) == was -> out.put(here)
                else -> {
                    out.put(pc)
                    out.put(JSONObject(here.toString()).put("id", newId()).put("name", here.optString("name") + " (phone)"))
                }
            }
        }
        // Not on the PC: new here, or deleted there but changed here since.
        for ((id, here) in m) if (id !in t && (id !in s || canon(here) != canon(s[id]))) out.put(here)
        return out
    }
}

/** Which logins belong to the page or app being filled. */
object Match {
    /** The host in a saved address: no scheme, user, port or path, and no leading "www.". */
    fun host(uri: String): String {
        if ("://" in uri && !uri.startsWith("http://", true) && !uri.startsWith("https://", true)) return ""
        return uri.substringAfter("://").substringBefore('/').substringBefore('?').substringAfterLast('@').substringBefore(':').lowercase().removePrefix("www.")
    }

    /** A login saved for a site fits that site and its subdomains, not the other way round. */
    fun site(uri: String, domain: String): Boolean {
        val (h, d) = host(uri) to domain.lowercase().removePrefix("www.")
        return h.isNotEmpty() && '.' in h && (d == h || d.endsWith(".$h"))
    }

    fun app(pkg: String) = "androidapp://$pkg"

    /** `domain` is the page in a browser; without one it's the app itself. */
    fun fits(item: JSONObject, domain: String?, pkg: String): Boolean {
        val uris = item.optJSONArray("uris") ?: return false
        return (0 until uris.length()).map { uris.optString(it) }.any { if (domain != null) site(it, domain) else it == app(pkg) }
    }
}
