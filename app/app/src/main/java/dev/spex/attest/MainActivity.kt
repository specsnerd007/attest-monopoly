package dev.spex.attest

import android.app.Activity
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class MainActivity : Activity() {

    // our server and the google cloud project number for play integrity
    private val serverUrl = "https://attest.packapunch.xyz"
    private val cloudProjectNumber = 636615851109L

    // colors as (background, text) pairs
    private val green = 0xFFEAF3DE.toInt() to 0xFF27500A.toInt()
    private val red = 0xFFFCEBEB.toInt() to 0xFF791F1F.toInt()
    private val yellow = 0xFFFAEEDA.toInt() to 0xFF633806.toInt()
    private val orange = 0xFFFAECE7.toInt() to 0xFF712B13.toInt()
    private val gray = 0xFFEFEFEF.toInt() to 0xFF444444.toInt()
    private val dark = 0xFF1F1F1F.toInt()
    private val muted = 0xFF6B6B6B.toInt()
    private val border = 0xFFE2E2E2.toInt()

    private lateinit var status: TextView
    private lateinit var results: LinearLayout
    private lateinit var toggle: TextView
    private lateinit var raw: TextView
    private var lastRequestBody: String? = null  // kept so the replay button can resend it

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val run = Button(this).apply { text = "Run attestation" }
        val noPlay = Button(this).apply { text = "Without Play Integrity"; textSize = 12f }
        val replay = Button(this).apply { text = "Replay last"; textSize = 12f }

        // network stuff cant run on the main thread so each button starts a new thread
        run.setOnClickListener { Thread { attest(withPlayIntegrity = true) }.start() }
        noPlay.setOnClickListener { Thread { attest(withPlayIntegrity = false) }.start() }
        // sends the exact same request again with the old nonce, server should reject it
        replay.setOnClickListener {
            val body = lastRequestBody
            if (body == null) setStatus("run it once first, nothing to replay yet")
            else Thread {
                clearResults()
                setStatus("replaying the last request with its old nonce...")
                render(post("/attest", body))
                setStatus("replay done")
            }.start()
        }

        status = label("server: $serverUrl", 12f, muted).apply { setPadding(dp(4), dp(6), dp(4), dp(6)) }
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        raw = label("", 10f, dark).apply {
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            visibility = View.GONE
        }
        // tap to show/hide the full json and certs
        toggle = label("▾ Show full response and certificates", 13f, muted).apply {
            gravity = Gravity.CENTER
            setPadding(0, dp(14), 0, dp(14))
            visibility = View.GONE
            setOnClickListener {
                val open = raw.visibility == View.VISIBLE
                raw.visibility = if (open) View.GONE else View.VISIBLE
                text = if (open) "▾ Show full response and certificates" else "▴ Hide full response"
            }
        }

        // only the results part scrolls, buttons stay at the top
        val scrollContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(results); addView(toggle); addView(raw)
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFFFFFFFF.toInt())
            addView(run, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { setMargins(dp(4), 0, dp(4), 0) })
            addView(row(noPlay, replay))
            addView(status)
            addView(ScrollView(context).apply { addView(scrollContent) }, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        }
        // new android draws behind the status bar, so push content down so it doesnt hide under it
        root.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars())
            v.setPadding(dp(12), bars.top + dp(8), dp(12), bars.bottom + dp(8))
            insets
        }
        setContentView(root)
    }

    // the whole flow: get nonce -> make key with nonce -> (play integrity) -> send to server
    private fun attest(withPlayIntegrity: Boolean) {
        clearResults()
        try {
            setStatus("1/4 asking server for a fresh nonce...")
            val nonce = JSONObject(get("/challenge")).getString("nonce")
            // nonce comes as base64 text, the key needs the raw bytes
            val challenge = Base64.decode(nonce, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

            setStatus("2/4 making a key in the secure chip with the nonce inside...")
            val (chain, level) = generateAttestedKey(challenge)

            var token: String? = null
            if (withPlayIntegrity) {
                setStatus("3/4 asking google for a play integrity token...")
                token = requestIntegrityToken(nonce)
            }

            setStatus("4/4 sending ${chain.size} certs ($level) to the server...")
            val body = JSONObject()
                .put("nonce", nonce)
                .put("chain", JSONArray(chain))
                .put("integrity_token", token ?: JSONObject.NULL)
                .toString()
            lastRequestBody = body
            render(post("/attest", body))
            setStatus("done")
        } catch (e: Exception) {
            render(JSONObject().put("our_verdict", "ERROR")
                .put("reasons", JSONArray().put("${e.javaClass.simpleName}: ${e.message}")).toString())
            setStatus("something went wrong")
        }
    }

    // makes a new key inside the secure chip with our nonce baked into its certificate
    // the chip signs the cert chain, so it carries the real boot state and boot key
    private fun generateAttestedKey(challenge: ByteArray): Pair<List<String>, String> {
        val alias = "attest-${System.currentTimeMillis()}"
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setDevicePropertiesAttestationIncluded(true)  // also put brand/model in the cert
            .setIsStrongBoxBacked(strongBox)
            .build()

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        // try strongbox (titan m2) first, fall back to the normal tee if the phone doesnt have it
        val level = try {
            kpg.initialize(spec(true)); kpg.generateKeyPair(); "StrongBox"
        } catch (e: StrongBoxUnavailableException) {
            kpg.initialize(spec(false)); kpg.generateKeyPair(); "TEE"
        }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        // grab the cert chain as base64 to send as json, then delete the key since we only need it once
        val chain = ks.getCertificateChain(alias).map { Base64.encodeToString(it.encoded, Base64.NO_WRAP) }
        ks.deleteEntry(alias)
        return chain to level
    }

    // asks google for a play integrity token with the same nonce
    // its callback based so we wait here (max 30s) until google answers
    private fun requestIntegrityToken(nonce: String): String? {
        val latch = CountDownLatch(1)
        var token: String? = null
        IntegrityManagerFactory.create(applicationContext)
            .requestIntegrityToken(
                IntegrityTokenRequest.builder()
                    .setNonce(nonce)
                    .setCloudProjectNumber(cloudProjectNumber)
                    .build()
            )
            .addOnSuccessListener { token = it.token(); latch.countDown() }
            .addOnFailureListener { setStatus("play integrity failed, continuing without it"); latch.countDown() }
        latch.await(30, TimeUnit.SECONDS)
        return token
    }

    // draws the result cards from the server json
    private fun render(response: String) = runOnUiThread {
        results.removeAllViews()
        val r = try {
            JSONObject(response)
        } catch (e: Exception) {
            JSONObject().put("our_verdict", "ERROR").put("reasons", JSONArray().put(response.take(200)))
        }
        val verdict = r.optString("our_verdict", "ERROR")
        val accepted = verdict == "ACCEPT"
        val vc = if (accepted) green else red

        // big green/red banner with our verdict
        results.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            background = rounded(vc.first)
            setPadding(dp(12), dp(14), dp(12), dp(14))
            addView(label("Our server", 12f, vc.second))
            addView(label((if (accepted) "✓ " else "✗ ") + verdict, 26f, vc.second, bold = true))
        }, full())

        // hardware facts from the cert (missing on replay since the server stops early)
        val a = r.optJSONObject("attestation")
        if (a != null) {
            val (stateText, sc) = when (val state = a.optString("verifiedBootState")) {
                "Verified" -> "Green · Verified" to green
                "SelfSigned" -> "Yellow · SelfSigned" to yellow
                "Unverified" -> "Orange · Unverified" to orange
                else -> "Red · $state" to red
            }
            val locked = a.optBoolean("deviceLocked")
            val model = a.optJSONObject("device")?.optString("model")?.takeIf { it.isNotEmpty() && it != "null" } ?: "unknown device"

            results.addView(row(
                card("Boot state", chip(stateText, sc)),
                card("Bootloader", label(if (locked) "Locked" else "Unlocked", 15f, if (locked) dark else red.second, bold = true))
            ))
            results.addView(row(
                card("OS key",
                    label(a.optString("osKeyName", "?"), 14f, dark, bold = true),
                    label(shortKey(a.optString("verifiedBootKey")), 11f, muted).apply { typeface = Typeface.MONOSPACE }),
                card("Patch · chip",
                    label(prettyPatch(a.optInt("osPatchLevel")), 14f, dark, bold = true),
                    label("${a.optString("securityLevel")} · $model", 11f, muted))
            ))
        }

        // googles verdict as 3 pills, or "not requested" if we skipped it
        val pi = r.optJSONObject("play_integrity_raw")
        if (pi != null) {
            val pills = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val payload = pi.optJSONObject("tokenPayloadExternal")
            when {
                pi.has("error") -> pills.addView(chip("error from google", gray))
                payload == null -> pills.addView(chip("not requested", gray))
                else -> {
                    val labels = payload.optJSONObject("deviceIntegrity")?.optJSONArray("deviceRecognitionVerdict")
                    val have = (0 until (labels?.length() ?: 0)).map { labels!!.getString(it) }
                    for ((name, key) in listOf("Basic" to "MEETS_BASIC_INTEGRITY", "Device" to "MEETS_DEVICE_INTEGRITY", "Strong" to "MEETS_STRONG_INTEGRITY")) {
                        val ok = key in have
                        pills.addView(chip((if (ok) "✓ " else "✗ ") + name, if (ok) green else red),
                            LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { rightMargin = dp(6) })
                    }
                }
            }
            results.addView(card("Play Integrity (Google)", pills), full())
        }

        // list of checks, on reject the last reason is the one that failed
        val reasons = r.optJSONArray("reasons")
        if (reasons != null && reasons.length() > 0) {
            val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            for (i in 0 until reasons.length()) {
                val failed = !accepted && i == reasons.length() - 1
                list.addView(label((if (failed) "✗ " else "✓ ") + reasons.getString(i), 13f,
                    if (failed) red.second else green.second).apply { setPadding(0, dp(2), 0, dp(2)) })
            }
            results.addView(card("Checks", list), full())
        }

        raw.text = pretty(response)
        toggle.visibility = View.VISIBLE
    }

    // small ui helpers below

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun rounded(fill: Int, stroke: Int? = null, radius: Int = 12) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(radius).toFloat()
        if (stroke != null) setStroke(dp(1), stroke)
    }

    private fun label(s: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = s
        textSize = size
        setTextColor(color)
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun chip(s: String, colors: Pair<Int, Int>) = label(s, 12f, colors.second, bold = true).apply {
        background = rounded(colors.first, radius = 6)
        setPadding(dp(8), dp(3), dp(8), dp(3))
    }

    // white box with a small gray title on top
    private fun card(title: String, vararg content: View) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(0xFFFFFFFF.toInt(), border, 10)
        setPadding(dp(10), dp(8), dp(10), dp(10))
        addView(label(title, 11f, muted))
        for (v in content) addView(v, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { topMargin = dp(4) })
    }

    // puts views side by side with equal width
    private fun row(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        for (v in views) addView(v, LinearLayout.LayoutParams(0, MATCH_PARENT, 1f).apply { setMargins(dp(4), dp(4), dp(4), dp(4)) })
    }

    private fun full() = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { setMargins(dp(4), dp(4), dp(4), dp(4)) }

    // 202612 -> "Dec 2026"
    private fun prettyPatch(p: Int): String {
        val months = listOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
        return if (p in 1..999912 && p % 100 in 1..12) "${months[p % 100 - 1]} ${p / 100}" else p.toString()
    }

    // long hash -> 3efe5392…7fa1
    private fun shortKey(k: String) = when {
        k.isEmpty() -> "?"
        k.all { it == '0' } -> "000…000 (no key)"
        k.length > 12 -> "${k.take(8)}…${k.takeLast(4)}"
        else -> k
    }

    private fun clearResults() = runOnUiThread {
        results.removeAllViews()
        toggle.visibility = View.GONE
        raw.visibility = View.GONE
        toggle.text = "▾ Show full response and certificates"
    }

    private fun setStatus(text: String) = runOnUiThread { status.text = text }

    private fun get(path: String): String = request("GET", path, null)
    private fun post(path: String, body: String): String = request("POST", path, body)

    // plain http call to our server, no extra libraries
    private fun request(method: String, path: String, body: String?): String {
        val conn = URL(serverUrl + path).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 15000
        conn.readTimeout = 30000
        if (body != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.use { it.write(body.toByteArray()) }
        }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        return stream.bufferedReader().use { it.readText() }
    }

    private fun pretty(json: String) = try { JSONObject(json).toString(2) } catch (e: Exception) { json }
}
