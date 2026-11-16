package com.enterprise.wifilite

/*
 * Enterprise Wi-Fi agent (single file).
 *
 * Linux sends commands with:
 *   adb shell am broadcast -a com.enterprise.wifilite.CMD -n com.enterprise.wifilite/.CommandReceiver \
 *       --es op <ping|provision|remove|status> [--es file <request.json>] [--es ssid <SSID>]
 * The result comes back base64-encoded JSON in the broadcast result data.
 *
 * No Device Owner needed: Android 10+ restricts WifiManager.addNetwork/updateNetwork/removeNetwork
 * only for apps targeting API 29+. This agent targets API 28 (see build.gradle.kts), so the
 * documented legacy behaviour applies. If the agent IS Device Owner it works the same way.
 * Only official SDK APIs are used.
 */

import android.Manifest
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.SupplicantState
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiEnterpriseConfig
import android.net.wifi.WifiEnterpriseConfig.Phase2
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.util.concurrent.Executors

private const val TAG = "EWifiAgent"
private const val PROTOCOL = 1

/** Device admin component. Becomes Device Owner only through `dpm set-device-owner`. */
class AdminReceiver : DeviceAdminReceiver()

/** Entry point for Linux commands; work runs on one background thread. */
class CommandReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        val app = context.applicationContext
        worker.execute {
            val result = try {
                Agent(app).handle(intent)
            } catch (t: Throwable) {
                Log.e(TAG, "internal error: ${t.javaClass.simpleName}")
                JSONObject().put("ok", false).put("error", "INTERNAL_ERROR").put("message", t.javaClass.simpleName)
            }
            pending.setResultCode(if (result.optBoolean("ok")) 0 else 1)
            pending.setResultData(Base64.encodeToString(result.toString().toByteArray(), Base64.NO_WRAP))
            pending.finish()
        }
    }

    private companion object {
        val worker = Executors.newSingleThreadExecutor()
    }
}

/** Expected failure with a stable error code. Messages never contain secrets. */
class Fail(val code: String, message: String) : Exception(message)

@SuppressLint("MissingPermission", "ApplySharedPref")
@Suppress("DEPRECATION")
class Agent(private val ctx: Context) {
    private val wifi = ctx.getSystemService(WifiManager::class.java)
    private val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
    private val admin = ComponentName(ctx, AdminReceiver::class.java)
    private val prefs = ctx.getSharedPreferences("networks", Context.MODE_PRIVATE) // ssid -> network id
    private val inbox: File get() = File(ctx.getExternalFilesDir(null), "inbox").also { it.mkdirs() }
    private val warnings = JSONArray()

    fun handle(intent: Intent): JSONObject {
        val op = intent.getStringExtra("op").orEmpty()
        val out = JSONObject().put("protocol", PROTOCOL).put("op", op)
        try {
            val data = when (op) {
                "ping" -> ping()
                "provision" -> provision(intent.getStringExtra("file") ?: throw Fail("BAD_REQUEST", "missing 'file'"))
                "remove" -> remove(intent.getStringExtra("ssid") ?: throw Fail("BAD_REQUEST", "missing 'ssid'"))
                "status" -> status(intent.getStringExtra("ssid"))
                else -> throw Fail("BAD_REQUEST", "unknown op '$op'")
            }
            out.put("ok", true).put("data", data)
        } catch (e: Fail) {
            Log.w(TAG, "op=$op failed: ${e.code}")
            out.put("ok", false).put("error", e.code).put("message", e.message)
        } catch (e: SecurityException) {
            out.put("ok", false).put("error", "WIFI_API_REJECTED")
                .put("message", "Android denied the call (SecurityException). Is the agent Device Owner?")
        }
        return out.put("warnings", warnings)
    }

    // ------------------------------------------------------------------ readiness
    private fun isOwner() = dpm.isDeviceOwnerApp(ctx.packageName)

    /** Fine location must be granted AND usable in the background (app-op fully allowed). */
    private fun locationOk(): Boolean {
        if (ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) return false
        val mode = ctx.getSystemService(AppOpsManager::class.java)
            .unsafeCheckOpNoThrow(AppOpsManager.OPSTR_FINE_LOCATION, Process.myUid(), ctx.packageName)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun requireReady() {
        if (!locationOk() && isOwner()) { // a Device Owner may grant itself the permissions
            for (p in listOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_BACKGROUND_LOCATION)) {
                runCatching {
                    dpm.setPermissionGrantState(admin, ctx.packageName, p, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
                }
            }
        }
        if (!locationOk()) {
            throw Fail(
                "MISSING_PERMISSION",
                "agent needs location permission: run 'install' again, or adb shell pm grant ${ctx.packageName} " +
                    "android.permission.ACCESS_FINE_LOCATION (and ACCESS_BACKGROUND_LOCATION)",
            )
        }
    }

    private fun ping(): JSONObject = JSONObject()
        .put("device_owner", isOwner())
        .put("location_ok", locationOk())
        .put("sdk", Build.VERSION.SDK_INT)
        .put("inbox", inbox.absolutePath)

    // ------------------------------------------------------------------ provision
    private fun provision(fileName: String): JSONObject {
        val p = consumeRequest(fileName) // read once, deleted immediately (contains secrets)
        requireReady()
        if (p.optInt("protocol") != PROTOCOL) throw Fail("PROTOCOL_MISMATCH", "Linux script and agent versions differ")

        val ssid = p.optString("ssid")
        if (ssid.toByteArray().size !in 1..32) throw Fail("BAD_REQUEST", "ssid must be 1-32 bytes")
        val eap = p.optString("eap_method")
        val now = Date()
        val ec = WifiEnterpriseConfig()

        // Server certificate validation is mandatory: CA certificate + domain suffix match.
        val cas = certificates(p.optString("ca_pem"), "CA certificate", now)
        val domain = p.optString("domain_suffix_match")
        if (cas.isEmpty() || domain.isBlank()) throw Fail("BAD_REQUEST", "CA certificate and domain_suffix_match are required")
        ec.setCaCertificates(cas.toTypedArray())
        ec.setDomainSuffixMatch(domain)
        ec.setAltSubjectMatch(p.optString("alt_subject_match"))
        ec.setIdentity(p.optString("identity"))
        ec.setAnonymousIdentity(p.optString("anonymous_identity"))

        var clientCert: X509Certificate? = null
        when (eap) {
            "PEAP", "TTLS" -> {
                val allowed = if (eap == "PEAP") PEAP_PHASE2 else TTLS_PHASE2
                val phase2 = allowed[p.optString("phase2_method")]
                    ?: throw Fail("BAD_REQUEST", "$eap phase2_method must be one of ${allowed.keys}")
                if (p.optString("password").isEmpty()) throw Fail("BAD_REQUEST", "password is required for $eap")
                ec.setEapMethod(if (eap == "PEAP") WifiEnterpriseConfig.Eap.PEAP else WifiEnterpriseConfig.Eap.TTLS)
                ec.setPhase2Method(phase2)
                ec.setPassword(p.optString("password"))
            }
            "TLS" -> {
                val chain = certificates(p.optString("client_chain_pem"), "Client certificate", now)
                if (chain.isEmpty()) throw Fail("BAD_REQUEST", "TLS requires a client certificate")
                val key = privateKey(p.optString("client_key_pkcs8_b64"), p.optString("client_key_alg"))
                if (!keyMatches(key, chain[0])) throw Fail("KEY_CERT_MISMATCH", "client key does not match the client certificate")
                ec.setEapMethod(WifiEnterpriseConfig.Eap.TLS)
                ec.setPhase2Method(Phase2.NONE)
                try {
                    ec.setClientKeyEntryWithCertificateChain(key, chain.toTypedArray())
                } catch (e: IllegalArgumentException) {
                    throw Fail("CERTIFICATE_INVALID", "Android rejected the client chain (order must be: leaf, intermediate CAs)")
                }
                clientCert = chain[0]
            }
            else -> throw Fail("UNSUPPORTED_EAP_METHOD", "EAP method '$eap' is not supported (PEAP, TTLS, TLS)")
        }

        val cfg = WifiConfiguration()
        cfg.SSID = "\"$ssid\""
        cfg.hiddenSSID = p.optBoolean("hidden_ssid", false)
        setSecurity(cfg, p.optString("security", "WPA2-ENTERPRISE"), eap, cas, clientCert)
        cfg.enterpriseConfig = ec // after setSecurityParams so nothing resets it

        val (action, netId) = upsert(ssid, cfg)
        val enabled = if (p.optBoolean("auto_connect", true)) {
            wifi.enableNetwork(netId, p.optBoolean("connect_now", true))
        } else {
            wifi.disableNetwork(netId)
        }
        if (!enabled) warnings.put("enableNetwork/disableNetwork returned false")
        prefs.edit().putInt(ssid, netId).commit()
        Log.i(TAG, "provisioned ssid=$ssid eap=$eap action=$action netId=$netId")
        return JSONObject().put("ssid", ssid).put("action", action).put("network_id", netId)
            .put("configuration_applied", true) // saved != authenticated; Linux verifies separately
    }

    private fun setSecurity(cfg: WifiConfiguration, security: String, eap: String, cas: List<X509Certificate>, client: X509Certificate?) {
        when (security) {
            "WPA2-ENTERPRISE" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                cfg.setSecurityParams(WifiConfiguration.SECURITY_TYPE_EAP)
            } else {
                cfg.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_EAP)
                cfg.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.IEEE8021X)
            }
            "WPA3-ENTERPRISE" -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                    throw Fail("UNSUPPORTED_SECURITY_TYPE", "WPA3-Enterprise needs Android 12 (API 31); device is API ${Build.VERSION.SDK_INT}")
                }
                cfg.setSecurityParams(WifiConfiguration.SECURITY_TYPE_EAP_WPA3_ENTERPRISE)
            }
            "WPA3-ENTERPRISE-192" -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                    throw Fail("UNSUPPORTED_SECURITY_TYPE", "WPA3-Enterprise 192-bit needs Android 12 (API 31); device is API ${Build.VERSION.SDK_INT}")
                }
                if (!wifi.isWpa3SuiteBSupported) throw Fail("UNSUPPORTED_SECURITY_TYPE", "device has no WPA3 192-bit support")
                if (eap != "TLS") throw Fail("BAD_REQUEST", "WPA3-Enterprise 192-bit requires EAP-TLS")
                // Same rule as Android's WifiKeyStore: all certs ECDSA-P384/SHA-384 or all RSA-3072/SHA-384.
                val types = (cas + listOfNotNull(client)).map {
                    suiteBType(it) ?: throw Fail(
                        "CERTIFICATE_INVALID",
                        "WPA3-192: '${it.subjectX500Principal.name}' must be ECDSA P-384/SHA-384 or RSA-3072/SHA-384",
                    )
                }.toSet()
                if (types.size != 1) throw Fail("CERTIFICATE_INVALID", "WPA3-192: CA and client certificates must be the same type")
                cfg.setSecurityParams(WifiConfiguration.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT)
            }
            else -> throw Fail("UNSUPPORTED_SECURITY_TYPE", "unknown security '$security'")
        }
    }

    /** Add, update or replace so that exactly one enterprise profile exists for the SSID. */
    private fun upsert(ssid: String, cfg: WifiConfiguration): Pair<String, Int> {
        val existing = enterpriseNetworks(ssid)
        var action: String
        var id: Int
        when {
            existing.isEmpty() -> {
                action = "added"
                id = wifi.addNetwork(cfg)
            }
            // updateNetwork() merges enterprise fields: a TLS client cert survives a TLS->PEAP update.
            // So when the EAP method changes, remove the old profile and add a fresh one.
            existing[0].enterpriseConfig.eapMethod != cfg.enterpriseConfig.eapMethod -> {
                existing.forEach { wifi.removeNetwork(it.networkId) }
                action = "replaced"
                id = wifi.addNetwork(cfg)
            }
            else -> {
                cfg.networkId = existing[0].networkId
                action = "updated"
                id = wifi.updateNetwork(cfg)
                if (id == -1) { // e.g. security type change refused in place
                    existing.forEach { wifi.removeNetwork(it.networkId) }
                    cfg.networkId = -1
                    action = "replaced"
                    id = wifi.addNetwork(cfg)
                }
            }
        }
        if (id == -1) throw Fail("WIFI_API_REJECTED", "Android rejected the configuration (see: adb logcat -s WifiConfigManager)")
        enterpriseNetworks(ssid).filter { it.networkId != id }.forEach { wifi.removeNetwork(it.networkId) } // stray duplicates
        return action to id
    }

    // ------------------------------------------------------------------ remove / status
    private fun remove(ssid: String): JSONObject {
        requireReady()
        val ids = enterpriseNetworks(ssid).map { it.networkId }
        ids.forEach { if (!wifi.removeNetwork(it)) throw Fail("WIFI_API_REJECTED", "removeNetwork($it) was refused") }
        prefs.edit().remove(ssid).commit()
        return JSONObject().put("ssid", ssid).put("action", if (ids.isEmpty()) "not_present" else "removed")
            .put("removed_ids", JSONArray(ids))
    }

    private fun status(ssid: String?): JSONObject {
        val out = ping()
            .put("manufacturer", Build.MANUFACTURER).put("model", Build.MODEL).put("android", Build.VERSION.RELEASE)
            .put("wifi_enabled", wifi.isWifiEnabled)
        if (locationOk()) {
            out.put("saved_enterprise", JSONArray(saved().filter(::isEnterprise).map {
                JSONObject().put("ssid", it.SSID?.trim('"')).put("network_id", it.networkId)
                    .put("eap", EAP_NAMES[it.enterpriseConfig.eapMethod] ?: "EAP")
                    .put("domain_suffix_match", it.enterpriseConfig.domainSuffixMatch)
            }))
        }
        val info = wifi.connectionInfo
        val current = info?.ssid?.trim('"')
        val targetId = if (ssid != null) prefs.getInt(ssid, -1) else -1
        val onTarget = ssid != null && (current == ssid || (targetId >= 0 && info?.networkId == targetId))
        var hasIp = false
        var validated = false
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        cm.allNetworks.forEach { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@forEach
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                hasIp = hasIp || cm.getLinkProperties(n)?.linkAddresses?.isNotEmpty() == true
                validated = validated || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            }
        }
        return out.put("connected_ssid", current ?: JSONObject.NULL)
            .put("supplicant_state", info?.supplicantState?.name ?: "UNKNOWN")
            .put("target_connected", onTarget && info?.supplicantState == SupplicantState.COMPLETED)
            .put("has_ip", hasIp)
            .put("internet_validated", validated)
    }

    // ------------------------------------------------------------------ helpers
    /** One entry per network id (Android 12+ lists WPA2 and its WPA3 upgrade separately). */
    private fun saved(): List<WifiConfiguration> = (wifi.configuredNetworks ?: emptyList()).distinctBy { it.networkId }

    private fun isEnterprise(c: WifiConfiguration) =
        c.enterpriseConfig != null && c.enterpriseConfig.eapMethod != WifiEnterpriseConfig.Eap.NONE

    private fun enterpriseNetworks(ssid: String) = saved().filter { it.SSID == "\"$ssid\"" && isEnterprise(it) }

    private fun consumeRequest(name: String): JSONObject {
        if (!Regex("^[A-Za-z0-9._-]{1,100}\\.json$").matches(name)) throw Fail("BAD_REQUEST", "bad request file name")
        val f = File(inbox, name)
        if (!f.isFile) throw Fail("REQUEST_FILE_ERROR", "request file not found in ${inbox.absolutePath}")
        try {
            return JSONObject(f.readText())
        } catch (e: JSONException) {
            throw Fail("BAD_REQUEST", "request file is not valid JSON")
        } finally {
            f.delete()
        }
    }

    private fun certificates(pem: String, label: String, now: Date): List<X509Certificate> {
        if (pem.isBlank()) return emptyList()
        val list = try {
            CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(pem.toByteArray()))
                .map { it as X509Certificate }
        } catch (e: CertificateException) {
            throw Fail("CERTIFICATE_INVALID", "$label is not a valid X.509 certificate")
        }
        list.forEach { c ->
            val who = "$label '${c.subjectX500Principal.name}'"
            if (now.after(c.notAfter)) throw Fail("CERTIFICATE_EXPIRED", "$who expired on ${c.notAfter}")
            if (now.before(c.notBefore)) throw Fail("CERTIFICATE_NOT_YET_VALID", "$who is not valid before ${c.notBefore} (check device clock)")
        }
        return list
    }

    private fun privateKey(b64: String, algorithm: String): PrivateKey = try {
        KeyFactory.getInstance(algorithm).generatePrivate(PKCS8EncodedKeySpec(Base64.decode(b64, Base64.DEFAULT)))
    } catch (e: Exception) {
        throw Fail("PRIVATE_KEY_INVALID", "client key is not a valid PKCS#8 '$algorithm' key")
    }

    /** Proves the key belongs to the certificate: sign with the key, verify with the cert. */
    private fun keyMatches(key: PrivateKey, cert: X509Certificate): Boolean {
        val alg = if (key.algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA"
        val data = "key-match-probe".toByteArray()
        return try {
            val sig = Signature.getInstance(alg).apply { initSign(key); update(data) }.sign()
            Signature.getInstance(alg).apply { initVerify(cert.publicKey); update(data) }.verify(sig)
        } catch (e: Exception) {
            false
        }
    }

    private fun suiteBType(c: X509Certificate): String? {
        val k = c.publicKey
        return when (c.sigAlgOID) {
            "1.2.840.113549.1.1.12" -> if (k is RSAPublicKey && k.modulus.bitLength() >= 3072) "RSA" else null // sha384WithRSA
            "1.2.840.10045.4.3.3" -> if (k is ECPublicKey && k.params.order.bitLength() >= 384) "EC" else null // ecdsa-with-SHA384
            else -> null
        }
    }

    private companion object {
        val PEAP_PHASE2 = mapOf("MSCHAPV2" to Phase2.MSCHAPV2, "GTC" to Phase2.GTC)
        val TTLS_PHASE2 = mapOf("PAP" to Phase2.PAP, "MSCHAP" to Phase2.MSCHAP, "MSCHAPV2" to Phase2.MSCHAPV2, "GTC" to Phase2.GTC)
        val EAP_NAMES = mapOf(WifiEnterpriseConfig.Eap.PEAP to "PEAP", WifiEnterpriseConfig.Eap.TTLS to "TTLS", WifiEnterpriseConfig.Eap.TLS to "TLS")
    }
}
