package com.oneguard.netsec.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.Authenticator
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.URL

enum class ProxyProtocol(val label: String) {
    SOCKS5("SOCKS5"),
    HTTP("HTTP")
}

data class ResidentialProxyTestReport(
    val tested: Boolean = false,
    val success: Boolean = false,
    val protocol: ProxyProtocol = ProxyProtocol.SOCKS5,
    val hostPort: String = "",
    val exitIp: String = "",
    val isp: String = "",
    val org: String = "",
    val country: String = "",
    val city: String = "",
    val isLikelyResidential: Boolean = false,
    val latencyMs: Long = 0L,
    val summary: String = "",
    val error: String = ""
)

/**
 * Tests a user-supplied self-hosted or commercial residential exit proxy (SOCKS5 / HTTP)
 * and checks whether the resulting exit IP belongs to a residential ISP or a datacenter.
 *
 * Security policy: OneGuard never ships hidden or free scraped third-party proxies.
 */
object ResidentialProxyTester {

    private val DATACENTER_KEYWORDS = listOf(
        "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean",
        "linode", "akamai", "vultr", "hetzner", "ovh", "oracle", "contabo",
        "choopa", "rackspace", "clouvider", "leaseweb", "m247", "datacamp",
        "hosting", "server", "cloud", "vps"
    )

    suspend fun testProxy(
        protocol: ProxyProtocol,
        host: String,
        port: Int,
        username: String = "",
        password: String = ""
    ): ResidentialProxyTestReport = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (cleanHost.isBlank() || port !in 1..65535) {
            return@withContext ResidentialProxyTestReport(
                tested = true,
                success = false,
                protocol = protocol,
                error = "Enter a valid proxy host and port (1–65535)."
            )
        }

        val start = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        val useAuth = username.isNotBlank()
        try {
            if (useAuth) {
                Authenticator.setDefault(object : Authenticator() {
                    override fun getPasswordAuthentication(): PasswordAuthentication {
                        return PasswordAuthentication(username.trim(), password.toCharArray())
                    }
                })
            }

            val proxyType = if (protocol == ProxyProtocol.SOCKS5) Proxy.Type.SOCKS else Proxy.Type.HTTP
            val proxy = Proxy(proxyType, InetSocketAddress(cleanHost, port))
            val url = URL("https://ipwho.is/")
            conn = (url.openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 7000
                readTimeout = 7000
                setRequestProperty("User-Agent", "OneGuard/1.1")
                if (useAuth && protocol == ProxyProtocol.HTTP) {
                    val token = android.util.Base64.encodeToString(
                        "${username.trim()}:$password".toByteArray(Charsets.UTF_8),
                        android.util.Base64.NO_WRAP
                    )
                    setRequestProperty("Proxy-Authorization", "Basic $token")
                }
            }

            val body = conn.inputStream.bufferedReader().readText()
            val latency = System.currentTimeMillis() - start
            val obj = JSONObject(body)
            val ip = obj.optString("ip")
            val connection = obj.optJSONObject("connection")
            val isp = connection?.optString("isp") ?: obj.optString("isp")
            val org = connection?.optString("org") ?: obj.optString("org")
            val country = obj.optString("country")
            val city = obj.optString("city")

            val combined = "$isp $org".lowercase()
            val likelyHosting = DATACENTER_KEYWORDS.any { it in combined }
            val likelyResidential = ip.isNotBlank() && !likelyHosting

            ResidentialProxyTestReport(
                tested = true,
                success = true,
                protocol = protocol,
                hostPort = "$cleanHost:$port",
                exitIp = ip,
                isp = isp,
                org = org,
                country = country,
                city = city,
                isLikelyResidential = likelyResidential,
                latencyMs = latency,
                summary = if (likelyResidential) {
                    "Exit IP looks like a Residential ISP ($isp)."
                } else {
                    "Exit IP looks like a Hosting / Datacenter ASN ($isp)."
                }
            )
        } catch (e: Exception) {
            ResidentialProxyTestReport(
                tested = true,
                success = false,
                protocol = protocol,
                hostPort = "$cleanHost:$port",
                error = e.message ?: "Proxy connection failed"
            )
        } finally {
            conn?.disconnect()
            if (useAuth) {
                Authenticator.setDefault(null)
            }
        }
    }

    /**
     * Checks whether the current direct connection (or active system VPN) uses a residential ISP IP.
     */
    suspend fun checkCurrentExitType(): ResidentialProxyTestReport = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        try {
            conn = (URL("https://ipwho.is/").openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("User-Agent", "OneGuard/1.1")
            }
            val obj = JSONObject(conn.inputStream.bufferedReader().readText())
            val latency = System.currentTimeMillis() - start
            val ip = obj.optString("ip")
            val connection = obj.optJSONObject("connection")
            val isp = connection?.optString("isp") ?: obj.optString("isp")
            val org = connection?.optString("org") ?: obj.optString("org")
            val country = obj.optString("country")
            val city = obj.optString("city")
            val likelyHosting = DATACENTER_KEYWORDS.any { it in "$isp $org".lowercase() }
            ResidentialProxyTestReport(
                tested = true,
                success = true,
                hostPort = "Direct / Current Tunnel",
                exitIp = ip,
                isp = isp,
                org = org,
                country = country,
                city = city,
                isLikelyResidential = !likelyHosting,
                latencyMs = latency,
                summary = if (!likelyHosting) "Current exit looks Residential ($isp)." else "Current exit looks Datacenter/VPN ($isp)."
            )
        } catch (e: Exception) {
            ResidentialProxyTestReport(
                tested = true,
                success = false,
                error = e.message ?: "Unable to check current IP"
            )
        } finally {
            conn?.disconnect()
        }
    }
}
