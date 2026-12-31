package io.github.mrlundaa.lanscan.engine

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Private-LAN-scoped TLS inspection helper for auditing self-signed certificates on local
 * RFC1918 / link-local / ULA / Tailscale-CGNAT appliances (routers, switches, NAS, BMCs, IoT).
 *
 * For ANY non-private / public internet host, verification strictly delegates to Android's
 * system default [X509TrustManager] and [HttpsURLConnection.getDefaultHostnameVerifier] —
 * never blindly trusting public internet peers.
 */
object LanTlsHelper {

    private val systemTrustManager: X509TrustManager by lazy {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /**
     * Returns true ONLY for numeric IP literals inside private LAN / local address spaces:
     * RFC1918 (10/8, 172.16/12, 192.168/16), link-local (169.254/16), loopback (127/8),
     * RFC6598 CGNAT/Tailscale (100.64/10), or IPv6 link-local (fe80::) / ULA (fc00::/7).
     */
    fun isPrivateLanIp(host: String): Boolean {
        val trimmed = host.trim().trimStart('[').trimEnd(']')
        if (trimmed.isBlank()) return false
        val isNumericIp = trimmed.all { it in '0'..'9' || it == '.' } || ':' in trimmed
        if (!isNumericIp) return false
        return try {
            val addr = InetAddress.getByName(trimmed)
            when (addr) {
                is Inet4Address -> {
                    val b = addr.address
                    val b0 = b[0].toInt() and 0xFF
                    val b1 = b[1].toInt() and 0xFF
                    addr.isSiteLocalAddress ||
                        addr.isLinkLocalAddress ||
                        addr.isLoopbackAddress ||
                        (b0 == 100 && b1 in 64..127) // RFC6598 / Tailscale mesh
                }
                is Inet6Address -> {
                    val b0 = addr.address[0].toInt() and 0xFF
                    addr.isSiteLocalAddress ||
                        addr.isLinkLocalAddress ||
                        addr.isLoopbackAddress ||
                        (b0 and 0xFE) == 0xFC // IPv6 Unique Local Address (fc00::/7)
                }
                else -> false
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Creates an [SSLContext] backed by Android's default [X509TrustManager].
     * Self-signed or expired leaf certificates are only accepted for inspection when
     * [targetHost] is a verified private LAN IP literal; public hosts must pass standard
     * CA chain validation.
     */
    fun createLanProbeSslContext(targetHost: String): SSLContext {
        val allowLanInspection = isPrivateLanIp(targetHost)
        val defaultTm = systemTrustManager
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                defaultTm.checkClientTrusted(chain, authType)
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty() || authType.isNullOrBlank()) {
                    throw CertificateException("Empty certificate chain or authType")
                }
                try {
                    defaultTm.checkServerTrusted(chain, authType)
                } catch (ce: CertificateException) {
                    if (!allowLanInspection) throw ce
                    // Private LAN TLS audit: verify the peer presented a structurally valid X.509 cert
                    val leaf = chain[0]
                    if (leaf.publicKey == null || leaf.subjectX500Principal == null) {
                        throw ce
                    }
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = defaultTm.acceptedIssuers
        })
        return SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
    }

    /**
     * Returns a [HostnameVerifier] that always tries Android's default verifier first, and only
     * permits IP-to-hostname mismatch when probing the exact private LAN IP literal [targetHost].
     */
    fun createLanHostnameVerifier(targetHost: String): HostnameVerifier {
        val normalizedTarget = targetHost.trim().trimStart('[').trimEnd(']')
        val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        return HostnameVerifier { hostname: String, session: SSLSession ->
            if (defaultVerifier.verify(hostname, session)) {
                true
            } else {
                val hNorm = hostname.trim().trimStart('[').trimEnd(']')
                hNorm.equals(normalizedTarget, ignoreCase = true) &&
                    isPrivateLanIp(hNorm) &&
                    try {
                        session.peerCertificates.isNotEmpty()
                    } catch (_: Exception) {
                        false
                    }
            }
        }
    }
}
