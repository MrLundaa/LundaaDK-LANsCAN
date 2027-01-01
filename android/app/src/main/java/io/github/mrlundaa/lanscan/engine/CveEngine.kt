package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding

/**
 * 100% Offline CVE & Outdated / End-of-Life (EOL) Service Banner Risk Engine.
 * Zero cloud queries — matches collected SSH, HTTP, TLS, FTP, SMTP & RouterOS banners locally.
 */
object CveEngine {

    val BUILTIN_KEV_IDS: Set<String> = setOf(
        "CVE-2021-41773",
        "CVE-2021-42013",
        "CVE-2017-0144",
        "CVE-2017-7269",
        "CVE-2018-14847",
        "CVE-2023-44487",
        "CVE-2018-0171"
    )
    private val CVE_ID_REGEX = Regex("\\bCVE-\\d{4}-\\d{4,7}\\b", RegexOption.IGNORE_CASE)

    fun enrichWithKev(
        findings: List<SecurityFinding>,
        extraKevIds: Set<String> = emptySet()
    ): List<SecurityFinding> {
        val kevSet = BUILTIN_KEV_IDS + extraKevIds.map { it.uppercase() }
        return findings.map { f ->
            val blob = "${f.title} ${f.detail}"
            val matched = CVE_ID_REGEX.findAll(blob).map { it.value.uppercase() }.firstOrNull { it in kevSet }
            if (matched == null) {
                f
            } else {
                val newTitle = if ("[CISA KEV]" in f.title) f.title else "[CISA KEV] ${f.title}"
                val newSev = if (f.severity.order < RiskLevel.HIGH.order) RiskLevel.HIGH else f.severity
                val note = " Actively exploited in the wild per CISA KEV ($matched)."
                val newImpact = if (note.trim() in f.impact) f.impact else (f.impact.trimEnd() + note).trim()
                f.copy(severity = newSev, title = newTitle, impact = newImpact)
            }
        }
    }

    private fun verList(s: String): List<Int> =
        Regex("\\d+").findAll(s).take(4).mapNotNull { it.value.toIntOrNull() }.toList().ifEmpty { listOf(0) }

    private fun cmpVer(a: List<Int>, b: List<Int>): Int {
        val n = maxOf(a.size, b.size)
        for (i in 0 until n) {
            val av = a.getOrElse(i) { 0 }
            val bv = b.getOrElse(i) { 0 }
            if (av != bv) return av.compareTo(bv)
        }
        return 0
    }

    private fun inRange(v: List<Int>, lo: List<Int>, hi: List<Int>): Boolean =
        cmpVer(v, lo) >= 0 && cmpVer(v, hi) < 0

    internal enum class DistroPatch { FIXED, UNVERIFIED, NO_DISTRO }

    /** First fixed Ubuntu package revision per OpenSSH version for CVE-2024-6387 (USN-6859-1). */
    private val UBUNTU_REGRESSHION_FIXED = mapOf(
        "8.9p1" to listOf(3, 0, 10),
        "9.3p1" to listOf(1, 3, 6),
        "9.6p1" to listOf(3, 13, 3)
    )

    /**
     * Distro builds keep the upstream version string when they backport fixes, so the
     * package revision decides. Debian 12 fixed CVE-2024-6387 in 1:9.2p1-2+deb12u3 (DSA-5724-1).
     */
    internal fun regreSSHionDistroPatch(banner: String): DistroPatch {
        val low = banner.lowercase()
        // Some sshd builds drop the "Debian"/"Ubuntu" word (e.g. "OpenSSH_9.2p1 -2+deb12u10"), so match the revision alone.
        Regex("openssh_9\\.2p1\\b.*\\+deb12u(\\d+)").find(low)?.let { m ->
            return if ((m.groupValues[1].toIntOrNull() ?: 0) >= 3) DistroPatch.FIXED else DistroPatch.UNVERIFIED
        }
        Regex("openssh_(\\d+\\.\\d+p\\d+) (?:ubuntu)?-(\\d+)ubuntu(\\d+)\\.(\\d+)").find(low)?.let { m ->
            val fixed = UBUNTU_REGRESSHION_FIXED[m.groupValues[1]] ?: return DistroPatch.UNVERIFIED
            val rev = m.groupValues.drop(2).map { it.toIntOrNull() ?: 0 }
            return if (cmpVer(rev, fixed) >= 0) DistroPatch.FIXED else DistroPatch.UNVERIFIED
        }
        val distroMarker = Regex("\\b(?:debian|ubuntu)\\b|\\+deb\\d+u\\d+|\\d+ubuntu\\d+").containsMatchIn(low)
        return if (distroMarker) DistroPatch.UNVERIFIED else DistroPatch.NO_DISTRO
    }

    /** CVE-2024-6387 affects upstream OpenSSH 8.5p1 through 9.7p1. */
    private val REGRESSHION_LO = listOf(8, 5, 1)
    private val REGRESSHION_HI = listOf(9, 8, 0)
    private const val DEBIAN_11_EOL = "2026-08-31"

    /**
     * Matches `+debNu` (N ≤ 11) or an explicit `Debian N` / `Debian/N` / codename; never `Debian-N`,
     * which is the package revision. Group 1/2 = release number, group 3 = codename.
     */
    private val SSH_DEBIAN_RELEASE = Regex(
        "\\+deb([1-9]|10|11)u\\d*\\b|\\bdebian(?:\\s+gnu/linux)?[\\s/]+(?:([1-9]|10|11)\\b|(lenny|squeeze|wheezy|jessie|stretch|buster|bullseye)\\b)"
    )

    internal fun sshBannerNamesEolDistro(low: String, todayIso: String): Boolean {
        SSH_DEBIAN_RELEASE.find(low)?.let { m ->
            val isDebian11 = m.groupValues[1] == "11" || m.groupValues[2] == "11" || m.groupValues[3] == "bullseye"
            if (!isDebian11 || todayIso >= DEBIAN_11_EOL) return true
        }
        return Regex("ubuntu-.*(14\\.04|16\\.04|18\\.04|20\\.04)").containsMatchIn(low)
    }

    fun evaluateOfflineCves(host: HostRecord, todayIso: String = java.time.LocalDate.now().toString()): List<SecurityFinding> {
        val out = mutableListOf<SecurityFinding>()
        val seen = mutableSetOf<Pair<String, Int?>>()

        fun add(
            sev: RiskLevel,
            title: String,
            detail: String,
            port: Int?,
            explanation: String,
            impact: String,
            rec: String
        ) {
            if (seen.add(title to port)) {
                out.add(SecurityFinding(sev, "CVE / Outdated Software", title, detail, port, explanation, impact, rec))
            }
        }

        for (s in host.services) {
            val combined = listOf(s.banner, s.http?.server.orEmpty()).filter { it.isNotBlank() }.joinToString(" ")
            val low = combined.lowercase()

            // OpenSSH
            Regex("openssh[_\\s\\-]+(\\d+)\\.(\\d+)(?:p(\\d+))?", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val maj = m.groupValues[1].toIntOrNull() ?: 0
                val min = m.groupValues[2].toIntOrNull() ?: 0
                val p = m.groupValues[3].toIntOrNull() ?: 0
                val ver = listOf(maj, min, p)
                val verS = "$maj.$min" + if (m.groupValues[3].isNotBlank()) "p$p" else ""
                val distroPatch = regreSSHionDistroPatch(combined)
                val regreSSHionRange = inRange(ver, REGRESSHION_LO, REGRESSHION_HI)
                if (regreSSHionRange && distroPatch == DistroPatch.UNVERIFIED) {
                    add(
                        RiskLevel.MEDIUM,
                        "OpenSSH $verS distro build may be vulnerable to regreSSHion (CVE-2024-6387)",
                        "SSH banner reported a distro build of OpenSSH $verS on port ${s.port} ('${s.banner.take(70)}').",
                        s.port,
                        "OpenSSH 8.5p1–9.7p1 is affected by CVE-2024-6387 (regreSSHion), but Debian and Ubuntu backport the fix without changing the version string. This build's revision is not a known fixed one.",
                        "If the host has not installed the distro security update, remote attackers may achieve unauthenticated root RCE.",
                        "Install the distro's OpenSSH security update (Debian 12: 1:9.2p1-2+deb12u3 or newer; Ubuntu: see USN-6859-1) and restrict SSH to trusted admin VLANs."
                    )
                } else if (regreSSHionRange && distroPatch == DistroPatch.NO_DISTRO) {
                    add(
                        RiskLevel.HIGH,
                        "OpenSSH $verS potentially vulnerable to regreSSHion (CVE-2024-6387)",
                        "SSH banner reported OpenSSH $verS on port ${s.port}.",
                        s.port,
                        "OpenSSH 8.5p1–9.7p1 on glibc Linux is affected by CVE-2024-6387 (regreSSHion). Some distros backport patches while keeping the version string.",
                        "On unpatched glibc Linux hosts, remote attackers may achieve unauthenticated root RCE.",
                        "Upgrade OpenSSH to 9.8p1+ (or verify distro security backports) and restrict SSH to trusted admin VLANs."
                    )
                } else if (cmpVer(ver, listOf(7, 4, 0)) < 0) {
                    add(
                        RiskLevel.HIGH,
                        "End-of-Life OpenSSH $verS detected (CVE-2016-10009)",
                        "Legacy SSH banner OpenSSH $verS on port ${s.port}.",
                        s.port,
                        "OpenSSH $verS is long End-of-Life and lacks modern crypto defaults and security patches.",
                        "Weak ciphers and historical sshd flaws expose remote shell access.",
                        "Upgrade OpenSSH or the host OS to a currently supported release."
                    )
                }
                if (sshBannerNamesEolDistro(low, todayIso)) {
                    add(
                        RiskLevel.MEDIUM,
                        "End-of-Life Linux distribution banner detected via SSH",
                        "Banner '${s.banner.take(70)}' indicates an EOL Ubuntu/Debian release.",
                        s.port,
                        "The SSH version comment identifies an OS release no longer receiving security updates.",
                        "Unpatched kernel and userspace flaws accumulate rapidly on EOL hosts.",
                        "Plan an upgrade to a supported LTS/stable Linux release."
                    )
                }
            }

            // Dropbear SSH
            Regex("dropbear[_\\s\\-]+(\\d{4})\\.(\\d+)", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val yr = m.groupValues[1].toIntOrNull() ?: 9999
                val rev = m.groupValues[2].toIntOrNull() ?: 0
                if (yr < 2020 || (yr == 2020 && rev < 81)) {
                    add(
                        RiskLevel.HIGH,
                        "Outdated Dropbear SSH $yr.$rev (CVE-2020-36254)",
                        "Dropbear SSH $yr.$rev on port ${s.port}.",
                        s.port,
                        "Dropbear prior to 2020.81 is affected by historical SCP spoofing and legacy cipher issues.",
                        "Embedded firmware running old Dropbear often has additional unpatched flaws.",
                        "Update device firmware and restrict SSH management access."
                    )
                }
            }

            // Apache HTTP Server
            Regex("apache/(\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val vs = m.groupValues[1]
                val v = verList(vs)
                if (v == listOf(2, 4, 49) || v == listOf(2, 4, 50)) {
                    add(
                        RiskLevel.CRITICAL,
                        "Apache HTTP Server $vs Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
                        "HTTP Server advertised Apache/$vs on port ${s.port}.",
                        s.port,
                        "Apache $vs contains a critical path traversal and CGI remote code execution flaw.",
                        "Trivially exploitable unauthenticated file read or RCE.",
                        "Upgrade Apache HTTP Server immediately to 2.4.58+."
                    )
                } else if (inRange(v, listOf(1, 0, 0), listOf(2, 4, 0))) {
                    add(
                        RiskLevel.HIGH,
                        "End-of-Life Apache HTTP Server $vs",
                        "HTTP Server advertised legacy Apache/$vs on port ${s.port}.",
                        s.port,
                        "Apache $vs is End-of-Life and receives zero security updates.",
                        "Multiple unpatched HTTP parsing and memory vulnerabilities.",
                        "Upgrade to a supported Apache 2.4.x release."
                    )
                }
            }

            // Nginx
            Regex("nginx/(\\d+\\.\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val vs = m.groupValues[1]
                if (inRange(verList(vs), listOf(0, 1, 0), listOf(1, 18, 0))) {
                    add(
                        RiskLevel.MEDIUM,
                        "Outdated / EOL Nginx $vs",
                        "HTTP Server advertised nginx/$vs on port ${s.port}.",
                        s.port,
                        "Nginx $vs is End-of-Life and misses HTTP/2 Rapid Reset and security patches.",
                        "Vulnerable to denial-of-service and protocol flaws.",
                        "Upgrade Nginx to 1.24+ / 1.26+."
                    )
                }
            }

            // Microsoft IIS
            Regex("microsoft-iis/(\\d+\\.\\d+)", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val vs = m.groupValues[1]
                val v = verList(vs)
                if (cmpVer(v, listOf(8, 5)) <= 0) {
                    val isIis6 = cmpVer(v, listOf(6, 0)) <= 0
                    add(
                        if (isIis6) RiskLevel.CRITICAL else RiskLevel.HIGH,
                        "End-of-Life Microsoft IIS $vs" + if (isIis6) " (CVE-2017-7269 RCE)" else "",
                        "HTTP Server reported Microsoft-IIS/$vs on port ${s.port}.",
                        s.port,
                        "IIS $vs runs on an End-of-Life Windows Server release (2003/2008/2012).",
                        "Legacy Windows Server systems lack security updates and modern mitigations.",
                        "Migrate workloads off EOL Windows Server or isolate the host."
                    )
                }
            }

            // vsftpd 2.3.4 Backdoor
            if ("vsftpd 2.3.4" in low) {
                add(
                    RiskLevel.CRITICAL,
                    "vsftpd 2.3.4 Compromised Backdoor Version (CVE-2011-2523)",
                    "FTP banner reported vsftpd 2.3.4 on port ${s.port}.",
                    s.port,
                    "vsftpd 2.3.4 contains a notorious malicious backdoor opening a root shell on port 6200.",
                    "Immediate unauthenticated root compromise.",
                    "Disable vsftpd 2.3.4 immediately and replace with SFTP."
                )
            }

            // Exim MTA
            Regex("exim\\s+(\\d+\\.\\d+(?:\\.\\d+)?)", RegexOption.IGNORE_CASE).find(combined)?.let { m ->
                val vs = m.groupValues[1]
                if (inRange(verList(vs), listOf(4, 0, 0), listOf(4, 96, 2))) {
                    add(
                        RiskLevel.HIGH,
                        "Outdated Exim MTA $vs (CVE-2023-42115)",
                        "SMTP banner reported Exim $vs on port ${s.port}.",
                        s.port,
                        "Exim versions prior to 4.96.2 have critical out-of-bounds write and auth flaws.",
                        "Exposed mail servers are high-value RCE and relay targets.",
                        "Upgrade Exim to 4.97+."
                    )
                }
            }

            // Deprecated TLS Versions
            val tlsVer = s.tls?.tlsVersion.orEmpty().trim()
            if (tlsVer in setOf("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")) {
                add(
                    if (tlsVer.startsWith("SSL")) RiskLevel.HIGH else RiskLevel.MEDIUM,
                    "Deprecated / Insecure TLS Protocol ($tlsVer — RFC 8996)",
                    "Service on port ${s.port} negotiated $tlsVer.",
                    s.port,
                    "$tlsVer is deprecated by IETF RFC 8996 due to POODLE/BEAST and weak ciphers.",
                    "Encrypted traffic can be downgraded or decrypted by on-path attackers.",
                    "Enforce TLS 1.2 or TLS 1.3 only."
                )
            }
        }

        // MikroTik RouterOS MNDP version check (CVE-2018-14847)
        if (host.mndpInfo.isNotBlank()) {
            Regex("(\\d+\\.\\d+(?:\\.\\d+)?)").find(host.mndpInfo)?.let { m ->
                val vs = m.groupValues[1]
                if (inRange(verList(vs), listOf(6, 29, 0), listOf(6, 42, 1))) {
                    add(
                        RiskLevel.CRITICAL,
                        "MikroTik RouterOS $vs Winbox Credential Leak (CVE-2018-14847)",
                        "MNDP advertised RouterOS $vs.",
                        8291,
                        "RouterOS 6.29–6.42.0 allows unauthenticated reading of the Winbox user database.",
                        "Complete router compromise and credential theft.",
                        "Upgrade RouterOS immediately and rotate all router passwords."
                    )
                }
            }
        }

        return enrichWithKev(out)
    }
}
