package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 100% Offline OS & Software End-of-Life (EOL) Lifecycle Engine (Pure Kotlin Stdlib).
 * Mirrors Desktop `eol_engine.py` with zero cloud lookups.
 */
object EolEngine {

    data class EolRule(
        val product: String,
        val regex: Regex,
        val eolDate: String,
        val upgradeHint: String
    )

    data class EolResult(
        val grade: String,
        val findings: List<SecurityFinding>
    )

    private val RULES = listOf(
        EolRule("Windows 7", Regex("\\bwindows\\s*7\\b|build\\s*760[01]", RegexOption.IGNORE_CASE), "2020-01-14", "Upgrade to Windows 11 or isolate on an offline VLAN."),
        EolRule("Windows 8.1", Regex("\\bwindows\\s*8\\.1\\b", RegexOption.IGNORE_CASE), "2023-01-10", "Upgrade to a supported Windows release."),
        EolRule("Windows 8", Regex("\\bwindows\\s*8(?!\\.1)\\b", RegexOption.IGNORE_CASE), "2016-01-12", "Upgrade to a supported Windows release."),
        EolRule("Windows 10 (Home/Pro)", Regex("\\bwindows\\s*10\\b", RegexOption.IGNORE_CASE), "2025-10-14", "Upgrade to Windows 11 or enroll in ESU."),
        EolRule("Windows Server 2012 / R2", Regex("server\\s*2012", RegexOption.IGNORE_CASE), "2023-10-10", "Migrate to Windows Server 2022/2025."),
        EolRule("Ubuntu 18.04 LTS", Regex("ubuntu[\\s/-]*(?:18\\.04|bionic\\b)|\\bbionic\\s+beaver\\b", RegexOption.IGNORE_CASE), "2023-05-31", "Upgrade to Ubuntu 24.04 LTS."),
        EolRule("Ubuntu 20.04 LTS", Regex("ubuntu[\\s/-]*(?:20\\.04|focal\\b)|\\bfocal\\s+fossa\\b", RegexOption.IGNORE_CASE), "2025-05-31", "Upgrade to Ubuntu 24.04 LTS."),
        // "Debian-N" in SSH banners is a package revision: releases come only from "+debNu" or "Debian N" / "Debian/N".
        EolRule("Debian 8 or earlier (Jessie/Wheezy)", Regex("\\bdebian(?:\\s+gnu/linux)?[\\s/]+(?:[1-8]\\b|jessie\\b|wheezy\\b|squeeze\\b|lenny\\b)|\\+deb[1-8]u\\d*\\b", RegexOption.IGNORE_CASE), "2018-06-30", "Upgrade to Debian 12/13."),
        EolRule("Debian 9 (Stretch)", Regex("\\bdebian(?:\\s+gnu/linux)?[\\s/]+(?:9\\b|stretch\\b)|\\+deb9u\\d*\\b", RegexOption.IGNORE_CASE), "2022-06-30", "Upgrade to Debian 12/13."),
        EolRule("Debian 10 (Buster)", Regex("\\bdebian(?:\\s+gnu/linux)?[\\s/]+(?:10\\b|buster\\b)|\\+deb10u\\d*\\b", RegexOption.IGNORE_CASE), "2024-06-30", "Upgrade to Debian 12/13."),
        EolRule("Debian 11 (Bullseye)", Regex("\\bdebian(?:\\s+gnu/linux)?[\\s/]+(?:11\\b|bullseye\\b)|\\+deb11u\\d*\\b", RegexOption.IGNORE_CASE), "2026-08-31", "Upgrade to Debian 12/13."),
        EolRule("CentOS 7", Regex("centos[\\s/-]*7\\b", RegexOption.IGNORE_CASE), "2024-06-30", "Migrate to Rocky/AlmaLinux 9 or Debian 12."),
        EolRule("Proxmox VE 7", Regex("proxmox.*?\\b7\\.\\d|pve-manager[/\\s=]+7\\.", RegexOption.IGNORE_CASE), "2024-07-31", "Upgrade to Proxmox VE 8.x."),
        EolRule("VMware ESXi 7.0", Regex("esxi[\\s/-]*7\\.0", RegexOption.IGNORE_CASE), "2025-10-02", "Upgrade to ESXi 8.x or Proxmox VE 8.x."),
        EolRule("MikroTik RouterOS v6", Regex("routeros[\\s/-]*6\\.|mikrotik.*?6\\.\\d", RegexOption.IGNORE_CASE), "2025-12-31", "Upgrade to RouterOS v7."),
        EolRule("OpenSSL 1.1.1", Regex("openssl[/\\s=]+1\\.1\\.1", RegexOption.IGNORE_CASE), "2023-09-11", "Upgrade to OpenSSL 3.x.")
    )

    private fun currentIsoDate(): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())

    fun evaluateHost(host: HostRecord, todayIso: String = currentIsoDate()): EolResult {
        // Intentionally excludes user-assigned bestName so friendly names like 'buster-iphone'
        // or 'focal-speaker' never trigger false-positive OS EOL alerts.
        val blob = buildString {
            append(host.osGuess).append(' ')
            append(host.snmpSysDescr).append(' ')
            append(host.summary).append(' ')
            host.services.forEach { s ->
                append(s.banner).append(' ')
                s.http?.let { append(it.server).append(' ').append(it.title).append(' ') }
            }
        }
        val findings = mutableListOf<SecurityFinding>()
        var penalty = 0
        val windows10Ltsc = sequenceOf(host.osGuess, host.snmpSysDescr, host.summary)
            .plus(host.services.asSequence().flatMap { service ->
                sequenceOf(service.banner, service.http?.server.orEmpty(), service.http?.title.orEmpty())
            })
            .any { text ->
                text.contains("windows 10", ignoreCase = true) &&
                    Regex("\\b(?:LTSC|LTSB|IoT(?:\\s+Enterprise)?)\\b", RegexOption.IGNORE_CASE).containsMatchIn(text)
            }
        for (r in RULES) {
            if (r.regex.containsMatchIn(blob) &&
                r.eolDate < todayIso &&
                !(r.product.startsWith("Windows 10") && windows10Ltsc)
            ) {
                penalty += 35
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.HIGH,
                        category = "OS / Software Lifecycle (EOL)",
                        title = "End-of-Life software detected: ${r.product} (EOL ${r.eolDate})",
                        detail = "${r.product} reached End-of-Life on ${r.eolDate} and no longer receives standard security updates.",
                        explanation = "Unsupported operating systems and runtimes accumulate unpatched vulnerabilities.",
                        impact = "High lateral-movement and compromise risk on your LAN.",
                        recommendation = r.upgradeHint
                    )
                )
            }
        }
        val grade = when {
            penalty == 0 -> "A"
            penalty <= 35 -> "B"
            penalty <= 70 -> "C"
            penalty <= 105 -> "D"
            else -> "F"
        }
        return EolResult(grade = grade, findings = findings)
    }
}
