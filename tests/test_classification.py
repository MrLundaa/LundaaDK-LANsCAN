"""Unit & regression tests for 17-category device classification and name synthesis."""

from __future__ import annotations

import unittest

from netscan.classifier import enrich_host_classification
from netscan.engine import HOMELAB_PORTS, NetworkScanner, RAW_PRINTER_PORTS
from netscan.models import CATEGORIES, HostRecord, ServiceInfo, normalize_category_key


class TestClassification(unittest.TestCase):
    def test_builtin_categories_count_and_legacy_migration(self) -> None:
        self.assertEqual(len(CATEGORIES), 19)
        self.assertEqual(normalize_category_key("network"), "router_gw")
        self.assertEqual(normalize_category_key("iot_printer"), "printer")
        self.assertEqual(normalize_category_key("dns_server"), "dns_server")
        self.assertEqual(normalize_category_key(""), "unknown")
        self.assertEqual(normalize_category_key(None), "unknown")

    def test_printer_safety_invariant(self) -> None:
        """Raw printer spooler ports (515, 9100-9107) must NEVER be in active scan port lists."""
        self.assertTrue(RAW_PRINTER_PORTS.isdisjoint(set(HOMELAB_PORTS)))

    def test_gateway_udm_pro(self) -> None:
        host = HostRecord(
            ip="10.10.0.1",
            vendor="Ubiquiti Inc.",
            ubnt={"hostname": "LundaaDK-UDM-Pro", "model_full": "UniFi Dream Machine Pro"},
            services=[ServiceInfo(port=53), ServiceInfo(port=443)],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "router_gw")
        self.assertEqual(host.best_name, "LundaaDK-UDM-Pro")
        self.assertIn("ubnt", host.discovery_tags)

    def test_unifi_switch_ap(self) -> None:
        host = HostRecord(
            ip="10.10.0.2",
            vendor="Ubiquiti Inc.",
            ubnt={"hostname": "USW-24-PoE", "model_full": "USW-24-PoE"},
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "switch_ap")

    def test_adguard_dns_proxmox_vm_agh1(self) -> None:
        host = HostRecord(
            ip="10.10.0.5",
            vendor="Proxmox Server Solutions GmbH",
            ptr={"10.10.0.5": ["agh1.lan"]},
            cockpit={"hostname": "agh1"},
            services=[
                ServiceInfo(port=53),
                ServiceInfo(port=80, http={"scheme": "http", "location": "/login.html", "title": "Login", "hints": []}),
                ServiceInfo(port=9090),
            ],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "dns_server")
        self.assertEqual(host.best_name, "agh1.lan")
        self.assertIn("AdGuard Home (DNS)", host.summary)

    def test_adguard_dns_raspberry_pi_agh2(self) -> None:
        host = HostRecord(
            ip="10.10.0.6",
            vendor="Raspberry Pi Trading Ltd",
            ptr={"10.10.0.5": ["agh2.lan"]},
            services=[
                ServiceInfo(port=53),
                ServiceInfo(port=80, http={"scheme": "http", "title": "AdGuard Home", "hints": ["AdGuard Home"]}),
            ],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "dns_server")

    def test_workstation_kde_connect_desktop_no_deco_false_positive(self) -> None:
        """_kdeconnect._udp must NOT match TP-Link 'deco' -> switch_ap."""
        host = HostRecord(
            ip="10.10.0.10",
            vendor="GIGA-BYTE TECHNOLOGY CO.,LTD.",
            local_hostname="LundaaDK-PC",
            mdns={
                "hostnames": ["lundaadk-pc.local"],
                "services": [
                    {
                        "name": "abc123",
                        "type": "_kdeconnect._udp",
                        "txt": "id=abc123 name=LundaaDK-PC type=desktop",
                        "kv": {"id": "abc123", "name": "LundaaDK-PC", "type": "desktop"},
                    }
                ],
            },
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "workstation")
        self.assertIn("KDE Connect (Desktop)", host.summary)

    def test_workstation_kde_connect_fedora_laptop_randomized_mac(self) -> None:
        host = HostRecord(
            ip="10.10.0.127",
            mac="7a:51:22:11:33:44",
            vendor="Locally Administered / Randomized MAC",
            ptr={"10.10.0.5": ["JukeBox"]},
            mdns={
                "hostnames": ["fedora.local"],
                "services": [
                    {
                        "name": "xyz",
                        "type": "_kdeconnect._udp",
                        "txt": "type=laptop name=fedora",
                        "kv": {"type": "laptop", "name": "fedora"},
                    }
                ],
            },
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "workstation")
        self.assertEqual(host.best_name, "JukeBox")
        self.assertIn("KDE Connect (Laptop: fedora)", host.summary)

    def test_lg_innotek_aircon_heatpump_smarthome(self) -> None:
        host = HostRecord(
            ip="10.10.0.30",
            vendor="LG Innotek",
            ptr={"10.10.0.5": ["LGE_AC2_open"]},
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "smarthome")
        self.assertIn("LG ThinQ Air Conditioner / Heat Pump", host.summary)

    def test_nest_hub_and_smart_clock_smarthome(self) -> None:
        hub = HostRecord(
            ip="10.10.0.50",
            cast={"name": "Hub Stue", "model": "Google Nest Hub"},
        )
        enrich_host_classification(hub, gateway_ip="10.10.0.1")
        self.assertEqual(hub.category, "smarthome")
        self.assertEqual(hub.best_name, "Hub Stue")

        clock = HostRecord(
            ip="10.10.0.57",
            cast={"name": "Hub Køkken", "model": "Lenovo Smart Clock"},
        )
        enrich_host_classification(clock, gateway_ip="10.10.0.1")
        self.assertEqual(clock.category, "smarthome")

    def test_google_home_and_nest_speakers_classify_as_smarthome(self) -> None:
        home_mini = HostRecord(
            ip="10.10.0.51",
            vendor="Google, Inc.",
            cast={"name": "Spisestue Home", "model": "Google Home Mini"},
            services=[ServiceInfo(port=8008), ServiceInfo(port=8009), ServiceInfo(port=8443)],
        )
        enrich_host_classification(home_mini, gateway_ip="10.10.0.1")
        self.assertEqual(home_mini.category, "smarthome")
        self.assertIn("Google Home Mini", home_mini.summary)

        nest_mini = HostRecord(
            ip="10.10.0.52",
            vendor="Google, Inc.",
            cast={"name": "Saras Værelse", "model": "Google Nest Mini"},
            services=[ServiceInfo(port=8008), ServiceInfo(port=8009)],
        )
        enrich_host_classification(nest_mini, gateway_ip="10.10.0.1")
        self.assertEqual(nest_mini.category, "smarthome")

        nest_audio = HostRecord(
            ip="10.10.0.59",
            vendor="Google, Inc.",
            cast={"name": "Spisestue", "model": "Google Nest Audio"},
        )
        enrich_host_classification(nest_audio, gateway_ip="10.10.0.1")
        self.assertEqual(nest_audio.category, "smarthome")

        # Chromecast TV dongles remain in tv_streaming
        chromecast = HostRecord(
            ip="10.10.0.158",
            vendor="Google, Inc.",
            cast={"name": "TV Soveværelse", "model": "Chromecast"},
            services=[ServiceInfo(port=8008), ServiceInfo(port=8009)],
        )
        enrich_host_classification(chromecast, gateway_ip="10.10.0.1")
        self.assertEqual(chromecast.category, "tv_streaming")

    def test_dropbear_ssh_switch_without_mac_classifies_as_switch_ap(self) -> None:
        sw = HostRecord(
            ip="10.10.0.2",
            services=[ServiceInfo(port=22, banner="SSH-2.0-dropbear")],
        )
        enrich_host_classification(sw, gateway_ip="10.10.0.1")
        self.assertEqual(sw.category, "switch_ap")

    def test_game_server_category_and_policy_advisory(self) -> None:
        from netscan.security import evaluate_host_security

        multi_host = HostRecord(
            ip="10.10.0.210",
            vendor="Proxmox Server Solutions GmbH",
            game_server={
                "type": "Valve A2S",
                "port": 2457,
                "ports": [2457, 16261, 27018],
                "game": "Valheim, Project Zomboid, Icarus",
                "servers": [
                    {"game": "Valheim", "port": 2457},
                    {"game": "Project Zomboid", "port": 16261},
                    {"game": "Icarus", "port": 27018},
                ],
            },
            services=[ServiceInfo(port=22), ServiceInfo(port=3389)],
        )
        enrich_host_classification(multi_host, gateway_ip="10.10.0.1")
        evaluate_host_security(multi_host)
        self.assertEqual(multi_host.category, "game_server")
        self.assertIn("Valheim", multi_host.summary)
        self.assertIn("Project Zomboid", multi_host.summary)
        self.assertTrue(any("game server" in f["title"].lower() for f in multi_host.security_findings))

        arma = HostRecord(
            ip="10.10.0.217",
            game_server={"type": "Valve A2S", "port": 2303, "ports": [2303], "game": "Arma3", "players": "0/32"},
            services=[ServiceInfo(port=22), ServiceInfo(port=9090)],
        )
        enrich_host_classification(arma, gateway_ip="10.10.0.1")
        self.assertEqual(arma.category, "game_server")

        # Game server management panel (Pterodactyl / CubeCoders AMP / Crafty Controller)
        panel = HostRecord(
            ip="10.10.0.230",
            services=[ServiceInfo(port=443, http={"scheme": "https", "title": "Pterodactyl", "hints": ["Pterodactyl Game Panel"]})],
        )
        enrich_host_classification(panel, gateway_ip="10.10.0.1")
        self.assertEqual(panel.category, "game_server")

        # Universal Quake 3 / id Tech and GameSpy1 packet parsers
        from netscan.probes_extra import _parse_gamespy1_status, _parse_quake_status

        q_pkt = b"\xff\xff\xff\xffstatusResponse\n\\gamename\\Quake3Arena\\sv_hostname\\^2LAN Arena\\mapname\\q3dm17\\sv_maxclients\\16\n10 42 \"Player1\"\n"
        q_parsed = _parse_quake_status(q_pkt, 27960)
        self.assertIsNotNone(q_parsed)
        self.assertEqual(q_parsed["game"], "Quake3Arena")
        self.assertEqual(q_parsed["map"], "q3dm17")
        self.assertEqual(q_parsed["players"], "1/16")

        gs_pkt = b"\\gamename\\ut2004\\hostname\\UT Server\\mapname\\DM-Rankin\\numplayers\\4\\maxplayers\\16\\final\\"
        gs_parsed = _parse_gamespy1_status(gs_pkt, 7778)
        self.assertIsNotNone(gs_parsed)
        self.assertEqual(gs_parsed["game"], "ut2004")
        self.assertEqual(gs_parsed["players"], "4/16")

    def test_web_servers_and_proxies_category(self) -> None:
        apache_host = HostRecord(
            ip="10.10.0.241",
            vendor="Proxmox Server Solutions GmbH",
            services=[
                ServiceInfo(port=22),
                ServiceInfo(port=80, http={"scheme": "http", "server": "Apache/2.4.62 (Debian)", "title": "lundaa.org", "hints": []}),
                ServiceInfo(port=443, tls={"cn": "lundaa.org", "sans": ["www.lundaa.org"], "self_signed": False}),
                ServiceInfo(port=3306),
                ServiceInfo(port=9090),
            ],
        )
        enrich_host_classification(apache_host, gateway_ip="10.10.0.1")
        self.assertEqual(apache_host.category, "web_server")
        self.assertIn("Apache Web Server", apache_host.summary)

        npm_host = HostRecord(
            ip="10.10.0.250",
            services=[
                ServiceInfo(port=80, http={"scheme": "http", "server": "openresty", "title": "Nginx Proxy Manager", "hints": ["Nginx Proxy Manager"]}),
                ServiceInfo(port=443),
            ],
        )
        enrich_host_classification(npm_host, gateway_ip="10.10.0.1")
        self.assertEqual(npm_host.category, "web_server")

        # Mail server exposing :443 webmail must NOT be misclassified as a plain web_server
        mail_host = HostRecord(
            ip="10.10.0.8",
            services=[
                ServiceInfo(port=25, banner="220 mail.example.org ESMTP Stalwart"),
                ServiceInfo(port=443, tls={"cn": "mail.example.org", "self_signed": False}),
            ],
        )
        enrich_host_classification(mail_host, gateway_ip="10.10.0.1")
        self.assertEqual(mail_host.category, "server")

    def test_irobot_sku_decoder(self) -> None:
        from netscan.probes_extra import describe_irobot_sku

        self.assertEqual(describe_irobot_sku("R694040"), "Roomba 600 Series (R694040)")
        self.assertEqual(describe_irobot_sku("Y011040"), "Roomba Combo Essential (Y011040)")
        self.assertEqual(describe_irobot_sku("m611040"), "Braava jet m6 (M611040)")

    def test_multi_app_dashboard_server_not_misclassified(self) -> None:
        host = HostRecord(
            ip="10.10.0.248",
            services=[
                ServiceInfo(
                    port=80,
                    http={
                        "scheme": "http",
                        "title": "LundaaNET - Netværksoversigt",
                        "hints": ["Pi-hole", "UniFi", "QNAP", "Proxmox VE", "Home Assistant"],
                    },
                )
            ],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.category, "server")
        self.assertEqual(host.best_name, "LundaaNET - Netværksoversigt")

    def test_remaining_built_in_categories(self) -> None:
        cases = [
            (
                "storage",
                HostRecord(ip="10.10.0.20", vendor="QNAP Systems, Inc.", services=[ServiceInfo(port=445)]),
            ),
            (
                "mobile",
                HostRecord(ip="10.10.0.40", vendor="Apple, Inc.", services=[ServiceInfo(port=62078)]),
            ),
            (
                "tv_streaming",
                HostRecord(ip="10.10.0.51", cast={"name": "Living Room TV", "model": "Chromecast Ultra"}),
            ),
            (
                "audio_av",
                HostRecord(
                    ip="10.10.0.52",
                    vendor="D&M Holdings Inc.",
                    smart_device={"type": "Denon AVR", "name": "Denon AVR-X3800H"},
                    services=[ServiceInfo(port=23), ServiceInfo(port=1255)],
                ),
            ),
            (
                "gaming",
                HostRecord(ip="10.10.0.60", vendor="Nintendo Co.,Ltd"),
            ),
            (
                "camera_sec",
                HostRecord(ip="10.10.0.70", wsdd={"onvif": True, "model": "Reolink RLC-810A"}),
            ),
            (
                "printer",
                HostRecord(ip="10.10.0.80", ipp={"make_model": "Brother HL-L2350DW"}, services=[ServiceInfo(port=631)]),
            ),
            (
                "printer_3d",
                HostRecord(ip="10.10.0.81", klipper={"hostname": "voron24", "app": "Mainsail", "state": "ready"}, services=[ServiceInfo(port=7125)]),
            ),
            (
                "voip_comm",
                HostRecord(ip="10.10.0.90", vendor="Yealink(Xiamen) Network Technology Co.,Ltd", services=[ServiceInfo(port=5060)]),
            ),
            (
                "power_iot",
                HostRecord(ip="10.10.0.91", smart_device={"type": "NUT UPS", "model": "APC Back-UPS"}, services=[ServiceInfo(port=3493)]),
            ),
            (
                "unknown",
                HostRecord(ip="10.10.0.250"),
            ),
        ]
        for expected, host in cases:
            with self.subTest(expected=expected):
                NetworkScanner.enrich_host_classification(host, gateway_ip="10.10.0.1")
                self.assertEqual(host.category, expected)
                self.assertEqual(host.auto_category, expected)

    def test_category_override_preserved(self) -> None:
        host = HostRecord(ip="10.10.0.99", vendor="QNAP Systems, Inc.", category_override="custom_lab", category="custom_lab")
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        self.assertEqual(host.auto_category, "storage")
        self.assertEqual(host.category, "custom_lab")

    def test_thread_border_router_matter_dirigera_and_tls_org_fallback(self) -> None:
        # Full mDNS + TLS (IKEA DIRIGERA hub with generic HTTP 404 "Error" title on :8443)
        dirigera = HostRecord(
            ip="10.10.0.40",
            ptr={"sys": ["gw2-d0325979731f.lundaa.org"]},
            mdns={
                "hostnames": ["gw2-d0325979731f.local"],
                "services": [
                    {"name": "gw2-d0325979731f", "type": "_ihsp._tcp", "port": "8443", "kv": {"type": "DIRIGERA", "sv": "2.975.4"}},
                    {"name": "gw2-d0325979731f", "type": "_ihsh._udp", "port": "12599", "kv": {"version": "2.975.4", "hwrev": "P2.5"}},
                    {"name": "DIRIGERA #E970", "type": "_meshcop._udp", "port": "49154", "kv": {"vn": "IKEA", "mn": "DIRIGERA", "tv": "1.4.0"}},
                    {"name": "67FF34CBA6765138-000000009EBE6C90", "type": "_matter._tcp", "port": "5540", "kv": {}},
                ],
            },
            services=[
                ServiceInfo(
                    port=8443,
                    http={"scheme": "https", "status": 404, "title": "Error"},
                    tls={
                        "cn": "DIRIGERA HUB FOR SMART PRODUCTS0209D0000251E413490139",
                        "organization": "IKEA of Sweden AB",
                        "issuer": "IKEA HOME SMART DEVICE TRUST",
                    },
                )
            ],
        )
        enrich_host_classification(dirigera, gateway_ip="10.10.0.1")
        self.assertEqual(dirigera.category, "smarthome")
        self.assertEqual(dirigera.vendor, "IKEA of Sweden AB")
        self.assertIn("IKEA DIRIGERA Smart Hub (fw 2.975.4 · hw P2.5)", dirigera.summary)
        self.assertIn("Thread 1.4.0 Border Router", dirigera.summary)
        self.assertIn("Matter Hub / Bridge", dirigera.summary)
        self.assertNotIn("Error", dirigera.summary)

        # Generic Thread Border Router (e.g. Aqara M3 / OpenThread BR) with NO MAC
        generic_tbr = HostRecord(
            ip="10.10.0.45",
            mdns={
                "hostnames": ["aqara-m3.local"],
                "services": [
                    {"name": "Aqara M3", "type": "_meshcop._udp", "port": "49154", "kv": {"vn": "Aqara", "mn": "Hub M3", "tv": "1.3.0"}},
                    {"name": "M3", "type": "_hap._tcp", "port": "51826", "kv": {"md": "HM-G01E"}},
                ],
            },
        )
        enrich_host_classification(generic_tbr, gateway_ip="10.10.0.1")
        self.assertEqual(generic_tbr.category, "smarthome")
        self.assertEqual(generic_tbr.vendor, "Aqara")
        self.assertIn("Aqara Hub M3", generic_tbr.summary)
        self.assertIn("Thread 1.3.0 Border Router", generic_tbr.summary)
        self.assertIn("HomeKit: HM-G01E", generic_tbr.summary)

    def test_gaming_consoles_xbox_ps_nintendo_handhelds_and_vr(self) -> None:
        import struct
        from netscan.probes_extra import parse_playstation_ddp_response, parse_xbox_smartglass_response
        from netscan.security import evaluate_host_security

        # 1) Xbox SmartGlass 0xDD01 binary parser
        name_b = b"LUNDAADK-XBOX"
        uuid_b = b"FA0308DF-19B0-ADE0-9EEF-1195A423C3C6"
        xbox_pkt = (
            struct.pack(">HHHIHH", 0xDD01, 40, 2, 0x00000002, 1, len(name_b))
            + name_b + b"\x00"
            + struct.pack(">H", len(uuid_b)) + uuid_b + b"\x00"
        )
        xb = parse_xbox_smartglass_response(xbox_pkt)
        self.assertIsNotNone(xb)
        self.assertEqual(xb["name"], "LUNDAADK-XBOX")
        self.assertEqual(xb["model"], "Xbox One / Series S|X")
        self.assertEqual(xb["vendor"], "Microsoft Corporation")

        # 2) PlayStation 5 DDP parser (Rest Mode + firmware)
        ps5_pkt = (
            b"HTTP/1.1 620 Server Standby\r\n"
            b"host-id:ABCDEF123456\r\n"
            b"host-type:PS5\r\n"
            b"host-name:PS5-LivingRoom\r\n"
            b"system-version:09600001\r\n\r\n"
        )
        ps5 = parse_playstation_ddp_response(ps5_pkt, default_model="PS5")
        self.assertIsNotNone(ps5)
        self.assertEqual(ps5["name"], "PS5-LivingRoom")
        self.assertIn("Sony PS5", ps5["model"])
        self.assertIn("fw 9.60", ps5["model"])
        self.assertIn("Rest Mode", ps5["model"])

        # 3) Nintendo Switch (10.10.0.61 stealth drop-all) -> gaming, clean risk, friendly summary
        switch = HostRecord(
            ip="10.10.0.61",
            mac="1c:45:86:15:5f:39",
            vendor="Nintendo Co.,Ltd",
            alive_probe=False,
            port_states={"open": 0, "closed": 0, "filtered": 197},
        )
        enrich_host_classification(switch, gateway_ip="10.10.0.1")
        evaluate_host_security(switch, gateway_ip="10.10.0.1")
        self.assertEqual(switch.category, "gaming")
        self.assertIn("Nintendo Switch", switch.summary)
        self.assertEqual(switch.risk_level, "clean")

        # 4) Handhelds / VR / Retro -> gaming, while SwitchBot stays smarthome
        for h_name in ("rog-ally.lan", "Meta-Quest-3.lan", "batocera.lan"):
            h = HostRecord(ip="10.10.0.65", ptr={"sys": [h_name]})
            enrich_host_classification(h, gateway_ip="10.10.0.1")
            self.assertEqual(h.category, "gaming", f"Expected gaming for {h_name}")

        switchbot = HostRecord(ip="10.10.0.66", vendor="SwitchBot", ptr={"sys": ["switchbot-hub.lan"]})
        enrich_host_classification(switchbot, gateway_ip="10.10.0.1")
        self.assertEqual(switchbot.category, "smarthome")

    def test_managed_switches_nsdp_snmp_bridge_and_controller_managed_unifi(self) -> None:
        import struct
        from netscan.probes_extra import parse_netgear_nsdp_response

        # 1) Adopted UniFi switch exposing only Dropbear SSH :22 (like 10.10.0.2-4)
        usw = HostRecord(
            ip="10.10.0.2",
            mac="68:d7:9a:4d:f1:7e",
            vendor="Ubiquiti Networks Inc.",
            services=[ServiceInfo(port=22, banner="SSH-2.0-dropbear_2025.89")],
        )
        enrich_host_classification(usw, gateway_ip="10.10.0.1")
        self.assertEqual(usw.category, "switch_ap")
        self.assertEqual(usw.best_name, "UniFi Managed Switch / AP")
        self.assertIn("Managed Switch / AP (Controller-managed)", usw.summary)
        self.assertIn("Dropbear SSH 2025.89", usw.summary)

        # 2) Netgear NSDP binary response parser
        model_b = b"GS308EP"
        name_b = b"Lab-Switch"
        fw_b = b"1.0.3.9"
        mac_b = bytes.fromhex("a040a0112233")
        nsdp_pkt = (
            b"\x01\x02" + b"\x00" * 22 + b"NSDP" + b"\x00" * 4
            + struct.pack("!HH", 0x0001, len(model_b)) + model_b
            + struct.pack("!HH", 0x0003, len(name_b)) + name_b
            + struct.pack("!HH", 0x0004, 6) + mac_b
            + struct.pack("!HH", 0x000D, len(fw_b)) + fw_b
            + struct.pack("!HH", 0x000F, 1) + b"\x08"
            + b"\xff\xff\x00\x00"
        )
        nsdp = parse_netgear_nsdp_response(nsdp_pkt)
        self.assertIsNotNone(nsdp)
        self.assertEqual(nsdp["name"], "Lab-Switch")
        self.assertIn("GS308EP", nsdp["model"])
        self.assertIn("8 ports", nsdp["model"])
        self.assertIn("fw 1.0.3.9", nsdp["model"])
        self.assertEqual(nsdp["mac"], "a0:40:a0:11:22:33")

        # 3) Enterprise SNMP Bridge MIB switch (24 ports)
        cisco_sw = HostRecord(
            ip="10.10.0.10",
            vendor="Cisco Systems, Inc.",
            snmp={"sysName": "Core-SW1", "sysDescr": "Cisco IOS C2960X-24PS-L", "bridgePorts": 24, "sysServices": 2},
            services=[ServiceInfo(port=22, banner="SSH-2.0-Cisco-1.25")],
        )
        enrich_host_classification(cisco_sw, gateway_ip="10.10.0.1")
        self.assertEqual(cisco_sw.category, "switch_ap")
        self.assertEqual(cisco_sw.best_name, "Core-SW1")
        self.assertIn("Managed Switch (24 ports · SNMP)", cisco_sw.summary)

    def test_power_and_ups_vendors_classify_as_power_iot(self) -> None:
        # Matches Android LanScanUnitTests.enrich_powerVendorsClassifyAsPowerIot_matchingDesktop (PR #5)
        demo_ups = HostRecord(
            ip="192.168.1.90",
            mac="00:20:85:78:90:90",
            vendor="Eaton Corporation",
            ttl=64,
            snmp={"sysName": "rack-ups", "sysDescr": "Eaton 5P 1550 Network-M2"},
            services=[
                ServiceInfo(port=161, proto="udp", nmap_svc="snmp"),
                ServiceInfo(port=443, nmap_svc="https", http={"scheme": "https", "title": "Eaton Network-M2"}),
            ],
        )
        enrich_host_classification(demo_ups, gateway_ip="192.168.1.1")
        self.assertEqual(demo_ups.category, "power_iot")
        self.assertEqual(demo_ups.auto_category, "power_iot")
        self.assertEqual(demo_ups.best_name, "rack-ups")

        power_vendors = (
            "CyberPower Systems, Inc.",
            "American Power Conversion Corp.",
            "APC by Schneider Electric",
            "Fronius International GmbH",
            "SMA Solar Technology AG",
            "SolarEdge Technologies",
            "Enphase Energy, Inc.",
            "Victron Energy B.V.",
            "Wallbox Chargers, S.L.",
            "Easee AS",
        )
        for vendor in power_vendors:
            with self.subTest(vendor=vendor):
                h = HostRecord(ip="10.0.0.9", mac="00:11:22:33:44:55", vendor=vendor)
                enrich_host_classification(h, gateway_ip="10.0.0.1")
                self.assertEqual(h.category, "power_iot")

        # Tesla OUI alone is not unconditionally power_iot (could be a vehicle),
        # while a Powerwall discovered via PTR/mDNS/SNMP classifies as power_iot.
        tesla = HostRecord(ip="10.0.0.9", mac="00:11:22:33:44:55", vendor="Tesla, Inc.")
        enrich_host_classification(tesla, gateway_ip="10.0.0.1")
        self.assertNotEqual(tesla.category, "power_iot")

        powerwall = HostRecord(
            ip="10.0.0.10",
            mac="00:11:22:33:44:56",
            vendor="Tesla, Inc.",
            ptr={"sys": ["powerwall-gateway.lan"]},
        )
        enrich_host_classification(powerwall, gateway_ip="10.0.0.1")
        self.assertEqual(powerwall.category, "power_iot")


if __name__ == "__main__":
    unittest.main()
