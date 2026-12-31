Name:           lanscan
Version:        2.0.10
Release:        1%{?dist}
Summary:        Multi-layer local network scanner, service fingerprinter, and security auditor
License:        GPL-3.0-or-later
URL:            https://github.com/MrLundaa/LundaaDK-LANsCAN
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

Requires:       python3 >= 3.10
Requires:       python3-pyside6
Recommends:     nmap
Recommends:     arp-scan
Recommends:     avahi-tools
Recommends:     bind-utils
Recommends:     samba-client
Recommends:     nfs-utils
Recommends:     openssl
Recommends:     polkit

%description
LANsCAN is a native Qt6 (PySide6) local network scanner and security auditor.
It combines multi-layer host discovery (ICMP RTT/TTL, TCP/ARP, IPv6), protocol
naming (multi-resolver rDNS, mDNS, Cast, Ubiquiti, SNMP, safe IPP, NetBIOS,
SSDP, Cockpit), port/firewall posture mapping, TLS expiry & risk scoring, and
optional privileged ARP/SYN/OS/UDP and Nmap NSE auditing.

%prep
%autosetup -n %{name}-%{version}

%build
# Pure Python application; no compilation step required.

%install
mkdir -p %{buildroot}%{_prefix}/lib/lanscan
cp -r netscan %{buildroot}%{_prefix}/lib/lanscan/
install -Dm755 main.py %{buildroot}%{_prefix}/lib/lanscan/main.py
install -Dm644 docs/USER_MANUAL.md %{buildroot}%{_prefix}/lib/lanscan/docs/USER_MANUAL.md
chmod 755 %{buildroot}%{_prefix}/lib/lanscan/netscan/priv_helper.py

mkdir -p %{buildroot}%{_bindir}
cat > %{buildroot}%{_bindir}/lanscan <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 /usr/lib/lanscan/main.py "$@"
EOF
chmod 755 %{buildroot}%{_bindir}/lanscan

install -Dm644 packaging/lanscan.desktop %{buildroot}%{_datadir}/applications/lanscan.desktop
install -Dm644 assets/netscan.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/lanscan.svg
install -Dm644 packaging/polkit/org.lanscan.priv-helper.policy %{buildroot}%{_datadir}/polkit-1/actions/org.lanscan.priv-helper.policy

%files
%license LICENSE THIRD_PARTY_LICENSES.md
%doc README.md CHANGELOG.md SECURITY.md PRIVACY.md docs/USER_MANUAL.md
%{_bindir}/lanscan
%{_prefix}/lib/lanscan/
%{_datadir}/applications/lanscan.desktop
%{_datadir}/icons/hicolor/scalable/apps/lanscan.svg
%{_datadir}/polkit-1/actions/org.lanscan.priv-helper.policy

%changelog
* Tue Dec 29 2026 MrLundaa (LundaaDK) - 0.0.1-1
- Initial 0.0.1 RPM package release
