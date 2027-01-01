"""Rich Switch Front-Panel SNMP Telemetry (SNMPv2c + SNMPv3 USM authNoPriv & authPriv AES-128).

Pure Python stdlib (zero external SNMP/crypto dependencies required).
Reads IF-MIB (port name, admin/oper status, high-speed Mbps, octet counters),
POWER-ETHERNET-MIB (PoE delivery & classification), ENTITY-SENSOR-MIB / HOST-RESOURCES-MIB
(CPU, Temp °C, Fan RPM, PSU, SFP Optical dBm), and provides an interactive OID subtree explorer.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
from typing import Any

from .models import HostRecord
from .snmp_portmap import (
    OID_IF_DESCR,
    OID_IF_NAME,
    _encode_int,
    _encode_oid,
    _encode_seq,
    _encode_str,
    _read_tlv,
    parse_snmp_getresponse,
    snmp_walk_subtree,
)

OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"

# RFC 3621 POWER-ETHERNET-MIB (PoE)
OID_POE_DETECT_STATUS = "1.3.6.1.2.1.105.1.1.1.6"   # 1=disabled, 2=searching, 3=deliveringPower, 4=fault
OID_POE_POWER_CLASS = "1.3.6.1.2.1.105.1.1.1.10"    # 1=class0..5=class4
OID_POE_CISCO_MW = "1.3.6.1.4.1.9.9.402.1.2.1.7"    # cpeExtPsePortPwrConsumption (mW)

# Standard Hardware Health MIBs (RFC 2790 HOST-RESOURCES-MIB & RFC 3433 ENTITY-SENSOR-MIB)
OID_HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_ENT_PHYS_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
OID_ENT_PHYS_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
OID_ENT_SENSOR_TYPE = "1.3.6.1.2.1.99.1.1.1.1"
OID_ENT_SENSOR_SCALE = "1.3.6.1.2.1.99.1.1.1.2"
OID_ENT_SENSOR_PREC = "1.3.6.1.2.1.99.1.1.1.3"
OID_ENT_SENSOR_VALUE = "1.3.6.1.2.1.99.1.1.1.4"
OID_ENT_SENSOR_STATUS = "1.3.6.1.2.1.99.1.1.1.5"

SNMP_OID_PRESETS: list[tuple[str, str]] = [
    ("System Info (SNMPv2-MIB)", "1.3.6.1.2.1.1"),
    ("Interfaces / Ports (IF-MIB)", "1.3.6.1.2.1.2.2.1.2"),
    ("High-Speed Interfaces (ifXTable)", "1.3.6.1.2.1.31.1.1.1.1"),
    ("PoE Port Status (RFC 3621)", "1.3.6.1.2.1.105.1.1.1.6"),
    ("Hardware Sensors (RFC 3433)", "1.3.6.1.2.1.99.1.1.1"),
    ("Physical Entity Names (RFC 4133)", "1.3.6.1.2.1.47.1.1.1.1.7"),
    ("CPU Load (HOST-RESOURCES-MIB)", "1.3.6.1.2.1.25.3.3.1.2"),
    ("ARP / IP Media Table", "1.3.6.1.2.1.4.22.1.2"),
    ("Bridge MAC Table (FDB)", "1.3.6.1.2.1.17.4.3.1.2"),
]

# RFC 3433 EntitySensorDataType & Scale
_SENSOR_TYPE_LABELS: dict[int, tuple[str, str]] = {
    3: ("Volts AC", "V"),
    4: ("Volts DC", "V"),
    5: ("Amperes", "A"),
    6: ("Power", "W"),
    7: ("Frequency", "Hz"),
    8: ("Temperature", "°C"),
    9: ("Humidity", "%"),
    10: ("Fan Speed", "RPM"),
    14: ("Optical Power", "dBm"),
}
_SENSOR_SCALE_EXP: dict[int, int] = {
    1: -24, 2: -21, 3: -18, 4: -15, 5: -12, 6: -9, 7: -6, 8: -3, 9: 0,
    10: 3, 11: 6, 12: 9, 13: 12, 14: 15, 15: 18, 16: 21, 17: 24,
}


# ------------------------------------------------------------------
# Pure-Python FIPS-197 AES-128 Block Cipher & RFC 3826 CFB-128 Mode
# (Zero external crypto dependencies required for SNMPv3 authPriv!)
# ------------------------------------------------------------------
_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key: bytes) -> list[list[int]]:
    if len(key) < 16:
        key = key.ljust(16, b"\x00")
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4 - 1], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [w[r * 4] + w[r * 4 + 1] + w[r * 4 + 2] + w[r * 4 + 3] for r in range(11)]


def aes128_encrypt_block(key: bytes, block: bytes) -> bytes:
    """FIPS-197 AES-128 single 16-byte block encryption."""
    rkeys = _aes128_expand_key(key[:16])
    s = [block[i] ^ rkeys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        # SubBytes + ShiftRows
        s = [
            _AES_SBOX[s[0]],  _AES_SBOX[s[5]],  _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]],  _AES_SBOX[s[9]],  _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]],  _AES_SBOX[s[13]], _AES_SBOX[s[2]],  _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]],  _AES_SBOX[s[6]],  _AES_SBOX[s[11]],
        ]
        if rnd < 10:
            # MixColumns
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c]     ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = rkeys[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def aes128_cfb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """RFC 3826 AES-128-CFB-128 encryption."""
    out = bytearray()
    prev = iv[:16]
    for off in range(0, len(plaintext), 16):
        ks = aes128_encrypt_block(key, prev)
        chunk = plaintext[off : off + 16]
        ct = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(ct)
        prev = ct
    return bytes(out)


def aes128_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """RFC 3826 AES-128-CFB-128 decryption."""
    out = bytearray()
    prev = iv[:16]
    for off in range(0, len(ciphertext), 16):
        ks = aes128_encrypt_block(key, prev)
        chunk = ciphertext[off : off + 16]
        pt = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(pt)
        prev = chunk
    return bytes(out)

POE_STATUS_LABELS: dict[int, str] = {
    1: "Disabled",
    2: "Searching",
    3: "Delivering PoE",
    4: "Fault",
    5: "Test",
    6: "Other Fault",
}

POE_CLASS_MAX_WATTS: dict[int, str] = {
    1: "Class 0 (≤15.4W)",
    2: "Class 1 (≤4.0W)",
    3: "Class 2 (≤7.0W)",
    4: "Class 3 (≤15.4W)",
    5: "Class 4 (≤30.0W PoE+)",
}


# ------------------------------------------------------------------
# SNMPv3 USM Key Localization & Packet Codec (RFC 3414 — SHA-1 / SHA-256)
# ------------------------------------------------------------------
def localize_usm_key(password: str, engine_id: bytes, auth_proto: str = "SHA256") -> bytes:
    """RFC 3414 password-to-localized-key derivation for SNMPv3 USM (MD5 / SHA-1 / SHA-256)."""
    algo = (auth_proto or "SHA256").upper().replace("-", "")
    hasher_cls = {"MD5": hashlib.md5, "SHA1": hashlib.sha1, "SHA": hashlib.sha1, "SHA256": hashlib.sha256}.get(
        algo, hashlib.sha256
    )
    pw_bytes = password.encode("utf-8")
    if not pw_bytes:
        return b""
    # Step 1: Ku = Hash(password repeated to 1,048,576 bytes)
    h = hasher_cls()
    target = 1048576
    rep = pw_bytes * ((65536 // len(pw_bytes)) + 1)
    chunk = rep[:65536]
    written = 0
    while written < target:
        take = min(len(chunk), target - written)
        h.update(chunk[:take])
        written += take
    ku = h.digest()
    # Step 2: Kul = Hash(Ku || engineID || Ku)
    return hasher_cls(ku + engine_id + ku).digest()


def _snmpv3_mac_len(auth_proto: str) -> tuple[Any, int]:
    algo = (auth_proto or "SHA256").upper().replace("-", "")
    if algo == "MD5":
        return hashlib.md5, 12
    if algo in ("SHA", "SHA1"):
        return hashlib.sha1, 12
    return hashlib.sha256, 24  # RFC 7860 usmHMAC192SHA256AuthProtocol = 24 bytes


def build_snmpv3_discovery(msg_id: int = 1) -> bytes:
    """Build an empty SNMPv3 USM discovery GetRequest to learn remote authoritative EngineID, Boots & Time."""
    header = _encode_seq(
        0x30,
        _encode_int(msg_id) + _encode_int(65507) + _encode_str("\x04") + _encode_int(3),
    )
    usm = _encode_seq(
        0x30,
        _encode_str("") + _encode_int(0) + _encode_int(0) + _encode_str("") + _encode_str("") + _encode_str(""),
    )
    scoped_pdu = _encode_seq(
        0x30,
        _encode_str("") + _encode_str("") + _encode_seq(0xA0, _encode_int(msg_id) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, b"")),
    )
    return _encode_seq(0x30, _encode_int(3) + header + _encode_seq(0x04, usm) + scoped_pdu)


def parse_snmpv3_engine_params(data: bytes) -> tuple[bytes, int, int] | None:
    """Extract (engine_id, engine_boots, engine_time) from an SNMPv3 Report PDU."""
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        _, ver_raw, pos = _read_tlv(msg, 0)
        if int.from_bytes(ver_raw, "big") != 3:
            return None
        _, _, pos = _read_tlv(msg, pos)  # msgGlobalData
        _, sec_bytes, _ = _read_tlv(msg, pos)  # msgSecurityParameters OCTET STRING
        stag, usm_seq, _ = _read_tlv(sec_bytes, 0)
        if stag != 0x30:
            return None
        _, engine_id, upos = _read_tlv(usm_seq, 0)
        _, boots_raw, upos = _read_tlv(usm_seq, upos)
        _, time_raw, _ = _read_tlv(usm_seq, upos)
        boots = int.from_bytes(boots_raw, "big", signed=True) if boots_raw else 0
        etime = int.from_bytes(time_raw, "big", signed=True) if time_raw else 0
        return engine_id, boots, etime
    except Exception:
        return None


def build_snmpv3_auth_getnext(
    oid: str,
    username: str,
    auth_password: str,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    auth_proto: str = "SHA256",
    msg_id: int = 10,
    priv_password: str = "",
    priv_salt: bytes | None = None,
) -> bytes:
    """Build an SNMPv3 USM GetNextRequest packet (noAuthNoPriv, authNoPriv, or authPriv AES-128 RFC 3826)."""
    use_auth = bool(auth_password)
    use_priv = bool(use_auth and priv_password)
    flags = b"\x07" if use_priv else (b"\x05" if use_auth else b"\x04")  # reportable | [priv] | [auth]
    header = _encode_seq(
        0x30,
        _encode_int(msg_id) + _encode_int(65507) + _encode_seq(0x04, flags) + _encode_int(3),
    )
    hash_fn, mac_len = _snmpv3_mac_len(auth_proto)
    placeholder = (b"\x00" * mac_len) if use_auth else b""

    varbind = _encode_seq(0x30, _encode_oid(oid) + b"\x05\x00")
    pdu = _encode_seq(0xA1, _encode_int(msg_id) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, varbind))
    scoped_plain = _encode_seq(0x30, _encode_seq(0x04, engine_id) + _encode_str("") + pdu)

    if use_priv:
        salt = (priv_salt[:8] if priv_salt and len(priv_salt) >= 8 else os.urandom(8))
        priv_key = localize_usm_key(priv_password, engine_id, auth_proto=auth_proto)[:16]
        iv = struct.pack("!II", engine_boots & 0xFFFFFFFF, engine_time & 0xFFFFFFFF) + salt
        scoped_wire = _encode_seq(0x04, aes128_cfb_encrypt(priv_key, iv, scoped_plain))
    else:
        salt = b""
        scoped_wire = scoped_plain

    def _pack(auth_digest: bytes) -> bytes:
        usm = _encode_seq(
            0x30,
            _encode_seq(0x04, engine_id)
            + _encode_int(engine_boots)
            + _encode_int(engine_time)
            + _encode_str(username)
            + _encode_seq(0x04, auth_digest)
            + _encode_seq(0x04, salt),
        )
        return _encode_seq(0x30, _encode_int(3) + header + _encode_seq(0x04, usm) + scoped_wire)

    raw_pkt = _pack(placeholder)
    if not use_auth:
        return raw_pkt
    kul = localize_usm_key(auth_password, engine_id, auth_proto=auth_proto)
    digest = hmac.new(kul, raw_pkt, hash_fn).digest()[:mac_len]
    return _pack(digest)


def _read_tlv_offset(data: bytes, pos: int) -> tuple[int, bytes, int, int]:
    """Read a BER TLV returning (tag, value_bytes, value_start_offset, next_offset)."""
    if pos >= len(data):
        raise ValueError("EOF")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("EOF len")
    lb = data[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    else:
        nbytes = lb & 0x7F
        if pos + nbytes > len(data):
            raise ValueError("Truncated len")
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        raise ValueError("Truncated value")
    return tag, data[pos : pos + length], pos, pos + length


def compute_usm_auth_digest(
    message: bytes,
    auth_offset: int,
    auth_length: int,
    engine_id: bytes,
    auth_password: str,
    auth_proto: str = "SHA256",
) -> bytes:
    """Compute RFC 3414/7860 USM HMAC digest with authParams zeroed in-place."""
    if auth_offset < 0 or auth_length <= 0 or auth_offset + auth_length > len(message):
        raise ValueError("Invalid SNMPv3 authParams slice.")
    hash_fn, max_len = _snmpv3_mac_len(auth_proto)
    if auth_length != max_len:
        raise ValueError("SNMPv3 authParams digest length does not match protocol requirement.")
    unsigned = bytearray(message)
    unsigned[auth_offset : auth_offset + auth_length] = b"\x00" * auth_length
    kul = localize_usm_key(auth_password, engine_id, auth_proto=auth_proto)
    return hmac.new(kul, bytes(unsigned), hash_fn).digest()[:auth_length]


def verify_usm_auth_digest(
    message: bytes,
    auth_offset: int,
    received_digest: bytes,
    engine_id: bytes,
    auth_password: str,
    auth_proto: str = "SHA256",
) -> bool:
    """Verify an SNMPv3 response USM HMAC digest in constant time."""
    if not received_digest or not auth_password or not engine_id:
        return False
    try:
        expected = compute_usm_auth_digest(
            message, auth_offset, len(received_digest), engine_id, auth_password, auth_proto=auth_proto
        )
        return hmac.compare_digest(expected, received_digest)
    except Exception:
        return False


def _parse_snmpv3_response(
    data: bytes,
    priv_password: str = "",
    auth_proto: str = "SHA256",
    *,
    auth_password: str = "",
    expected_msg_id: int | None = None,
    expected_user: str = "",
    expected_engine_id: bytes | None = None,
    expected_boots: int | None = None,
    expected_time: int | None = None,
    strict: bool = False,
) -> list[tuple[str, Any]]:
    """Parse (and optionally authenticate/verify) an SNMPv3 GetResponse scopedPDU."""
    try:
        tag, msg, top_val_start, _ = _read_tlv_offset(data, 0)
        if tag != 0x30:
            return []
        _, ver_raw, _, pos = _read_tlv_offset(msg, 0)
        if int.from_bytes(ver_raw, "big") != 3:
            if strict:
                raise PermissionError("SNMPv3 expected version 3 response.")
            return parse_snmp_getresponse(data)
        gtag, global_bytes, _, pos = _read_tlv_offset(msg, pos)  # msgGlobalData
        if gtag != 0x30:
            return []
        _, mid_raw, _, gpos = _read_tlv_offset(global_bytes, 0)
        _, _, _, gpos = _read_tlv_offset(global_bytes, gpos)  # msgMaxSize
        _, flags_raw, _, _ = _read_tlv_offset(global_bytes, gpos)  # msgFlags
        resp_msg_id = int.from_bytes(mid_raw, "big", signed=True) if mid_raw else 0
        resp_flags = flags_raw[0] if flags_raw else 0
        if expected_msg_id is not None and resp_msg_id != expected_msg_id:
            if strict:
                raise PermissionError("SNMPv3 response msgID did not match the request.")
            return []
        if strict and auth_password and not (resp_flags & 0x01):
            raise PermissionError("SNMPv3 response did not use authentication.")
        if strict and priv_password and not (resp_flags & 0x02):
            raise PermissionError("SNMPv3 response did not use privacy.")

        sec_tag, sec_bytes, sec_val_start, pos = _read_tlv_offset(msg, pos)  # msgSecurityParameters OCTET STRING
        if sec_tag != 0x04:
            return []
        stag, scoped, _, _ = _read_tlv_offset(msg, pos)

        utag, usm_seq, usm_val_start, _ = _read_tlv_offset(sec_bytes, 0)
        if utag != 0x30:
            return []
        _, eng_id, _, upos = _read_tlv_offset(usm_seq, 0)
        _, boots_raw, _, upos = _read_tlv_offset(usm_seq, upos)
        _, time_raw, _, upos = _read_tlv_offset(usm_seq, upos)
        _, user_raw, _, upos = _read_tlv_offset(usm_seq, upos)
        _, auth_params, auth_val_start, upos = _read_tlv_offset(usm_seq, upos)
        _, salt, _, _ = _read_tlv_offset(usm_seq, upos)
        boots = int.from_bytes(boots_raw, "big", signed=True) if boots_raw else 0
        etime = int.from_bytes(time_raw, "big", signed=True) if time_raw else 0

        if expected_user and user_raw.decode("utf-8", errors="ignore") != expected_user:
            if strict:
                raise PermissionError("SNMPv3 response username did not match the request.")
            return []
        if expected_engine_id is not None and eng_id != expected_engine_id:
            if strict:
                raise PermissionError("SNMPv3 response engine ID did not match the discovered agent.")
            return []
        if expected_boots is not None and expected_time is not None:
            if boots != expected_boots or abs(etime - expected_time) > 150:
                if strict:
                    raise PermissionError("SNMPv3 response is outside the engine timeliness window.")
                return []
        if auth_password:
            auth_offset = top_val_start + sec_val_start + usm_val_start + auth_val_start
            if not verify_usm_auth_digest(data, auth_offset, auth_params, eng_id, auth_password, auth_proto=auth_proto):
                if strict:
                    raise PermissionError("SNMPv3 response authentication failed.")
                return []
        elif strict and auth_params:
            raise PermissionError("Unexpected SNMPv3 authentication parameters in noAuthNoPriv response.")

        # Decrypt AES-128-CFB encrypted ScopedPDU (tag 0x04 OCTET STRING)
        if priv_password:
            if stag != 0x04:
                if strict:
                    raise PermissionError("SNMPv3 response ScopedPDU was not encrypted.")
                return []
            if len(salt) != 8:
                if strict:
                    raise PermissionError("SNMPv3 response privacy salt was invalid.")
                return []
            priv_key = localize_usm_key(priv_password, eng_id, auth_proto=auth_proto)[:16]
            iv = struct.pack("!II", boots & 0xFFFFFFFF, etime & 0xFFFFFFFF) + salt
            dec = aes128_cfb_decrypt(priv_key, iv, scoped)
            stag, scoped, _ = _read_tlv(dec, 0)

        if stag != 0x30:
            return []
        _, _, spos = _read_tlv(scoped, 0)  # contextEngineID
        _, _, spos = _read_tlv(scoped, spos)  # contextName
        pdu_tag, pdu_val, _ = _read_tlv(scoped, spos)
        if pdu_tag != 0xA2:
            return []
        # Reuse v2c parser by wrapping PDU into synthetic v2c envelope
        synth = _encode_seq(0x30, _encode_int(1) + _encode_str("v3") + _encode_seq(0xA2, pdu_val))
        return parse_snmp_getresponse(synth)
    except PermissionError:
        if strict:
            raise
        return []
    except Exception:
        return []


def snmpv3_walk_subtree(
    ip: str,
    root_oid: str,
    username: str,
    auth_password: str = "",
    auth_proto: str = "SHA256",
    priv_password: str = "",
    timeout: float = 0.85,
    max_rows: int = 128,
) -> list[tuple[str, Any]]:
    """Walk an SNMP subtree using SNMPv3 USM (authNoPriv or authPriv AES-128) with strict response verification."""
    if not (username or "").strip():
        raise ValueError("SNMPv3 requires a username; refusing to fall back to SNMPv2c.")
    if priv_password and not auth_password:
        raise ValueError("SNMPv3 privacy requires an authentication password.")
    target_ip = socket.gethostbyname(ip)
    rows: list[tuple[str, Any]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_snmpv3_discovery(1), (target_ip, 161))
        rep, src = sock.recvfrom(4096)
        if src[0] != target_ip or src[1] != 161:
            return rows
        ep = parse_snmpv3_engine_params(rep)
        if not ep or not ep[0]:
            raise ValueError("SNMPv3 agent returned an empty or invalid engine ID.")
        engine_id, boots, etime = ep
        prefix = root_oid.rstrip(".") + "."
        cur = root_oid.rstrip(".")
        mid = 20
        for _ in range(max_rows):
            mid += 1
            pkt = build_snmpv3_auth_getnext(
                cur,
                username=username,
                auth_password=auth_password,
                engine_id=engine_id,
                engine_boots=boots,
                engine_time=etime,
                auth_proto=auth_proto,
                msg_id=mid,
                priv_password=priv_password,
            )
            sock.sendto(pkt, (target_ip, 161))
            resp, rsrc = sock.recvfrom(4096)
            if rsrc[0] != target_ip or rsrc[1] != 161:
                break
            vbs = _parse_snmpv3_response(
                resp,
                priv_password=priv_password,
                auth_proto=auth_proto,
                auth_password=auth_password,
                expected_msg_id=mid,
                expected_user=username,
                expected_engine_id=engine_id,
                expected_boots=boots,
                expected_time=etime,
                strict=True,
            )
            if not vbs:
                break
            next_oid, val = vbs[0]
            if not next_oid.startswith(prefix) or next_oid == cur:
                break
            rows.append((next_oid, val))
            cur = next_oid
    except socket.timeout:
        if not rows:
            raise TimeoutError(f"SNMPv3 request timed out for {ip}.")
    finally:
        sock.close()
    return rows


def _walk_snmp_checked(
    ip: str,
    oid: str,
    snmp_version: str = "2c",
    community: str = "",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    v3_priv_pass: str = "",
    timeout: float = 0.85,
    max_rows: int = 128,
) -> list[tuple[str, Any]]:
    if snmp_version == "3":
        if not (v3_user or "").strip():
            raise ValueError("SNMPv3 requires a username; refusing to fall back to SNMPv2c.")
        if v3_priv_pass and not v3_auth_pass:
            raise ValueError("SNMPv3 privacy requires an authentication password.")
        return snmpv3_walk_subtree(
            ip,
            oid,
            username=v3_user.strip(),
            auth_password=v3_auth_pass,
            auth_proto=v3_auth_proto,
            priv_password=v3_priv_pass,
            timeout=timeout,
            max_rows=max_rows,
        )
    if not (community or "").strip():
        raise ValueError("SNMPv2c requires an explicit community string.")
    return snmp_walk_subtree(ip, oid, community=community.strip(), timeout=timeout, max_rows=max_rows)


def explore_snmp_oid(
    ip: str,
    root_oid: str,
    snmp_version: str = "2c",
    community: str = "",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    v3_priv_pass: str = "",
    timeout: float = 0.85,
    max_rows: int = 120,
) -> list[dict[str, str]]:
    """Interactive SNMP OID subtree walker supporting v2c, v3 authNoPriv, and v3 authPriv AES-128."""
    clean_oid = (root_oid or "1.3.6.1.2.1.1").strip().lstrip(".")
    raw = _walk_snmp_checked(
        ip,
        clean_oid,
        snmp_version=snmp_version,
        community=community,
        v3_user=v3_user,
        v3_auth_pass=v3_auth_pass,
        v3_auth_proto=v3_auth_proto,
        v3_priv_pass=v3_priv_pass,
        timeout=timeout,
        max_rows=max_rows,
    )
    return [
        {"oid": oid, "type": type(val).__name__, "value": str(val)}
        for oid, val in raw
    ]


def query_switch_hardware_health(
    switch_ip: str,
    snmp_version: str = "2c",
    community: str = "",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    v3_priv_pass: str = "",
    timeout: float = 0.75,
) -> dict[str, Any]:
    """Query RFC 2790 CPU load & RFC 3433 Entity Sensors (Temp °C, Fan RPM, PSU, SFP Optical dBm)."""
    def _walk(oid: str, limit: int = 64) -> list[tuple[str, Any]]:
        try:
            return _walk_snmp_checked(
                switch_ip, oid, snmp_version=snmp_version, community=community,
                v3_user=v3_user, v3_auth_pass=v3_auth_pass, v3_auth_proto=v3_auth_proto,
                v3_priv_pass=v3_priv_pass, timeout=timeout, max_rows=limit,
            )
        except TimeoutError:
            return []

    try:
        cpu_loads: list[int] = []
        for _, val in _walk(OID_HR_PROC_LOAD, 16):
            if isinstance(val, int) and 0 <= val <= 100:
                cpu_loads.append(val)

        ent_names: dict[int, str] = {}
        for oid, val in _walk(OID_ENT_PHYS_NAME, 128):
            try:
                ent_names[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
            except Exception:
                pass
        for oid, val in _walk(OID_ENT_PHYS_DESCR, 128):
            try:
                idx = int(oid.rsplit(".", 1)[-1])
                ent_names.setdefault(idx, str(val).strip())
            except Exception:
                pass

        s_type = {int(o.rsplit(".", 1)[-1]): v for o, v in _walk(OID_ENT_SENSOR_TYPE, 96) if isinstance(v, int)}
        s_scale = {int(o.rsplit(".", 1)[-1]): v for o, v in _walk(OID_ENT_SENSOR_SCALE, 96) if isinstance(v, int)}
        s_prec = {int(o.rsplit(".", 1)[-1]): v for o, v in _walk(OID_ENT_SENSOR_PREC, 96) if isinstance(v, int)}
        s_val = {int(o.rsplit(".", 1)[-1]): v for o, v in _walk(OID_ENT_SENSOR_VALUE, 96) if isinstance(v, int)}
        s_stat = {int(o.rsplit(".", 1)[-1]): v for o, v in _walk(OID_ENT_SENSOR_STATUS, 96) if isinstance(v, int)}
    except (ValueError, PermissionError) as exc:
        return {
            "switch_ip": switch_ip,
            "cpu_avg_pct": None,
            "cpu_cores": [],
            "sensors": [],
            "summary": str(exc),
            "error": str(exc),
        }

    sensors: list[dict[str, Any]] = []
    for idx in sorted(s_val.keys()):
        st_code = s_stat.get(idx, 1)
        if st_code == 2:  # unavailable
            continue
        tcode = s_type.get(idx, 0)
        label, unit = _SENSOR_TYPE_LABELS.get(tcode, ("Sensor", ""))
        prec = s_prec.get(idx, 0)
        exp = _SENSOR_SCALE_EXP.get(s_scale.get(idx, 9), 0)
        raw_v = s_val[idx]
        scaled = raw_v * (10 ** (exp - prec))
        val_str = f"{scaled:.1f} {unit}".strip() if unit else f"{scaled:.1f}"
        sensors.append({
            "index": idx,
            "name": ent_names.get(idx) or f"{label} #{idx}",
            "category": label,
            "value": round(scaled, 2),
            "unit": unit,
            "display": val_str,
            "ok": st_code == 1,
        })

    avg_cpu = round(sum(cpu_loads) / len(cpu_loads), 1) if cpu_loads else None
    return {
        "switch_ip": switch_ip,
        "cpu_avg_pct": avg_cpu,
        "cpu_cores": cpu_loads,
        "sensors": sensors,
        "summary": (
            f"CPU: {avg_cpu}% · {len(sensors)} hardware sensor(s)"
            if avg_cpu is not None
            else (f"{len(sensors)} hardware sensor(s)" if sensors else "No RFC 2790/3433 hardware sensors reported")
        ),
    }


# ------------------------------------------------------------------
# Switch Front-Panel Telemetry Aggregator
# ------------------------------------------------------------------
def _fmt_speed(mbps: int) -> str:
    if mbps <= 0:
        return "—"
    if mbps >= 1000:
        g = mbps / 1000.0
        return f"{int(g)}G" if g == int(g) else f"{g:.1f}G"
    return f"{mbps}M"


def query_switch_front_panel(
    switch_ip: str,
    hosts: list[HostRecord] | None = None,
    snmp_version: str = "2c",
    community: str = "",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    v3_priv_pass: str = "",
    timeout: float = 0.75,
) -> dict[str, Any]:
    """Fetch complete physical port status, link speed, traffic counters, PoE state, and connected hosts for a switch."""

    def _walk(oid: str, limit: int = 128) -> list[tuple[str, Any]]:
        return _walk_snmp_checked(
            switch_ip,
            oid,
            snmp_version=snmp_version,
            community=community,
            v3_user=v3_user,
            v3_auth_pass=v3_auth_pass,
            v3_auth_proto=v3_auth_proto,
            v3_priv_pass=v3_priv_pass,
            timeout=timeout,
            max_rows=limit,
        )

    def _walk_optional(oid: str, limit: int = 128) -> list[tuple[str, Any]]:
        try:
            return _walk(oid, limit)
        except TimeoutError:
            return []

    names: dict[int, str] = {}
    descrs: dict[int, str] = {}
    if_types: dict[int, int] = {}
    oper_st: dict[int, int] = {}
    admin_st: dict[int, int] = {}
    speeds_mbps: dict[int, int] = {}
    in_oct: dict[int, int] = {}
    out_oct: dict[int, int] = {}
    poe_status_by_port: dict[int, str] = {}
    poe_class_by_port: dict[int, str] = {}
    poe_mw_by_port: dict[int, float] = {}

    try:
        for oid, val in _walk(OID_IF_NAME, 128):
            try:
                names[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
            except Exception:
                pass
        for oid, val in _walk_optional(OID_IF_DESCR, 128):
            try:
                descrs[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
            except Exception:
                pass

        if not names and not descrs:
            return {
                "switch_ip": switch_ip,
                "ports": [],
                "summary": "No SNMP response (verify SNMPv2c community or SNMPv3 credentials and UDP 161 reachability).",
                "error": "No SNMP response",
            }

        for oid, val in _walk_optional(OID_IF_TYPE, 128):
            try:
                if isinstance(val, int):
                    if_types[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass

        for oid, val in _walk_optional(OID_IF_OPER_STATUS, 128):
            try:
                if isinstance(val, int):
                    oper_st[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass

        for oid, val in _walk_optional(OID_IF_ADMIN_STATUS, 128):
            try:
                if isinstance(val, int):
                    admin_st[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass

        for oid, val in _walk_optional(OID_IF_HIGH_SPEED, 128):
            try:
                if isinstance(val, int) and val > 0:
                    speeds_mbps[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass
        if not speeds_mbps:
            for oid, val in _walk_optional(OID_IF_SPEED, 128):
                try:
                    if isinstance(val, int) and val > 0:
                        speeds_mbps[int(oid.rsplit(".", 1)[-1])] = val // 1_000_000
                except Exception:
                    pass

        for oid, val in _walk_optional(OID_IF_IN_OCTETS, 128):
            try:
                if isinstance(val, int):
                    in_oct[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass
        for oid, val in _walk_optional(OID_IF_OUT_OCTETS, 128):
            try:
                if isinstance(val, int):
                    out_oct[int(oid.rsplit(".", 1)[-1])] = val
            except Exception:
                pass

        # PoE detection (POWER-ETHERNET-MIB indexed by group.port)
        for oid, val in _walk_optional(OID_POE_DETECT_STATUS, 96):
            try:
                pnum = int(oid.rsplit(".", 1)[-1])
                if isinstance(val, int):
                    poe_status_by_port[pnum] = POE_STATUS_LABELS.get(val, f"Code {val}")
            except Exception:
                pass
        for oid, val in _walk_optional(OID_POE_POWER_CLASS, 96):
            try:
                pnum = int(oid.rsplit(".", 1)[-1])
                if isinstance(val, int):
                    poe_class_by_port[pnum] = POE_CLASS_MAX_WATTS.get(val, "")
            except Exception:
                pass
        for oid, val in _walk_optional(OID_POE_CISCO_MW, 96):
            try:
                pnum = int(oid.rsplit(".", 1)[-1])
                if isinstance(val, int) and val > 0:
                    poe_mw_by_port[pnum] = round(val / 1000.0, 1)
            except Exception:
                pass
    except (ValueError, PermissionError, TimeoutError) as exc:
        return {
            "switch_ip": switch_ip,
            "ports": [],
            "summary": str(exc),
            "error": str(exc),
        }

    # Cross-reference connected hosts mapped to this switch
    clients_by_port: dict[str, list[str]] = {}
    for h in (hosts or []):
        if h.upstream_switch_ip == switch_ip and h.upstream_port_name:
            base_pn = h.upstream_port_name.split("(")[0].strip().lower()
            clients_by_port.setdefault(base_pn, []).append(f"{h.display_name()} ({h.ip})")

    all_idx = sorted(set(names.keys()) | set(descrs.keys()))
    ports: list[dict[str, Any]] = []
    up_cnt = 0
    poe_cnt = 0
    total_poe_w = 0.0
    eth_seq = 0

    for idx in all_idx:
        pname = names.get(idx) or descrs.get(idx) or f"Port {idx}"
        itype = if_types.get(idx, 6)
        # Filter out loopback (24), tunnel (131), and virtual VLAN/CPU interfaces when physical ports exist
        low_n = pname.lower()
        if itype == 24 or low_n.startswith(("lo", "null", "sit", "gre")):
            continue
        is_phys = itype in (6, 62, 69, 117) or any(
            low_n.startswith(p) for p in ("gi", "fa", "te", "tw", "eth", "en", "swp", "sfp", "port", "ge-", "xe-", "1/", "0/")
        )
        if not is_phys and len(all_idx) > 8:
            continue
        eth_seq += 1
        is_up = oper_st.get(idx) == 1
        is_admin_down = admin_st.get(idx) == 2
        if is_up:
            up_cnt += 1
        spd = speeds_mbps.get(idx, 0) if is_up else 0
        poe_st = poe_status_by_port.get(eth_seq) or poe_status_by_port.get(idx, "")
        poe_cls = poe_class_by_port.get(eth_seq) or poe_class_by_port.get(idx, "")
        poe_w = poe_mw_by_port.get(eth_seq) or poe_mw_by_port.get(idx)
        poe_active = poe_st == "Delivering PoE" or (poe_w is not None and poe_w > 0)
        if poe_active:
            poe_cnt += 1
            if poe_w:
                total_poe_w += poe_w
        connected = clients_by_port.get(low_n, []) or clients_by_port.get(f"port {eth_seq}", [])
        ports.append({
            "if_index": idx,
            "seq": eth_seq,
            "name": pname,
            "descr": descrs.get(idx, pname),
            "up": is_up,
            "admin_down": is_admin_down,
            "speed_mbps": spd,
            "speed_label": _fmt_speed(spd),
            "in_mb": round(in_oct.get(idx, 0) / (1024 * 1024), 1),
            "out_mb": round(out_oct.get(idx, 0) / (1024 * 1024), 1),
            "poe_active": poe_active,
            "poe_status": poe_st or ("Active" if poe_active else ""),
            "poe_watts": poe_w,
            "poe_class": poe_cls,
            "connected_hosts": connected,
        })

    poe_part = f" · {poe_cnt} PoE active" + (f" ({total_poe_w:.1f}W)" if total_poe_w > 0 else "") if poe_cnt else ""
    summary = f"{len(ports)} physical port(s) · {up_cnt} UP / {len(ports) - up_cnt} DOWN{poe_part}"
    return {
        "switch_ip": switch_ip,
        "snmp_version": snmp_version,
        "ports": ports,
        "up_count": up_cnt,
        "poe_count": poe_cnt,
        "total_poe_watts": round(total_poe_w, 1),
        "summary": summary,
        "error": "",
    }
