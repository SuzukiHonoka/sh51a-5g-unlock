#!/usr/bin/env python3
"""
SH-51A (AQUOS R5G / SDX55M) 5G & Modem Optimization EFS Tool.

Uses the stock /vendor/bin/diag_socket_log bridge over `adb reverse` — no
binaries need to be pushed to the device and no USB gadget mode changes are
required. Requires a root execution channel on the device (e.g. `su -c` or
`/data/local/tmp/su -c`).

Subcommands:
  inspect   - Read-only dump of active MBN, MCC, policyman XMLs, rat_mask,
              5G/LTE band masks, HPUE, LTE CA, NR freq pref, and IMS items
  backup    - Save live /policyman/*.xml and tracked NV files to a local dir
  unlock    - Unlock 5G SA + NSA outside Japan (n77/n78/n79 SA + NSA, LTE B42
              abroad, NV 74087 nr_band_pref, nr5g_disable_mode, is_x_to_nr)
  optimize  - Apply optional verified optimizations using configs extracted
              at runtime from the device's own /vendor/firmware_mnt MBNs:
                --bands     5G SA n77 + LTE B42 abroad (also included in unlock)
                --hpue      Band 41 HPUE Power Class 2 wildcard whitelist
                --cu-volte  China Unicom VoLTE/IMS EFS profile (7 items)
                --cu-radio  China Unicom LTE CA combos, n78 pref_freq_list,
                            and LTE->NR search optimization
                --all       Apply all of the above
  restore   - Restore files from a backup directory (supports manifest.json
              and legacy backups), unlink added files, clear caches, sync EFS
"""

import argparse
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET


POLICY_FILES = [
    "/policyman/carrier_policy.xml",
    "/policyman/restrictions.xml",
    "/policyman/policies.xml",
    "/policyman/device_config.xml",
    "/policyman/hardware_band_filtering.xml",
    "/policyman/lte_feature_restrictions.xml",
]

CACHE_FILES = [
    "/policyman/persisted_items/rat_mask",
    "/policyman/persisted_items/limited_bands",
]

# On-device stock Qualcomm MBN paths shipped in SH-51A /vendor/firmware_mnt
MBN_BASE = "/vendor/firmware_mnt/image/modem_pr/mcfg/configs/mcfg_sw/generic"
MBN_CU_VOLTE = f"{MBN_BASE}/china/cu/Commercial/VoLTE/mcfg_sw.mbn"
MBN_CU_OPENMKT = f"{MBN_BASE}/china/cu/Commercial/OpenMkt/mcfg_sw.mbn"
MBN_CMCC_LAB = f"{MBN_BASE}/china/cmcc/Lab/Conf_VoLTE/mcfg_sw.mbn"

CU_VOLTE_EFS_ITEMS = [
    "/nv/item_files/ims/qp_ims_service_enablement_config",
    "/nv/item_files/ims/qp_ims_reg_config_db",
    "/nv/item_files/ims/RegistrationConfiguration",
    "/nv/item_files/ims/ims_sip_config",
    "/nv/item_files/ims/qp_ims_common_config",
    "/nv/item_files/ims/IMSVoiceDynamicConfig",
    "/nv/item_files/ims/IMSCodecDynamicConfig",
]

CU_RADIO_DIRECT_ITEMS = [
    "/nv/item_files/modem/nr5g/RRC/pref_freq_list",
    "/nv/item_files/modem/lte/ML1/lte_ml1_l2nr_search_optimization",
]

LTE_CA_PATH = "/nv/item_files/modem/lte/rrc/lte_feature_ca.xml"
PC2_WHITELIST_PATH = "/nv/item_files/modem/lte/rrc/PC2_WHITELIST.xml"


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x8408) if (crc & 1) else (crc >> 1)
    return (~crc) & 0xFFFF


def hdlc_encode(payload: bytes) -> bytes:
    crc = crc16_ccitt(payload)
    raw = payload + struct.pack("<H", crc)
    out = bytearray()
    for b in raw:
        if b in (0x7E, 0x7D):
            out.append(0x7D)
            out.append(b ^ 0x20)
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def decode_nr_bands_byte9(val: int):
    # Byte 9 of the 0-indexed NR5G band bitmask covers bits 72..79 (n73..n80)
    return [f"n{72 + bit + 1}" for bit in range(8) if (val >> bit) & 1]


def parse_mcfg_efs(mbn_data: bytes) -> dict:
    """Parse EFS files and EFS item files from a Qualcomm MCFG mcfg_sw.mbn blob."""
    idx = mbn_data.find(b"MCFG")
    if idx < 0:
        raise RuntimeError("MCFG magic not found in MBN data")
    _, _, _, num_items, _ = struct.unpack_from("<4sHHII", mbn_data, idx)
    pos = idx + 16
    # Skip leading MCFG_VERSION TLV (id=0x1383) if present
    if pos + 4 <= len(mbn_data) and struct.unpack_from("<H", mbn_data, pos)[0] == 0x1383:
        pos += 4 + struct.unpack_from("<H", mbn_data, pos + 2)[0]
    items = {}
    for _ in range(num_items):
        if pos + 8 > len(mbn_data):
            break
        item_len, item_type, _, _ = struct.unpack_from("<IBBH", mbn_data, pos)
        if item_len < 8 or pos + item_len > len(mbn_data):
            break
        body = mbn_data[pos + 8 : pos + item_len]
        if item_type in (2, 4, 5):
            tpos = 0
            path = None
            content = None
            while tpos + 4 <= len(body):
                ttype, tlen = struct.unpack_from("<HH", body, tpos)
                tval = body[tpos + 4 : tpos + 4 + tlen]
                tpos += 4 + tlen
                if ttype == 1:
                    path = tval.rstrip(b"\x00").decode("ascii", "replace")
                elif ttype == 2:
                    content = tval
            if path and content is not None:
                # MCFG item_type=2 (EFS item file) prefixes TLV2 with a 1-byte flag (0x07)
                items[path] = content[1:] if (item_type == 2 and len(content) >= 1) else content
        pos += item_len
    return items


class DiagClient:
    def __init__(self, port: int = 2500, su_cmd: str = "/data/local/tmp/su -c", serial: str = None):
        self.port = port
        self.su_cmd = su_cmd
        self.serial = serial
        self.mdm = None
        self.conns = []
        self.srv = None
        self.proc = None

    def _adb(self):
        return ["adb", "-s", self.serial] if self.serial else ["adb"]

    def read_device_file(self, remote_path: str) -> bytes:
        """Read a binary file from the device via root + base64 (safe against CRLF mangling)."""
        cmd = self._adb() + ["shell", f"{self.su_cmd} 'base64 {remote_path}'"]
        res = subprocess.run(cmd, capture_output=True)
        if res.returncode != 0 or not res.stdout.strip():
            err = res.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"Failed to read {remote_path} from device (rc={res.returncode}): {err}")
        return base64.b64decode(res.stdout)

    def connect(self):
        subprocess.run(
            self._adb() + ["reverse", f"tcp:{self.port}", f"tcp:{self.port}"],
            check=True,
            capture_output=True,
        )
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", self.port))
        self.srv.listen(5)
        self.srv.settimeout(4.0)

        def accept_loop():
            while True:
                try:
                    c, _ = self.srv.accept()
                    c.settimeout(2.0)
                    self.conns.append(c)
                except Exception:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()

        remote = f"{self.su_cmd} '/vendor/bin/diag_socket_log -a 127.0.0.1 -p {self.port} -r 3'"
        self.proc = subprocess.Popen(
            self._adb() + ["shell", remote],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        time.sleep(2.2)

        for idx, c in enumerate(self.conns):
            try:
                c.settimeout(0.3)
                while c.recv(4096):
                    pass
            except Exception:
                pass
            c.settimeout(2.0)
            c.sendall(hdlc_encode(b"\x7c"))
            resp = self._recv_frame(c, expect_cmd=0x7C)
            if resp and b"SDX55" in resp:
                self.mdm = c
                build = resp[12:].rstrip(b"\x00").decode("ascii", "replace").strip()
                print(f"[+] Connected to SDX55M modem on channel #{idx}: {build}")
                break

        if not self.mdm:
            detail = ""
            if self.proc and self.proc.poll() is not None:
                out = self.proc.stdout.read().decode("utf-8", "replace").strip()
                if out:
                    detail = f"\nRemote output: {out}"
            raise RuntimeError(
                "Could not locate SDX55M Diag channel. Ensure root access works and "
                f"no other diag_socket_log instance is running.{detail}"
            )

    def _recv_frame(self, sock, expect_cmd=None, expect_sub=None):
        buf = bytearray()
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                break
            while 0x7E in buf:
                pos = buf.index(0x7E)
                raw = bytes(buf[:pos])
                del buf[: pos + 1]
                if len(raw) < 3:
                    continue
                out = bytearray()
                esc = False
                for b in raw:
                    if esc:
                        out.append(b ^ 0x20)
                        esc = False
                    elif b == 0x7D:
                        esc = True
                    else:
                        out.append(b)
                if len(out) < 3:
                    continue
                payload = bytes(out[:-2])
                if expect_cmd is None or (
                    payload[0] == expect_cmd
                    and (expect_sub is None or payload[1:4] == expect_sub)
                ):
                    return payload
        return None

    def txrx(self, payload: bytes, expect_sub: bytes = None):
        self.mdm.sendall(hdlc_encode(payload))
        return self._recv_frame(self.mdm, expect_cmd=payload[0], expect_sub=expect_sub)

    def efs_cmd(self, subcmd: int, body: bytes = b"") -> bytes:
        hdr = struct.pack("<BBH", 0x4B, 0x13, subcmd)
        resp = self.txrx(hdr + body, expect_sub=hdr[1:4])
        if not resp:
            raise RuntimeError(f"Timeout waiting for EFS2 subcmd 0x{subcmd:02x}")
        return resp[4:]

    def read_nv(self, nv_id: int):
        pkt = struct.pack("<BH", 0x26, nv_id) + b"\x00" * 128
        r = self.txrx(pkt)
        if not r or len(r) < 133:
            return None, -1
        status = struct.unpack_from("<H", r, 131)[0]
        return r[3:131], status

    def mkdir_p(self, efs_dir: str):
        parts = [p for p in efs_dir.strip("/").split("/") if p]
        cur = ""
        for part in parts:
            cur += "/" + part
            # EFS2_DIAG_MKDIR (0x06): mode (uint16) + path\0
            self.efs_cmd(0x06, struct.pack("<H", 0x1ED) + cur.encode() + b"\x00")

    def read_file(self, path: str):
        r = self.efs_cmd(0x02, struct.pack("<ii", 0, 0) + path.encode() + b"\x00")
        fd, err = struct.unpack_from("<ii", r, 0)
        if err != 0 or fd < 0:
            return None, err
        data = bytearray()
        off = 0
        try:
            while True:
                r = self.efs_cmd(0x04, struct.pack("<iII", fd, 512, off))
                _, _, nread, err = struct.unpack_from("<iIIi", r, 0)
                if err != 0 or nread == 0:
                    break
                data.extend(r[16 : 16 + nread])
                off += nread
                if nread < 512:
                    break
        finally:
            self.efs_cmd(0x03, struct.pack("<i", fd))
        return bytes(data), 0

    def write_file(self, path: str, data: bytes):
        parent = os.path.dirname(path)
        if parent and parent != "/":
            self.mkdir_p(parent)
        # O_WRONLY (0x1) | O_CREAT (0x40) | O_TRUNC (0x200) = 0x241, mode 0644 = 0x1a4
        r = self.efs_cmd(0x02, struct.pack("<ii", 0x241, 0x1A4) + path.encode() + b"\x00")
        fd, err = struct.unpack_from("<ii", r, 0)
        if err != 0 or fd < 0:
            raise RuntimeError(f"efs_open({path}) failed: fd={fd}, err={err}")
        try:
            off = 0
            while off < len(data):
                chunk = data[off : off + 512]
                r = self.efs_cmd(0x05, struct.pack("<iI", fd, off) + chunk)
                _, _, nwr, err = struct.unpack_from("<iIIi", r, 0)
                if err != 0 or nwr != len(chunk):
                    raise RuntimeError(f"efs_write({path}@{off}) failed: nwr={nwr}, err={err}")
                off += nwr
        finally:
            r = self.efs_cmd(0x03, struct.pack("<i", fd))
            cerr = struct.unpack_from("<i", r, 0)[0]
            if cerr != 0:
                raise RuntimeError(f"efs_close({path}) failed: err={cerr}")

    def write_and_verify(self, path: str, data: bytes):
        self.write_file(path, data)
        rb, err = self.read_file(path)
        if err != 0 or rb != data:
            raise RuntimeError(
                f"Read-back verification failed for {path} (err={err}, got={len(rb) if rb else 0}B, want={len(data)}B)"
            )
        print(f"[+] Wrote and verified {path} ({len(data)}B)")

    def unlink(self, path: str) -> int:
        r = self.efs_cmd(0x08, path.encode() + b"\x00")
        return struct.unpack_from("<i", r, 0)[0]

    def sync_efs(self):
        # EFS2_DIAG_SYNC_NO_WAIT (0x30) + EFS2_DIAG_GET_SYNC_STATUS (0x31)
        r = self.efs_cmd(0x30, struct.pack("<H", 1) + b"/\x00")
        seq, token, err = struct.unpack_from("<HIi", r, 0)
        print(f"[*] EFS sync requested: seq={seq}, token={token}, err={err}")
        if err != 0:
            raise RuntimeError(f"EFS sync failed to start: err={err}")
        for _ in range(15):
            time.sleep(0.5)
            r2 = self.efs_cmd(0x31, struct.pack("<HI", 2, token) + b"/\x00")
            if len(r2) >= 7:
                _, status, err2 = struct.unpack_from("<HBi", r2, 0)
                if status == 1 or err2 != 0:
                    print(f"[+] EFS sync completed: status={status}, err={err2}")
                    return
        print("[!] EFS sync still pending after timeout; a clean reboot will flush it.")

    def close(self):
        for c in self.conns:
            try:
                c.close()
            except Exception:
                pass
        if self.srv:
            try:
                self.srv.close()
            except Exception:
                pass
        subprocess.run(
            self._adb() + ["shell", f"{self.su_cmd} '/vendor/bin/diag_socket_log -k'"],
            capture_output=True,
        )
        if self.proc:
            try:
                self.proc.wait(timeout=3)
            except Exception:
                self.proc.kill()
        subprocess.run(
            self._adb() + ["reverse", "--remove", f"tcp:{self.port}"],
            capture_output=True,
        )


def patch_carrier_policy(raw: bytes, unlock_b42: bool = True) -> bytes:
    txt = raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")

    if "<include> G W L </include>" in txt:
        txt = txt.replace("<include> G W L </include>", "<include> G W L 5G </include>")
    elif "<include> G W L 5G </include>" not in txt:
        raise RuntimeError("Unexpected carrier_policy.xml content (missing expected <rat_capability> include).")

    if '<rf_band_list name="rf_bands_roam">' in txt:
        # Ensure nr5g_sa_bands and nr5g_nsa_bands are present in rf_bands_roam
        old_tail = (
            '      <tds_bands base="hardware" />\n'
            "    </rf_band_list>"
        )
        new_tail = (
            '      <tds_bands base="hardware" />\n'
            '      <nr5g_sa_bands base="hardware" />\n'
            '      <nr5g_nsa_bands base="hardware" />\n'
            "    </rf_band_list>"
        )
        # Only patch the rf_bands_roam block
        start = txt.index('<rf_band_list name="rf_bands_roam">')
        end = txt.index("</rf_band_list>", start) + len("</rf_band_list>")
        block = txt[start:end]
        if '<nr5g_sa_bands base="hardware" />' not in block and old_tail in block:
            block = block.replace(old_tail, new_tail, 1)
        if unlock_b42:
            old_lte = (
                '      <lte_bands base="hardware">\n'
                "        <exclude> 10 25 41 </exclude>\n"
                "      </lte_bands>"
            )
            if old_lte in block:
                block = block.replace(old_lte, '      <lte_bands base="hardware" />', 1)
        txt = txt[:start] + block + txt[end:]

    ET.fromstring(txt)
    return txt.encode("utf-8")


def patch_restrictions(raw: bytes) -> bytes:
    txt = raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")
    txt = txt.replace('<nr5g_sa_bands base="none" />', '<nr5g_sa_bands base="current" />')
    txt = txt.replace('<nr5g_nsa_bands base="none" />', '<nr5g_nsa_bands base="current" />')
    ET.fromstring(txt)
    return txt.encode("utf-8")


def patch_hardware_band_filtering(raw: bytes) -> bytes:
    txt = raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")
    if "<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>" in txt:
        txt = txt.replace(
            "<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>",
            "<nr5g_sa_bands> 0-255 </nr5g_sa_bands>",
            1,
        )
    elif "<nr5g_sa_bands> 0-255 </nr5g_sa_bands>" not in txt:
        raise RuntimeError("Unexpected hardware_band_filtering.xml content.")
    ET.fromstring(txt)
    return txt.encode("utf-8")


def merge_cu_lte_ca(stock_raw: bytes, cu_raw: bytes) -> bytes:
    """Merge China Unicom (460-01/06/09) LTE CA combos into stock lte_feature_ca.xml."""
    stock_txt = stock_raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")
    cu_txt = cu_raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")

    if 'name="cu_ca_networks"' in stock_txt:
        ET.fromstring(stock_txt)
        return stock_txt.encode("utf-8")

    cu_root = ET.fromstring(cu_txt)
    cu_plmns = None
    cu_combos = None
    for el in cu_root.iter("plmn_list"):
        if el.text and "460-01" in el.text:
            cu_plmns = " ".join(el.text.split())
            break
    for el in cu_root.iter("ca_band_combos"):
        s = el.attrib.get("string", "").strip()
        if s:
            cu_combos = s
            break
    if not cu_plmns or not cu_combos:
        raise RuntimeError("Could not extract China Unicom PLMN list / CA combos from OpenMkt MBN")

    plmn_snippet = (
        '    <plmn_list name="cu_ca_networks">\n'
        f"      {cu_plmns}\n"
        "    </plmn_list>\n"
        "  </initial>"
    )
    if "</initial>" not in stock_txt:
        raise RuntimeError("Unexpected lte_feature_ca.xml structure (missing </initial>)")
    merged = stock_txt.replace("</initial>", plmn_snippet, 1)

    rule_snippet = (
        "  <if>\n"
        '    <serving_plmn_in list="cu_ca_networks" />\n'
        "    <then>\n"
        f'      <ca_band_combos string="{cu_combos}" />\n'
        "      <stop />\n"
        "    </then>\n"
        "  </if>\n\n"
        "  <!-- SHARP_EXTEND Start -->"
    )
    if "<!-- SHARP_EXTEND Start -->" in merged:
        merged = merged.replace("<!-- SHARP_EXTEND Start -->", rule_snippet, 1)
    else:
        merged = merged.replace(
            "</policy>",
            rule_snippet.replace("\n\n  <!-- SHARP_EXTEND Start -->", "\n</policy>"),
            1,
        )

    ET.fromstring(merged)
    return merged.encode("utf-8")


def backup_paths(d: DiagClient, out_dir: str, efs_paths: list) -> dict:
    """Back up a list of EFS paths preserving directory tree + manifest.json."""
    os.makedirs(out_dir, exist_ok=True)
    manifest_path = os.path.join(out_dir, "manifest.json")
    manifest = {"existed": [], "absent": []}
    if os.path.isfile(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

    existed = set(manifest.get("existed", []))
    absent = set(manifest.get("absent", []))

    for p in efs_paths:
        if p in existed or p in absent:
            continue
        data, err = d.read_file(p)
        if err != 0:
            absent.add(p)
            print(f"[*] Backup note: {p} not currently present (err={err})")
            continue
        rel = p.lstrip("/")
        dst = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(data)
        existed.add(p)
        print(f"[+] Backed up {p} -> {dst} ({len(data)}B)")

    manifest = {"existed": sorted(existed), "absent": sorted(absent)}
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def cmd_inspect(d: DiagClient):
    v71, st71 = d.read_nv(71)
    banner = v71.split(b"\x00", 1)[0].decode("ascii", "replace") if (v71 and st71 == 0) else f"err={st71}"
    print(f"Active MBN (NV 71) : {banner}")

    mcc_raw, em = d.read_file("/policyman/persisted_items/current_mcc")
    if em == 0 and len(mcc_raw) == 4:
        print(f"Current MCC        : {struct.unpack('<I', mcc_raw)[0]}")
    else:
        print(f"Current MCC        : unavailable (err={em})")

    rm, erm = d.read_file("/policyman/persisted_items/rat_mask")
    if erm == 0 and len(rm) >= 0x100:
        lte_mask = struct.unpack_from("<Q", rm, 0x10)[0]
        rat = struct.unpack_from("<I", rm, 0x38)[0]
        sa_b9 = rm[0x79]
        nsa_b9 = rm[0xF9]
        b42 = bool(lte_mask & (1 << 41))
        print(f"Active RAT mask    : 0x{rat:08x} (5G bit 0x1000 = {bool(rat & 0x1000)})")
        print(f"Active LTE mask    : 0x{lte_mask:016x} (B42 bit41 = {b42})")
        print(f"Active 5G SA bands : byte9=0x{sa_b9:02x} -> {decode_nr_bands_byte9(sa_b9)}")
        print(f"Active 5G NSA bands: byte9=0x{nsa_b9:02x} -> {decode_nr_bands_byte9(nsa_b9)}")
    else:
        print(f"Active rat_mask    : unavailable (err={erm})")

    for p in [
        "/policyman/carrier_policy.xml",
        "/policyman/restrictions.xml",
        "/policyman/hardware_band_filtering.xml",
    ]:
        data, err = d.read_file(p)
        if err == 0:
            txt = data.rstrip(b"\x00").decode("utf-8", "replace")
            if p.endswith("carrier_policy.xml"):
                roam_5g = "<include> G W L </include>" not in txt
                b42_excl = "<exclude> 10 25 41 </exclude>" in txt
                print(f"{p}: {len(data)}B (roam_5g_ok={roam_5g}, roam_b42_excluded={b42_excl})")
            elif p.endswith("restrictions.xml"):
                sa_none = txt.count('<nr5g_sa_bands base="none" />')
                nsa_none = txt.count('<nr5g_nsa_bands base="none" />')
                print(f"{p}: {len(data)}B (sa_none={sa_none}, nsa_none={nsa_none})")
            else:
                n77_sa = "<nr5g_sa_bands> 0-255 </nr5g_sa_bands>" in txt
                print(f"{p}: {len(data)}B (n77_sa_unlocked={n77_sa})")
        else:
            print(f"{p}: err={err}")

    nv_checks = [
        "/nv/item_files/modem/mmode/nr_band_pref",
        "/nv/item_files/modem/mmode/nr5g_disable_mode",
        "/nv/item_files/modem/nas/is_x_to_nr_enabled",
        PC2_WHITELIST_PATH,
        LTE_CA_PATH,
        "/nv/item_files/modem/nr5g/RRC/pref_freq_list",
        "/nv/item_files/modem/lte/ML1/lte_ml1_l2nr_search_optimization",
        "/nv/item_files/ims/ims_sip_config",
        "/nv/item_files/ims/qp_ims_service_enablement_config",
    ]
    for p in nv_checks:
        data, err = d.read_file(p)
        if err != 0:
            print(f"{p}: absent (err={err})")
        elif p.endswith(".xml"):
            txt = data.rstrip(b"\x00").decode("utf-8", "replace")
            extra = ""
            if p == PC2_WHITELIST_PATH:
                extra = f" (wildcard={('FFF3FFF' in txt)})"
            elif p == LTE_CA_PATH:
                extra = f" (cu_ca_merged={('cu_ca_networks' in txt)})"
            print(f"{p}: {len(data)}B{extra}")
        else:
            preview = data[:12].hex() + ("..." if len(data) > 12 else "")
            print(f"{p}: {len(data)}B [{preview}]")


def cmd_backup(d: DiagClient, out_dir: str):
    all_paths = (
        POLICY_FILES
        + [
            "/nv/item_files/modem/mmode/nr_band_pref",
            "/nv/item_files/modem/mmode/nr5g_disable_mode",
            "/nv/item_files/modem/nas/is_x_to_nr_enabled",
            PC2_WHITELIST_PATH,
            LTE_CA_PATH,
        ]
        + CU_RADIO_DIRECT_ITEMS
        + CU_VOLTE_EFS_ITEMS
    )
    backup_paths(d, out_dir, all_paths)


def cmd_unlock(d: DiagClient, backup_dir: str, include_bands: bool = True):
    targets = [
        "/policyman/carrier_policy.xml",
        "/policyman/restrictions.xml",
        "/policyman/hardware_band_filtering.xml",
        "/nv/item_files/modem/mmode/nr_band_pref",
        "/nv/item_files/modem/mmode/nr5g_disable_mode",
        "/nv/item_files/modem/nas/is_x_to_nr_enabled",
    ]
    print(f"[*] Backing up current EFS state to {backup_dir} ...")
    backup_paths(d, backup_dir, POLICY_FILES + targets[3:])

    cp_orig, e1 = d.read_file("/policyman/carrier_policy.xml")
    rs_orig, e2 = d.read_file("/policyman/restrictions.xml")
    if e1 != 0 or e2 != 0:
        raise RuntimeError(f"Failed to read stock XMLs: carrier_policy err={e1}, restrictions err={e2}")

    d.write_and_verify("/policyman/carrier_policy.xml", patch_carrier_policy(cp_orig, unlock_b42=include_bands))
    d.write_and_verify("/policyman/restrictions.xml", patch_restrictions(rs_orig))

    if include_bands:
        hw_orig, e3 = d.read_file("/policyman/hardware_band_filtering.xml")
        if e3 == 0:
            d.write_and_verify(
                "/policyman/hardware_band_filtering.xml",
                patch_hardware_band_filtering(hw_orig),
            )
        else:
            print(f"[!] Skipping hardware_band_filtering.xml (err={e3})")

    # Sharp factory ships NV 74087 nr_band_pref as 64 zero bytes
    for path, val in [
        ("/nv/item_files/modem/mmode/nr_band_pref", b"\xff" * 32 + b"\x00" * 32),
        ("/nv/item_files/modem/mmode/nr5g_disable_mode", b"\x00"),
        ("/nv/item_files/modem/nas/is_x_to_nr_enabled", b"\x01\x01\x01"),
    ]:
        d.write_and_verify(path, val)

    for c in CACHE_FILES:
        uerr = d.unlink(c)
        print(f"[*] Unlink {c}: err={uerr}")

    d.sync_efs()
    print("[+] Done. Reboot the phone cleanly (`adb reboot`) and re-run `inspect` to verify.")


def cmd_optimize(d: DiagClient, args):
    do_bands = args.all or args.bands
    do_hpue = args.all or args.hpue
    do_cu_volte = args.all or args.cu_volte
    do_cu_radio = args.all or args.cu_radio
    if not any([do_bands, do_hpue, do_cu_volte, do_cu_radio]):
        raise RuntimeError("Specify at least one flag: --all, --bands, --hpue, --cu-volte, or --cu-radio")

    to_backup = []
    if do_bands:
        to_backup += ["/policyman/carrier_policy.xml", "/policyman/hardware_band_filtering.xml"]
    if do_hpue:
        to_backup += [PC2_WHITELIST_PATH]
    if do_cu_volte:
        to_backup += CU_VOLTE_EFS_ITEMS
    if do_cu_radio:
        to_backup += [LTE_CA_PATH] + CU_RADIO_DIRECT_ITEMS

    print(f"[*] Backing up target EFS files to {args.backup_dir} ...")
    backup_paths(d, args.backup_dir, to_backup)

    if do_bands:
        cp_orig, e1 = d.read_file("/policyman/carrier_policy.xml")
        hw_orig, e2 = d.read_file("/policyman/hardware_band_filtering.xml")
        if e1 != 0 or e2 != 0:
            raise RuntimeError(f"Failed to read policyman XMLs: cp={e1}, hw={e2}")
        d.write_and_verify("/policyman/carrier_policy.xml", patch_carrier_policy(cp_orig, unlock_b42=True))
        d.write_and_verify("/policyman/hardware_band_filtering.xml", patch_hardware_band_filtering(hw_orig))

    if do_hpue:
        print(f"[*] Extracting wildcard PC2_WHITELIST.xml from on-device {MBN_CMCC_LAB} ...")
        mbn = d.read_device_file(MBN_CMCC_LAB)
        items = parse_mcfg_efs(mbn)
        if PC2_WHITELIST_PATH not in items:
            raise RuntimeError(f"{PC2_WHITELIST_PATH} not found in {MBN_CMCC_LAB}")
        pc2 = items[PC2_WHITELIST_PATH]
        ET.fromstring(pc2.rstrip(b"\x00").decode("utf-8"))
        d.write_and_verify(PC2_WHITELIST_PATH, pc2)

    if do_cu_volte:
        print(f"[*] Extracting China Unicom VoLTE/IMS items from on-device {MBN_CU_VOLTE} ...")
        mbn = d.read_device_file(MBN_CU_VOLTE)
        items = parse_mcfg_efs(mbn)
        for p in CU_VOLTE_EFS_ITEMS:
            if p not in items:
                raise RuntimeError(f"{p} not found in {MBN_CU_VOLTE}")
            d.write_and_verify(p, items[p])

    if do_cu_radio:
        print(f"[*] Extracting China Unicom LTE CA / NR radio items from on-device {MBN_CU_OPENMKT} ...")
        mbn = d.read_device_file(MBN_CU_OPENMKT)
        items = parse_mcfg_efs(mbn)
        if LTE_CA_PATH in items:
            stock_ca, eca = d.read_file(LTE_CA_PATH)
            if eca == 0:
                merged_ca = merge_cu_lte_ca(stock_ca, items[LTE_CA_PATH])
                d.write_and_verify(LTE_CA_PATH, merged_ca)
            else:
                d.write_and_verify(LTE_CA_PATH, items[LTE_CA_PATH])
        for p in CU_RADIO_DIRECT_ITEMS:
            if p not in items:
                raise RuntimeError(f"{p} not found in {MBN_CU_OPENMKT}")
            d.write_and_verify(p, items[p])

    if do_bands:
        for c in CACHE_FILES:
            uerr = d.unlink(c)
            print(f"[*] Unlink {c}: err={uerr}")

    d.sync_efs()
    print("[+] Optimization complete. Reboot the phone cleanly (`adb reboot`) and re-run `inspect` to verify.")


def cmd_restore(d: DiagClient, backup_dir: str):
    manifest_path = os.path.join(backup_dir, "manifest.json")
    if os.path.isfile(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        for remote in manifest.get("existed", []):
            src = os.path.join(backup_dir, remote.lstrip("/"))
            if not os.path.isfile(src):
                raise RuntimeError(f"Backup file missing for {remote}: {src}")
            data = open(src, "rb").read()
            d.write_and_verify(remote, data)
        for remote in manifest.get("absent", []):
            uerr = d.unlink(remote)
            print(f"[*] Unlink added file {remote}: err={uerr}")
    else:
        # Legacy flat backup format (v1)
        for fn in ["carrier_policy.xml", "restrictions.xml", "hardware_band_filtering.xml"]:
            src = os.path.join(backup_dir, fn)
            if not os.path.isfile(src):
                if fn == "hardware_band_filtering.xml":
                    continue
                raise RuntimeError(f"Backup file not found: {src}")
            d.write_and_verify(f"/policyman/{fn}", open(src, "rb").read())

        orig_nv = os.path.join(backup_dir, "nr_band_pref")
        nv_data = open(orig_nv, "rb").read() if os.path.isfile(orig_nv) else (b"\x00" * 64)
        d.write_and_verify("/nv/item_files/modem/mmode/nr_band_pref", nv_data)
        for added in [
            "/nv/item_files/modem/mmode/nr5g_disable_mode",
            "/nv/item_files/modem/nas/is_x_to_nr_enabled",
        ]:
            uerr = d.unlink(added)
            print(f"[*] Unlink {added}: err={uerr}")

    for c in CACHE_FILES:
        uerr = d.unlink(c)
        print(f"[*] Unlink {c}: err={uerr}")

    d.sync_efs()
    print("[+] Restore complete. Reboot the phone cleanly (`adb reboot`).")


def main():
    ap = argparse.ArgumentParser(description="SH-51A (SDX55M) 5G & modem optimization EFS tool")
    ap.add_argument("--port", type=int, default=2500, help="Local TCP port for adb reverse (default: 2500)")
    ap.add_argument("--su-cmd", default="/data/local/tmp/su -c", help="Root shell command prefix on device")
    ap.add_argument("-s", "--serial", default=None, help="ADB device serial (optional)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("inspect", help="Read-only inspection of live modem 5G/LTE/VoLTE policy state")

    p_bak = sub.add_parser("backup", help="Back up live policyman and tracked NV files")
    p_bak.add_argument("out_dir", help="Destination directory for backup")

    p_unl = sub.add_parser(
        "unlock",
        help="Backup and unlock 5G SA/NSA outside Japan (incl. n77 SA & LTE B42 abroad)",
    )
    p_unl.add_argument("--backup-dir", default="./efs_backup", help="Backup directory (default: ./efs_backup)")
    p_unl.add_argument(
        "--no-extra-bands",
        action="store_true",
        help="Skip n77 SA (hardware_band_filtering.xml) and LTE B42 roaming unlock",
    )

    p_opt = sub.add_parser(
        "optimize",
        help="Apply optional verified modem optimizations from on-device stock MBNs",
    )
    p_opt.add_argument("--backup-dir", default="./efs_opt_backup", help="Backup directory (default: ./efs_opt_backup)")
    p_opt.add_argument("--all", action="store_true", help="Apply all verified optimizations below")
    p_opt.add_argument("--bands", action="store_true", help="Unlock 5G SA n77 and LTE B42 abroad")
    p_opt.add_argument("--hpue", action="store_true", help="Enable Band 41 HPUE Power Class 2 wildcard")
    p_opt.add_argument("--cu-volte", action="store_true", help="Apply China Unicom VoLTE/IMS EFS profile (7 items)")
    p_opt.add_argument(
        "--cu-radio",
        action="store_true",
        help="Apply China Unicom LTE CA combos, n78 pref_freq_list, and LTE->NR search opt",
    )

    p_res = sub.add_parser("restore", help="Restore EFS files from a backup directory")
    p_res.add_argument("backup_dir", help="Directory containing backed-up EFS files")

    args = ap.parse_args()
    d = DiagClient(port=args.port, su_cmd=args.su_cmd, serial=args.serial)
    try:
        d.connect()
        if args.cmd == "inspect":
            cmd_inspect(d)
        elif args.cmd == "backup":
            cmd_backup(d, args.out_dir)
        elif args.cmd == "unlock":
            cmd_unlock(d, args.backup_dir, include_bands=not args.no_extra_bands)
        elif args.cmd == "optimize":
            cmd_optimize(d, args)
        elif args.cmd == "restore":
            cmd_restore(d, args.backup_dir)
    finally:
        d.close()


if __name__ == "__main__":
    main()
