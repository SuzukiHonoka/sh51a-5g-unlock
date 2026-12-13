#!/usr/bin/env python3
"""
SH-51A (AQUOS R5G / SDX55M) 5G Modem Policy Inspector & EFS Unlock Tool.

Uses the stock /vendor/bin/diag_socket_log bridge over `adb reverse` — no
binaries need to be pushed to the device and no USB gadget mode changes are
required. Requires a root execution channel on the device (e.g. `su -c` or
`/data/local/tmp/su -c`).

Subcommands:
  inspect  - Read-only dump of active MBN, MCC, policyman XMLs, and rat_mask
  backup   - Save live /policyman/*.xml files to a local directory
  unlock   - Patch /policyman/carrier_policy.xml and /policyman/restrictions.xml
             to allow 5G SA + NSA outside Japan, clear persisted caches, and sync EFS
  restore  - Restore backed-up carrier_policy.xml and restrictions.xml, clear
             persisted caches, and sync EFS
"""

import argparse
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


def patch_carrier_policy(raw: bytes) -> bytes:
    txt = raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")
    if "<include> G W L 5G </include>" in txt and "<include> G W L </include>" not in txt:
        print("[*] carrier_policy.xml already appears patched for 5G.")
        ET.fromstring(txt)
        return txt.encode("utf-8")

    if "<include> G W L </include>" not in txt:
        raise RuntimeError("Unexpected carrier_policy.xml content (missing '<include> G W L </include>').")
    txt = txt.replace("<include> G W L </include>", "<include> G W L 5G </include>")

    old_roam = (
        "    <!-- Define an RF band list for roaming -->\n"
        '    <rf_band_list name="rf_bands_roam">\n'
        '      <gw_bands  base="hardware" />\n'
        '      <lte_bands base="hardware">\n'
        "        <exclude> 10 25 41 </exclude>\n"
        "      </lte_bands>\n"
        '      <tds_bands base="hardware" />\n'
        "    </rf_band_list>"
    )
    new_roam = (
        "    <!-- Define an RF band list for roaming -->\n"
        '    <rf_band_list name="rf_bands_roam">\n'
        '      <gw_bands  base="hardware" />\n'
        '      <lte_bands base="hardware">\n'
        "        <exclude> 10 25 41 </exclude>\n"
        "      </lte_bands>\n"
        '      <tds_bands base="hardware" />\n'
        '      <nr5g_sa_bands base="hardware" />\n'
        '      <nr5g_nsa_bands base="hardware" />\n'
        "    </rf_band_list>"
    )
    if old_roam in txt:
        txt = txt.replace(old_roam, new_roam, 1)

    ET.fromstring(txt)
    return txt.encode("utf-8")


def patch_restrictions(raw: bytes) -> bytes:
    txt = raw.rstrip(b"\x00").decode("utf-8").replace("\r\n", "\n")
    txt = txt.replace('<nr5g_sa_bands base="none" />', '<nr5g_sa_bands base="current" />')
    txt = txt.replace('<nr5g_nsa_bands base="none" />', '<nr5g_nsa_bands base="current" />')
    ET.fromstring(txt)
    return txt.encode("utf-8")


def cmd_inspect(d: DiagClient):
    v71, st71 = d.read_nv(71)
    banner = v71.split(b"\x00", 1)[0].decode("ascii", "replace") if (v71 and st71 == 0) else f"err={st71}"
    print(f"Active MBN (NV 71) : {banner}")

    mcc_raw, em = d.read_file("/policyman/persisted_items/current_mcc")
    if em == 0 and len(mcc_raw) == 4:
        print(f"Current MCC        : {struct.unpack('<I', mcc_raw)[0]}")
    else:
        print(f"Current MCC        : unavailable (err={em})")

    dm_raw, edm = d.read_file("/nv/item_files/modem/mmode/nr5g_disable_mode")
    print(
        f"nr5g_disable_mode  : {dm_raw.hex() if edm == 0 else 'absent (default SA+NSA)'}"
    )

    rm, erm = d.read_file("/policyman/persisted_items/rat_mask")
    if erm == 0 and len(rm) >= 0x100:
        rat = struct.unpack_from("<I", rm, 0x38)[0]
        sa_b9 = rm[0x79]
        nsa_b9 = rm[0xF9]
        print(f"Active RAT mask    : 0x{rat:08x} (5G bit 0x1000 = {bool(rat & 0x1000)})")
        print(f"Active 5G SA bands : byte9=0x{sa_b9:02x} -> {decode_nr_bands_byte9(sa_b9)}")
        print(f"Active 5G NSA bands: byte9=0x{nsa_b9:02x} -> {decode_nr_bands_byte9(nsa_b9)}")
    else:
        print(f"Active rat_mask    : unavailable (err={erm})")

    for p in ["/policyman/carrier_policy.xml", "/policyman/restrictions.xml"]:
        data, err = d.read_file(p)
        if err == 0:
            txt = data.rstrip(b"\x00").decode("utf-8", "replace")
            has_5g_roam = "<include> G W L </include>" not in txt
            sa_none = txt.count('<nr5g_sa_bands base="none" />')
            nsa_none = txt.count('<nr5g_nsa_bands base="none" />')
            print(f"{p}: {len(data)}B (roam_5g_ok={has_5g_roam}, sa_none={sa_none}, nsa_none={nsa_none})")
        else:
            print(f"{p}: err={err}")


def cmd_backup(d: DiagClient, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    for p in POLICY_FILES + ["/nv/item_files/modem/mmode/nr_band_pref"]:
        data, err = d.read_file(p)
        if err != 0:
            print(f"[!] Skip {p} (err={err})")
            continue
        dst = os.path.join(out_dir, os.path.basename(p))
        with open(dst, "wb") as f:
            f.write(data)
        print(f"[+] Backed up {p} -> {dst} ({len(data)}B)")


def cmd_unlock(d: DiagClient, backup_dir: str):
    print(f"[*] Backing up current /policyman/*.xml to {backup_dir} ...")
    cmd_backup(d, backup_dir)

    cp_orig, e1 = d.read_file("/policyman/carrier_policy.xml")
    rs_orig, e2 = d.read_file("/policyman/restrictions.xml")
    if e1 != 0 or e2 != 0:
        raise RuntimeError(f"Failed to read stock XMLs: carrier_policy err={e1}, restrictions err={e2}")

    cp_new = patch_carrier_policy(cp_orig)
    rs_new = patch_restrictions(rs_orig)

    d.write_file("/policyman/carrier_policy.xml", cp_new)
    d.write_file("/policyman/restrictions.xml", rs_new)

    rb_cp, re1 = d.read_file("/policyman/carrier_policy.xml")
    rb_rs, re2 = d.read_file("/policyman/restrictions.xml")
    if re1 != 0 or rb_cp != cp_new:
        raise RuntimeError("Read-back verification failed for carrier_policy.xml!")
    if re2 != 0 or rb_rs != rs_new:
        raise RuntimeError("Read-back verification failed for restrictions.xml!")
    print("[+] Both patched XMLs written and verified byte-for-byte.")

    # Write SA NV overrides (Sharp factory ships NV 74087 nr_band_pref as 64 zero bytes)
    nv_writes = [
        ("/nv/item_files/modem/mmode/nr_band_pref", b"\xff" * 32 + b"\x00" * 32),
        ("/nv/item_files/modem/mmode/nr5g_disable_mode", b"\x00"),
        ("/nv/item_files/modem/nas/is_x_to_nr_enabled", b"\x01\x01\x01"),
    ]
    for path, val in nv_writes:
        d.write_file(path, val)
        rb, err = d.read_file(path)
        if err != 0 or rb != val:
            raise RuntimeError(f"Read-back verification failed for {path} (err={err})!")
        print(f"[+] Wrote and verified {path} ({len(val)}B).")

    for c in CACHE_FILES:
        uerr = d.unlink(c)
        print(f"[*] Unlink {c}: err={uerr}")

    d.sync_efs()
    print("[+] Done. Reboot the phone cleanly (`adb reboot`) and re-run `inspect` to verify.")


def cmd_restore(d: DiagClient, backup_dir: str):
    for fn in ["carrier_policy.xml", "restrictions.xml"]:
        src = os.path.join(backup_dir, fn)
        if not os.path.isfile(src):
            raise RuntimeError(f"Backup file not found: {src}")
        data = open(src, "rb").read()
        remote = f"/policyman/{fn}"
        d.write_file(remote, data)
        rb, err = d.read_file(remote)
        if err != 0 or rb != data:
            raise RuntimeError(f"Read-back verification failed for {remote}!")
        print(f"[+] Restored {remote} ({len(data)}B)")

    # Restore factory nr_band_pref (64 zero bytes) and remove added NV files
    orig_nv = os.path.join(backup_dir, "nr_band_pref")
    nv_data = open(orig_nv, "rb").read() if os.path.isfile(orig_nv) else (b"\x00" * 64)
    d.write_file("/nv/item_files/modem/mmode/nr_band_pref", nv_data)
    print(f"[+] Restored /nv/item_files/modem/mmode/nr_band_pref ({len(nv_data)}B)")
    for added in ["/nv/item_files/modem/mmode/nr5g_disable_mode", "/nv/item_files/modem/nas/is_x_to_nr_enabled"]:
        uerr = d.unlink(added)
        print(f"[*] Unlink {added}: err={uerr}")

    # Write SA NV overrides (Sharp factory ships NV 74087 nr_band_pref as 64 zero bytes)
    nv_writes = [
        ("/nv/item_files/modem/mmode/nr_band_pref", b"\xff" * 32 + b"\x00" * 32),
        ("/nv/item_files/modem/mmode/nr5g_disable_mode", b"\x00"),
        ("/nv/item_files/modem/nas/is_x_to_nr_enabled", b"\x01\x01\x01"),
    ]
    for path, val in nv_writes:
        d.write_file(path, val)
        rb, err = d.read_file(path)
        if err != 0 or rb != val:
            raise RuntimeError(f"Read-back verification failed for {path} (err={err})!")
        print(f"[+] Wrote and verified {path} ({len(val)}B).")

    for c in CACHE_FILES:
        uerr = d.unlink(c)
        print(f"[*] Unlink {c}: err={uerr}")

    d.sync_efs()
    print("[+] Restore complete. Reboot the phone cleanly (`adb reboot`).")


def main():
    ap = argparse.ArgumentParser(description="SH-51A (SDX55M) 5G policyman EFS tool")
    ap.add_argument("--port", type=int, default=2500, help="Local TCP port for adb reverse (default: 2500)")
    ap.add_argument("--su-cmd", default="/data/local/tmp/su -c", help="Root shell command prefix on device")
    ap.add_argument("-s", "--serial", default=None, help="ADB device serial (optional)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("inspect", help="Read-only inspection of live modem 5G policy state")
    p_bak = sub.add_parser("backup", help="Back up live /policyman/*.xml files")
    p_bak.add_argument("out_dir", help="Destination directory for backup")
    p_unl = sub.add_parser("unlock", help="Backup and patch carrier_policy.xml & restrictions.xml")
    p_unl.add_argument("--backup-dir", default="./efs_backup", help="Backup directory (default: ./efs_backup)")
    p_res = sub.add_parser("restore", help="Restore carrier_policy.xml & restrictions.xml from backup")
    p_res.add_argument("backup_dir", help="Directory containing backed-up XML files")

    args = ap.parse_args()
    d = DiagClient(port=args.port, su_cmd=args.su_cmd, serial=args.serial)
    try:
        d.connect()
        if args.cmd == "inspect":
            cmd_inspect(d)
        elif args.cmd == "backup":
            cmd_backup(d, args.out_dir)
        elif args.cmd == "unlock":
            cmd_unlock(d, args.backup_dir)
        elif args.cmd == "restore":
            cmd_restore(d, args.backup_dir)
    finally:
        d.close()


if __name__ == "__main__":
    main()
