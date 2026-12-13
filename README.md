# Sharp AQUOS R5G (DOCOMO SH-51A) — 5G Modem Policy Analysis & Unlock

Read-only analysis and modem EFS unlock procedure for enabling 5G NR (SA + NSA on supported hardware bands) outside Japan on the NTT DOCOMO **SH-51A (AQUOS R5G)** with a locked bootloader.

Tested on:
- **Model:** `DOCOMO/SH-51A/SH-51A:12/S3290/03.00.06:user/release-keys` (`Banagher_QD95`)
- **SoC / Modem:** SM8250 + external Qualcomm SDX55M (`MPSS.HI.2.0.c3-00302.1-SDX55_RMTEFS_PACK-1.535994.1.556994.2`)

> [!WARNING]
> **No EDL recovery path exists on SH-51A.** Do not flash partitions, do not write raw `/dev/block/*` devices, and do not probe unused `/dev/mhi_*` pipes directly. Back up your modem EFS partitions (`mdm1m9kefs1`, `mdm1m9kefs2`, `mdm1m9kefs3`) locally and **never publish them** (they contain unique device calibration and identifiers).

---

## Why SH-51A Only Gets 4G Outside Japan

### 1. Android / Telephony is not the blocker
- `ro.telephony.default_network = 26` (`NR_LTE_GSM_WCDMA`) and `CarrierConfig` allows both NSA and SA (`carrier_nr_availabilities_int_array = [1, 2]`).
- For foreign SIMs (e.g., China Unicom `460-01` / `carrier_id=1436`), Android's `telephony.db` keeps `NETWORK_TYPE_BITMASK_NR` enabled and `qcrild` advertises NR capability.

### 2. RF Hardware (`QD95` PVT RF card)
Inspecting `/vendor/firmware_mnt/image/modem_pr/so/2402_0_0.mbn` (`rfc_hwid2402_sh_p5_pvt_qd95_qetv2p2_ag`, see [dumps/rf_card_bands.txt](dumps/rf_card_bands.txt)):
- **Supported Sub-6 NR5G hardware paths:** **`n77`, `n78`, `n79`** (RX & TX; no software band-split filter on `n78`).
- **Not present on QD95 hardware:** `n1`, `n3`, `n8`, `n28`, `n41` (only `n77/n78/n79` Sub-6 paths exist on the Docomo `QD95` board).

### 3. Modem Policy Locks (Actual Root Cause)
Inspecting `/vendor/firmware_mnt/image/sdx55m/qdsp6sw.mbn` and live SDX55M EFS reveals stacked modem-side restrictions (full sanitized stock XMLs in [dumps/stock_policyman/](dumps/stock_policyman/)):

1. **`/policyman/carrier_policy.xml`** (`qdsp6sw.mbn` @ `0x17e7eb0`)
   - Only `japan_mccs` (`440 441`) and `test_mccs` (`001..012 022`) include `5G` in `<rat_capability>`.
   - All other MCCs (e.g., `460`) fall into the `<true />` roaming branch, which sets `<include> G W L </include>` and strips `5G` completely.
2. **`/policyman/restrictions.xml`** (`qdsp6sw.mbn` @ `0x1680da8`, `policy_ver = "4000.5.3"`)
   - Runs **after** `carrier_policy.xml` per `/policyman/policies.xml`, so even loading a carrier MBN (such as `China/CU/Commercial/.../mcfg_sw.mbn`) cannot bypass it by itself.
   - Sets `<nr5g_sa_bands base="none" />` in **every** branch (globally disabling 5G SA).
   - Outside Japan (`MCC != 440/441`), selects `restrictions:rf_bands_roam`, which sets both `<nr5g_sa_bands base="none" />` and `<nr5g_nsa_bands base="none" />` (zero 5G bands).
3. **Factory `NV 74087` (`/nv/item_files/modem/mmode/nr_band_pref`) is all zeros (`qdsp6sw.mbn` @ `0x167d6c4`)**
   - Sharp's factory EFS table explicitly initializes `/nv/item_files/modem/mmode/nr_band_pref` (64 bytes, 5G SA band preference bitmask) to `0x00 * 64`, masking out all 5G SA bands in Call Manager even after `policyman` enables `n78`/`n79`.
4. **MBN selection & Docomo MBN**
   - `persist.vendor.radio.sw_mbn_update` / `start_ota_daemon` are unset and `qcril.db` MBN tables are empty; only MCFG muxd indices `7` (KDDI), `8` (ROW), and `13` (DCM) are preloaded, so non-Japanese SIMs stay on `ROW` (NV 71 = `ROW`).
   - Note that the Docomo MBN (`generic/APAC/DCM/Commercial/mcfg_sw.mbn`) also sets `/nv/item_files/modem/mmode/nr5g_disable_mode = 0x01` (NSA-only); on `ROW`, this NV item is absent (defaults to SA + NSA enabled).

---

## How the Unlock Works

Instead of modifying signed firmware partitions or pushing binaries to the phone, [scripts/diag_5g_unlock.py](scripts/diag_5g_unlock.py) uses Qualcomm's built-in `/vendor/bin/diag_socket_log` daemon over `adb reverse` (`127.0.0.1:2500`) to talk EFS2 Diag directly to the SDX55M modem channel:

1. Backs up live `/policyman/*.xml` files locally.
2. Patches `/policyman/carrier_policy.xml` and `/policyman/restrictions.xml` (see [dumps/policyman_unlock.diff](dumps/policyman_unlock.diff)):
   - Keeps `5G` in `<rat_capability>` and hardware `nr5g_sa_bands` / `nr5g_nsa_bands` in `rf_bands_roam`.
   - Changes `<nr5g_sa_bands base="none" />` and `<nr5g_nsa_bands base="none" />` to `base="current"` in `restrictions.xml`.
3. Writes 5G SA NV overrides:
   - `/nv/item_files/modem/mmode/nr_band_pref` (NV 74087) → `0xff * 32 + 0x00 * 32` (enables all Sub-6 SA bands; `policyman` + RF hardware intersects this to `n78`/`n79`).
   - `/nv/item_files/modem/mmode/nr5g_disable_mode` → `0x00` (SA + NSA enabled).
   - `/nv/item_files/modem/nas/is_x_to_nr_enabled` → `0x010101` (enables LTE/3G/2G → NR reselection).
4. Verifies all written files byte-for-byte via EFS2 read-back.
5. Unlinks `/policyman/persisted_items/rat_mask` and `/policyman/persisted_items/limited_bands` so `policyman` rebuilds them cleanly on boot.
6. Triggers `EFS2_DIAG_SYNC_NO_WAIT` to flush changes to RMTEFS storage.

Because the edits live in modem EFS, they **persist across normal reboots** without needing temporary root again.

---

## Step-by-Step Instructions

### Prerequisites
- Host machine with `adb` and Python 3 (standard library only, no third-party packages needed).
- A working root execution channel on the device (e.g. temporary root daemon `su -c` or `/data/local/tmp/su -c` with SELinux Permissive so `/vendor/bin/diag_socket_log` can access `/dev/diag`).

### 1. (Recommended) Local offline backup of raw RMTEFS partitions
Keep these files strictly local and private:
```bash
mkdir -p ./private_efs_partitions
adb shell '/data/local/tmp/su -c "cat /dev/block/by-name/mdm1m9kefs1"' > ./private_efs_partitions/mdm1m9kefs1.bin
adb shell '/data/local/tmp/su -c "cat /dev/block/by-name/mdm1m9kefs2"' > ./private_efs_partitions/mdm1m9kefs2.bin
adb shell '/data/local/tmp/su -c "cat /dev/block/by-name/mdm1m9kefs3"' > ./private_efs_partitions/mdm1m9kefs3.bin
```

### 2. Inspect current modem state (read-only)
```bash
python3 scripts/diag_5g_unlock.py inspect
```
Before unlocking (example at `MCC 460`):
```text
Active MBN (NV 71) : ROW
Current MCC        : 460
Active RAT mask    : 0x00000228 (5G bit 0x1000 = False)
Active 5G SA bands : byte9=0x00 -> []
Active 5G NSA bands: byte9=0x00 -> []
```

### 3. Apply the EFS policy unlock
```bash
python3 scripts/diag_5g_unlock.py unlock --backup-dir ./efs_backup
```
*(Pass `--su-cmd "su -c"` if your root client is in `PATH` instead of `/data/local/tmp/su`.)*

### 4. Reboot cleanly
```bash
adb reboot
```

### 5. Re-acquire temporary root and verify
```bash
python3 scripts/diag_5g_unlock.py inspect
```
Expected post-reboot state at `MCC 460` (see [dumps/rat_mask_before_after.txt](dumps/rat_mask_before_after.txt)):
```text
Active MBN (NV 71) : ROW
Current MCC        : 460
Active RAT mask    : 0x00001228 (5G bit 0x1000 = True)
Active 5G SA bands : byte9=0x60 -> ['n78', 'n79']
Active 5G NSA bands: byte9=0x70 -> ['n77', 'n78', 'n79']
```

### Revert to stock policy
```bash
python3 scripts/diag_5g_unlock.py restore ./efs_backup
adb reboot
```

---

## Caveats & Known Hardware Limits
- **Bands:** SH-51A (`QD95`) hardware only has Sub-6 NR paths for `n77`, `n78`, and `n79`. Carriers using `n1`, `n3`, `n8`, `n28`, or `n41` cannot be enabled on this RF card.
- **`n78` sub-band RF filtering:** While `2402_0_0.mbn` exposes `n78` with no software split filter, Docomo's `n78` deployment is 3.6–3.7 GHz whereas networks such as China Unicom use 3.4–3.6 GHz. Physical SAW/BAW front-end passband attenuation can only be confirmed during live registration with a SIM in an `n78` coverage area.
- **If a Docomo SIM is inserted later:** Activating the Docomo MBN sets `/nv/item_files/modem/mmode/nr5g_disable_mode = 0x01` (disabling SA). Switching back to a non-Docomo SIM restores `ROW`, or `nr5g_disable_mode` can be checked via `inspect`.
- **VoLTE / IMS:** This patch only modifies 5G RAT/band policyman XMLs and does not modify IMS/VoLTE carrier profiles.

---

## Repository Layout

```text
sh51a-5g-unlock/
├── README.md
├── scripts/
│   └── diag_5g_unlock.py            # Pure-stdlib Diag EFS2 inspect/backup/unlock/restore tool
└── dumps/
    ├── modem_info.txt               # Sanitized firmware versions, MCFG/MBN & RIL summary
    ├── rf_card_bands.txt            # QD95 (2402_0_0.mbn) NR5G & LTE hardware band paths
    ├── rat_mask_before_after.txt    # Live rat_mask & limited_bands bitmask comparison (MCC 460)
    ├── policyman_unlock.diff        # Unified diff applied to carrier_policy.xml & restrictions.xml
    ├── stock_policyman/             # Generic stock /policyman/*.xml files from EFS
    └── patched_policyman/           # Patched carrier_policy.xml & restrictions.xml
```

### Privacy & Sanitization
Intentionally excluded from this directory:
- Device serial numbers, IMEI, IMSI, ICCID, phone numbers, MAC/Bluetooth addresses.
- Raw EFS partitions (`mdm1m9kefs1/2/3`), `qcril.db`, `telephony.db`, and proprietary binary firmware images (`qdsp6sw.mbn`, `*.mbn`, `*.apk`).
