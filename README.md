# Sharp AQUOS R5G (DOCOMO SH-51A) — 5G, Band & VoLTE Modem Unlock

Read-only analysis and modem EFS unlock procedure for enabling **5G NR (SA + NSA)**, **extra hardware bands (`n77` SA, LTE B42 abroad)**, and **optional carrier optimizations (China Unicom VoLTE/IMS, LTE CA, NR freq pref, B41 HPUE)** outside Japan on the NTT DOCOMO **SH-51A (AQUOS R5G)** with a locked bootloader.

Tested on:
- **Model:** `DOCOMO/SH-51A/SH-51A:12/S3290/03.00.06:user/release-keys` (`Banagher_QD95`)
- **SoC / Modem:** SM8250 + external Qualcomm SDX55M (`MPSS.HI.2.0.c3-00302.1-SDX55_RMTEFS_PACK-1.535994.1.556994.2`)

> [!WARNING]
> **No EDL recovery path exists on SH-51A.** Do not flash partitions, do not write raw `/dev/block/*` devices, do not edit raw RF/SAR calibration tables (`rfnv`), and do not probe unused `/dev/mhi_*` pipes directly. Back up your modem EFS partitions (`mdm1m9kefs1`, `mdm1m9kefs2`, `mdm1m9kefs3`) locally and **never publish them** (they contain unique device calibration and identifiers).

---

## Why SH-51A Only Gets 4G Outside Japan

### 1. Android / Telephony is not the blocker
- `ro.telephony.default_network = 26` (`NR_LTE_GSM_WCDMA`) and `CarrierConfig` allows both NSA and SA (`carrier_nr_availabilities_int_array = [1, 2]`).
- `CarrierConfig` also defaults `carrier_volte_available_bool = true` on Android 12, so VoLTE does not require modifying `/system_ext` or `persist.dbg.*` (which is blocked on `ro.debuggable=0` user builds).
- For foreign SIMs (e.g., China Unicom `460-01` / `carrier_id=1436`), Android's `telephony.db` keeps `NETWORK_TYPE_BITMASK_NR` enabled and `qcrild` advertises NR capability.

### 2. RF Hardware (`QD95` PVT RF card)
Inspecting `/vendor/firmware_mnt/image/modem_pr/so/2402_0_0.mbn` (`rfc_hwid2402_sh_p5_pvt_qd95_qetv2p2_ag`, see [dumps/rf_card_bands.txt](dumps/rf_card_bands.txt)):
- **Supported Sub-6 NR5G hardware paths:** **`n77`, `n78`, `n79`** (RX & TX; no software band-split filter on `n78`).
- **Supported LTE hardware paths:** B1, B2, B3, B4, B5, B7, B8, B12, B13, B17, B18, B19, B20, B21, B28, B38, B39, B40, B41, B42.
- **Not present on QD95 hardware:** `n1`, `n3`, `n8`, `n28`, `n41` (only `n77/n78/n79` Sub-6 NR paths exist on the Docomo `QD95` board).

### 3. Modem Policy Locks (Actual Root Cause)
Inspecting `/vendor/firmware_mnt/image/sdx55m/qdsp6sw.mbn` and live SDX55M EFS reveals stacked modem-side restrictions (full sanitized stock XMLs in [dumps/stock_policyman/](dumps/stock_policyman/)):

1. **`/policyman/carrier_policy.xml`** (`qdsp6sw.mbn` @ `0x17e7eb0`)
   - Only `japan_mccs` (`440 441`) and `test_mccs` (`001..012 022`) include `5G` in `<rat_capability>`.
   - All other MCCs (e.g., `460`) fall into the `<true />` roaming branch, which sets `<include> G W L </include>` (stripping `5G`) and excludes LTE bands `10 25 41` (0-indexed; bit 41 = **LTE B42**).
2. **`/policyman/restrictions.xml`** (`qdsp6sw.mbn` @ `0x1680da8`, `policy_ver = "4000.5.3"`)
   - Runs **after** `carrier_policy.xml` per `/policyman/policies.xml`, so even loading a carrier MBN (such as `China/CU/Commercial/.../mcfg_sw.mbn`) cannot bypass it by itself.
   - Sets `<nr5g_sa_bands base="none" />` in **every** branch (globally disabling 5G SA).
   - Outside Japan (`MCC != 440/441`), selects `restrictions:rf_bands_roam`, which sets both `<nr5g_sa_bands base="none" />` and `<nr5g_nsa_bands base="none" />`.
3. **`/policyman/hardware_band_filtering.xml`**
   - Stock sets `<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>`, omitting 0-indexed bit 76 (**`n77` SA**). Changing it to `0-255` unlocks `n77` SA alongside `n78` and `n79`.
4. **Factory `NV 74087` (`/nv/item_files/modem/mmode/nr_band_pref`) is all zeros (`qdsp6sw.mbn` @ `0x167d6c4`)**
   - Sharp's factory EFS table initializes `/nv/item_files/modem/mmode/nr_band_pref` (64 bytes, 5G SA band preference bitmask) to `0x00 * 64`, masking out all 5G SA bands in Call Manager even after `policyman` enables `n77/n78/n79`.
5. **MBN selection (`ROW` fallback)**
   - `persist.vendor.radio.sw_mbn_update` / `start_ota_daemon` are unset and `qcril.db` MBN tables are empty; only MCFG muxd indices `7` (KDDI), `8` (ROW), and `13` (DCM) are preloaded, so non-Japanese SIMs stay on generic `ROW` (NV 71 = `ROW`).
   - Because foreign carrier MBNs already shipped inside `/vendor/firmware_mnt/image/modem_pr/mcfg/configs/mcfg_sw/` are never auto-activated, foreign SIMs miss carrier VoLTE/IMS profiles, LTE CA combos, and NR preferred frequency lists.

---

## How the Tool Works

Instead of modifying signed firmware partitions, pushing binaries to the phone, or redistributing proprietary MBN blobs, [scripts/diag_5g_unlock.py](scripts/diag_5g_unlock.py) uses Qualcomm's built-in `/vendor/bin/diag_socket_log` daemon over `adb reverse` (`127.0.0.1:2500`) to talk EFS2 Diag directly to the SDX55M modem channel:

### Core 5G & Band Unlock (`unlock`, carrier-agnostic)
1. Backs up live policyman XMLs and target NV files locally with a `manifest.json` so `restore` can revert cleanly.
2. Patches `/policyman/carrier_policy.xml`, `/policyman/restrictions.xml`, and `/policyman/hardware_band_filtering.xml` (see [dumps/policyman_unlock.diff](dumps/policyman_unlock.diff)):
   - Enables `5G` + hardware SA/NSA bands in `rf_bands_roam` and removes the LTE B42 roaming exclusion.
   - Changes `<nr5g_sa_bands base="none" />` and `<nr5g_nsa_bands base="none" />` to `base="current"`.
   - Changes `<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>` to `0-255` (unlocking `n77` SA).
3. Writes 5G SA NV overrides:
   - `/nv/item_files/modem/mmode/nr_band_pref` (NV 74087) → `0xff * 32 + 0x00 * 32`.
   - `/nv/item_files/modem/mmode/nr5g_disable_mode` → `0x00` (SA + NSA enabled).
   - `/nv/item_files/modem/nas/is_x_to_nr_enabled` → `0x010101` (LTE/3G/2G → NR reselection).
4. Verifies every file byte-for-byte via EFS2 read-back, unlinks persisted caches (`rat_mask`, `limited_bands`), and flushes via `EFS2_DIAG_SYNC_NO_WAIT`.

### Optional Verified Optimizations (`optimize`, extracted at runtime from your phone's own `/vendor/firmware_mnt`)
All carrier configs are read directly from stock Qualcomm MBNs already present on the phone — no proprietary `.mbn` files are shipped in this repository:

| Flag | What it applies | On-device stock MBN source |
| --- | --- | --- |
| `--bands` | 5G SA `n77` + LTE B42 abroad (also included in `unlock`) | Direct XML patch |
| `--hpue` | Band 41 HPUE Power Class 2 wildcard (`PC2_WHITELIST.xml`) | `china/cmcc/Lab/Conf_VoLTE/mcfg_sw.mbn` |
| `--cu-volte` | China Unicom VoLTE/IMS EFS profile (7 IMS NV items: `qp_ims_service_enablement_config`, `qp_ims_reg_config_db`, `RegistrationConfiguration`, `ims_sip_config`, `qp_ims_common_config`, `IMSVoiceDynamicConfig`, `IMSCodecDynamicConfig`) | `china/cu/Commercial/VoLTE/mcfg_sw.mbn` |
| `--cu-radio` | China Unicom LTE CA combos (merged into `lte_feature_ca.xml` while keeping Docomo/default rules), `n78` `pref_freq_list` (`NR-ARFCN 627264`), and `lte_ml1_l2nr_search_optimization` (`0x0101`) | `china/cu/Commercial/OpenMkt/mcfg_sw.mbn` |
| `--all` | All of the above together | All three stock MBNs above |

Because all edits live in modem EFS, they **persist across normal reboots** without needing temporary root again.

---

## Step-by-Step Instructions

### Prerequisites
- Host machine with `adb` and Python 3 (standard library only, no third-party packages needed).
- A working root execution channel on the device (e.g., `/data/local/tmp/su -c` or `su -c` with SELinux Permissive so `/vendor/bin/diag_socket_log` can access `/dev/diag`).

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
Stock state at `MCC 460`:
```text
Active MBN (NV 71) : ROW
Current MCC        : 460
Active RAT mask    : 0x00000228 (5G bit 0x1000 = False)
Active LTE mask    : 0x000001e0081f18df (B42 bit41 = False)
Active 5G SA bands : byte9=0x00 -> []
Active 5G NSA bands: byte9=0x00 -> []
```

### 3. Apply the core 5G & band unlock
```bash
python3 scripts/diag_5g_unlock.py unlock --backup-dir ./efs_backup
```
*(Pass `--su-cmd "su -c"` if your root client is in `PATH` instead of `/data/local/tmp/su`. Pass `--no-extra-bands` to skip `n77` SA and LTE B42.)*

### 4. (Optional) Apply VoLTE, LTE CA, NR freq pref, and HPUE optimizations
For China Unicom (`460-01`) users (or mix and match individual flags):
```bash
python3 scripts/diag_5g_unlock.py optimize --all --backup-dir ./efs_opt_backup
```
Or pick only specific modules, e.g. `--hpue`, `--cu-volte`, or `--cu-radio`.

### 5. Reboot cleanly
```bash
adb reboot
```

### 6. Re-acquire temporary root and verify
```bash
python3 scripts/diag_5g_unlock.py inspect
```
Expected post-reboot state at `MCC 460` (see [dumps/rat_mask_before_after.txt](dumps/rat_mask_before_after.txt)):
```text
Active MBN (NV 71) : ROW
Current MCC        : 460
Active RAT mask    : 0x00001228 (5G bit 0x1000 = True)
Active LTE mask    : 0x000003e0081f18df (B42 bit41 = True)
Active 5G SA bands : byte9=0x70 -> ['n77', 'n78', 'n79']
Active 5G NSA bands: byte9=0x70 -> ['n77', 'n78', 'n79']
```

### Revert to backup
```bash
python3 scripts/diag_5g_unlock.py restore ./efs_opt_backup   # if optimize was run
python3 scripts/diag_5g_unlock.py restore ./efs_backup
adb reboot
```

---

## Verified Live Results (China Unicom `460-01`, Post-Reboot)
- **5G NR SA live:** Confirmed registered on `NR_SA` band **`n78`** (`NR-ARFCN 627264` / `3408.96 MHz`) in open-area `n78` coverage.
- **Full QD95 Sub-6 bands & LTE B42 unlocked:** Post-reboot `rat_mask` verified `SA = ['n77', 'n78', 'n79']` (`0x70`), `NSA = ['n77', 'n78', 'n79']` (`0x70`), and LTE `B42` bit 41 enabled (`0x000003e0081f18df`).
- **China Unicom VoLTE live:** Confirmed `ims` PDN connected (`rmnet_data1`, IPv6 + China Unicom P-CSCF), `isImsRegistered = true` on LTE (`getImsRegistrationTechnology = 0`), and `QImsService` reporting `registered = 1`, `status = 2`, `voice true`, `show HD Icon: true`.
- **Radio tuning persisted:** `lte_feature_ca.xml` (China Unicom `460-01/06/09` CA combos merged), `pref_freq_list` (`NR-ARFCN 627264`), `lte_ml1_l2nr_search_optimization` (`0101`), and wildcard `PC2_WHITELIST.xml` (B41 HPUE PC2) all verified persisted across reboot.

---

## Caveats & Known Limits
- **Hardware NR bands:** SH-51A (`QD95`) hardware only has Sub-6 NR paths for `n77`, `n78`, and `n79`. Carriers/indoor sites relying on `n1`, `n3`, `n8`, `n28`, or `n41` stay on 4G LTE on this RF card.
- **Indoor coverage & TX power:** High-mid-band `n78` (3.5 GHz) needs decent signal (near windows/outdoors). HPUE Power Class 2 only applies to LTE Band 41; raw `rfnv` / SAR TX power tables are intentionally left untouched.
- **GNSS LPP:** Writing `/nv/item_files/gps/cgps/sm/gnss_lpp_enable = 0x03` is overwritten back to `0x02` at boot by platform GNSS configuration, so it is intentionally omitted.
- **If a Docomo SIM is inserted later:** Activating the Docomo MBN sets `/nv/item_files/modem/mmode/nr5g_disable_mode = 0x01` (disabling SA). Switching back to a non-Docomo SIM restores `ROW`, or `nr5g_disable_mode` can be checked via `inspect`.

---

## Repository Layout

```text
sh51a-5g-unlock/
├── README.md
├── scripts/
│   └── diag_5g_unlock.py            # Pure-stdlib Diag EFS2 inspect/backup/unlock/optimize/restore tool
└── dumps/
    ├── modem_info.txt               # Sanitized firmware versions, MCFG/MBN & RIL summary
    ├── rf_card_bands.txt            # QD95 (2402_0_0.mbn) NR5G & LTE hardware band paths
    ├── rat_mask_before_after.txt    # Live rat_mask & band bitmask comparison (MCC 460)
    ├── policyman_unlock.diff        # Unified diff applied to carrier_policy, restrictions & hw filter
    ├── stock_policyman/             # Generic stock /policyman/*.xml files from EFS
    └── patched_policyman/           # Patched carrier_policy, restrictions & hardware_band_filtering XMLs
```

### Privacy & Sanitization
Intentionally excluded from this directory:
- Device serial numbers, IMEI, IMSI, ICCID, phone numbers, MAC/Bluetooth addresses, and local host paths.
- Raw EFS partitions (`mdm1m9kefs1/2/3`), `qcril.db`, `telephony.db`, and proprietary binary firmware images (`qdsp6sw.mbn`, `*.mbn`, `*.apk`).
