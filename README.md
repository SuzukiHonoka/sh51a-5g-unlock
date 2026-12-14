# Sharp AQUOS R5G (DOCOMO SH-51A) — 5G SA/NSA, VoNR, Band, VoLTE & GNSS Unlock

Read-only analysis, modem EFS unlock tool, and persistent Android 12 `CarrierConfig` override for enabling **5G NR (SA + NSA)**, **native VoNR (5G SA Voice)**, **extra hardware bands (`n77` SA, LTE B42 abroad, Japan `n79` NSA, `NR_DSS`)**, **multi-carrier LTE CA & VoLTE/IMS/Ut**, and **privacy-preserving A-GPS (`supl.grapheneos.org:7275` + LPP=3)** outside Japan on the NTT DOCOMO **SH-51A (AQUOS R5G)** with a locked bootloader.

Tested on:
- **Model:** `DOCOMO/SH-51A/SH-51A:12/S3290/03.00.06:user/release-keys` (`Banagher_QD95`)
- **SoC / Modem:** SM8250 + external Qualcomm SDX55M (`MPSS.HI.2.0.c3-00302.1-SDX55_RMTEFS_PACK-1.535994.1.556994.2`)

> [!WARNING]
> **No EDL recovery path exists on SH-51A.** Do not flash partitions, do not write raw `/dev/block/*` devices, do not edit raw RF/SAR calibration tables (`rfnv`), and do not probe unused `/dev/mhi_*` pipes directly. Back up your modem EFS partitions (`mdm1m9kefs1`, `mdm1m9kefs2`, `mdm1m9kefs3`) locally and **never publish them** (they contain unique device calibration and identifiers).

---

## Why SH-51A Blocks 5G, VoNR & GNSS LPP Outside Japan

### 1. RF Hardware (`QD95` PVT RF card)
Inspecting `/vendor/firmware_mnt/image/modem_pr/so/2402_0_0.mbn` (`rfc_hwid2402_sh_p5_pvt_qd95_qetv2p2_ag`, see [dumps/rf_card_bands.txt](dumps/rf_card_bands.txt)):
- **Supported Sub-6 NR5G hardware paths:** **`n77`, `n78`, `n79`** (RX & TX; no software band-split filter on `n78`).
- **Supported LTE hardware paths:** B1, B2, B3, B4, B5, B7, B8, B12, B13, B17, B18, B19, B20, B21, B28, B38, B39, B40, B41, B42.
- **Not present on QD95 hardware:** `n1`, `n3`, `n8`, `n28`, `n41` (only `n77/n78/n79` Sub-6 NR paths exist on the Docomo `QD95` board).

### 2. Modem Policy & NV Locks
Inspecting `/vendor/firmware_mnt/image/sdx55m/qdsp6sw.mbn` and live SDX55M EFS reveals stacked modem-side restrictions (full sanitized stock XMLs in [dumps/stock_policyman/](dumps/stock_policyman/)):

1. **`/policyman/carrier_policy.xml`** (`qdsp6sw.mbn` @ `0x17e7eb0`)
   - Only `japan_mccs` (`440 441`) and `test_mccs` (`001..012 022`) include `5G` in `<rat_capability>`.
   - All other MCCs (e.g., `460`) fall into the `<true />` roaming branch, which sets `<include> G W L </include>` (stripping `5G`) and excludes LTE bands `10 25 41` (0-indexed; bit 41 = **LTE B42**).
2. **`/policyman/restrictions.xml`** (`qdsp6sw.mbn` @ `0x1680da8`, `policy_ver = "4000.5.3"`)
   - Runs **after** `carrier_policy.xml` per `/policyman/policies.xml`, so even loading a carrier MBN cannot bypass it by itself.
   - Sets `<nr5g_sa_bands base="none" />` in **every** branch (globally disabling 5G SA), sets `<nr5g_nsa_bands base="none" />` outside Japan (`rf_bands_roam`), and excludes `n79` NSA (`<exclude> 78 </exclude>`) for non-Docomo SIMs inside Japan (`rf_bands_home`).
3. **`/policyman/hardware_band_filtering.xml` & `/policyman/lte_feature_restrictions.xml`**
   - Stock sets `<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>`, omitting 0-indexed bit 76 (**`n77` SA**). Changing it to `0-255` unlocks `n77` SA alongside `n78` and `n79`.
   - Stock `lte_feature_restrictions.xml` explicitly disables `NR_DSS` (`<not> <true /> </not>`).
4. **Factory `NV 74087` (`/nv/item_files/modem/mmode/nr_band_pref`) is all zeros (`qdsp6sw.mbn` @ `0x167d6c4`)**
   - Sharp's factory EFS table initializes `/nv/item_files/modem/mmode/nr_band_pref` (64 bytes, 5G SA band preference bitmask) to `0x00 * 64`, masking out all 5G SA bands in Call Manager even after `policyman` enables `n77/n78/n79`.
5. **VoNR Modem NV absent (`/nv/item_files/modem/mmode/nr5g_full_voice_support`)**
   - `qdsp6sw.mbn` supports native 5G SA voice via `/nv/item_files/modem/mmode/nr5g_full_voice_support`, which is absent (disabled) by default on `ROW`.
6. **MBN selection (`ROW` fallback) & Docomo LTE CA restriction**
   - `persist.vendor.radio.sw_mbn_update` / `start_ota_daemon` are unset and `qcril.db` MBN tables are empty; only MCFG muxd indices `7` (KDDI), `8` (ROW), and `13` (DCM) are preloaded, so non-Japanese SIMs stay on generic `ROW` (NV 71 = `ROW`).
   - Stock `lte_feature_ca.xml` restricts the `<true />` global fallback to Docomo's domestic bands (`42/21/19/28/3/1`) with `-mAll`, and foreign SIMs miss carrier VoLTE/IMS/Ut profiles, LTE ZUC (EEA3/EIA3), Qualcomm low-latency data, and preferred frequency lists already shipped in `/vendor/firmware_mnt/image/modem_pr/mcfg/configs/mcfg_sw/`.

### 3. Android `CarrierConfig` Locks (VoNR & GNSS SUPL/LPP)
- `ro.telephony.default_network = 26` (`NR_LTE_GSM_WCDMA`) and AOSP `CarrierConfig` defaults allow both NSA and SA (`carrier_nr_availabilities_int_array = [1, 2]`), which is why 5G SA data works after the modem EFS unlock alone.
- **However**, `/product/overlay/CarrierConfigResCommon_Sys.apk` (`res/xml/vendor.xml`) overrides:
  - `carrier_nr_availabilities_int_array = [1]` (**NSA only**), which causes Android 12 `ImsManager` to evaluate `voNrAvailable = false` and send `REQUEST_SET_SERVICE_STATUS [1 3 0]` (**Voice on NR = disabled**) to `QImsService`, even when the IMS PDN is already up on `NR_SA` with `mVopsSupport = 1`.
  - `gps.supl_host = supl.google.com` and `gps.lpp_profile = 2`, causing Android's GNSS HAL to set `persist.sys.gps.lpp = 2` and overwrite modem EFS `/nv/item_files/gps/cgps/sm/gnss_lpp_enable` back to `0x02` on every boot.
- Calling `ICarrierConfigLoader.overrideConfig(subId, bundle, true)` as `uid 0` writes Android's official persistent override XML under `/data/user_de/0/com.android.phone/files/carrierconfig-*-override-*.xml` — **no partition edits**, surviving normal reboots with SELinux `Enforcing`.

---

## How the Tools Work

### 1. Modem EFS Tool ([scripts/diag_5g_unlock.py](scripts/diag_5g_unlock.py))
Uses Qualcomm's built-in `/vendor/bin/diag_socket_log` daemon over `adb reverse` (`127.0.0.1:2500`) to talk EFS2 Diag directly to the SDX55M modem channel without pushing binaries to the phone or redistributing proprietary MBN blobs:

#### Core 5G & Band Unlock (`unlock`, carrier-agnostic)
1. Backs up live policyman XMLs and target NV files locally with a `manifest.json` so `restore` can revert cleanly.
2. Patches `/policyman/carrier_policy.xml`, `/policyman/restrictions.xml`, `/policyman/hardware_band_filtering.xml`, and `/policyman/lte_feature_restrictions.xml` (see [dumps/policyman_unlock.diff](dumps/policyman_unlock.diff)):
   - Enables `5G` + hardware SA/NSA bands in `rf_bands_roam` and removes the LTE B42 roaming exclusion.
   - Changes `<nr5g_sa_bands base="none" />` and `<nr5g_nsa_bands base="none" />` to `base="current"`, and removes the Japan `n79` NSA exclusion (`<exclude> 78 </exclude>`).
   - Changes `<nr5g_sa_bands> 0-75 77-255 </nr5g_sa_bands>` to `0-255` (unlocking `n77` SA), and enables `NR_DSS`.
3. Writes 5G SA NV overrides (`nr_band_pref`, `nr5g_disable_mode = 0x00`, `is_x_to_nr_enabled = 0x010101`).
4. Verifies every file byte-for-byte via EFS2 read-back, unlinks persisted caches (`rat_mask`, `limited_bands`), and flushes via `EFS2_DIAG_SYNC_NO_WAIT`.

#### Optional Verified Optimizations (`optimize`, extracted at runtime from your phone's `/vendor/firmware_mnt`)
All carrier configs are read directly from stock Qualcomm MBNs already present on the phone — no proprietary `.mbn` files are shipped in this repository:

| Flag | What it applies | On-device stock MBN source |
| --- | --- | --- |
| `--bands` | 5G SA `n77`, LTE B42 abroad, Japan `n79` NSA & `NR_DSS` (also included in `unlock`) | Direct XML patch |
| `--vonr` | Modem-side native 5G SA Voice (`/nv/item_files/modem/mmode/nr5g_full_voice_support = 0x01`) | Direct NV write |
| `--hpue` | Band 41 HPUE Power Class 2 wildcard (`PC2_WHITELIST.xml`) | `China/CMCC/Lab/Conf_VoLTE/mcfg_sw.mbn` |
| `--cu-volte` | China Unicom VoLTE/IMS + **XCAP/Ut (`3gnet`)** EFS profile (8 IMS items) | `China/CU/Commercial/VoLTE/mcfg_sw.mbn` |
| `--cu-radio` | CU `n78` & LTE `pref_freq_list`, `lte_ml1_l2nr_search_optimization` (`0x0101`), **LTE ZUC ciphering/integrity (`EEA3/EIA3`)**, NAS recovery (`radio_cap_enquiry_timer_expiry_ignore`, `ndds_second_esr_tau_for_local_rel`), **Qualcomm low-latency data** (`/data/llm/ds_lowlatency_capability.txt`, `low_latency_capability`), plus `--multi-ca` | `China/CU/Commercial/OpenMkt/mcfg_sw.mbn` |
| `--multi-ca` | Multi-carrier `lte_feature_ca.xml`: merges **CU** (`460-01/06/09`), **CMCC** (`460-00/02/04/07/08`), and **CT** (`460-03/05/11`) CA combos while preserving Docomo (`440-10`), and opens the `<true />` fallback to `string=""` for roaming | `China/{CU,CMCC,CT}/Commercial/.../mcfg_sw.mbn` |
| `--all` | All of the above together | All stock MBNs above |

### 2. Persistent Android 12 `CarrierConfig` Helper ([scripts/apply_carrier_config.sh](scripts/apply_carrier_config.sh) + [scripts/src/CarrierConfigOverride.java](scripts/src/CarrierConfigOverride.java))
Compiles a small pure-reflection DEX (JDK + `d8`, no SDK stubs needed), runs `ICarrierConfigLoader.overrideConfig(subId, bundle, true)` under `uid 0` (cleaning up the temporary DEX immediately afterward), and persists:
- `carrier_nr_availabilities_int_array = [1, 2]` — unlocks Android `ImsManager` **`voNrAvailable = true`** so `QImsService` enables VoNR (`REQUEST_SET_SERVICE_STATUS [1 3 1]`).
- `gps.supl_host = supl.grapheneos.org`, `gps.supl_port = 7275` — replaces Google SUPL with GrapheneOS's privacy-preserving anonymized SUPL proxy (customizable via `--supl-host` / `--no-supl`).
- `gps.lpp_profile = 3` — enables both LPP User Plane & Control Plane (`persist.sys.gps.lpp = 3` and modem EFS `gnss_lpp_enable = 0x03`).

Because both the modem EFS edits and Android's `mPersistentOverrideConfigs` live in writable persistent storage, **everything survives normal reboots with SELinux `Enforcing` and no temporary root needed afterward**.

---

## Step-by-Step Instructions

### Prerequisites
- Host machine with `adb` and Python 3 (standard library only).
- For `apply_carrier_config.sh`: JDK 11+ (`javac`, `jar`) and Android `build-tools` `d8`.
- An active temporary root channel on the device (e.g., `/data/local/tmp/root.sh -d` with `/data/local/tmp/su` + `/data/local/tmp/ctxrun`, or bootless Magisk `su`).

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
*(Pass `--su-cmd "su -c"` if your root client is in `PATH` instead of `/data/local/tmp/su`. Pass `--no-extra-bands` to skip `n77` SA, LTE B42, Japan `n79` NSA, and `NR_DSS`.)*

### 4. Apply VoNR, VoLTE/Ut, Multi-Carrier CA, ZUC, Low-Latency & HPUE EFS optimizations
```bash
python3 scripts/diag_5g_unlock.py optimize --all --backup-dir ./efs_opt_backup
```
Or pick individual modules, e.g. `--vonr`, `--hpue`, `--cu-volte`, `--cu-radio`, or `--multi-ca`.

### 5. Apply persistent Android 12 `CarrierConfig` override (VoNR + GrapheneOS SUPL + LPP=3)
```bash
./scripts/apply_carrier_config.sh apply
```
*(Defaults to `--supl-host supl.grapheneos.org --supl-port 7275 --lpp 3` and auto-detects the active `subId`. Use `--no-supl` to leave SUPL unchanged, or `--sub-id <N>` to target a specific subscription.)*

### 6. Reboot cleanly
```bash
adb reboot
```

### 7. Verify post-reboot persistence
Android `CarrierConfig` + VoNR + LPP can be verified **without root** (SELinux `Enforcing`):
```bash
./scripts/apply_carrier_config.sh status
```
And (optionally, after re-activating temp root) inspect modem EFS:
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

### Revert to stock
```bash
./scripts/apply_carrier_config.sh clear
python3 scripts/diag_5g_unlock.py restore ./efs_opt_backup   # if optimize was run
python3 scripts/diag_5g_unlock.py restore ./efs_backup
adb reboot
```

---

## Verified Live Results (China Unicom `460-01`, Post-Reboot, SELinux `Enforcing`)
- **5G NR SA live:** Registered on `NR_SA` band **`n78`** (`NR-ARFCN 627264` / `3408.96 MHz` and `633984` / `3509.76 MHz`), 200+ Mbps downloads outdoors.
- **Native VoNR (5G SA Voice) live & call-verified:**
  - Post-reboot (without root), `ImsManager` reports **`voNrAvailable = true`** and sends `CapabilityPair{mCapability=1, radioTech=3}`.
  - `QImsService` + SDX55M confirm **`REQUEST_SET_SERVICE_STATUS [1 0 1, 1 3 1, 4 0 1, 1 1 0, 2 0 0]`** (`1 3 1` = VoNR enabled), with `DEFAULT IMS` PDN up on `NR_SA` (`mVopsSupport = 1`) and IMS registered (`registered = 1`, `status = 2`).
  - **Voice calls confirmed working while locked to `NR-ONLY` mode** (proving genuine VoNR without EPS fallback to LTE).
- **Over-the-air `UECapabilityInformation` (`0xB821`) & Serving Cell (`0xB823`) verified** (see [dumps/ue_capability_nr_decoded.txt](dumps/ue_capability_nr_decoded.txt)): Confirmed active **100 MHz DL / 100 MHz UL** (`kHz30` SCS), **`fourLayers` (4×4 MIMO)**, **`qam256` DL**, **`powerClass-v1530: pc2` (26 dBm HPUE, `maxUplinkDutyCycle-PC2-FR1: n100`)** on `n78` & `n77`, and **`voiceOverNR: supported`** advertised over the air.
- **Full QD95 Sub-6 bands, LTE B42 & `NR_DSS` unlocked:** Post-reboot `rat_mask` verified `SA = ['n77', 'n78', 'n79']` (`0x70`), `NSA = ['n77', 'n78', 'n79']` (`0x70`), LTE `B42` bit 41 enabled (`0x000003e0081f18df`), Japan `n79` NSA exclusion removed, and `NR_DSS` enabled.
- **Multi-carrier CA, VoLTE/Ut, ZUC & low-latency persisted:** Post-reboot EFS readback confirmed `nr5g_full_voice_support = 01`, `qp_ims_xcap_common_config = '3gnet'`, `lte_nas_ue_sec_capability` (`EEA3/ZUC = True`, `EIA3/ZUC = True`), `low_latency_capability = ffffffff`, `ds_lowlatency_capability.txt`, CU/CMCC/CT + open-fallback `lte_feature_ca.xml`, `pref_freq_list` (NR & LTE), `lte_ml1_l2nr_search_optimization` (`0101`), and wildcard `PC2_WHITELIST.xml`.
- **Privacy-preserving A-GPS & GNSS LPP=3 persisted:** Post-reboot `mPersistentOverrideConfigs` retains `gps.supl_host = supl.grapheneos.org`, `gps.supl_port = 7275`, `gps.lpp_profile = 3`; `persist.sys.gps.lpp` automatically updates to **`3`** at boot and keeps modem EFS `/nv/item_files/gps/cgps/sm/gnss_lpp_enable = 0x03` across reboots.

---

## Caveats & Known Limits
- **Hardware NR bands:** SH-51A (`QD95`) hardware only has Sub-6 NR paths for `n77`, `n78`, and `n79`. Carriers/indoor sites relying on `n1`, `n3`, `n8`, `n28`, or `n41` stay on 4G LTE on this RF card.
- **Indoor coverage & TX power:** High-mid-band `n78` (3.5 GHz) needs decent signal (near windows/outdoors). HPUE Power Class 2 in `PC2_WHITELIST.xml` only applies to LTE Band 41; raw `rfnv` / SAR TX power tables are intentionally left untouched.
- **CarrierConfig overrides are per-SIM (`subId` / ICCID + carrier ID):** If you switch to a different SIM card later, re-run `./scripts/apply_carrier_config.sh apply` once for that SIM's `subId`.
- **If a Docomo SIM is inserted later:** Activating the Docomo MBN sets `/nv/item_files/modem/mmode/nr5g_disable_mode = 0x01` (disabling SA). Switching back to a non-Docomo SIM restores `ROW`, or `nr5g_disable_mode` can be checked via `inspect`.
- **Tested & intentionally left at stock (do not change):**
  - **`/nv/item_files/modem/nr5g/RRC/cap_limit_bw` (NV 50151):** Live `UECapabilityInformation` confirms `0x00000800` on `n77/n78/n79` is **not** capping bandwidth below 100 MHz (full `mhz100` DL/UL already active).
  - **`/nv/item_files/modem/nr5g/RRC/cap_control_nr_t_plus_t_band_combos`:** Even though China Unicom's tower requests 2CC `n78` (`maxCarriersRequestedDL = 2`), Rel-15 SDX55M hardware only supports 1CC Sub-6 5G SA (2CC Sub-6 SA CA started on SDX60); this NV only affects TDD LTE + TDD NR EN-DC.
  - **NR `ASDiv` (`/nv/item_files/mcs/trm/ant_div_switch_master`, NV 73971):** Controlled A → B → A testing (see [dumps/nr_asdiv_ab_test.txt](dumps/nr_asdiv_ab_test.txt)) showed that flipping `Master_NV_NR5G` / `Master_NV_NR5G_NSA` from stock `0x02` (`DISABLE`) to `0x01` (`ENABLE`) degraded connected `0xB97F` Rx0 by ~4.1 dB with 8.1 dB jitter and worsened Android `ssRsrp`/`ssRsrq` (`-112 dBm / -13 dB` vs `-100 dBm / -11 dB` baseline; recovered on revert). Keep stock `02 02`.

---

## Repository Layout

```text
sh51a-5g-unlock/
├── README.md
├── scripts/
│   ├── diag_5g_unlock.py            # Pure-stdlib Diag EFS2 inspect/backup/unlock/optimize/restore tool
│   ├── apply_carrier_config.sh      # Build & run persistent Android 12 CarrierConfig override (VoNR + SUPL + LPP)
│   └── src/
│       └── CarrierConfigOverride.java  # Pure-reflection ICarrierConfigLoader.overrideConfig(..., true) helper
└── dumps/
    ├── modem_info.txt               # Sanitized firmware versions, MCFG/MBN & RIL summary
    ├── rf_card_bands.txt                  # QD95 (2402_0_0.mbn) NR5G & LTE hardware band paths
    ├── rat_mask_before_after.txt          # Live rat_mask & band bitmask comparison (MCC 460)
    ├── vonr_carrier_config_before_after.txt # Sanitized VoNR, CarrierConfig, GNSS LPP & inspect dump
    ├── ue_capability_nr_decoded.txt       # Decoded OTA 0xB821 UECapabilityInformation & 0xB823 Serving Cell
    ├── nr_asdiv_ab_test.txt               # Controlled NV 73971 NR ASDiv A->B->A test results
    ├── policyman_unlock.diff              # Unified diff applied to carrier_policy, restrictions, hw filter & NR_DSS
    ├── stock_policyman/             # Generic stock /policyman/*.xml files from EFS
    └── patched_policyman/           # Patched carrier_policy, restrictions, hw filter & lte_feature_restrictions XMLs
```

### Privacy & Sanitization
Intentionally excluded from this directory:
- Device serial numbers, IMEI, IMSI, ICCID, phone numbers, cell IDs, IP addresses, MAC/Bluetooth addresses, and local host paths.
- Raw EFS partitions (`mdm1m9kefs1/2/3`), `qcril.db`, `telephony.db`, and proprietary binary firmware images (`qdsp6sw.mbn`, `*.mbn`, `*.apk`).
