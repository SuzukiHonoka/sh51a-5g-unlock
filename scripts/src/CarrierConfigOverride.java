/*
 * CarrierConfigOverride — persistent Android 12 CarrierConfig override helper
 *                         for Sharp AQUOS R5G (DOCOMO SH-51A / S3290).
 *
 * Why this exists
 * ---------------
 * 1. /product/overlay/CarrierConfigResCommon_Sys.apk (res/xml/vendor.xml) pins
 *    carrier_nr_availabilities_int_array = [1] (NSA only), which causes Android 12
 *    ImsManager to mark voNrAvailable = false and send REQUEST_SET_SERVICE_STATUS
 *    [1 3 0] (Voice on NR = disabled) to QImsService even after modem-side 5G SA
 *    and nr5g_full_voice_support = 1 are enabled.
 * 2. The same vendor overlay pins gps.supl_host = supl.google.com and
 *    gps.lpp_profile = 2, which resets modem EFS gnss_lpp_enable back to 0x02
 *    at every boot.
 *
 * How it works
 * ------------
 * Calls ICarrierConfigLoader.overrideConfig(subId, bundle, true) as uid 0.
 * Android's CarrierConfigLoader persists the override XML under
 * /data/user_de/0/com.android.phone/files/carrierconfig-*-override-*.xml, so
 * it survives normal reboots with SELinux Enforcing and zero partition writes.
 *
 * Pure reflection — compiles with JDK + d8 only, no Android SDK stubs required.
 */

import java.lang.reflect.Method;

public final class CarrierConfigOverride {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println(
                "Usage: CarrierConfigOverride <apply|clear> <subId> "
                + "[--supl-host <host>] [--supl-port <port>] [--lpp <profile>] "
                + "[--no-supl] [--no-vonr]"
            );
            System.exit(2);
        }

        String mode = args[0];
        int subId = Integer.parseInt(args[1]);
        boolean setVonr = true;
        boolean setSupl = true;
        String suplHost = "supl.grapheneos.org";
        String suplPort = "7275";
        String lppProfile = "3";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--no-vonr":
                    setVonr = false;
                    break;
                case "--no-supl":
                    setSupl = false;
                    break;
                case "--supl-host":
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--supl-host requires a value");
                    suplHost = args[++i];
                    break;
                case "--supl-port":
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--supl-port requires a value");
                    suplPort = args[++i];
                    break;
                case "--lpp":
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--lpp requires a value");
                    lppProfile = args[++i];
                    break;
                default:
                    throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }

        // Exempt hidden framework APIs for this process
        Class<?> vmRuntime = Class.forName("dalvik.system.VMRuntime");
        Object rt = vmRuntime.getMethod("getRuntime").invoke(null);
        vmRuntime.getMethod("setHiddenApiExemptions", String[].class)
                 .invoke(rt, (Object) new String[]{"L"});

        Class<?> sm = Class.forName("android.os.ServiceManager");
        Class<?> iBinderCls = Class.forName("android.os.IBinder");
        Object ccBinder = sm.getMethod("getService", String.class).invoke(null, "carrier_config");
        if (ccBinder == null) {
            throw new IllegalStateException("carrier_config binder service is null");
        }

        Class<?> stub = Class.forName("com.android.internal.telephony.ICarrierConfigLoader$Stub");
        Object loader = stub.getMethod("asInterface", iBinderCls).invoke(null, ccBinder);

        Class<?> pbCls = Class.forName("android.os.PersistableBundle");
        Method overrideConfig = loader.getClass().getMethod(
            "overrideConfig", int.class, pbCls, boolean.class
        );

        if ("clear".equals(mode)) {
            overrideConfig.invoke(loader, subId, null, true);
            System.out.println("[+] Cleared persistent CarrierConfig override for subId=" + subId);
            return;
        }
        if (!"apply".equals(mode)) {
            throw new IllegalArgumentException("Unknown mode: " + mode);
        }

        Object bundle = pbCls.getConstructor().newInstance();
        Method putIntArray = pbCls.getMethod("putIntArray", String.class, int[].class);
        Method putString = pbCls.getMethod("putString", String.class, String.class);

        if (setVonr) {
            putIntArray.invoke(bundle, "carrier_nr_availabilities_int_array", new int[]{1, 2});
        }
        if (setSupl && !suplHost.isEmpty()) {
            putString.invoke(bundle, "gps.supl_host", suplHost);
            if (!suplPort.isEmpty()) {
                putString.invoke(bundle, "gps.supl_port", suplPort);
            }
        }
        if (!lppProfile.isEmpty()) {
            putString.invoke(bundle, "gps.lpp_profile", lppProfile);
        }

        overrideConfig.invoke(loader, subId, bundle, true);
        System.out.println(
            "[+] Applied persistent CarrierConfig override for subId=" + subId
            + " (nr_avail=" + (setVonr ? "[1,2]" : "unchanged")
            + ", supl=" + (setSupl ? (suplHost + ":" + suplPort) : "unchanged")
            + ", lpp=" + (lppProfile.isEmpty() ? "unchanged" : lppProfile) + ")"
        );
    }
}
