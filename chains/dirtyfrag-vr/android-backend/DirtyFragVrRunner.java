package roro.stellar.yuehong.dfroot;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.Build;
import roro.stellar.shared.nativepayload.NativePayload;
import roro.stellar.yuehong.shell.WorkbenchSafetyActions;
import roro.stellar.yuehong.shell.WorkbenchSettings;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.DatagramSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/** Stages the manager selected by the assistant and runs the DirtyFrag VR chain. */
public final class DirtyFragVrRunner {
    private static final String NATIVE_BIN = "libdfroot.so";
    private static final String BOOTSTRAP_BIN = "libbootstrap.so";
    private static final String WORK_DIRECTORY = "dfroot";
    private static final String BOOTSTRAP_FILE = "bootstrap";
    private static final String KSUD_FILE = "ksud";
    private static final String PREFS_NAME = "dfroot";
    private static final String PREF_SU_MANAGER = "su_manager";
    private static final String PREF_SOFT_REBOOT = "soft_reboot";
    private static final String PREF_AUTO_SOFT_REBOOT = "auto_soft_reboot";
    private static final String PREF_DISABLE_MODULES = "disable_modules";
    private static final String PREF_SAFE_FLAG = "safe_flag";
    private static final String SAFE_RESULT_FILE = "safe_flag.txt";
    private static final String SAFETY_SCRIPT_FILE = "yh_safety.sh";
    private static final String PREF_SAFETY_SCRIPT = "safety_script";
    private static final String PREF_STOP_RISKDETECT = "stop_riskdetect";
    private static final String PREF_RMMOD_GUARD = "rmmod_guard";
    private static final String POST_ROOT_RESULT_FILE = "post_root.txt";

    private static final String PREF_VR_DISARM = "vr_disarm";
    private static final String PREF_VR_AUTO = "vr_auto";
    private static final String PREF_VR_OFFSET = "vr_off";

    /** Touched by bootstrap only when ksud late-load returned 0; cleared by reboot (devtmpfs). */
    private static final String ACTIVATION_NODE = "/dev/dfm6";
    /** Standard paths where KernelSU binds su; mirrors upstream D2Writer.SU_PATHS. */
    private static final String[] SU_PATHS = {"/system/bin/su", "/system/xbin/su", "/sbin/su"};

    /** True when this run's native bootstrap applied the safe-mode markers in its root stage. */
    public static volatile boolean lastNativeSafeFlagApplied = false;

    /**
     * True when the native bootstrap reported BOTH the safe-mode markers and the two
     * post-root commands from its pre-activation root stage; the workbench then
     * skips its unauthorized post-run su retry entirely.
     */
    public static volatile boolean lastNativeSafetyReported = false;

    private DirtyFragVrRunner() {
    }

    public static boolean isArmed() {
        return new File("/dev/df").exists();
    }

    /**
     * Mirrors the upstream ko_select.h hard filter. The Android KMI token is
     * resolved later by the native runner; the workbench only needs to know
     * whether a module family exists for the running kernel's major/minor pair.
     */
    public static boolean isKernelInSupportedRange(String kernelRelease) {
        if (kernelRelease == null) return false;
        String[] parts = kernelRelease.trim().split("\\.");
        if (parts.length < 2) return false;
        final int major;
        final int minor;
        try {
            major = Integer.parseInt(parts[0]);
            minor = Integer.parseInt(parts[1]);
        } catch (NumberFormatException ignored) {
            return false;
        }
        return (major == 5 && (minor == 10 || minor == 15)) ||
                (major == 6 && (minor == 1 || minor == 6 || minor == 12 || minor == 18));
    }

    /**
     * /dev/df is the hook shellcode's O_CREAT|O_EXCL one-shot mutex: it proves the payload
     * started, not that KernelSU activated. Activation is verified by the ksud late-load
     * success marker (/dev/dfm6, upstream exp.c markers[] rc-0 marker "ksud start: SUCCESS",
     * touched by bootstrap only after ksud late-load returned 0) or by a su binary that can
     * be executed at a standard path - the upstream D2Writer.suPath() probe (canExecute, not
     * exists). Both are stat-able by the unprivileged app - exp.c polls the same /dev nodes
     * with access(F_OK).
     * File parameters are injectable so the gate can be unit-tested off-device.
     */
    static boolean activationVerified(File activationNode, File[] suPaths) {
        if (activationNode.exists()) return true;
        for (File su : suPaths) {
            if (su.canExecute()) return true;
        }
        return false;
    }

    static boolean isActivationVerified() {
        File[] suPaths = new File[SU_PATHS.length];
        for (int i = 0; i < SU_PATHS.length; i++) suPaths[i] = new File(SU_PATHS[i]);
        return activationVerified(new File(ACTIVATION_NODE), suPaths);
    }

    /**
     * Upstream verdict after a run (MainActivity: rooted = runRc == 0 ||
     * RootState.state() == ROOTED). A zero native exit is the chain's own success marker
     * (exp.c returns 0 only on /dev/dfm7 or /dev/dfme3, both written after /dev/dfm6). A
     * non-zero exit still counts as rooted when the hook fired this boot (RootState.hooked)
     * and activation is independently verified - su or /dev/dfm6 present. A su that comes
     * from another root solution while this run never hooked is NOT this mode's success.
     */
    static boolean runRooted(int exitCode, boolean hooked, boolean activationVerified) {
        return exitCode == 0 || (hooked && activationVerified);
    }

    /** The workbench treats 0 as success, so a rooted run reports 0 whatever the native poll said. */
    static int rootedExitCode(int exitCode, boolean rooted) {
        return rooted ? 0 : exitCode;
    }

    private static String getSystemProperty(String key, String def) {
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            return (String) cls.getMethod("get", String.class, String.class).invoke(null, key, def);
        } catch (Exception e) {
            return def;
        }
    }

    public static synchronized int run(Context context, String managerPackage,
                                       String ksudPath, DirtyFragVrReporter reporter)
            throws Exception {
        Context appContext = context.getApplicationContext();
        Context deContext = appContext.createDeviceProtectedStorageContext();
        lastNativeSafeFlagApplied = false;
        lastNativeSafetyReported = false;
        WorkbenchSettings.Snapshot settings = WorkbenchSettings.snapshot(context);
        boolean safeMode = settings.getSafeModeModules();
        // Single source of truth for the brand gate: the same planner the
        // workbench su path uses, so native and fallback never disagree.
        WorkbenchSafetyActions.SafetyPlan safetyPlan =
                WorkbenchSafetyActions.INSTANCE.plan(settings, Build.MANUFACTURER);
        boolean stopRiskdetect = safetyPlan.getStopRiskdetect();
        boolean rmmodGuard = safetyPlan.getRmmodGuard();
        if (isArmed()) {
            if (isActivationVerified()) {
                reporter.report("already hooked this boot, KernelSU activation verified\n");
                return 0;
            }
            reporter.report("/dev/df exists but KernelSU activation is not verified (no /dev/dfm6, no su).\n");
            reporter.report("The hook mutex is taken, so a second run cannot succeed. Reboot, then run once.\n");
            reporter.report("ERROR - hooked earlier this boot without verified activation - reboot and run once\n");
            return 2;
        }
        if (managerPackage == null || managerPackage.trim().isEmpty()) {
            throw new IOException("No selected KernelSU manager package was provided");
        }
        if (ksudPath == null || ksudPath.trim().isEmpty()) {
            throw new IOException("No recognized ksud path was provided for " + managerPackage);
        }

        // The hook fires through logging paths; with the log buffer silenced it never runs.
        String logTag = getSystemProperty("persist.log.tag", "");
        if (!logTag.isEmpty() && Character.toUpperCase(logTag.charAt(0)) == 'S') {
            reporter.report("ERROR: Developer Options → 'Log buffer size' is set to Off.\n" +
                            "Change it to any other value and retry.\n");
            return 2;
        }

        File work = new File(deContext.getFilesDir(), WORK_DIRECTORY);
        if (!work.exists() && !work.mkdirs()) {
            throw new IOException("unable to create DirtyFrag staging directory");
        }
        File ksud = new File(deContext.getFilesDir().getParentFile(), KSUD_FILE);
        stageManagerKsud(new File(ksudPath), ksud);
        NativePayload.INSTANCE.extractToFile(
                deContext, BOOTSTRAP_BIN, new File(work, BOOTSTRAP_FILE));
        // The canonical workbench safety script, shared by every mode; the native
        // bootstrap runs it in its uid-0 stage before KernelSU activation.
        File safetyScript = new File(work, SAFETY_SCRIPT_FILE);
        boolean safetyScriptStaged;
        try {
            stageSafetyScript(appContext, safetyScript);
            safetyScriptStaged = true;
        } catch (IOException exception) {
            safetyScriptStaged = false;
            reporter.report("[设置] 安全设置脚本部署失败：" + exception.getMessage() + "\n");
        }

        // The native bootstrap reads these DE preferences after the kernel hand-off.
        SharedPreferences prefs = deContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        boolean autoSoftReboot = prefs.getBoolean(PREF_AUTO_SOFT_REBOOT, false);
        boolean vrDisarm = prefs.getBoolean(PREF_VR_DISARM, false);
        boolean vrAuto = prefs.getBoolean(PREF_VR_AUTO, true);
        String vrOffset = prefs.getString(PREF_VR_OFFSET, "").trim();
        if (!prefs.edit()
                .putString(PREF_SU_MANAGER, managerPackage)
                .putBoolean(PREF_SOFT_REBOOT, autoSoftReboot)
                .putBoolean(PREF_DISABLE_MODULES, false)
                .putBoolean(PREF_SAFE_FLAG, safeMode)
                .putBoolean(PREF_STOP_RISKDETECT, stopRiskdetect)
                .putBoolean(PREF_RMMOD_GUARD, rmmodGuard)
                .putString(PREF_SAFETY_SCRIPT, safetyScriptStaged ? safetyScript.getAbsolutePath() : "")
                .commit()) {
            throw new IOException("unable to persist DirtyFrag preferences");
        }

        File safeFlagResult = new File(work, SAFE_RESULT_FILE);
        if (safeFlagResult.exists() && !safeFlagResult.delete()) {
            throw new IOException("unable to clear the previous safe-flag result");
        }
        File postRootResult = new File(work, POST_ROOT_RESULT_FILE);
        if (postRootResult.exists() && !postRootResult.delete()) {
            throw new IOException("unable to clear the previous post-root result");
        }

        File bin = NativePayload.INSTANCE.extractToFile(
                deContext, NATIVE_BIN, new File(work, NATIVE_BIN));

        reporter.report("DirtyFrag VR v1.19: KernelSU manager hand-off.\n");
        reporter.report("DirtyFrag VR: probe removal " + (vrDisarm ? "enabled" : "disabled") + ".\n");
        reporter.report("DirtyFrag manager package: " + managerPackage + "\n");
        reporter.report("DirtyFrag model: " + Build.MANUFACTURER + " " + Build.MODEL + "\n");
        reporter.report("DirtyFrag kernel: " + System.getProperty("os.version", "unknown") + "\n\n");

        List<String> vrArgs = new ArrayList<>();
        if (vrDisarm) {
            if (vrAuto) {
                vrArgs.add("--vr-auto");
                File resolvedOffset = new File(work, "vr_offset.txt");
                if (resolvedOffset.exists() && !resolvedOffset.delete()) {
                    throw new IOException("unable to clear the previous VR offset result");
                }
                reporter.report("VR offset source: running kernel BTF.\n");
            } else {
                long offset = parseVrOffset(vrOffset);
                vrArgs.add("--vr-off");
                vrArgs.add(Long.toString(offset));
                reporter.report("VR funcs offset: " + offset + " (0x"
                        + Long.toHexString(offset) + ").\n");
            }
        }

        IpSecManager ipsec = (IpSecManager) deContext.getSystemService(Context.IPSEC_SERVICE);
        if (ipsec == null) throw new IllegalStateException("IpSecManager unavailable");
        IpSecManager.UdpEncapsulationSocket encapSock = ipsec.openUdpEncapsulationSocket();
        try {
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            IpSecManager.SecurityParameterIndex spiObj =
                    ipsec.allocateSecurityParameterIndex(loopback);
            try {
                byte[] aesKey = new byte[32];
                new SecureRandom().nextBytes(aesKey);
                DatagramSocket senderSock = new DatagramSocket();
                int senderPort = senderSock.getLocalPort();
                senderSock.close();
                IpSecTransform transform = new IpSecTransform.Builder(deContext)
                        .setEncryption(new IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, aesKey))
                        .setIpv4Encapsulation(encapSock, senderPort)
                        .buildTransportModeTransform(loopback, spiObj);
                try {
                    int exitCode = runBinary(deContext, bin, reporter, encapSock.getPort(), spiObj.getSpi(),
                            aesKey, senderPort, vrArgs);
                    boolean verified = isActivationVerified();
                    lastNativeSafeFlagApplied =
                            reportSafeFlagResult(safeFlagResult, safeMode, reporter);
                    boolean postRootReported = reportPostRootResult(
                            postRootResult, stopRiskdetect, rmmodGuard, reporter);
                    if (!stopRiskdetect && !rmmodGuard
                            && WorkbenchSafetyActions.INSTANCE.brandSkipped(Build.MANUFACTURER)
                            && (settings.getDisableSecurityAlerts() || settings.getUnloadKernelGuard())) {
                        reporter.report("[设置] 当前品牌跳过停用安全警告与卸载内核安全防护\n");
                    }
                    lastNativeSafetyReported = lastNativeSafeFlagApplied && postRootReported;
                    boolean rooted = runRooted(exitCode, isArmed(), verified);
                    if (rooted) {
                        if (exitCode != 0) {
                            reporter.report("native exit " + exitCode + " but KernelSU activation is verified "
                                    + "(hook fired this boot, su or /dev/dfm6 present) - counted as success "
                                    + "(upstream verdict)\n");
                        }
                    }
                    if (vrDisarm && vrAuto) {
                        reportResolvedOffset(new File(work, "vr_offset.txt"), reporter);
                    }
                    return rootedExitCode(exitCode, rooted);
                } finally {
                    transform.close();
                }
            } finally {
                spiObj.close();
            }
        } finally {
            encapSock.close();
        }
    }

    private static void stageManagerKsud(File source, File destination) throws IOException {
        if (!source.isFile()) throw new IOException("selected ksud is missing: " + source);
        stageBinary(source, destination);
    }

    private static void stageSafetyScript(Context context, File destination) throws IOException {
        try (InputStream input = context.getAssets().open(WorkbenchSafetyActions.SCRIPT_ASSET);
             FileOutputStream output = new FileOutputStream(destination)) {
            input.transferTo(output);
        }
        if (!destination.setExecutable(true, false)) {
            throw new IOException("unable to mark " + destination + " executable");
        }
        if (!destination.setReadable(true, false)) {
            throw new IOException("unable to mark " + destination + " readable");
        }
    }

    private static long parseVrOffset(String value) throws IOException {
        if (value == null || value.trim().isEmpty()) {
            throw new IOException("VR probe removal is enabled but the funcs offset is empty");
        }
        String normalized = value.trim();
        try {
            long offset = normalized.startsWith("0x") || normalized.startsWith("0X")
                    ? Long.parseLong(normalized.substring(2), 16)
                    : Long.parseLong(normalized, 10);
            if (offset <= 0 || offset > 0x100) {
                throw new IOException("VR funcs offset must be between 1 and 0x100");
            }
            return offset;
        } catch (NumberFormatException exception) {
            throw new IOException("Invalid VR funcs offset: " + normalized, exception);
        }
    }

    private static void reportResolvedOffset(File resultFile, DirtyFragVrReporter reporter) {
        if (!resultFile.isFile()) return;
        try (BufferedReader reader = new BufferedReader(new FileReader(resultFile))) {
            String value = reader.readLine();
            if (value == null) return;
            value = value.trim();
            if ("fail".equalsIgnoreCase(value)) {
                reporter.report("VR offset resolution failed; activation was aborted before manager hand-off.\n");
                return;
            }
            long offset = Long.parseLong(value);
            if (offset > 0 && offset <= 0x100) {
                reporter.report("Resolved VR funcs offset: " + offset + " (0x"
                        + Long.toHexString(offset) + ").\n");
            }
        } catch (Exception exception) {
            reporter.report("Unable to read the resolved VR offset: " + exception.getMessage() + "\n");
        }
    }

    /**
     * Reads the bootstrap's root-stage safe-mode result (1=applied, 0=failed)
     * and reports the exact outcome. Returns whether the native stage applied
     * the requested state, so the workbench skips its unauthorized su retry.
     */
    private static boolean reportSafeFlagResult(File resultFile, boolean enabled,
                                                DirtyFragVrReporter reporter) {
        if (!enabled) {
            // Safe mode off is a no-op: module markers are never deleted, so there
            // is nothing to report and no unauthorized su retry is needed.
            return true;
        }
        boolean ok = false;
        if (resultFile.isFile()) {
            try (BufferedReader reader = new BufferedReader(new FileReader(resultFile))) {
                String value = reader.readLine();
                ok = value != null && "1".equals(value.trim());
            } catch (Exception exception) {
                reporter.report("[设置] 无法读取安全模式结果：" + exception.getMessage() + "\n");
            }
        }
        reporter.report(ok
                ? "[设置] 安全模式：模块禁用旗标已写入（重启后生效，native root）\n"
                : "[设置] 安全模式旗标写入失败（native root，不影响提权结果）\n");
        return ok;
    }

    /**
     * Reads the bootstrap's pre-activation command results ("riskdetect:N" /
     * "guard:N", -1 = not requested) and reports one line per requested command.
     * Returns whether the native stage produced a parseable report; when true the
     * workbench must not retry these commands through its unauthorized su.
     */
    static boolean reportPostRootResult(File resultFile, boolean stopRiskdetect,
                                        boolean rmmodGuard, DirtyFragVrReporter reporter) {
        if (!stopRiskdetect && !rmmodGuard) {
            // Nothing was requested; the native report (if any) is irrelevant.
            return true;
        }
        Integer riskCode = null;
        Integer guardCode = null;
        if (resultFile.isFile()) {
            try (BufferedReader reader = new BufferedReader(new FileReader(resultFile))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    line = line.trim();
                    if (line.startsWith("riskdetect:")) {
                        riskCode = Integer.valueOf(line.substring("riskdetect:".length()).trim());
                    } else if (line.startsWith("guard:")) {
                        guardCode = Integer.valueOf(line.substring("guard:".length()).trim());
                    }
                }
            } catch (Exception exception) {
                reporter.report("[设置] 无法读取提权前安全命令结果：" + exception.getMessage() + "\n");
                return false;
            }
        }
        if (riskCode == null && guardCode == null) {
            return false;
        }
        if (stopRiskdetect) {
            int code = riskCode == null ? -1 : riskCode;
            reporter.report(code == 0
                    ? "[设置] 停用安全警告 完成（native root，KernelSU 激活前）\n"
                    : "[设置] 停用安全警告 失败(exit=" + code + "，native root，不影响提权结果)\n");
        }
        if (rmmodGuard) {
            int code = guardCode == null ? -1 : guardCode;
            reporter.report(code == 0
                    ? "[设置] 卸载内核安全防护 完成（native root，KernelSU 激活前）\n"
                    : "[设置] 卸载内核安全防护 失败(exit=" + code + "，native root，不影响提权结果)\n");
        }
        return true;
    }

    private static void stageBinary(File source, File destination) throws IOException {
        if (!source.isFile()) throw new IOException(source + " not found");
        try (InputStream input = new FileInputStream(source);
             FileOutputStream output = new FileOutputStream(destination)) {
            input.transferTo(output);
        }
        if (!destination.setExecutable(true, false)) {
            throw new IOException("unable to mark " + destination + " executable");
        }
    }

    private static int runBinary(Context context, File bin, DirtyFragVrReporter reporter, int encapPort,
                                 int spi, byte[] aesKey, int senderPort,
                                 List<String> vrArgs) throws Exception {
        String argv0 = new File(context.getApplicationInfo().nativeLibraryDir, NATIVE_BIN)
                .getAbsolutePath();
        List<String> args = new ArrayList<>();
        args.add("--encap-port");
        args.add(String.valueOf(encapPort));
        args.add("--sender-port");
        args.add(String.valueOf(senderPort));
        args.add("--spi");
        args.add(Integer.toUnsignedString(spi));
        args.add("--aes-key");
        args.add(hex(aesKey));
        args.addAll(vrArgs);
        List<String> command = NativePayload.INSTANCE.loaderCommand(
                context, bin, argv0, args);
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                process.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line; (line = reader.readLine()) != null; ) {
                reporter.report(line + "\n");
            }
        }
        return process.waitFor();
    }

    private static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte item : value) out.append(String.format("%02x", item & 0xff));
        return out.toString();
    }
}
