package com.heavietnam.locket.xposed;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class LocketHook implements IXposedHookLoadPackage {

    private static final String TARGET_PKG = "com.locket.Locket";
    private static final String TAG = "[Locket-Heavietnam] ";
    private static final String PREF_NAME = "heavietnam_locket_dex_cache";

    private static final AtomicBoolean HOOKED = new AtomicBoolean(false);

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TARGET_PKG.equals(lpparam.packageName)) {
            return;
        }
        if (lpparam.appInfo != null && installHooks(lpparam.classLoader, lpparam.appInfo, null)) {
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(
                    "android.app.Application",
                    lpparam.classLoader,
                    "attach",
                    Context.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Context ctx = (Context) param.args[0];
                            if (ctx != null) {
                                ApplicationInfo ai = ctx.getApplicationInfo();
                                installHooks(ctx.getClassLoader(), ai, ctx);
                            }
                        }
                    }
            );
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Application.attach fallback error: " + t);
        }
    }

    private boolean installHooks(ClassLoader cl, ApplicationInfo appInfo, Context ctx) {
        if (cl == null || appInfo == null || !HOOKED.compareAndSet(false, true)) {
            return HOOKED.get();
        }
        try {
            DexScanner.ScanResult scan = resolveWithCache(appInfo, ctx);
            if (!scan.hasCoreHooks()) {
                HOOKED.set(false);
                XposedBridge.log(TAG + "Core Gold builder anchor not found yet");
                return false;
            }

            int hookCount = 0;
            Class<?> builderCls = XposedHelpers.findClass(scan.goldBuilderClass, cl);
            Class<?> featureEnumCls = (scan.featureEnumClass != null)
                    ? safeFindClass(scan.featureEnumClass, cl)
                    : null;

            Class<?> goldStatusCls = null;
            Class<?> goldAccessCls = null;

            for (Method m : builderCls.getDeclaredMethods()) {
                if (!Modifier.isStatic(m.getModifiers()) || !m.getName().equals(scan.goldBuilderMethod)) {
                    continue;
                }
                Class<?>[] params = m.getParameterTypes();
                if (params.length == 2) {
                    goldStatusCls = params[1];
                    goldAccessCls = m.getReturnType();
                    break;
                }
            }

            if (goldStatusCls != null) {
                hookCount += hookGoldStatus(goldStatusCls);
            }
            if (goldAccessCls != null) {
                hookCount += hookGoldAccess(goldAccessCls, featureEnumCls);
            }
            if (scan.entitlementInfoClass != null) {
                Class<?> entInfoCls = safeFindClass(scan.entitlementInfoClass, cl);
                if (entInfoCls != null) {
                    hookCount += hookEntitlementInfo(entInfoCls);
                }
            }

            if (hookCount == 0) {
                HOOKED.set(false);
                XposedBridge.log(TAG + "No target constructors/methods matched");
                return false;
            }

            XposedBridge.log(TAG + "Active (" + hookCount + " hooks) builder="
                    + scan.goldBuilderClass + "." + scan.goldBuilderMethod
                    + " goldAccess=" + (goldAccessCls != null ? goldAccessCls.getName() : "none")
                    + " goldStatus=" + (goldStatusCls != null ? goldStatusCls.getName() : "none")
                    + " featureEnum=" + (featureEnumCls != null ? featureEnumCls.getName() : "none"));
            return true;
        } catch (Throwable t) {
            HOOKED.set(false);
            XposedBridge.log(TAG + "installHooks failed: " + t);
            return false;
        }
    }

    private static DexScanner.ScanResult resolveWithCache(ApplicationInfo appInfo, Context ctx) {
        String fingerprint = buildApkFingerprint(appInfo);
        SharedPreferences prefs = null;
        if (ctx != null) {
            try {
                prefs = ctx.getSharedPreferences(PREF_NAME, 0);
                if (fingerprint.equals(prefs.getString("fp", null))) {
                    DexScanner.ScanResult cached = new DexScanner.ScanResult();
                    cached.goldBuilderClass = prefs.getString("builder_cls", null);
                    cached.goldBuilderMethod = prefs.getString("builder_mth", null);
                    cached.featureEnumClass = prefs.getString("feature_cls", null);
                    cached.entitlementInfoClass = prefs.getString("ent_cls", null);
                    if (cached.hasCoreHooks()) {
                        return cached;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        DexScanner.ScanResult scanned = DexScanner.scanApks(appInfo.sourceDir, appInfo.splitSourceDirs);
        if (prefs != null && scanned.hasCoreHooks()) {
            try {
                prefs.edit()
                        .putString("fp", fingerprint)
                        .putString("builder_cls", scanned.goldBuilderClass)
                        .putString("builder_mth", scanned.goldBuilderMethod)
                        .putString("feature_cls", scanned.featureEnumClass)
                        .putString("ent_cls", scanned.entitlementInfoClass)
                        .apply();
            } catch (Throwable ignored) {
            }
        }
        return scanned;
    }

    private static String buildApkFingerprint(ApplicationInfo appInfo) {
        if (appInfo.sourceDir == null) {
            return "";
        }
        File f = new File(appInfo.sourceDir);
        return appInfo.sourceDir + "|" + f.lastModified() + "|" + f.length();
    }

    private static int hookGoldStatus(Class<?> goldStatusCls) {
        int count = 0;
        for (Constructor<?> ctor : goldStatusCls.getDeclaredConstructors()) {
            Class<?>[] params = ctor.getParameterTypes();
            if (params.length == 4
                    && params[0] == boolean.class
                    && params[1].isEnum()
                    && params[2] == Long.class
                    && params[3] == boolean.class) {
                final Object defaultSource = pickEnumConstant(params[1], "PLAY_STORE", 1);
                XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.args[0] = Boolean.TRUE;
                        if (param.args[1] == null && defaultSource != null) {
                            param.args[1] = defaultSource;
                        }
                        param.args[3] = Boolean.TRUE;
                    }
                });
                count++;
            }
        }
        return count;
    }

    private static int hookGoldAccess(Class<?> goldAccessCls, Class<?> featureEnumCls) {
        int count = 0;
        for (Constructor<?> ctor : goldAccessCls.getDeclaredConstructors()) {
            Class<?>[] params = ctor.getParameterTypes();
            if (params.length == 10
                    && params[0] == boolean.class
                    && Map.class.isAssignableFrom(params[1])
                    && params[2] == boolean.class
                    && params[9] == boolean.class) {
                final Object defaultSource = params[7].isEnum()
                        ? pickEnumConstant(params[7], "PLAY_STORE", 1)
                        : null;
                XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.args[0] = Boolean.TRUE;
                        param.args[2] = Boolean.TRUE;
                        if (param.args[7] == null && defaultSource != null) {
                            param.args[7] = defaultSource;
                        }
                        param.args[9] = Boolean.TRUE;
                    }
                });
                count++;
            }
        }

        for (Method m : goldAccessCls.getDeclaredMethods()) {
            if (Modifier.isStatic(m.getModifiers())) {
                continue;
            }
            Class<?>[] params = m.getParameterTypes();
            Class<?> ret = m.getReturnType();

            if (featureEnumCls != null && params.length == 1 && params[0] == featureEnumCls) {
                if (ret == boolean.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.setResult(Boolean.TRUE);
                        }
                    });
                    count++;
                } else if (ret.isEnum()) {
                    final Object enabledState = pickEnumConstant(ret, "ENABLED", 0);
                    if (enabledState != null) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                param.setResult(enabledState);
                            }
                        });
                        count++;
                    }
                }
            } else if (params.length == 0 && ret.isEnum()) {
                Object allowed = findExactEnumConstant(ret, "ALLOWED");
                Object upsell = findExactEnumConstant(ret, "UPSELL");
                if (allowed != null && upsell != null) {
                    final Object allowedState = allowed;
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.setResult(allowedState);
                        }
                    });
                    count++;
                }
            }
        }
        return count;
    }

    private static int hookEntitlementInfo(Class<?> entInfoCls) {
        int count = 0;
        for (Constructor<?> ctor : entInfoCls.getDeclaredConstructors()) {
            Class<?>[] params = ctor.getParameterTypes();
            if (params.length >= 3
                    && params[0] == String.class
                    && params[1] == boolean.class
                    && params[2] == boolean.class) {
                XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object id = param.args[0];
                        if (id instanceof String && "gold".equalsIgnoreCase((String) id)) {
                            param.args[1] = Boolean.TRUE;
                        }
                    }
                });
                count++;
            }
        }
        return count;
    }

    private static Class<?> safeFindClass(String name, ClassLoader cl) {
        try {
            return XposedHelpers.findClass(name, cl);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object findExactEnumConstant(Class<?> enumCls, String name) {
        Object[] constants = enumCls.getEnumConstants();
        if (constants == null) {
            return null;
        }
        for (Object c : constants) {
            if (c instanceof Enum && name.equals(((Enum<?>) c).name())) {
                return c;
            }
        }
        return null;
    }

    private static Object pickEnumConstant(Class<?> enumCls, String preferredName, int fallbackOrdinal) {
        Object exact = findExactEnumConstant(enumCls, preferredName);
        if (exact != null) {
            return exact;
        }
        Object[] constants = enumCls.getEnumConstants();
        if (constants == null || constants.length == 0) {
            return null;
        }
        if (fallbackOrdinal >= 0 && fallbackOrdinal < constants.length) {
            return constants[fallbackOrdinal];
        }
        return constants[0];
    }
}
