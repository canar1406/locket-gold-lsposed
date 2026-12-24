package com.heavietnam.locket.xposed;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java DEX bytecode & string-pool scanner that resolves obfuscated Locket
 * classes across Play Store updates without bundling native libraries.
 */
final class DexScanner {

    static final class ScanResult {
        String goldBuilderClass;
        String goldBuilderMethod;
        String featureEnumClass;
        String entitlementInfoClass;

        boolean hasCoreHooks() {
            return goldBuilderClass != null && goldBuilderMethod != null;
        }

        boolean isComplete() {
            return hasCoreHooks() && featureEnumClass != null && entitlementInfoClass != null;
        }
    }

    private static final byte[] TARGET_UPSELL =
            "android_upsell_features".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TARGET_GOLD =
            "gold".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TARGET_HORSE =
            "android_year_of_the_horse_icon_enabled".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TARGET_UNLIMITED_FRIENDS =
            "unlimited_friends".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TARGET_REMOVE_ADS =
            "remove_ads".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TARGET_ENTITLEMENT_INFO =
            "EntitlementInfo(identifier='".getBytes(StandardCharsets.UTF_8);

    private static final int BIT_UPSELL = 1;
    private static final int BIT_GOLD = 2;
    private static final int BIT_HORSE = 4;
    private static final int BIT_UNLIMITED_FRIENDS = 8;
    private static final int BIT_REMOVE_ADS = 16;
    private static final int BIT_ENTITLEMENT_INFO = 32;

    private DexScanner() {}

    static ScanResult scanApks(String sourceDir, String[] splitSourceDirs) {
        ScanResult result = new ScanResult();
        List<String> apks = new ArrayList<>();
        if (sourceDir != null && !sourceDir.isEmpty()) {
            apks.add(sourceDir);
        }
        if (splitSourceDirs != null) {
            for (String split : splitSourceDirs) {
                if (split != null && !split.isEmpty()) {
                    apks.add(split);
                }
            }
        }
        for (String apkPath : apks) {
            if (result.isComplete()) {
                break;
            }
            File file = new File(apkPath);
            if (!file.isFile()) {
                continue;
            }
            scanSingleApk(file, result);
        }
        return result;
    }

    private static void scanSingleApk(File apkFile, ScanResult result) {
        try (ZipFile zip = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                if (result.isComplete()) {
                    break;
                }
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!name.startsWith("classes") || !name.endsWith(".dex") || name.indexOf('/') >= 0) {
                    continue;
                }
                byte[] dex = readAll(zip.getInputStream(entry), (int) Math.max(0L, entry.getSize()));
                scanDex(dex, result);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scanDex(byte[] dex, ScanResult result) {
        if (dex == null || dex.length < 0x70) {
            return;
        }
        if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') {
            return;
        }

        int stringIdsSize = u32(dex, 0x38);
        int stringIdsOff = u32(dex, 0x3C);
        int typeIdsSize = u32(dex, 0x40);
        int typeIdsOff = u32(dex, 0x44);
        int methodIdsSize = u32(dex, 0x58);
        int methodIdsOff = u32(dex, 0x5C);
        int classDefsSize = u32(dex, 0x60);
        int classDefsOff = u32(dex, 0x64);

        if (stringIdsSize <= 0 || classDefsSize <= 0) {
            return;
        }

        int idUpsell = -1;
        int idGold = -1;
        int idHorse = -1;
        int idUnlim = -1;
        int idRemAds = -1;
        int idEntInfo = -1;

        for (int i = 0; i < stringIdsSize; i++) {
            int dataOff = u32(dex, stringIdsOff + (i << 2));
            if (dataOff < 0 || dataOff >= dex.length) {
                continue;
            }
            int utf16Len = dex[dataOff] & 0xFF;
            if (utf16Len >= 0x80) {
                continue;
            }
            if (idUpsell < 0 && utf16Len == TARGET_UPSELL.length && matchAsciiString(dex, dataOff, TARGET_UPSELL)) {
                idUpsell = i;
            } else if (idGold < 0 && utf16Len == TARGET_GOLD.length && matchAsciiString(dex, dataOff, TARGET_GOLD)) {
                idGold = i;
            } else if (idHorse < 0 && utf16Len == TARGET_HORSE.length && matchAsciiString(dex, dataOff, TARGET_HORSE)) {
                idHorse = i;
            } else if (idUnlim < 0 && utf16Len == TARGET_UNLIMITED_FRIENDS.length && matchAsciiString(dex, dataOff, TARGET_UNLIMITED_FRIENDS)) {
                idUnlim = i;
            } else if (idRemAds < 0 && utf16Len == TARGET_REMOVE_ADS.length && matchAsciiString(dex, dataOff, TARGET_REMOVE_ADS)) {
                idRemAds = i;
            } else if (idEntInfo < 0 && utf16Len == TARGET_ENTITLEMENT_INFO.length && matchAsciiString(dex, dataOff, TARGET_ENTITLEMENT_INFO)) {
                idEntInfo = i;
            }
        }

        boolean wantBuilder = result.goldBuilderClass == null && idUpsell >= 0 && (idGold >= 0 || idHorse >= 0);
        boolean wantFeatureEnum = result.featureEnumClass == null && idUnlim >= 0 && idRemAds >= 0;
        boolean wantEntInfo = result.entitlementInfoClass == null && idEntInfo >= 0;
        if (!wantBuilder && !wantFeatureEnum && !wantEntInfo) {
            return;
        }

        for (int c = 0; c < classDefsSize; c++) {
            if (result.isComplete()) {
                break;
            }
            int defOff = classDefsOff + c * 32;
            if (defOff + 32 > dex.length) {
                break;
            }
            int classIdx = u32(dex, defOff);
            int classDataOff = u32(dex, defOff + 24);
            if (classDataOff <= 0 || classDataOff >= dex.length) {
                continue;
            }

            int[] pos = new int[]{classDataOff};
            int staticFieldsSize = readUleb128(dex, pos);
            int instanceFieldsSize = readUleb128(dex, pos);
            int directMethodsSize = readUleb128(dex, pos);
            int virtualMethodsSize = readUleb128(dex, pos);

            skipUleb128s(dex, pos, (staticFieldsSize + instanceFieldsSize) * 2);

            for (int section = 0; section < 2; section++) {
                int count = (section == 0) ? directMethodsSize : virtualMethodsSize;
                int methodIdx = 0;
                for (int m = 0; m < count; m++) {
                    methodIdx += readUleb128(dex, pos);
                    /* accessFlags */ readUleb128(dex, pos);
                    int codeOff = readUleb128(dex, pos);
                    if (codeOff <= 0 || codeOff + 16 > dex.length) {
                        continue;
                    }
                    int insnsSize = u32(dex, codeOff + 12);
                    int insnsStart = codeOff + 16;
                    if (insnsSize <= 0 || insnsStart + (insnsSize << 1) > dex.length) {
                        continue;
                    }

                    int mask = scanMethodStrings(
                            dex, insnsStart, insnsSize,
                            idUpsell, idGold, idHorse, idUnlim, idRemAds, idEntInfo);
                    if (mask == 0) {
                        continue;
                    }

                    if (result.goldBuilderClass == null
                            && (mask & BIT_UPSELL) != 0
                            && ((mask & BIT_GOLD) != 0 || (mask & BIT_HORSE) != 0)) {
                        String cls = resolveClassName(dex, typeIdsSize, typeIdsOff, stringIdsSize, stringIdsOff, classIdx);
                        String mth = resolveMethodName(dex, methodIdsSize, methodIdsOff, stringIdsSize, stringIdsOff, methodIdx);
                        if (cls != null && mth != null) {
                            result.goldBuilderClass = cls;
                            result.goldBuilderMethod = mth;
                        }
                    }

                    if (result.featureEnumClass == null
                            && (mask & BIT_UNLIMITED_FRIENDS) != 0
                            && (mask & BIT_REMOVE_ADS) != 0) {
                        String cls = resolveClassName(dex, typeIdsSize, typeIdsOff, stringIdsSize, stringIdsOff, classIdx);
                        if (cls != null) {
                            result.featureEnumClass = cls;
                        }
                    }

                    if (result.entitlementInfoClass == null && (mask & BIT_ENTITLEMENT_INFO) != 0) {
                        String cls = resolveClassName(dex, typeIdsSize, typeIdsOff, stringIdsSize, stringIdsOff, classIdx);
                        if (cls != null) {
                            result.entitlementInfoClass = cls;
                        }
                    }
                }
            }
        }
    }

    private static int scanMethodStrings(
            byte[] dex,
            int insnsStart,
            int insnsSize,
            int idUpsell,
            int idGold,
            int idHorse,
            int idUnlim,
            int idRemAds,
            int idEntInfo) {
        int mask = 0;
        int pc = 0;
        while (pc < insnsSize) {
            int byteOff = insnsStart + (pc << 1);
            int unit0 = u16(dex, byteOff);
            int op = unit0 & 0xFF;

            if (op == 0x1A && pc + 1 < insnsSize) {
                int strIdx = u16(dex, byteOff + 2);
                mask |= bitForString(strIdx, idUpsell, idGold, idHorse, idUnlim, idRemAds, idEntInfo);
            } else if (op == 0x1B && pc + 2 < insnsSize) {
                int strIdx = u32(dex, byteOff + 2);
                mask |= bitForString(strIdx, idUpsell, idGold, idHorse, idUnlim, idRemAds, idEntInfo);
            }

            int width = dalvikInsnWidth(dex, insnsStart, insnsSize, pc, unit0, op);
            if (width <= 0) {
                break;
            }
            pc += width;
        }
        return mask;
    }

    private static int bitForString(
            int strIdx,
            int idUpsell,
            int idGold,
            int idHorse,
            int idUnlim,
            int idRemAds,
            int idEntInfo) {
        if (strIdx == idUpsell) return BIT_UPSELL;
        if (strIdx == idGold) return BIT_GOLD;
        if (strIdx == idHorse) return BIT_HORSE;
        if (strIdx == idUnlim) return BIT_UNLIMITED_FRIENDS;
        if (strIdx == idRemAds) return BIT_REMOVE_ADS;
        if (strIdx == idEntInfo) return BIT_ENTITLEMENT_INFO;
        return 0;
    }

    private static int dalvikInsnWidth(byte[] dex, int insnsStart, int insnsSize, int pc, int unit0, int op) {
        if (op == 0x00) {
            if (unit0 == 0x0100 && pc + 1 < insnsSize) {
                int size = u16(dex, insnsStart + ((pc + 1) << 1));
                return 4 + (size << 1);
            }
            if (unit0 == 0x0200 && pc + 1 < insnsSize) {
                int size = u16(dex, insnsStart + ((pc + 1) << 1));
                return 2 + (size << 2);
            }
            if (unit0 == 0x0300 && pc + 3 < insnsSize) {
                int elemWidth = u16(dex, insnsStart + ((pc + 1) << 1));
                int size = u32(dex, insnsStart + ((pc + 2) << 1));
                long totalBytes = (long) size * (long) elemWidth;
                return 4 + (int) ((totalBytes + 1L) >> 1);
            }
            return 1;
        }
        if (op == 0x18) {
            return 5;
        }
        if (op == 0xFA || op == 0xFB) {
            return 4;
        }
        if (op == 0x03 || op == 0x06 || op == 0x09 || op == 0x14 || op == 0x17 || op == 0x1B
                || (op >= 0x24 && op <= 0x26) || (op >= 0x2A && op <= 0x2C)
                || (op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78)
                || op == 0xFC || op == 0xFD) {
            return 3;
        }
        if (op == 0x02 || op == 0x05 || op == 0x08
                || op == 0x13 || op == 0x15 || op == 0x16 || op == 0x19 || op == 0x1A
                || op == 0x1C || op == 0x1F || op == 0x20 || op == 0x22 || op == 0x23
                || op == 0x29 || (op >= 0x2D && op <= 0x3D) || (op >= 0x44 && op <= 0x6D)
                || (op >= 0xD0 && op <= 0xE2) || op == 0xFE || op == 0xFF) {
            return 2;
        }
        return 1;
    }

    private static String resolveClassName(
            byte[] dex,
            int typeIdsSize,
            int typeIdsOff,
            int stringIdsSize,
            int stringIdsOff,
            int typeIdx) {
        if (typeIdx < 0 || typeIdx >= typeIdsSize) {
            return null;
        }
        int strIdx = u32(dex, typeIdsOff + (typeIdx << 2));
        String desc = readDexString(dex, stringIdsSize, stringIdsOff, strIdx);
        if (desc == null || desc.length() < 3 || desc.charAt(0) != 'L' || desc.charAt(desc.length() - 1) != ';') {
            return null;
        }
        return desc.substring(1, desc.length() - 1).replace('/', '.');
    }

    private static String resolveMethodName(
            byte[] dex,
            int methodIdsSize,
            int methodIdsOff,
            int stringIdsSize,
            int stringIdsOff,
            int methodIdx) {
        if (methodIdx < 0 || methodIdx >= methodIdsSize) {
            return null;
        }
        // method_id_item: ushort class_idx, ushort proto_idx, uint name_idx
        int nameIdx = u32(dex, methodIdsOff + (methodIdx << 3) + 4);
        return readDexString(dex, stringIdsSize, stringIdsOff, nameIdx);
    }

    private static String readDexString(byte[] dex, int stringIdsSize, int stringIdsOff, int strIdx) {
        if (strIdx < 0 || strIdx >= stringIdsSize) {
            return null;
        }
        int dataOff = u32(dex, stringIdsOff + (strIdx << 2));
        if (dataOff < 0 || dataOff >= dex.length) {
            return null;
        }
        int[] pos = new int[]{dataOff};
        /* utf16_size */ readUleb128(dex, pos);
        int start = pos[0];
        int end = start;
        while (end < dex.length && dex[end] != 0) {
            end++;
        }
        return new String(dex, start, end - start, StandardCharsets.UTF_8);
    }

    private static boolean matchAsciiString(byte[] dex, int dataOff, byte[] target) {
        int start = dataOff + 1;
        int end = start + target.length;
        if (end >= dex.length || dex[end] != 0) {
            return false;
        }
        for (int i = 0; i < target.length; i++) {
            if (dex[start + i] != target[i]) {
                return false;
            }
        }
        return true;
    }

    private static int readUleb128(byte[] dex, int[] pos) {
        int p = pos[0];
        int result = 0;
        int shift = 0;
        while (p < dex.length) {
            int b = dex[p++] & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                break;
            }
            shift += 7;
        }
        pos[0] = p;
        return result;
    }

    private static void skipUleb128s(byte[] dex, int[] pos, int count) {
        int p = pos[0];
        for (int i = 0; i < count && p < dex.length; i++) {
            while (p < dex.length && (dex[p++] & 0x80) != 0) {
            }
        }
        pos[0] = p;
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int u32(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static byte[] readAll(InputStream is, int hintSize) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream(hintSize > 0 ? hintSize : 65536);
        byte[] buf = new byte[16384];
        int n;
        while ((n = is.read(buf)) >= 0) {
            if (n > 0) {
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }
}
