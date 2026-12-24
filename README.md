# Locket Gold LSPosed (Heavietnam)

Module LSPosed/Xposed (`com.heavietnam.locket.xposed`) mở khóa **Locket Gold** và toàn bộ feature gate trực tiếp trên bản **Locket gốc từ Google Play (`com.locket.Locket`)**, không cần chỉnh sửa hay ký lại APK Locket.

## Cơ chế hoạt động (Bền vững qua cập nhật)

Thay vì hardcode tên class bị R8 rút gọn (`ko9`, `ds6`, `zs6`, `bt6`, `i15`), module dùng `DexScanner` thuần Java quét chuỗi cố định trong `classes*.dex` của APK Locket đang cài đặt (hỗ trợ cả Split APK) và cache theo timestamp/size của APK:

1. **GoldAccess & GoldStatus (`ko9.v` / `zs6` / `ds6`)**: định vị qua `"android_upsell_features"` + `"gold"` / `"android_year_of_the_horse_icon_enabled"`, ép cờ `entitled = true`, `isGoldSubscriber = true`, `confirmed = true`, nguồn `PLAY_STORE`.
2. **FeatureEnum (`bt6`) & Feature Gates**: định vị qua `"unlimited_friends"` + `"remove_ads"`, ép các hàm kiểm tra feature trả `true` / `ENABLED` và tắt màn hình upsell (`ALLOWED`).
3. **RevenueCat `EntitlementInfo`**: định vị qua `"EntitlementInfo(identifier='"`, ép entitlement `"gold"` có `isActive = true`.

## Build

```bash
bash build.sh
```

## Cài đặt & Sử dụng

1. Cài `Locket_Gold_LSPosed_v1.0.0.apk`.
2. Mở **LSPosed Manager** -> mục **Modules** -> bật **Locket Gold (Heavietnam)**.
3. Chọn scope **Locket** (`com.locket.Locket`).
4. Force Stop và mở lại Locket.
