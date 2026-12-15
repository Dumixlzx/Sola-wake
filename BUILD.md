# 一代固件构建

目标板为 Waveshare ESP32-S3-Touch-LCD-1.85C Rev 2.0。使用 ESP-IDF v6.0.3，在已加载 IDF 环境的 Bash 终端执行。建议使用不含空格的英文路径。

## 还原完整源码

```bash
git clone https://github.com/Dumixlzx/Sola-wake.git
cd Sola-wake
git clone https://github.com/facebookincubator/muse-gadget-sdk.git sdk
git -C sdk checkout --detach 69256cc992fa80d1f9b7148e7718c1809f9af60f
git -C sdk apply --check ../sdk.patch && git -C sdk apply ../sdk.patch
cp -R overlay/esp32/. sdk/esp32/
```

每步成功后再继续。补丁包含对上游文件的修改，overlay 包含全部新增文件。完整工程位于 `sdk/`。

## 编译中文与 BLE 精简版

```bash
cd sdk/esp32
idf.py -B build-sola -D IDF_TARGET=esp32s3 -D SDKCONFIG="$PWD/build-sola/sdkconfig" -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;devices/sdkconfig.muse;devices/sdkconfig.muse-waveshare-s3-185c;devices/sdkconfig.sola-185c-zh;devices/sdkconfig.sola-185c-ble" build
```

`sdkconfig.sola-185c-zh` 默认启用：
- **简体中文界面**（`CONFIG_MUSE_UI_LANG_ZH=y`）与 **microSD 按需全量 CJK 字库**（`CONFIG_MUSE_CJK_FONT_SD=y`，Flash 仅保留 ~14.5 KB UI 菜单保底字库 + 28 KB PSRAM LRU 缓存，拔卡不出现豆腐块，再插卡 3 秒内自动恢复）；
- **头像形象**（`CONFIG_MUSE_AVATAR_FACE=y` + `CONFIG_MUSE_AVATAR_FACE_SD=y`），主存储迁至 `/sola_sd/FACE/avatar.rec`（上限提升至 128 KB，自动迁移旧 NVS 头像，回复时使用 PSRAM 预压暗副本消除软件混合掉帧，1.85C 顶部柔和遮罩不挡人脸）；
- **电池熄屏保活**（`CONFIG_MUSE_DISABLE_WIFI_NAP=y`，禁用 2 分钟自动断 Wi-Fi，亮屏时预热重连云端会话）与 **15 秒 WebSocket 心跳**；
- **CST816S 触控修复**：混合中断唤醒 + 按压态每帧轮询 + 400 kHz I2C + 横滑取消长按保护，消除松手卡按压状态导致的音量粘连与误触发说话；
- **LVGL 裁剪**：关闭未使用的控件/主题/示例，固件由 ~3.80 MB 降至 ~2.56 MB（`ota_0` 剩余 39%，运行态 PSRAM 约多出 1.2 MB）。

首次烧录和注册请参照上游 SDK 文档。请在本机配置自己的网络、Muse 令牌及手环配对密钥。请勿提交 `sdk/`、串口日志、设备备份或健康记录。

## 生成并写入 SD 卡全量 CJK 字库

刷入固件后，可从上游字库生成 `CJK16.BIN`（约 1.30 MB）并通过 USB 串口写入 `/sola_sd/FONTS/CJK16.BIN`（无需拔卡，端到端 CRC32 校验 + 原子重命名）：

```bash
python3 tools/gen_cjk_sd_font.py --sdk ./sdk --out ./CJK16.BIN
python3 tools/upload_cjk_sd.py --port <COM_PORT> --file ./CJK16.BIN --dest FONTS/CJK16.BIN
```

## 验证

- **协议与音频**：串口输入 `>sola.mi.selftest`、`>sola.audio.status`。
- **实时心率日志**：实时心率采集期间样本会自动追加写入 `/sola_sd/HR/YYYYMMDD.CSV`（北京时间 UTC+8，未授时写入 `UNSYNC.CSV`），可用 `>sola.hr.status`、`>sola.hr.ls`、`>sola.hr.cat=<FILE>` 查看与回读。
- **SD 字库与头像**：输入 `>sola.font.status`、`>sola.font.test=饕餮龍鳳日本語한국어` 验证 SD 按需读取、PSRAM 缓存命中与 5 秒空闲自动卸载（`sd_refs=0`）；输入 `>face?` 确认 `cap=131072` 与头像加载状态。
- **过夜保活**：过夜测试时分别记录 Wi-Fi 断开、Muse 会话断开与恢复时间；若握手返回 HTTP 502，心跳尚未生效。
