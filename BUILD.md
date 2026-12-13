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

每步成功后再继续。补丁包含对上游文件的修改，overlay 包含全部新增文件。完整工程位于 sdk/。

## 编译中文和 BLE 版本

```bash
cd sdk/esp32
idf.py -B build-sola -D IDF_TARGET=esp32s3 -D SDKCONFIG="$PWD/build-sola/sdkconfig" -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;devices/sdkconfig.muse;devices/sdkconfig.muse-waveshare-s3-185c;devices/sdkconfig.sola-185c-zh;devices/sdkconfig.sola-185c-ble" build
```

首次烧录和注册请参照上游 SDK 文档。请在本机配置自己的网络、Muse 令牌及手环配对密钥。请勿提交 sdk/、串口日志、设备备份或健康记录。

## 验证

串口输入 `>sola.mi.selftest` 检查协议自测，输入 `>sola.audio.status` 查看音频状态。实时心率采集期间样本会自动追加写入 microSD 卡 `/sola_sd/HR/YYYYMMDD.CSV`（北京时间 UTC+8，未授时写入 `UNSYNC.CSV`），可用 `>sola.hr.status`、`>sola.hr.ls`、`>sola.hr.cat=<FILE>` 查看状态与回读。中文板配置将 Muse WebSocket 心跳设为 15 秒。过夜测试时分别记录 Wi-Fi 断开、Muse 会话断开与恢复时间。若握手返回 HTTP 502，心跳尚未生效。
