# SolaWake

一台能放在床头、也想带出门的 Muse 语音设备。它可以直接连接小米手环，读取心率和睡眠记录，播放语音或音乐。我们想试试，早晨能不能根据佩戴者的反应，逐步调整叫醒方式。

[一代源码](overlay/esp32/) · [SDK 改动](sdk.patch) · [还原与编译](BUILD.md)

**[参与二代选型讨论 · 推荐便宜的 4G 主板，分享 Android / Linux 开发进度](https://github.com/Dumixlzx/Sola-wake/issues/1)**

SolaWake is a wearable-connected Muse voice terminal. Gen 1 runs on ESP32-S3. For Gen 2 we’re looking for an affordable LTE platform that keeps BLE, push-to-talk and Muse available with the display off. [Share your prototype, costs or blockers here.](https://github.com/Dumixlzx/Sola-wake/issues/1)

## 一代做到了什么

原型采用 Waveshare ESP32-S3-Touch-LCD-1.85C Rev2.0、ES8311 音频、麦克风、扬声器、电池和 microSD。手环使用小米手环 10 Pro。设备通过 Wi-Fi 连接 Muse，支持在设备端配置网络代理。手环由开发板通过 BLE 直接访问，日常读取可脱离手机前台应用。

| 模块 | 实现和边界 |
| --- | --- |
| 语音与播放 | 按住说话，支持 MP3、PCM WAV、Muse VM 文件、HTTPS 和 SD 卡。语音回复期间预读文件，等回复结束再播放，按键可打断。 |
| 手环 | 已实现状态查询、按需实时心率、可选历史摘要、通知和振动。需先配置本人手环的配对信息。 |
| 睡眠 | 分块读取 sleep_details v6，校验长度和 CRC，保存到 microSD，返回北京时间、睡眠时长及分期。最近一条记录可能来自上一次睡眠。 |
| 联网 | 分别跟踪 Wi-Fi、Muse 控制会话及隧道。保活版已刷机，锁屏过夜稳定性待验证。 |

### 为什么之前会断音

一开始，播放 MP3 会让板子重启。解码任务从 12 KiB 栈扩大到 32 KiB 后，之前的崩溃样本可以播完。接下来，同一份音频走 HTTPS 很平稳，从 VM 分片读取却每轮停两次。旧播放器在等下一片数据时也停了音频输出。

现在独立读取任务向 128 KiB PSRAM 环形缓冲写入数据，播放任务只管解码和输出。另一个问题出现在真实对话里，Sola 的回复和音乐同时争用扬声器。现在先让 Sola 说完，音乐在后台预读。

| 测试样本 | 改动前每轮卡顿 | 改动后每轮卡顿 | 改动后起播 |
| --- | ---: | ---: | ---: |
| VM，64 kbps MP3，约 3 秒 | 2 | 0 | 0.96 秒 |
| VM，128 kbps MP3，约 5 秒 | 2 | 0 | 1.20–1.98 秒 |
| HTTPS，64 kbps MP3，约 9 秒 | 0 | 0 | 6.95 秒 |
| HTTPS，PCM WAV，约 9 秒 | 0 | 0 | 5.86 秒 |

数据来自一代短样本测试。相邻音频写入间隔超过 60 ms 记为一次卡顿。起播从播放任务开始计时，不含生成语音的时间。更长的预读会多等一会儿，长音频、弱网及多任务并发仍需更多样本。

### 夜间掉线怎么排查

一代用手机热点时出现过夜间离线。保活版在 Muse WebSocket 空闲约 15 秒时发 Ping，约 37.5 秒无入站数据就重建会话。Wi-Fi 断开时由现有重连逻辑重新找网。连接恢复后可查询 `device.health` 的 `connectivity_events` 来检查掉线顺序。

最近一次刷机后看到 Wi-Fi 已连接、VM 列表请求成功，WebSocket 升级收到 HTTP 502。这个阶段还没有建立可发心跳的会话。后续需要分别验证热点锁屏、蜂窝数据中断、代理恢复和 Muse 会话重建。

## 二代想做成什么样

出门插一张 SIM 卡，熄屏后按实体键就能说话。回到床头，它能保持与 Muse 的连接，按需读取手环，到了叫醒时间还能播报天气。最终希望做到接近钥匙扣大小，第一步先用完整设备验证功能。

**原型候选**是一加 6（8 GB + 128 GB），6T 备选。先保留整机的屏幕、音频、电池和天线。也欢迎推荐更便宜、更紧凑的板子。希望至少 2 GB RAM，优先 4 GB 以上，有 LTE、BLE、屏幕、麦克风、扬声器、可充电电池和可编程实体键。比较价格时请把配件和电源也算进去。

| 路线 | 准备验证的问题 |
| --- | --- |
| Linux | 先评估 Mobian ARM64 与 Muse Linux SDK，备选 postmarketOS。重点看 LTE 休眠恢复、BlueZ 重连、音频路由和待机功耗。 |
| Android | 评估设备端 SDK 适配、开机自启、熄屏按键录音、后台 BLE 和系统对常驻服务的限制。欢迎分享已跑通的移植。 |

两条路线都用同一组测试。先只用 SIM 卡联网，熄屏过夜，记录耗电和 Muse 在线时长。再模拟掉线，测量多久能重新接收指令。最后在手环连接时按键说话，检查录音、回复、音乐接播和打断。

### 叫醒流程设想

到设定时间，先看本次睡眠记录是否新鲜，再采一段实时心率作为基线。第一轮振动 5 下，观察反应后再考虑 10 下、20 下。第三轮同步放音乐，一首歌结束后播报当地天气，再继续观察。用户可主动确认醒来或停止。固件目前的振动接口按秒计，振动次数、间隔和清醒确认仍需上层编排与实测。心率变化只作辅助信号。

## 项目来源与致谢

- [Meta · Muse Gadget SDK](https://github.com/facebookincubator/muse-gadget-sdk/tree/69256cc992fa80d1f9b7148e7718c1809f9af60f) 提供一代固件的基础，包括设备注册、加密会话、语音和板级支持。
- [cobanov · Freeband](https://github.com/cobanov/freeband) 提供小米手环在 iPhone 上的开源实现。我们参考了其协议验证向量和 Band 10 Pro 睡眠数据研究，开发板上使用 C 实现。
- [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) 的睡眠解析工作也为记录格式提供了参考。

这是独立社区项目。欢迎在 [Issue #1](https://github.com/Dumixlzx/Sola-wake/issues/1) 介绍你做到了哪一步。请用脱敏后的测试摘要，保留自己的令牌、配对信息、网络配置和个人健康记录。

## 开源许可

SolaWake 自有代码与文档采用 [Apache License 2.0](LICENSE)。欢迎学习、修改、再分发和商用。分发时请附带许可文本、保留适用的版权及归属声明，并在修改过的文件中标明改动。

上游与第三方材料按各自的许可使用。

- [Muse Gadget SDK](https://github.com/facebookincubator/muse-gadget-sdk/blob/69256cc992fa80d1f9b7148e7718c1809f9af60f/LICENSE) 的主许可为 Apache-2.0。SDK 内单独标注许可的依赖、字体和资源沿用各自条款。
- [Freeband](https://github.com/cobanov/freeband#license) 的代码采用 MIT 许可。其来自 Gadgetbridge 的 `gb_*.json` 测试样本采用 AGPL-3.0-or-later，Open Sauce Sans 字体采用 SIL Open Font License。引用这些项目不改变其原有许可。
