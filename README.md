# NetGuard

macOS 13+ 菜单栏应用：检测 IP 出口、DNS / ECS、WebRTC 与 IPv6 泄露，并可在确认泄露后自动断网。只使用系统自带框架。

## 构建与测试

```bash
Scripts/build_app.sh
```

```bash
Scripts/run_tests.sh
```

只需要 CommandLineTools。产物为 `dist/NetGuard.app`（arm64 + x86_64，ad-hoc 签名）；加 `--native` 只编译当前架构。ad-hoc 签名未经公证，复制到其他 Mac 后首次打开需在「系统设置 › 隐私与安全性」中允许。

## 目录

| 目录 | 内容 |
| --- | --- |
| `Sources/Core` | 纯逻辑：子进程执行、IP / CIDR、路由表、解析器、判定、Kill Switch 闸门 |
| `Sources/Services` | 系统与网络探测、断网与恢复 |
| `Sources/App` | 应用状态、Kill Switch 控制器、设置、历史、报告 |
| `Sources/UI` | 菜单栏与仪表盘界面 |

## Kill Switch 的边界

- 它是**事后响应**，不是防火墙。从泄露发生到断网，要经过检测、2 秒后的复检和倒计时，期间流量可能已经泄露。需要零泄露时，请使用代理客户端自带的防火墙级 Kill Switch。
- 默认关闭。开启后需连续两次命中同一违规才会触发。
- 只有 Wi-Fi 能免密码断开。有线网络需要管理员密码，无人值守时无法完成，界面会显示「断网不完整」。
- Fake-IP 模式下，DNS 探针看到的国内上游不代表真实浏览流量，因此只作警告；开启严格模式后才会触发断网。
- 仅开启系统代理（无 TUN）时，以代理出口判断是否回落国内，因为终端程序本来就会直连。

## 隐私

检测时会访问以下第三方服务，它们会看到你的出口 IP：ipify、icanhazip、ip.sb、Cloudflare、ipip.net、ipinfo.io、ip-api.com（仅支持 HTTP 明文）、ipwho.is、ipapi.is、Akamai 与 Google 的 DNS 探针和 STUN 服务器，以及延迟测试所列站点。设置与历史记录只保存在本机。
