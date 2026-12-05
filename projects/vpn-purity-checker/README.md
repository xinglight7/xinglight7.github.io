# VPN / IP Purity Checker

Windows 桌面工具，用于检查 VPN 或代理出口的公开信誉、DNS/IPv6 泄漏、
Claude 网络入口和关闭 VPN 后的原始网络速度。

## 功能

- 当前系统代理、出口 IP、国家、城市、ISP 和 ASN
- IPQuery、ProxyCheck、Scamalytics 公开信誉
- VPN、代理、Tor、机房标记和常见公开黑名单
- DNS 解析位置一致性
- IPv6 分流风险
- Claude 页面 Cloudflare/地区拦截
- Anthropic API 网络可达性
- 绕过系统代理的延迟、下载和上传测速
- 深色猫主题界面、高 DPI 支持、可直接复制的完整报告

## 下载

直接下载 Windows 便携版：

[VPN-Purity-Checker-Portable.zip](downloads/VPN-Purity-Checker-Portable.zip)

便携版包含运行环境，解压后双击 `Start.cmd`，不需要安装 Python。

## 从源码运行

要求 Windows 10/11 和带 Tkinter 的 Python 3.10+：

```bash
python vpn_purity_checker.pyw
```

程序只使用 Python 标准库。

## 检测限制

- 公开接口无法读取 Anthropic 内部账号风控。
- Claude 网页可访问或 API 返回 401/403/405，不代表账号不会被限制。
- 测速会绕过系统代理，但如果 TUN 仍然开启，流量仍可能经过 VPN。
- 第三方信誉站点可能存在延迟和误判。
- 本工具不会登录 Claude、绕过验证码或修改 VPN 配置。

## License

MIT License
