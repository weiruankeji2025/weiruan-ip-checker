<div align="center">

# 🌐 IP 检测（升级版）

**归属 / ISP / 代理·VPN·Tor·机房信号 / 风险评分 / 流媒体与 AI 解锁记录**

[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

</div>

> 风险评分为基于公开信号的启发式估算，不是任何厂商的官方判定；流媒体/AI 解锁以你在对应官网的实测结果为准，本工具不绕过地区限制。

## ✨ 功能

| 功能 | 说明 |
|---|---|
| 🔍 IP 查询 | 查本机出口 IP 或任意 IPv4/IPv6：地区、ISP/组织、ASN、时区（ipwho.is / ipapi.co 公开接口自动容错切换） |
| 🏷️ 地址分类 | 公网 / 私有 / 回环 / 链路本地 / CGNAT / 保留 / 组播，IPv4+IPv6 |
| ⚠️ 风险评分 | 代理 +30、VPN +25、Tor +45、机房 IP +15、滥用分加权，0–100 分逐项列理由 |
| 🎬🤖 解锁记录 | Netflix、Disney+、YouTube Premium、Spotify、Max、ChatGPT、Claude、Gemini、Copilot：点「去实测」到官网确认，回来记录完整/部分/未解锁，自动汇总评级（存本机浏览器） |
| 📋 检测报告 | 一键复制/下载 Markdown 报告，IP 默认打码（`8.8.*.*`），可勾选显示完整 |
| 🐒 油猴脚本 | 任意页面点油猴菜单「威软·检测当前 IP」速查出口 IP 与风险；默认无界面、不自动发请求 |

## 🚀 使用方法

### 前端页面
浏览器打开 `index.html`（或部署到 GitHub Pages / 自己的站点，如 weiruan.org 的 IP 体检页升级替换），打开即自动查本机 IP。

### 油猴脚本
1. 安装 [Tampermonkey](https://www.tampermonkey.net/) 扩展。
2. 把 `weiruan-ip-checker.user.js` 拖进 Tampermonkey 安装（发布到 GitHub 后可换成一键安装链接）。
3. 任意页面点 Tampermonkey 菜单 →「威软·检测当前 IP」。

## 🔧 原理

```
本机/指定 IP ──▶ ipwho.is ──失败容错──▶ ipapi.co ──▶ 形状归一化（兼容 ip-api 形状）
信号 {proxy,vpn,tor,hosting,abuseScore} ──加权──▶ 风险分 0–100 + 逐项理由
解锁实测结果 {netflix:full,...} ──汇总──▶ 完整/部分/未解锁计数 + 得分 + 评级
报告生成 ──IP 打码──▶ Markdown（复制/下载）
```

## 📁 结构

```
index.html                    前端检测页
app.js                        前端逻辑（多接口容错、解锁记录、报告）
core.js                       纯逻辑（IP校验/分类/归一化/风险评分/解锁汇总/报告），Node 可单测
weiruan-ip-checker.user.js    油猴脚本（菜单速查出口 IP）
test.js                       单元测试
LICENSE                       GPL-3.0
```

## 🧪 开发与测试

```bash
node --check core.js && node --check app.js && node --check weiruan-ip-checker.user.js
node test.js
```

## ⚠️ 已知限制

- 公开免费接口有速率限制且信号字段不全（如 VPN 标记各家口径不同），评分仅供参考。
- 解锁状态无法纯前端可靠自动判定（各服务有自己的检测与登录态），故采用实测记录方式，不做虚假自动检测。
- 查询指定 IP 时，代理/VPN 等信号取决于接口数据库收录情况。

---

<div align="center">

**[威软科技 weiruan.org](https://weiruan.org)** · GPL-3.0 开源

</div>
