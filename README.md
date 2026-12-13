# 云栈面板 · yzpanel

云栈面板是一款源码公开、自托管的 Linux 服务器管理面板。通过浏览器管理网站、数据库、文件和运行环境，并集中查看资源用量、日志和备份任务。

**1.1.beta.20261213.1 · AMD64 预发布** ｜ [版本说明与下载](https://github.com/yunzhanlin/yzpanel/releases/tag/v1.1.0-dev.20261213-m814) ｜ [清雅主题使用说明](docs/qingya.md)

更新后默认保留云栈·经典。完整主机管理员可在「软件商店 → 主题市场」预览、安装清雅，随后在「面板设置 → 主题与显示」为当前浏览器启用。已安装管理增加 PHP、MySQL、phpMyAdmin、Nginx、网站防火墙和统计工具入口。

更新器版本号为 `1.1.0-dev.20261213-m814`。AMD64 与 ARM64 的可用版本以各自已发布的签名程序包为准。

[使用手册](docs/handbook/README.md) · [快速安装](#快速安装) · [功能一览](#功能一览) · [在线更新](#在线更新) · [许可与二次开发](#许可与二次开发) · [版本下载](https://github.com/yunzhanlin/yzpanel/releases)

面板软件商店从 [云栈应用仓库](https://github.com/yunzhanlin/yunzhan-apps) 读取正式签名目录。

## 快速安装

准备一台干净的 Debian 12（AMD64 或 ARM64）服务器，用有 `sudo` 权限的账号通过 SSH 登录并复制整个代码块执行。命令自动选择 `curl` 或 `wget`。

```bash
if command -v curl >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh -o yzpanel-install.sh
else
  wget -O yzpanel-install.sh https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh
fi && sudo bash yzpanel-install.sh
```

1. 确认安装并填写服务器 IPv4。安装器从 GitHub 下载并验证签名，再选择面板端口。
2. 在服务器防火墙或云安全组放行安装输出中的面板端口。
3. 打开安装输出中的完整地址 `http://服务器IP:端口/随机入口/`，使用生成的管理员账号和密码登录。服务器上的初始凭据文件是 `/etc/panel/first-login.json`，仅 root 可读。

已安装云栈面板的服务器请使用[在线更新](#在线更新)。首次安装脚本检测到已有面板或网站、数据库环境时会停止。

<details>
<summary>手动下载、验签与安装</summary>

从 [GitHub 版本发布页](https://github.com/yunzhanlin/yzpanel/releases)下载对应架构的压缩包和同一版本的 `.manifest`、`.sig` 及 `signed-release.py`。将这些文件与仓库的[发布公钥](packaging/release-signing.pub)放在同一目录。按需修改下方的 `VERSION` 和 `ARCH`，版本号去掉标签开头的 `v`。

```bash
VERSION=1.1.0-dev.20261213-m814
ARCH=amd64
PACKAGE="panel-${VERSION}-linux-${ARCH}.tar.gz"

printf '%s  %s\n' '020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f' release-signing.pub 'da872219c417aa0487d0c0017eb2037f4b0b759894cfc2d4ac21465d658ceb57' signed-release.py | sha256sum -c - &&
  python3 signed-release.py verify "$PACKAGE" --public-key release-signing.pub &&
  sudo install -d -o root -g root -m 0755 /usr/local/share/yzpanel &&
  sudo install -o root -g root -m 0644 release-signing.pub /usr/local/share/yzpanel/release-signing.pub &&
  sudo python3 signed-release.py install "$PACKAGE" --public-key /usr/local/share/yzpanel/release-signing.pub
```

</details>

## 功能一览

| 模块 | 主要功能 |
| --- | --- |
| 网站管理 | 创建静态或 PHP 站点，配置域名、运行目录、PHP 版本、伪静态、重定向、反向代理，查看站点日志。 |
| SSL 证书 | 在线申请、部署及续期。支持 Let's Encrypt 和 ZeroSSL，ZeroSSL 需要配置 EAB，在线申请使用 HTTP-01 验证。 |
| 数据库管理 | 管理 MySQL / MariaDB 数据库和访问权限，导出备份并从归档恢复。 |
| 文件管理 | 浏览站点目录、拖拽上传、下载、在线编辑、搜索、压缩与解压、修改权限和回收站恢复。 |
| 软件商店 | 安装和管理 Nginx、PHP、MySQL、Redis 等环境，按需选择软件版本。 |
| 资源监控 | 查看 CPU、内存、磁盘、网络的实时和历史数据。 |
| 安全与日志 | 管理面板访问设置，查看防火墙、登录与审计记录。站点 WAF 可用性以已安装的运行环境为准。 |
| 计划任务 | 设置网站和数据库定时备份，查看运行结果和日志。 |

## 在线更新

面板从[版本发布页](https://github.com/yunzhanlin/yzpanel/releases)获取更新。具备登录提醒的版本发现新版时，可选择 **立即更新**、**忽略此版本** 或 **稍后更新**。

也可以打开 **面板设置 → 基本设置 → 系统信息 → 面板版本**，点击 **检查更新 → 一键在线更新**。面板在安装前验证签名和 SHA-256，页面会显示更新进度。

在线更新只更新面板，保留网站文件、业务数据库、站点配置、运行环境和原登录信息。

## 命令行工具箱

已安装 `yz` 工具箱的版本可运行 `sudo yz` 打开菜单。已安装 `yzpanel-update` 的系统也可以参照[面板设置与在线更新](docs/handbook/panel-settings.md)。

`yz` 常用命令如下。

| 命令 | 功能 |
| --- | --- |
| `sudo yz 1` / `sudo yz restart` | 重启面板 |
| `sudo yz 2` / `sudo yz stop` | 停止面板 |
| `sudo yz 3` / `sudo yz start` | 启动面板 |
| `sudo yz 4` / `sudo yz reload` | 重启面板 API 以重载配置 |
| `sudo yz 5` | 修改管理员密码 |
| `sudo yz 6` | 修改管理员用户名 |
| `sudo yz 8` | 修改面板 HTTP 或 HTTPS 端口 |
| `sudo yz 10` | 清除面板登录频率限制 |
| `sudo yz 12` | 取消域名绑定 |
| `sudo yz 13` | 取消面板 IP 白名单 |
| `sudo yz 14` / `sudo yz info` | 查看面板地址和管理员 |
| `sudo yz 22` | 查看最近的面板错误日志 |
| `sudo yz 24` | 关闭管理员动态口令认证 |
| `sudo yz 26` / `sudo yz check` | 检查更新 |
| `sudo yz 27` / `sudo yz update` | 更新面板 |
| `sudo yz 28` / `sudo yz status` | 查看面板服务状态 |
| `sudo yz 29` | 更换面板随机入口 |
| `sudo yz 30` | 查看更新任务状态 |

## 更新记录

- 管理员登录后自动检查新版，并提供立即更新、忽略此版本和稍后更新。
- 新增 `yz` 命令行工具箱，用于管理面板服务、账号、访问入口和更新。
- 在面板设置中加入在线更新，并提供带签名验证的首装脚本。

<details>
<summary>早期提交的中文说明</summary>

| 提交 | 中文说明 |
| --- | --- |
| [c970233](https://github.com/yunzhanlin/yzpanel/commit/c970233590289533dd4a9766deaaf2357553c82f) | 更新项目说明 |
| [c1e669c](https://github.com/yunzhanlin/yzpanel/commit/c1e669ce2c8f01b2d4082a6c65bca48847d289af) | 管理员登录后提示面板新版本 |
| [4a4f3bc](https://github.com/yunzhanlin/yzpanel/commit/4a4f3bc8e84757582015c461b8c279b91ae6927e) | 会话撤销遇到更新锁时保留已受理的更新结果 |
| [62c7844](https://github.com/yunzhanlin/yzpanel/commit/62c7844dc161bb98874c649ede27e757e9eb11a3) | 新增 `yz` 交互式面板管理工具箱 |
| [38d4192](https://github.com/yunzhanlin/yzpanel/commit/38d4192de06bb3d7ec483ccc82c80a147bcae605) | 运行任务期间暂停网页更新，连接中断后保留已受理的提交 |
| [583e495](https://github.com/yunzhanlin/yzpanel/commit/583e4954676ab86c0442daeb623ca0fc9a814650) | 保护现有网站环境，隐藏非交互安装的初始凭据 |
| [1105bc1](https://github.com/yunzhanlin/yzpanel/commit/1105bc1887accaf8f0a2b9d555268a389df97a88) | 新增管理员网页更新和带验签的一键安装 |
| [156f32f](https://github.com/yunzhanlin/yzpanel/commit/156f32f101f1db781623388ec0766ecb082f0e9e) | 记录交叉构建和特权环境测试的验收范围 |
| [96f7a2a](https://github.com/yunzhanlin/yzpanel/commit/96f7a2a17df155a4d90dd50ef33ab6316c27e4d9) | 分开执行常规 CI 检查和特权执行器验收 |
| [72102d6](https://github.com/yunzhanlin/yzpanel/commit/72102d66c86823b6f1e8bf18588c03ca0b7e3298) | 统一构建检查中的 Node.js 调用方式 |
| [967c1a5](https://github.com/yunzhanlin/yzpanel/commit/967c1a5575e923d76e156bc3144f7df6e9bf3e95) | 发布云栈面板预览版与带签名的 GitHub 面板更新功能 |

</details>

## 源码构建与反馈

后端使用 Go，前端使用 Vue 3。构建需要 Go 1.27、Node.js 26 和 Python 3，签名验证使用 OpenSSL 3。

```bash
(cd web && npm ci)
bash packaging/build-release.sh 1.1.0-dev.20261213-m814 amd64
```

各版本的验收范围和已知限制见[发布说明](https://github.com/yunzhanlin/yzpanel/releases)。自行发布派生版本时，请使用自己的签名密钥。

欢迎提交[问题反馈](https://github.com/yunzhanlin/yzpanel/issues)。请附上面板版本、系统版本和复现步骤，并遮盖账号、凭据和面板入口。

## 许可与二次开发

本仓库采用[云栈面板源码公开许可协议](LICENSE)，自该协议随对应源码公开发布起生效。适用范围以随对应版本附带的许可文件为准。

- 个人和企业可以免费部署官方原版，用来管理自身服务器和业务。
- 允许非商业二次开发和分享。二次开发版须在登录后的面板底部显著保留可点击的 [原项目 GitHub 链接](https://github.com/yunzhanlin/yzpanel)。
- 未经项目权利人书面授权，二次开发版不得用于企业经营、收费部署、销售、商业托管或其他商业用途。

已按 Apache-2.0 发布的旧版本和已授予的权利继续适用原许可。也欢迎旧版衍生项目在面板底部保留来源链接。第三方组件继续采用各自的许可证，详见[第三方声明](THIRD_PARTY_NOTICES.txt)。
