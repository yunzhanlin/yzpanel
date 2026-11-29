# 云栈面板 · yzpanel

自托管服务器管理面板，Go 后端、Vue 3 界面，支持网站、文件、数据库、软件运行环境、监控、计划任务和安全管理。

**当前是开发预览版。Debian 12 x86_64 已部署验证；完整生产验收仍在进行。** Debian 13/14 的专项验收尚未完成，部分网站管理及软件商店整合功能仍在开发。公开代码和安装包不代表全部 P0 已通过。

## 获取

在干净的 Debian 12 服务器执行：

```bash
if command -v curl >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh -o yzpanel-install.sh
else
  wget -O yzpanel-install.sh https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh
fi && sudo bash yzpanel-install.sh
```

确认安装目录及服务器 IP 后自动下载并验签安装包、选择空闲端口，完成后显示 `http://IP:端口/随机入口/`。账号、密码和入口在首次安装时生成；交互终端显示初始账号和密码，非交互执行只提示服务器 root 私有凭据文件。已有面板或网站数据库环境会拒绝首装，请从原面板设置更新。云安全组需要放行实际面板端口。

安装包、校验文件和签名统一发布在 [GitHub Releases](https://github.com/yunzhanlin/yzpanel/releases)。目前提供 Linux amd64 包。首次安装请使用干净的 Debian 12 主机；安装器遇到已有网站/数据库/面板配置会拒绝，不会替你清空。

当前包：`panel-0.1.0-dev.720-m751-linux-amd64.tar.gz`。

下载同一版本的压缩包、`.manifest`、`.sig`、`release-signing.pub` 和 `signed-release.py`，在空目录执行：

```bash
printf '%s  %s\n' '020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f' release-signing.pub | sha256sum -c -
python3 signed-release.py verify panel-0.1.0-dev.720-m751-linux-amd64.tar.gz --public-key release-signing.pub
sudo install -d -o root -g root -m 0755 /usr/local/share/yzpanel
sudo install -o root -g root -m 0644 release-signing.pub /usr/local/share/yzpanel/release-signing.pub
sudo python3 signed-release.py install panel-0.1.0-dev.720-m751-linux-amd64.tar.gz --public-key /usr/local/share/yzpanel/release-signing.pub
```

安装完成后在服务器的 root 私有文件 `/etc/panel/first-login.json` 查看随机入口及首次账号。不要将该文件上传到仓库。

## 在线更新

管理员登录后会自动检查新版本，弹窗提供“立即更新”“忽略此版本”“稍后更新”。忽略选择按当前浏览器、面板入口和管理员保留，只屏蔽该版本；稍后选择保留到本标签页下次重新登录。设置页仍可随时手动检查并更新。普通用户不请求管理员更新接口。

在 **面板设置 → 基本设置 → 系统信息 → 面板版本** 点击 **检查更新**，有新版本时点击 **一键在线更新** 并确认。页面显示下载、验签、预检和更新状态；服务短暂断开或刷新页面后继续读取原请求，成功后自动刷新为新版本。

有安装或维护任务时，页面直接提示并禁止提交，完成原任务后重新检查即可。仅有面板设置权限的管理员可更新，接口保留登录、角色、CSRF 和审计校验。固定从 `yunzhanlin/yzpanel` Releases 获取公开包，检查 Ed25519 签名和 SHA-256 后才安装。目前预览发布也会参与版本检查，只有更高版本会执行更新；不会自动无人值守升级。

更新提交独立 systemd 任务，面板服务重启不会中断它。请求绑定已检查的版本与原请求ID；重复提交、丢回复和刷新不会产生第二次更新。失败保留原回执与root私有日志。管理员仍可用 `yzpanel-update check|update|status` 作为可选命令行工具。

**更新范围仅为面板程序、界面、面板自身配置及元数据结构迁移。** 网站文件、业务 MySQL/MariaDB 数据、账号授权、已安装 PHP/Nginx/MySQL 等运行环境、站点配置和原登录信息保留。在线更新不执行业务库导入、恢复、初始化或删除，也不执行系统包升级；缺少依赖时会停止并报告。面板自身 SQLite 元数据可能兼容迁移，并由原安装事务保留恢复资料，它不属于业务数据库。

## 构建

需要 Go 1.27、Node.js 26 和 Python 3；签名验证使用 OpenSSL 3。当前公开包由 macOS 交叉构建并在 Debian12 验收；常规 Linux CI 的 Executor 仅编译，完整特权运行测试仍有前提与旧 WAF 测试路径待修正，详见 Release 已知限制。

```bash
cd web && npm ci && cd ..
bash packaging/build-release.sh 0.1.0-dev.720-m751 amd64
```

正式发布私钥不在仓库，也不打进安装包。维护者应使用自己的离线私钥签名；本仓库公钥只信任本项目的官方发布。第三方 fork 应生成并固定自己的密钥。

## 数据和许可

本仓库只包含程序源码、测试、构建配置及公开文档，不包含服务器密码、用户数据、网站文件、数据库、备份、私钥或本地验收证据。

本版本的许可范围见随附的[云栈面板源码公开许可协议](LICENSE)。个人和企业可部署官方原版用于自身运维。二次开发版须在面板底部显著保留原项目链接，商用须取得书面授权。已授予的 Apache-2.0 权利继续有效，第三方组件沿用[各自的许可证](THIRD_PARTY_NOTICES.txt)。

## 命令行工具箱

安装或更新后，在服务器输入 `sudo yz` 打开菜单，也可直接输入编号：

| 命令 | 功能 |
| --- | --- |
| `yz 1` / `yz restart` | 重启面板 |
| `yz 2` / `yz stop` | 停止面板 |
| `yz 3` / `yz start` | 启动面板 |
| `yz 4` / `yz reload` | 重启面板 API 以重载配置 |
| `yz 5` | 修改管理员密码 |
| `yz 6` | 修改管理员用户名 |
| `yz 8` | 修改面板 HTTP 或 HTTPS 端口 |
| `yz 10` | 清除面板登录频率限制 |
| `yz 12` | 取消域名绑定，保留 HTTP 安全入口 |
| `yz 13` | 取消面板 IP 白名单 |
| `yz 14` / `yz info` | 查看面板地址和管理员 |
| `yz 22` | 查看最近面板错误日志 |
| `yz 24` | 关闭管理员动态口令认证 |
| `yz 26` / `yz check` | 检查 GitHub 更新 |
| `yz 27` / `yz update` | 仅更新面板 |
| `yz 28` / `yz status` | 查看面板服务状态 |
| `yz 29` | 生成新的十位随机安全入口 |
| `yz 30` | 查看原更新任务状态 |

密码在终端隐藏输入，不通过命令行参数传递；修改账户后撤销该账户现有会话。入口变更使用设置页相同的预检、修订检查和受控回退，不改网站和数据库服务。
