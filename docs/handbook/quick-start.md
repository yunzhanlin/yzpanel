# 快速入门

[手册目录](README.md) · [下一章：网站与 SSL](websites.md)

## 准备服务器

- 一台干净的 Debian 12 服务器，CPU 架构为 AMD64 或 ARM64。
- 可通过 SSH 登录，有 root 或 `sudo` 权限。服务器能访问 GitHub，系统能使用 `curl` 或 `wget`。
- 如需公开建站，准备域名、可从公网访问的站点地址，并能管理服务器防火墙或云安全组。

首次安装脚本会检查已有的面板、Web 服务和数据库环境。遇到占用提示时，先确认系统上已有的服务和数据。已有云栈面板的服务器使用[在线更新](panel-settings.md#从网页更新面板)。

## 安装和登录

用有 `sudo` 权限的账号通过 SSH 登录并复制整个代码块执行。命令自动选择 `curl` 或 `wget`。

```bash
if command -v curl >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh -o yzpanel-install.sh
else
  wget -O yzpanel-install.sh https://raw.githubusercontent.com/yunzhanlin/yzpanel/main/install.sh
fi && sudo bash yzpanel-install.sh
```

1. 按提示确认安装。填写实际绑定到服务器网卡的 IPv4；位于云上 NAT 后方时，从公网使用云厂商分配的访问地址。
2. 安装器选择对应架构的签名安装包，校验通过后安装。记录安装完成时给出的端口、完整入口、管理员账号及密码。
3. 在防火墙或云安全组放行该面板 TCP 端口。建议只允许管理网络访问。
4. 浏览器打开类似 `http://服务器地址:端口/随机入口/` 的完整地址。首次凭据还可由 root 从 `/etc/panel/first-login.json` 查看。
5. 首次登录后，在「面板设置 → 基本设置」修改初始密码。将随机入口和登录凭据保存在密码管理器中。

随机入口属于登录地址的一部分。打开裸 IP 和端口可能返回 404。网站端口与面板端口分别设置。

## 安装运行环境

进入「软件商店」，按计划部署的站点选择：

| 我要做什么 | 安装什么 |
| --- | --- |
| 静态网页 | Nginx |
| PHP 网站 | Nginx 和应用兼容的 PHP 版本 |
| 使用 SQL 的 PHP 网站 | 再安装 MySQL 或当前环境提供的 MariaDB |
| 应用需要 Redis | 安装 Redis，并创建或配置对应实例 |

选定版本后开始安装，在安装队列或任务中心等待结果。环境安装成功后，再为网站选择 PHP 版本或为应用创建数据库。
