# Meshway 部署教程

本教程部署在 Debian 12/13 x86-64 VPS。服务端使用 systemd 管理控制服务和中继；客户端和出口设备只在用户手动启动时连接。当前公开入口默认是 `https://de.ikunhome.dpdns.org:9443`，请按自己的域名和端口替换。

## 1. 准备服务器

- Debian x86-64，具有 sudo/root 权限；建议至少 1 vCPU、1 GB 内存和 10 GB 磁盘。
- 一个指向 VPS 公网地址的 DNS A 记录。若添加 AAAA，IPv6 也必须正确路由至 VPS。
- 云防火墙和主机防火墙放行 TCP `9443`、TCP/UDP `51901`。若使用 HTTP-01 申请证书，另放行 TCP `80`；采用 DNS-01 时无需开放 80。
- 确认这些端口没有被其他程序占用。部署器不会自动停止或改写无关服务，也不会自动修改云厂商防火墙。
- 保留 `/var/lib/meshway` 的加密备份；该目录包含账号和设备状态。

从任意管理电脑检查 DNS：

```powershell
Resolve-DnsName de.ikunhome.dpdns.org
```

## 2. 从 GitHub Release 部署

在 VPS 上执行。该脚本会下载选定 release 的 Linux 服务程序以及 Windows 出口文件，校验 `SHA256SUMS.txt`，安装所需 Debian 软件包并设置 TLS：

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
git clone --branch v0.1.5-preview --depth 1 https://github.com/maoruiQa/meshway.git
cd meshway
sudo bash deploy/deploy.sh
```

交互菜单选择 TLS 方式：

- `existing`：服务器上已经有覆盖该域名的证书。
- `http-01`：自动申请和续期；域名必须解析到 VPS，TCP 80 必须可达且空闲。
- `dns-cloudflare`：Cloudflare API Token 自动申请和续期。Token 放在服务器 root 可读的凭据文件中，不要放进命令历史或仓库。
- `dns-manual`：手工添加 DNS TXT 记录；证书到期前需要再次手动续期。
- `auto`：检测有效证书并复用，否则尝试 HTTP-01。

非交互部署示例（已有证书）：

```bash
sudo bash deploy/deploy.sh --non-interactive \
  --domain de.ikunhome.dpdns.org --web-port 9443 --ssl-method existing \
  --cert-file /etc/letsencrypt/live/de.ikunhome.dpdns.org/fullchain.pem \
  --key-file /etc/letsencrypt/live/de.ikunhome.dpdns.org/privkey.pem
```

## 3. 检查服务并首次登录

```bash
sudo systemctl --no-pager --full status meshway-relay meshway-control meshway-web
sudo journalctl -u meshway-relay -u meshway-control -u meshway-web -n 100 --no-pager
curl --fail https://de.ikunhome.dpdns.org:9443/api/v1/health
```

打开 `https://de.ikunhome.dpdns.org:9443`。初始用户名是 `admin`；随机临时密码只写在 VPS 的 `/etc/meshway/bootstrap.env`，权限为 `0600`。用 root 在 VPS 上读取后首次登录，并立即设置新的 12–128 字符密码：

```bash
sudo cat /etc/meshway/bootstrap.env
```

不要把这个文件、密码或 TLS 私钥发送给他人或提交到 Git。首次登录后可在管理界面配置注册策略；建议先设为邀请制，再创建限次/过期邀请。

## 4. 出口设备和用户客户端

1. 管理员登录网页，在设置中选择新出口是否必须审批（默认开启）。
2. 出口设备所有者用自己的账号登录客户端/网页，在出口设备区域下载对应 Windows PowerShell 或 Linux 脚本。脚本中的短时一次性注册凭据不要分享。Linux 运行 `bash meshway-exit-linux.sh`；Windows 在 PowerShell 中运行 `Set-ExecutionPolicy -Scope Process Bypass`，再执行 `.\\meshway-exit-windows.ps1`。按提示确认后保持进程运行；按 `Ctrl+C` 停止。出口无需公网 IP、入站端口映射或开机自启。
3. 如果启用了管理员审批，在“出口设备”区域批准该设备。设备在线后客户端才可使用。
4. Windows 安装 Release 中的 `Meshway-Windows-x64.zip`，解压后以管理员身份启动 `Meshway.Desktop.exe`。Android 安装 `meshway-android-debug.apk`（预览调试构建）。Linux 使用 Release 的 `meshway-linux-amd64` CLI。登录时填写服务地址、用户名和密码；选择在线出口并连接。默认使用全局隧道。Android 首次连接时需授予系统 VPN 权限。
5. 断开后恢复本机网络路由和 DNS。退出脚本终止后出口离线；客户端不会开机自动连接。

## 5. 升级、备份与排错

先备份状态，再拉取新版本并运行同一部署命令；安装器保留现有账号数据库和密码：

```bash
sudo systemctl stop meshway-control meshway-relay meshway-web
sudo tar -C /var/lib -czf "/root/meshway-state-$(date +%F-%H%M%S).tar.gz" meshway
sudo systemctl start meshway-relay meshway-control meshway-web
```

常见检查：

```bash
sudo ss -lntup | grep -E ':(80|9443|51901)\b'
sudo systemctl restart meshway-relay meshway-control meshway-web
sudo journalctl -u meshway-relay -u meshway-control -u meshway-web -f
```

浏览器报 403/502 时先确认 HTTPS 端口、证书域名和 `meshway-web`/`meshway-control` 状态。出口无法上线时检查云防火墙与主机防火墙的 TCP、UDP `51901`，并确认设备系统时间正确。Windows 下载不完整时可比对 Release 的 SHA-256；下载代理需要关闭响应缓冲。不要通过停用 TLS 校验来绕过证书错误。

管理员重置流程和功能/构建说明见根目录 README。项目许可证为 GPL-3.0-only。
