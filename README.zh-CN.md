# Meshway

Meshway 是自托管的 VPN：包含 HTTPS 控制服务、带认证的 UDP/TLS 中继、Linux 出口端、Windows 桌面端、Android 客户端和 Linux CLI。客户端不依赖 Tailscale、Headscale、Shizuku 或另装 WireGuard 应用。Windows/Linux 使用 WireGuard Go；Android 使用 WireGuard Android tunnel backend。

## 功能范围

- 管理员可设置关闭/公开/邀请注册；邀请可设次数和过期时间；支持改密、重置、停用和删除账号，以及分组、账号并发和带宽限制。
- 用户首次登录自动注册客户端设备，私钥仅保存在本机；凭据可撤销。退出后再次登录会复用原设备身份，不反复创建节点。
- 仅向用户显示已批准且在线的出口；管理员可设置出口备注、查看活动会话/流量并撤销设备。
- 管理网页可生成 Linux x86-64 或 Windows x64 出口脚本。脚本内含短时一次性授权、要求用户同意并以前台运行。出口设备只需主动访问 HTTPS 和服务器中继，无需公网 IP、入站映射或开机服务。
- 优先认证 UDP，网络不允许时回退到 TLS/TCP。中继只能转发 WireGuard 加密数据，不能解密用户流量。
- 默认全局 IPv4/IPv6 路由和隧道 DNS；保留物理中继路由防止隧道套娃。连接期间中继失联会阻断 VPN 流量，不会静默切回本地网络。进程崩溃或系统强制结束时无法保证系统级永久 kill switch。
- 管理员可选择新出口是否需要审批；默认要求审批。不包含付费、会员、开机自启或 Android 出口端。

## 部署服务器

首次部署、升级、端口/TLS 配置、备份恢复的完整步骤见[部署教程](docs/deployment.zh-CN.md)。

目标是 Debian x86-64，有指向服务器的 DNS、有效 TLS 证书、systemd/nginx/nftables/iproute2/`resolvectl`。部署脚本检查证书、路由冲突、服务和端口；不修改云厂商防火墙，也不关闭无关服务。

Windows PowerShell 中安装 Go、OpenSSH 和 .NET SDK 8 后，在仓库执行：

```powershell
.\deploy\publish.ps1
```

服务为 `meshway-relay`、`meshway-control`、`meshway-web`。数据库位于 `/var/lib/meshway`；密码、服务密钥和 TLS 密钥不提交源码。UDP/TCP 中继端口由 `/etc/meshway/relay.env` 的 `MESHWAY_RELAY_PORT` 指定，默认 `51901`。云防火墙放行该 TCP/UDP 端口及 TCP `9443`。更新前须保留服务器数据备份。

首次安装创建 `admin` 账号，并生成随机临时密码写入 `/etc/meshway/bootstrap.env`（权限 0600）；首次登录必须立即修改。更新既有服务器会保留数据库和管理员密码。离线恢复管理员时，停止 `meshway-control`，以 `/var/lib/meshway` 所有者身份运行 `/opt/meshway/bin/meshwayd admin-reset`，并设置 `MESHWAY_ADMIN_PASSWORD_FILE` 指向权限为 0600 的临时密码文件。重启服务后，管理员下次登录必须立即修改临时密码。恢复密码可设为 `admin` 作为强制改密引导；否则需为 12–128 位。

## 使用

1. 管理员将注册设为邀请、公开或关闭。创建限次/定时邀请并分享生成链接。
2. Windows、Android 或 Linux 客户端输入服务器地址、账号和密码登录一次，自动登记或复用该设备，不需要粘贴设备码。
3. Linux/Windows 出口所有者从管理页选择系统、下载脚本并确认共享；出口无需公网 IP。是否须管理员批准可由管理员在“出口设备审批”中设置（默认开启）。
4. 选择在线出口并连接，默认接管全局 IPv4/IPv6 流量。断开恢复原路由和 DNS。Android 首次连接需要确认系统 VPN 权限，不开启 Always-on 或开机启动。

### Windows

```powershell
$env:GOOS='windows'; $env:GOARCH='amd64'
go build -buildvcs=false -o dist/meshway.exe ./cmd/meshway
dotnet publish windows/Meshway.Desktop/Meshway.Desktop.csproj -c Release -r win-x64 --self-contained true -o dist/Meshway-Windows-x64
Copy-Item dist/meshway.exe dist/Meshway-Windows-x64/meshway.exe -Force
```

以管理员身份启动 `Meshway.Desktop.exe`，让 Windows 允许更改全局路由。客户端记住登录设备和上次出口，但不会自动连接。

### Android

用 JDK/Android SDK 36 构建 `android/app`。调试 APK 位于 `android/app/build/outputs/apk/debug/app-debug.apk`；对外发布须签名。登录并选出口，首次连接接受 Android VPN 授权。密钥保存在 Android Keystore，应用自己的中继套接字排除在 VPN 路由之外。

### Linux 客户端/出口

编译 `go build -buildvcs=false -o dist/meshway ./cmd/meshway`。登录：`meshway login --server https://服务器:9443 --name 用户名`；列出出口：`meshway nodes`；连接：`sudo --preserve-env=HOME meshway connect --exit 节点ID`；`Ctrl+C` 断开。Linux 全局路由/DNS 要求 root、iproute2、systemd-resolved/`resolvectl`；Linux 出口还需 nftables。Windows 出口脚本会请求管理员权限并下载 CLI 与 Wintun，使用系统 NetNat 提供 IPv4 出口；Windows 自带 NetNat 不提供本项目所需的 NAT66，因此 Windows 出口不承诺 IPv6 公网转发。两种出口均以前台运行，不安装后台服务。

## 构建和测试

```sh
go test ./...
go build -buildvcs=false ./...
```

Windows UI：`dotnet build windows/Meshway.Desktop -c Release`。Android：`cd android && ./gradlew :app:assembleDebug`（Windows 使用 `gradlew.bat`）。测试 `go test ./cmd/meshway -run TestInternetExit -v` 只有在 `MW_TEST_SERVER`、`MW_TEST_USER`、`MW_TEST_PASSWORD` 指向独立测试环境并有已批准 Linux 出口时才执行真实 WireGuard/互联网回包测试。不要使用生产账号或发布测试凭据。

隔离测试环境用没有公网 IP 的出口网络命名空间，真实验证了 WireGuard 客户端/出口和服务端中继、IPv4/IPv6 互联网回包及禁用 UDP 后的 TLS 回退，未更改开发机默认路由。每个发布版本还应在目标 Windows/Linux/Android 系统复测。

## 许可

本项目原创代码采用 GPL-3.0-only，见 [LICENSE](LICENSE)。依赖项按各自许可证授权。
