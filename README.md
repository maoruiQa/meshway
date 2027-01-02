# Meshway

Meshway is a self-hosted account portal and VPN client. Its control API, account flow, enrollment, node list, approval and client UI belong to this project. The Windows/Linux core embeds WireGuard Go; the Android app embeds WireGuard Tunnel. People do not install or sign in to Tailscale, Headscale, or a separate WireGuard client.

## Current scope

- Product and project name: **Meshway**.
- Local first boot creates `admin` / `admin`; the first authenticated request is restricted to changing that temporary password (12-128 characters). Public VPS deployment generates a random temporary admin password in `/etc/meshway/bootstrap.env` instead. Registration starts closed and can be opened by an administrator.
- Enrollment codes are stored as hashes, expire after 10 minutes and can be used once. Devices get separate revocable tokens. Exit devices are hidden from client selection until an admin approves them and they heartbeat online.
- Windows desktop source: `windows/Meshway.Desktop`, using the bundled Go WireGuard core.
- Windows uses the embedded WireGuard Go engine and the included, signed Wintun 0.14.1 runtime. Client profiles are encrypted with Windows DPAPI for the current user; the desktop disconnect command asks the core to clean up routes before exiting.
- Android source: `android/app`, using the embedded WireGuard Android tunnel backend as a client only. Android exit-node hosting is not supported. Tokens and private keys are encrypted with Android Keystore. The application does not configure Always-on VPN or a boot receiver.
- Linux client: the `meshway` Go CLI with an in-process WireGuard TUN backend.
- Linux exit agent: `meshway exit run`; it adds a per-device nftables NAT table and temporarily enables IP forwarding, restoring those settings on a clean stop.
- User devices and exit agents start only when the person runs or connects them. The control service can start with the VPS.

## Data-plane limits

The first data plane connects each client directly to its selected exit over UDP. There is no relay service or NAT hole-punching. An exit node must have a publicly reachable UDP endpoint (or a router port-forward) and the configured UDP port must be allowed by the network firewall. Clients can connect from ordinary NAT networks because they initiate the tunnel outbound. Linux exit nodes are implemented; Windows exit-node forwarding is not yet implemented. Do not enroll a Windows computer as an exit.

The initial overlay is `10.239.0.0/16` plus `fd42:6d65:7368:1::/64` for clients and `fd42:6d65:7368:2::/64` for exits. Installer preflight refuses an existing IPv4 route for `10.239.0.0/16`; change the allocation if this conflicts with a local network. Full-tunnel clients install split default routes for both IP families and set tunnel DNS to Cloudflare resolvers, restoring prior DNS settings on a clean disconnect. Linux clients require `systemd-resolved` (`resolvectl`) and root privileges; otherwise the client refuses to start the full tunnel. If the selected exit lacks working IPv6 egress, IPv6 traffic will fail closed rather than fall back to the local connection.

Linux exit forwarding adds an isolated nftables table but does not rewrite the host's existing firewall chains. A host firewall with a restrictive forward policy must explicitly allow forwarding from the Meshway TUN interface. The server defines the exit UDP port with `MESHWAY_EXIT_PORT` (default `51901`); the installer checks for a local conflict but does not modify provider firewalls, so that UDP port must be opened there.

## Install the control plane on the VPS

Build/publish from Windows with `deploy/publish.ps1`. It uses the existing SSH key at `%USERPROFILE%\.ssh\id_ed25519_strato`, keeps that key local, and uploads only binaries, web assets and deploy files. The installer targets the existing Debian VPS and domain in the script. It checks the TLS certificate, overlay route and ports before installing.

The installer disables only the previous project units named `strato-control`, `strato-portal` and `strato-https` when present. It does not uninstall or stop the pre-existing `tailscaled`, OpenVPN, system Nginx, or unrelated services. Old Strato project files and state are left in place. It starts `meshway-control` and a separate Nginx instance on TCP 9443; it does not open firewall ports.

After deployment, open the HTTPS URL configured by the server administrator, sign in as `admin` with the bootstrap password stored in `/etc/meshway/bootstrap.env`, and change it immediately. The control server address is not embedded in client builds: Android and Windows ask for it, while Linux accepts it with `meshway login --server URL` and stores it in the protected local profile. The previous Strato project databases remain untouched and are not automatically migrated. A local development server can be started with `go run ./cmd/meshwayd` and `MESHWAY_LISTEN=127.0.0.1:19444`; the default data path is `/var/lib/meshway` on Linux.

## Connect devices

1. Sign in to your Meshway control server and create a one-time client enrollment code.
2. Windows: build and publish in PowerShell:

```powershell
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
go build -buildvcs=false -o dist/meshway.exe ./cmd/meshway
dotnet publish windows/Meshway.Desktop/Meshway.Desktop.csproj -c Release -r win-x64 --self-contained true -o dist/Meshway-Windows-x64
Copy-Item dist/meshway.exe dist/Meshway-Windows-x64/meshway.exe -Force
```

`wintun.dll` and its license are included by the desktop project. Run Meshway as administrator, sign in, paste the code to enroll, select an approved online exit and connect.
3. Android client only: install the built Meshway APK, sign in, enroll with a one-time client code, select an online exit, and accept Android's VPN permission prompt. Android devices cannot be deployed as exit nodes.
4. Linux: run `meshway login --server https://YOUR-CONTROL-SERVER --name USER`, then `meshway enroll --role client --name DEVICE`. It prompts for the one-time code without echoing it. Use `meshway nodes` to find an exit ID, then `sudo --preserve-env=HOME meshway connect --exit ID`. Ctrl+C disconnects.
5. To share a Linux device as an exit, sign in to the web portal, choose **共享出口**, and enter only the device's publicly reachable host or IP. The server applies its configured UDP port to both the downloaded script and the registered endpoint. Run the script on Linux x86_64. It downloads the matching client binary from that control server, signs in interactively, registers the device with a 10-minute one-use key, and starts the exit agent. After an administrator approves it, clients can select it. Press Ctrl+C to stop; the script does not install a service or enable startup.

There is no automatic client or exit-node startup. Select a node and confirm the public IPv4/IPv6 address on the target network before trusting the tunnel. Revoking a client removes its peer from the exit on the next control poll; if the control service is unreachable, an exit keeps its last peer set until the next successful poll or process stop.

## Build and test

Requirements: Go 1.25 or newer for Windows/Linux binaries; .NET SDK 8 for the WPF app; JDK, Android SDK 36, Android Gradle Plugin 9.5 and Gradle 9.6 for Android.

```powershell
go test ./...
go build -buildvcs=false ./...
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; go build -buildvcs=false -o dist/meshway.exe ./cmd/meshway
dotnet build windows/Meshway.Desktop/Meshway.Desktop.csproj
Set-Location android
.\gradlew.bat :app:assembleDebug
```

The Android debug APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`. The control/auth tests run without external services. The VPS control plane is deployed and reports exit UDP port `51901`. End-to-end testing on the available Linux client and VPS exit verified WireGuard handshake, online node state, system DNS resolution, IPv4 ICMP and HTTP egress through the VPS (`31.70.71.164`), preservation of the physical route to the control server, and cleanup of client routes/DNS and exit forwarding/NAT state. Client IPv6 egress, Windows/Android runtime behavior, and node revocation have not been exercised. The test machine WSL uplink has MTU 1280; small IPv4 traffic passed, while larger HTTPS transfers timed out on this constrained path.

## License

Meshway's original code is licensed under GPL-3.0-only; see [LICENSE](LICENSE). Bundled third-party components, including Wintun, remain under their own licenses and notices.
