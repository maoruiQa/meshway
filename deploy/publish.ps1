param(
    [switch]$SkipBuild,
    [string]$Domain = 'de.ikunhome.dpdns.org',
    [int]$WebPort = 9443,
    [ValidateSet('auto', 'existing', 'http-01', 'dns-cloudflare', 'dns-manual')]
    [string]$SslMethod = 'auto'
)

$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$key = Join-Path $HOME '.ssh\id_ed25519_strato'
$remote = 'root@de.ikunhome.dpdns.org'
$target = '/opt/meshway'
$dist = Join-Path $project 'dist'

if ($Domain -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$') {
    throw "Invalid domain: $Domain"
}
if ($WebPort -lt 1 -or $WebPort -gt 65535 -or $WebPort -eq 80) {
    throw "Invalid web HTTPS port: $WebPort"
}
if (-not (Test-Path -LiteralPath $key)) { throw "SSH key not found: $key" }
New-Item -ItemType Directory -Force -Path $dist | Out-Null

if (-not $SkipBuild) {
    $oldOS = $env:GOOS
    $oldArch = $env:GOARCH
    try {
        $env:GOOS = 'linux'
        $env:GOARCH = 'amd64'
        go build -buildvcs=false -o (Join-Path $dist 'meshway-linux') ./cmd/meshway
        if ($LASTEXITCODE -ne 0) { throw 'Linux client build failed.' }
        go build -buildvcs=false -o (Join-Path $dist 'meshwayd-linux') ./cmd/meshwayd
        if ($LASTEXITCODE -ne 0) { throw 'Linux control build failed.' }
        go build -buildvcs=false -o (Join-Path $dist 'meshway-relay-linux') ./cmd/meshway-relay
        if ($LASTEXITCODE -ne 0) { throw 'Linux relay build failed.' }
        $env:GOOS = 'windows'
        go build -buildvcs=false -o (Join-Path $dist 'meshway-windows-amd64.exe') ./cmd/meshway
        if ($LASTEXITCODE -ne 0) { throw 'Windows exit client build failed.' }
        Copy-Item -LiteralPath (Join-Path $project 'windows\Meshway.Desktop\wintun.dll') -Destination (Join-Path $dist 'wintun.dll') -Force
        Copy-Item -LiteralPath (Join-Path $project 'windows\Meshway.Desktop\Wintun-LICENSE.txt') -Destination (Join-Path $dist 'Wintun-LICENSE.txt') -Force
    }
    finally {
        $env:GOOS = $oldOS
        $env:GOARCH = $oldArch
    }
}

foreach ($binary in @('meshway-linux', 'meshwayd-linux', 'meshway-relay-linux', 'meshway-windows-amd64.exe', 'wintun.dll', 'Wintun-LICENSE.txt')) {
    if (-not (Test-Path -LiteralPath (Join-Path $dist $binary))) { throw "Missing build artifact: $binary" }
}

$sshArgs = @('-i', $key, '-o', 'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes')
& ssh @sshArgs $remote "install -d -o root -g root -m 0755 $target/bin $target/deploy $target/deploy/templates $target/web"
if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the remote Meshway directory.' }
& scp @sshArgs (Join-Path $dist 'meshway-linux') (Join-Path $dist 'meshwayd-linux') (Join-Path $dist 'meshway-relay-linux') (Join-Path $dist 'meshway-windows-amd64.exe') (Join-Path $dist 'wintun.dll') (Join-Path $dist 'Wintun-LICENSE.txt') "${remote}:$target/bin/"
if ($LASTEXITCODE -ne 0) { throw 'Could not upload the server and exit-node binaries.' }
& scp @sshArgs -r (Join-Path $project 'deploy') (Join-Path $project 'web') "${remote}:$target/"
if ($LASTEXITCODE -ne 0) { throw 'Could not upload Meshway deployment files.' }

$remoteCommand = "sed -i 's/\r`$//' $target/deploy/*.sh $target/deploy/*.service $target/deploy/templates/*.in && " +
    "bash $target/deploy/deploy.sh --non-interactive --domain '$Domain' --web-port $WebPort --ssl-method '$SslMethod'"
& ssh @sshArgs $remote $remoteCommand
if ($LASTEXITCODE -ne 0) { throw 'Remote deployment failed. Check the Meshway service status before retrying.' }

$urlPort = if ($WebPort -eq 443) { '' } else { ":$WebPort" }
Write-Host "Meshway control deployed. Open https://$Domain$urlPort and sign in as admin with the one-time password in /etc/meshway/bootstrap.env, then change it immediately."
