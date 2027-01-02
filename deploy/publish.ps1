param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$key = Join-Path $HOME '.ssh\id_ed25519_strato'
$remote = 'root@de.ikunhome.dpdns.org'
$target = '/opt/meshway'
$dist = Join-Path $project 'dist'

if (-not (Test-Path -LiteralPath $key)) { throw "SSH key not found: $key" }
New-Item -ItemType Directory -Force -Path $dist | Out-Null

if (-not $SkipBuild) {
    $oldOS = $env:GOOS
    $oldArch = $env:GOARCH
    try {
        $env:GOOS = 'linux'
        $env:GOARCH = 'amd64'
        go build -buildvcs=false -o (Join-Path $dist 'meshway-linux') ./cmd/meshway
        go build -buildvcs=false -o (Join-Path $dist 'meshwayd-linux') ./cmd/meshwayd
        go build -buildvcs=false -o (Join-Path $dist 'meshway-relay-linux') ./cmd/meshway-relay
        $env:GOOS = 'windows'
        go build -buildvcs=false -o (Join-Path $dist 'meshway.exe') ./cmd/meshway
    }
    finally {
        $env:GOOS = $oldOS
        $env:GOARCH = $oldArch
    }
}

foreach ($binary in @('meshway-linux', 'meshwayd-linux','meshway-relay-linux')) {
    if (-not (Test-Path -LiteralPath (Join-Path $dist $binary))) { throw "Missing build artifact: $binary" }
}

$sshArgs = @('-i', $key, '-o', 'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes')
& ssh @sshArgs $remote "install -d -o root -g root -m 0755 $target/bin $target/deploy $target/web"
if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the remote Meshway directory.' }
& scp @sshArgs (Join-Path $dist 'meshway-linux') (Join-Path $dist 'meshwayd-linux') (Join-Path $dist 'meshway-relay-linux') "${remote}:$target/bin/"
if ($LASTEXITCODE -ne 0) { throw 'Could not upload the Linux binaries.' }
& scp @sshArgs -r (Join-Path $project 'deploy') (Join-Path $project 'web') "${remote}:$target/"
if ($LASTEXITCODE -ne 0) { throw 'Could not upload Meshway deployment files.' }
& ssh @sshArgs $remote "tr -d '\r' < $target/deploy/install.sh > /run/meshway-install.sh && chmod 700 /run/meshway-install.sh && bash /run/meshway-install.sh; status=`$?; rm -f /run/meshway-install.sh; exit `$status"
if ($LASTEXITCODE -ne 0) { throw 'Remote installation failed. Check the Meshway service status before retrying.' }

Write-Host 'Meshway control deployed. Open https://de.ikunhome.dpdns.org:9443 and sign in as admin with the one-time password in /etc/meshway/bootstrap.env, then change it immediately.'
