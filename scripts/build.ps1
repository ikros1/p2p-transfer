$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

$env:CGO_ENABLED = '0'
$bundle = 'dist\p2p-transfer'
if (Test-Path $bundle) { Remove-Item -Recurse -Force $bundle }
New-Item -ItemType Directory -Force -Path "$bundle\bin", "$bundle\certs", "$bundle\configs", "$bundle\deploy" | Out-Null

Write-Host '[1/4] building Linux manager'
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'
go build -trimpath -ldflags '-s -w' -o "$bundle\p2p-transfer" .\cmd\p2p-transfer
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[2/4] building Linux server'
go build -trimpath -ldflags '-s -w' -o "$bundle\bin\p2p-server" .\cmd\server
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[3/4] building Ubuntu client'
go build -trimpath -ldflags '-s -w' -o "$bundle\bin\p2p-ubuntu" .\cmd\ubuntu-client
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[4/4] building Windows GUI client'
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'
if (-not (Test-Path 'cmd\windows-client\rsrc_windows_amd64.syso')) {
  go run github.com/akavel/rsrc@latest -manifest cmd\windows-client\app.manifest -o cmd\windows-client\rsrc_windows_amd64.syso
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
go build -trimpath -ldflags '-s -w' -o "$bundle\p2p-transfer.exe" .\cmd\windows-client
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Copy-Item README.md "$bundle\README.md" -Force
Copy-Item certs\README.md "$bundle\certs\README.md" -Force
Copy-Item configs\README.md "$bundle\configs\README.md" -Force
foreach ($d in @('systemd', 'fail2ban', 'nginx')) {
  Copy-Item -Path "deploy\$d" -Destination "$bundle\deploy" -Recurse -Force
}

Write-Host 'bundle:'
Get-ChildItem $bundle -Recurse -File | Sort-Object FullName | Select-Object -ExpandProperty FullName
