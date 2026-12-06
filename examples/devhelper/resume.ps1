[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$TunnelBinary
)

$ErrorActionPreference = 'Stop'
$containerName = 'aegrail-devhelper-gate-1'
$backendBinary = 'D:\Development\devhelper.exe'
$tunnelBinary = (Get-Item -LiteralPath $TunnelBinary).FullName
foreach ($binary in $backendBinary, $tunnelBinary) {
    if (!(Test-Path -LiteralPath $binary -PathType Leaf) -or [IO.Path]::GetExtension($binary) -ne '.exe') {
        throw "Expected an installed Windows executable at $binary."
    }
}

function Get-Listeners([int[]]$Ports) {
    $rows = & "$env:SystemRoot\System32\netstat.exe" -ano
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read Windows TCP listeners.' }
    foreach ($row in $rows) {
        if ($row -match '^\s*TCP\s+(?<address>\[[^\]]+\]|[\d.]+):(?<port>\d+)\s+(?:0\.0\.0\.0|\[::\]):0\s+\S+\s+(?<owner>\d+)\s*$' -and
            [int]$Matches.port -in $Ports) {
            [pscustomobject]@{ Address = $Matches.address.Trim('[', ']'); Port = [int]$Matches.port; Owner = [int]$Matches.owner }
        }
    }
}

function Get-ManagedListener($Listeners, [int]$Port, [string]$Address, [string]$Binary) {
    $matching = @($Listeners | Where-Object Port -eq $Port)
    if ($matching.Count -eq 0) { return }
    foreach ($listener in $matching) {
        $owner = Get-Process -Id $listener.Owner -ErrorAction SilentlyContinue
        if ($listener.Address -ne $Address -or $owner.Path -ne $Binary) {
            throw "Port $Port is already in use at $($listener.Address) by PID $($listener.Owner)."
        }
    }
    $matching
}

function Wait-ManagedListener([int]$Port, [string]$Address, [string]$Binary) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        if (Get-ManagedListener @(Get-Listeners $Port) $Port $Address $Binary) { return }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "$Binary did not listen on port $Port at $Address."
}

function Invoke-DesktopDocker {
    $output = & docker.exe --context desktop-linux @args
    if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop command failed. Ensure its Linux engine is running.' }
    $output
}

function Assert-GateBindings($Bindings) {
    $ports = @{ '8787/tcp' = '8787'; '8080/tcp' = '8091'; '8443/tcp' = '8443' }
    $published = @($Bindings.PSObject.Properties | Where-Object Value)
    if ($published.Name -notcontains '8787/tcp' -or $published.Name -notcontains '8080/tcp') {
        throw 'Gate is missing its expected loopback port bindings.'
    }
    foreach ($port in $published) {
        $binding = @($port.Value)
        if ($binding.Count -ne 1 -or $binding[0].HostIp -ne '127.0.0.1' -or
            $binding[0].HostPort -ne $ports[$port.Name]) {
            throw "Gate has an unexpected port binding for $($port.Name)."
        }
        [int]$binding[0].HostPort
    }
}

$endpoint = & docker.exe context inspect desktop-linux --format '{{.Endpoints.docker.Host}}'
if ($LASTEXITCODE -ne 0 -or $endpoint -ne 'npipe:////./pipe/dockerDesktopLinuxEngine') {
    throw 'Expected the local Docker Desktop Linux engine named pipe.'
}
$gate = Invoke-DesktopDocker inspect --type container $containerName | ConvertFrom-Json
if ($gate.Config.Labels.'com.docker.compose.project' -ne 'aegrail-devhelper' -or
    $gate.Config.Labels.'com.docker.compose.service' -ne 'gate') {
    throw "Container $containerName is not the DevHelper Gate service."
}
$gatePorts = @(Assert-GateBindings $gate.HostConfig.PortBindings)
if ($gate.State.Paused -or $gate.State.Restarting -or $gate.State.Status -notin 'created', 'exited', 'running') {
    throw "Gate cannot be resumed while its state is $($gate.State.Status)."
}

$listeners = @(Get-Listeners ($gatePorts + 18789 + 9093))
$backend = Get-ManagedListener $listeners 18789 '127.0.0.1' $backendBinary
$tunnel = Get-ManagedListener $listeners 9093 '::1' $tunnelBinary
foreach ($listener in ($listeners | Where-Object Port -In $gatePorts)) {
    if (!$gate.State.Running -or $listener.Address -ne '127.0.0.1') {
        throw "Gate port $($listener.Port) is already in use at $($listener.Address) by PID $($listener.Owner)."
    }
}

if (!$backend) {
    Start-Process -FilePath $backendBinary -WorkingDirectory (Split-Path -Parent $backendBinary) `
        -ArgumentList 'serve', '--http', '127.0.0.1:18789' -WindowStyle Hidden
    Wait-ManagedListener 18789 '127.0.0.1' $backendBinary
}
if (!$gate.State.Running) {
    Invoke-DesktopDocker start $gate.Id | Out-Null
}
$gate = Invoke-DesktopDocker inspect --type container $gate.Id | ConvertFrom-Json
if (!$gate.State.Running) { throw 'Gate exited during startup.' }
$activePorts = @(Assert-GateBindings $gate.NetworkSettings.Ports)
if (Compare-Object $gatePorts $activePorts) { throw 'Gate published a different set of ports than expected.' }

if (!$tunnel) {
    $previousContext = $env:DOCKER_CONTEXT
    try {
        $env:DOCKER_CONTEXT = 'desktop-linux'
        Start-Process -FilePath $tunnelBinary -ArgumentList 'admin-tunnel', '--container', $containerName, '--port', '9093' -WindowStyle Hidden
    } finally {
        $env:DOCKER_CONTEXT = $previousContext
    }
    Wait-ManagedListener 9093 '::1' $tunnelBinary
}

Write-Output 'DevHelper UI http://127.0.0.1:8787/'
Write-Output 'Gate panel http://[::1]:9093/?site=development'
