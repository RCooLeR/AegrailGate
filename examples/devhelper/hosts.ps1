# Print an Nginx server_name directive using local configuration only.
$ErrorActionPreference = 'Stop'
$loopback = @{}
$other = @{}
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
foreach ($line in [IO.File]::ReadLines($hostsFile)) {
    $fields = ($line.Split('#')[0].Trim() -split '\s+')
    $address = $null
    if ($fields.Count -lt 2 -or ![Net.IPAddress]::TryParse($fields[0], [ref]$address)) { continue }
    foreach ($name in $fields[1..($fields.Count - 1)]) {
        if ([Net.IPAddress]::IsLoopback($address)) { $loopback[$name] = $true }
        else { $other[$name] = $true }
    }
}
$directives = docker --context desktop-linux exec devhelper-nginx-1 sh -c 'grep -hE "^[[:space:]]*server_name[[:space:]]+" /etc/nginx/conf.d/*.conf'
if ($LASTEXITCODE -ne 0) { throw 'Cannot read active DevHelper vhost names.' }
$names = @(foreach ($line in $directives) {
    if ($line -notmatch '^\s*server_name\s+([^;]+);') { continue }
    foreach ($name in ($Matches[1].Trim() -split '\s+')) {
        if ($name -match '^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$' -and
            $loopback.ContainsKey($name) -and !$other.ContainsKey($name) -and
            $name -ne 'localhost' -and $name -notlike '*.localhost') { $name.ToLowerInvariant() }
    }
})
$names = @($names | Sort-Object -Unique)
if (!$names.Count) { throw 'No exact DevHelper vhost also resolves through a Windows loopback hosts entry.' }
'server_name ' + ($names -join ' ') + ';'
