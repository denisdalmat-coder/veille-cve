# Veille CVE - agent local pour Windows (PowerShell 5.1 ou plus, aucun composant a installer)
#
#   agent.ps1                     ouvre l'application sur http://localhost:8765 et repond a ses demandes d'analyse
#   agent.ps1 -ScanTo <fichier>   fait une seule analyse et l'ecrit dans un fichier JSON
#
# L'analyse est en LECTURE SEULE : elle ne corrige rien, ne demande pas de droits administrateur et n'envoie rien.
# Le serveur n'ecoute que sur cette machine (localhost). Fichier volontairement sans accents (encodage PowerShell 5.1).
param([string]$ScanTo, [int]$Port = 8765, [switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$AgentVersion = 1
$Root = Split-Path -Parent $PSScriptRoot
$DataDir = Join-Path $env:LOCALAPPDATA 'VeilleCVE'
$ScanFile = Join-Path $DataDir 'analyse.json'

# ---------------------------------------------------------------------------
# Analyse
# ---------------------------------------------------------------------------
# Chaque releve est isole : une information inaccessible vaut $null ("non verifiable"), jamais "correct".
function Read-Safe([scriptblock]$Block) { try { & $Block } catch { $null } }
function Read-Reg([string]$Path, [string]$Name) {
  $item = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
  if ($null -eq $item) { return $null }
  return $item.$Name
}

function Get-InstalledSoftware {
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  $seen = @{}
  foreach ($i in (Get-ItemProperty $keys -ErrorAction SilentlyContinue)) {
    if (-not $i.DisplayName -or $i.SystemComponent -eq 1 -or $i.ParentKeyName) { continue }
    $id = "$($i.DisplayName)|$($i.DisplayVersion)"
    if ($seen[$id]) { continue }
    $seen[$id] = $true
    [pscustomobject]@{ name = "$($i.DisplayName)".Trim(); version = "$($i.DisplayVersion)".Trim(); publisher = "$($i.Publisher)".Trim() }
  }
}

function Get-PendingUpdates {
  # Windows Update peut etre lent : l'interrogation est abandonnee au bout de 90 secondes
  $job = Start-Job {
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $r.Updates) {
      $sec = $false
      foreach ($c in $u.Categories) { if ($c.CategoryID -in '0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4') { $sec = $true } }
      [pscustomobject]@{ title = $u.Title; severity = "$($u.MsrcSeverity)"; security = ($sec -or [bool]$u.MsrcSeverity) }
    }
    'ok'
  }
  try {
    if (-not (Wait-Job $job -Timeout 90)) { return $null }
    $out = @(Receive-Job $job -ErrorAction Stop)
    if ($out.Count -eq 0 -or $out[-1] -ne 'ok') { return $null }
    $list = @($out | Where-Object { $_ -isnot [string] } | ForEach-Object { [pscustomobject]@{ title = $_.title; severity = $_.severity; security = $_.security } })
    return @{ items = $list }
  } catch { return $null } finally { Remove-Job $job -Force -ErrorAction SilentlyContinue }
}

function Invoke-Scan {
  $nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $build = [int](Read-Reg $nt 'CurrentBuild')
  $checks = [ordered]@{}

  $checks.antivirus = Read-Safe {
    $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 15)
    @{ products = @($products | ForEach-Object {
        # productState : 2e octet = protection active (10/11), 3e octet = signatures a jour (00)
        $hex = '{0:x6}' -f [int]$_.productState
        @{ name = $_.displayName; active = ($hex.Substring(2, 2) -in '10', '11'); up_to_date = ($hex.Substring(4, 2) -eq '00') }
      }) }
  }
  $checks.firewall = Read-Safe {
    $o = @{}
    foreach ($p in (Get-NetFirewallProfile -PolicyStore ActiveStore)) { $o["$($p.Name)"] = ("$($p.Enabled)" -eq 'True') }
    $o
  }
  $checks.disk_encryption = Read-Safe {
    $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
    if ($null -eq $v) { $null } else { @{ state = [int]$v } }
  }
  $checks.secure_boot = Read-Safe {
    $v = Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    if ($null -eq $v) { $null } else { @{ enabled = ($v -eq 1) } }
  }
  $checks.uac = Read-Safe {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    @{ enabled = ((Read-Reg $k 'EnableLUA') -ne 0); prompt = (Read-Reg $k 'ConsentPromptBehaviorAdmin') }
  }
  $checks.smb1 = Read-Safe {
    $client = Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
    $server = Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
    @{ enabled = (($null -ne $client -and $client -ne 4) -or $server -eq 1) }
  }
  $checks.remote_desktop = Read-Safe {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $deny = Read-Reg $k 'fDenyTSConnections'
    $policy = Read-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDenyTSConnections'
    if ($null -ne $policy) { $deny = $policy }
    @{ enabled = ($deny -eq 0); nla = ((Read-Reg "$k\WinStations\RDP-Tcp" 'UserAuthentication') -eq 1) }
  }
  $checks.lsa_protection = Read-Safe { @{ enabled = ((Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -in 1, 2) } }
  $checks.auto_logon = Read-Safe { @{ enabled = ("$(Read-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')" -eq '1') } }
  $checks.admin_account = Read-Safe { @{ member = [bool]((whoami.exe /groups) -match 'S-1-5-32-544') } }
  $checks.reboot = Read-Safe {
    @{ pending = ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) }
  }
  $checks.last_update = Read-Safe {
    $d = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
    if ($d) { @{ date = $d.InstalledOn.ToString('yyyy-MM-dd'); id = $d.HotFixID } } else { $null }
  }
  $checks.updates = Get-PendingUpdates
  $checks.ports = Read-Safe {
    $names = @{}
    Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
    $list = Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' -and $_.LocalAddress -notlike '127.*' } |
      Sort-Object LocalPort -Unique | ForEach-Object { @{ port = [int]$_.LocalPort; process = "$($names[[int]$_.OwningProcess])" } }
    @{ items = @($list) }
  }

  [ordered]@{
    schema = 1
    scanned_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    host = $env:COMPUTERNAME
    os = [ordered]@{
      build = $build; ubr = [int](Read-Reg $nt 'UBR'); display_version = "$(Read-Reg $nt 'DisplayVersion')"
      edition = "$(Read-Reg $nt 'EditionID')"; server = ("$(Read-Reg $nt 'InstallationType')" -like 'Server*')
    }
    software = @(Get-InstalledSoftware | Sort-Object name)
    checks = $checks
  }
}

function Write-Scan([string]$Path) {
  $json = Invoke-Scan | ConvertTo-Json -Depth 8 -Compress
  $tmp = "$Path.tmp"
  [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
  Move-Item -LiteralPath $tmp -Destination $Path -Force
}

if ($ScanTo) { Write-Scan ([IO.Path]::GetFullPath($ScanTo)); exit 0 }

# ---------------------------------------------------------------------------
# Serveur local
# ---------------------------------------------------------------------------
New-Item -ItemType Directory -Force $DataDir | Out-Null
$Url = "http://localhost:$Port/"
$Page = Join-Path $Root 'Veille-CVE.html'
$Launcher = Join-Path $Root 'Lancer-Veille-CVE.cmd'
$Shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'Veille CVE.lnk'
if (-not (Test-Path -LiteralPath $Page)) { Write-Host "Fichier introuvable : $Page. Extrayez tout le contenu du ZIP."; exit 1 }

$listener = New-Object Net.HttpListener
$listener.Prefixes.Add($Url)
try { $listener.Start() } catch {
  # Port occupe : si c'est deja Veille CVE, on ouvre simplement la page
  try { $r = Invoke-RestMethod "${Url}local/status" -Headers @{ 'X-Veille' = '1' } -TimeoutSec 5 } catch { $r = $null }
  if ($r.agent) { Start-Process $Url; exit 0 }
  Write-Host "Le port $Port est deja utilise par un autre programme."; exit 1
}

$script:scan = $null
$script:scanError = $null
function Update-ScanState {
  if ($script:scan -and $script:scan.HasExited) {
    if ($script:scan.ExitCode -ne 0) { $script:scanError = "L'analyse s'est interrompue (code $($script:scan.ExitCode))." }
    $script:scan = $null
  }
}
function Send-Reply($ctx, [int]$code, [string]$type, [byte[]]$bytes) {
  $res = $ctx.Response
  $res.StatusCode = $code
  $res.ContentType = $type
  $res.Headers['X-Content-Type-Options'] = 'nosniff'
  $res.Headers['X-Frame-Options'] = 'DENY'
  $res.Headers['Cache-Control'] = 'no-store'
  $res.ContentLength64 = $bytes.Length
  $res.OutputStream.Write($bytes, 0, $bytes.Length)
  $res.Close()
}
function Send-Json($ctx, [int]$code, $obj) { Send-Reply $ctx $code 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $obj -Depth 8 -Compress))) }

function Invoke-Route($ctx) {
  $req = $ctx.Request
  $path = $req.Url.AbsolutePath
  # Hote exact : empeche un site web d'atteindre l'agent par redirection DNS
  if ($req.UserHostName -ne "localhost:$Port") { Send-Json $ctx 403 @{ error = 'Hote refuse' }; return }
  if ($req.HttpMethod -eq 'GET' -and $path -eq '/') { Send-Reply $ctx 200 'text/html; charset=utf-8' ([IO.File]::ReadAllBytes($Page)); return }
  # En-tete obligatoire : une autre page web ne peut pas l'ajouter sans autorisation CORS, que l'agent n'accorde jamais
  if ($path -notlike '/local/*' -or $req.Headers['X-Veille'] -ne '1') { Send-Json $ctx 404 @{ error = 'Introuvable' }; return }
  Update-ScanState
  switch ("$($req.HttpMethod) $path") {
    'GET /local/status' {
      $at = $null
      if (Test-Path -LiteralPath $ScanFile) { $at = (Get-Item -LiteralPath $ScanFile).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') }
      Send-Json $ctx 200 @{ agent = $AgentVersion; scanning = [bool]$script:scan; scanned_at = $at; error = $script:scanError; autostart = (Test-Path -LiteralPath $Shortcut) }
    }
    'GET /local/scan' {
      if (Test-Path -LiteralPath $ScanFile) { Send-Reply $ctx 200 'application/json; charset=utf-8' ([IO.File]::ReadAllBytes($ScanFile)) }
      else { Send-Json $ctx 404 @{ error = 'Aucune analyse' } }
    }
    'POST /local/scan' {
      if (-not $script:scan) {
        $script:scanError = $null
        $script:scan = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ScanTo `"$ScanFile`""
        $null = $script:scan.Handle # necessaire pour lire ExitCode ensuite
      }
      Send-Json $ctx 202 @{ scanning = $true }
    }
    'POST /local/autostart/on' {
      $s = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
      $s.TargetPath = $Launcher; $s.WorkingDirectory = $Root; $s.WindowStyle = 7; $s.Save()
      Send-Json $ctx 200 @{ autostart = $true }
    }
    'POST /local/autostart/off' {
      if (Test-Path -LiteralPath $Shortcut) { Remove-Item -LiteralPath $Shortcut -Force }
      Send-Json $ctx 200 @{ autostart = $false }
    }
    default { Send-Json $ctx 404 @{ error = 'Introuvable' } }
  }
}

$Host.UI.RawUI.WindowTitle = 'Veille CVE'
Write-Host ''
Write-Host "  Veille CVE est ouverte sur $Url"
Write-Host '  Laissez cette fenetre reduite. Fermez-la pour arreter.'
Write-Host ''
if (-not $NoBrowser) { Start-Process $Url }

try {
  while ($listener.IsListening) {
    $task = $listener.GetContextAsync()
    while (-not $task.AsyncWaitHandle.WaitOne(500)) { } # attente par tranches : Ctrl+C reste possible
    $ctx = $task.GetAwaiter().GetResult()
    try { Invoke-Route $ctx } catch { try { Send-Json $ctx 500 @{ error = "$($_.Exception.Message)" } } catch { } }
  }
} finally { $listener.Close() }
