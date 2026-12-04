param(
  [int]$Port = 18787
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:TEMP ("deathvalley-e2e-" + [guid]::NewGuid().ToString('N'))
$vault = Join-Path $work 'wallet.dv'
New-Item -ItemType Directory -Path $work | Out-Null

$script:checks = 0
$script:failures = 0
$mainCookie = Join-Path $work 'main.cookies'
$decoyCookie = Join-Path $work 'decoy.cookies'
$server = $null

function Assert-Dv {
  param([bool]$Condition, [string]$Message)
  $script:checks++
  if ($Condition) {
    Write-Host "PASS $script:checks - $Message"
  } else {
    $script:failures++
    Write-Host "FAIL $script:checks - $Message"
    throw $Message
  }
}

function Get-Token {
  param([string]$Body, [string]$Name)
  $match = [regex]::Match($Body, 'name="' + [regex]::Escape($Name) + '" value="([^"]+)"')
  if (-not $match.Success) {
    throw "Missing form token: $Name"
  }
  return $match.Groups[1].Value
}

function Invoke-DvRequest {
  param(
    [string]$Method = 'GET',
    [string]$Path = '/',
    [string]$CookieJar,
    [hashtable]$Form = @{},
    [string[]]$ExtraHeaders = @(),
    [switch]$Head
  )

  $args = @('-s', '-S', '-i')
  if ($CookieJar) {
    $args += @('-b', $CookieJar, '-c', $CookieJar)
  }
  foreach ($header in $ExtraHeaders) {
    $args += @('-H', $header)
  }
  if ($Method -eq 'POST') {
    $args += @('-H', "Origin: http://127.0.0.1:$Port")
  }
  foreach ($key in $Form.Keys) {
    $args += @('--data-urlencode', "$key=$($Form[$key])")
  }
  if ($Head) {
    $args += @('-I')
  } else {
    $args += @('-X', $Method)
  }
  $args += "http://127.0.0.1:$Port$Path"

  $raw = (& curl.exe @args | Out-String)
  $parts = $raw -split "`r`n`r`n", 2
  $headerText = $parts[0]
  $body = if ($parts.Length -gt 1) { $parts[1] } else { '' }
  $headerLines = $headerText -split "`r`n"
  $statusLine = $headerLines[0]
  $status = [int]($statusLine.Split(' ')[1])
  $headers = @{}
  foreach ($line in $headerLines[1..($headerLines.Length - 1)]) {
    if ($line -match '^([^:]+):\s*(.*)$') {
      $headers[$matches[1].Trim().ToLowerInvariant()] = $matches[2].Trim()
    }
  }
  return [pscustomobject]@{
    Status  = $status
    Headers = $headers
    Body    = $body
  }
}

try {
  Push-Location $root
  cargo build --quiet --bin dvweb
  $binary = Join-Path $root 'target/debug/dvweb.exe'
  if (-not (Test-Path $binary)) {
    throw "dvweb binary not found at $binary"
  }
  $server = Start-Process -FilePath $binary -ArgumentList @('--file', $vault, '--port', $Port) -PassThru -WindowStyle Hidden

  $ready = $false
  for ($i = 0; $i -lt 100; $i++) {
    try {
      $client = New-Object Net.Sockets.TcpClient('127.0.0.1', $Port)
      $client.Close()
      $ready = $true
      break
    } catch {
      Start-Sleep -Milliseconds 100
    }
  }
  Assert-Dv $ready 'dvweb accepts loopback connections'

  $unlock = Invoke-DvRequest -Path '/unlock'
  Assert-Dv ($unlock.Status -eq 200) 'GET /unlock returns 200'
  Assert-Dv ($unlock.Body -match [regex]::Escape('<form method="post" action="/unlock">')) 'unlock form is plain HTML'
  Assert-Dv ($unlock.Body -notmatch '(?i)<script|<style|stylesheet') 'unlock page has no script or style tag'
  Assert-Dv ($unlock.Body -notmatch '(?i)alternate passphrase|decoy') 'create page uses neutral second-passphrase wording'

  $badHost = Invoke-DvRequest -Path '/unlock' -ExtraHeaders @('Host: evil.example')
  Assert-Dv ($badHost.Status -eq 400) 'non-loopback Host is refused'

  $badOrigin = Invoke-DvRequest -Method POST -Path '/unlock' -Form @{ login = 'x'; passphrase = 'abcdefgh'; confirm = 'abcdefgh' } -ExtraHeaders @('Origin: http://evil.example')
  Assert-Dv ($badOrigin.Status -eq 403) 'foreign POST Origin is refused'

  $head = Invoke-DvRequest -Path '/unlock' -Head
  Assert-Dv ($head.Status -eq 200) 'HEAD /unlock returns 200'

  $login = Get-Token $unlock.Body 'login'
  $created = Invoke-DvRequest -Method POST -Path '/unlock' -CookieJar $mainCookie -Form @{
    login       = $login
    passphrase  = 'correct-horse'
    confirm     = 'correct-horse'
    alternate   = 'decoy-pass'
  }
  Assert-Dv ($created.Status -eq 303) 'vault creation redirects'
  Assert-Dv (Test-Path $vault) 'encrypted vault file was created'

  $wallet = Invoke-DvRequest -Path '/wallet' -CookieJar $mainCookie
  Assert-Dv ($wallet.Status -eq 200) 'GET /wallet is available after creation'
  Assert-Dv ($wallet.Body -match 'Root DID') 'wallet page shows the root DID'
  $csrf = Get-Token $wallet.Body 'csrf'

  $missingCsrf = Invoke-DvRequest -Method POST -Path '/safety/checkin' -CookieJar $mainCookie -Form @{}
  Assert-Dv ($missingCsrf.Status -eq 400) 'POST without CSRF token is refused'

  $credentials = Invoke-DvRequest -Path '/credentials' -CookieJar $mainCookie
  Assert-Dv ($credentials.Status -eq 200) 'GET /credentials is available'
  Assert-Dv ($credentials.Body -notmatch 'pronouns|hormone-therapy|prepCurrent') 'credential list hides sensitive claims'
  Assert-Dv ($credentials.Body -match 'show claims on this screen') 'credential list offers an explicit claims link'
  $claimMatch = [regex]::Match($credentials.Body, 'href="/credentials/claims\?id=([^"]+)"')
  Assert-Dv $claimMatch.Success 'credential list contains a claims link'
  $claimConfirm = Invoke-DvRequest -Path ("/credentials/claims?id=" + $claimMatch.Groups[1].Value) -CookieJar $mainCookie
  Assert-Dv ($claimConfirm.Body -match 'Anyone who can see this screen') 'claims page warns before revealing'
  $claimId = [uri]::UnescapeDataString($claimMatch.Groups[1].Value)
  $claimReveal = Invoke-DvRequest -Method POST -Path '/credentials/reveal' -CookieJar $mainCookie -Form @{
    csrf = $csrf
    id   = $claimId
  }
  Assert-Dv ($claimReveal.Body -match 'These are now visible on this screen') 'claims reveal only after confirmation'

  $issued = Invoke-DvRequest -Method POST -Path '/credentials/issue' -CookieJar $mainCookie -Form @{
    csrf   = $csrf
    type   = 'PrEPStatus'
    issuer = 'clinic'
    claims = '{"prepCurrent":true,"lastTestedDaysAgo":1}'
  }
  Assert-Dv ($issued.Status -eq 303) 'credential issue redirects'

  $requestForm = Invoke-DvRequest -Path '/request' -CookieJar $mainCookie
  Assert-Dv ($requestForm.Status -eq 200) 'GET /request is available'
  $csrf = Get-Token $requestForm.Body 'csrf'
  $newRequest = Invoke-DvRequest -Method POST -Path '/request' -CookieJar $mainCookie -Form @{
    csrf          = $csrf
    scenario      = 'healthcare'
    verifier      = 'CommunityHealth'
    verifier_did  = 'did:web:clinic.example.org:issuer'
    propositions  = 'PrEPStatus|recent testing confirmed disclose:prepCurrent|sdjwt'
  }
  Assert-Dv ($newRequest.Status -eq 303) 'request creation redirects'
  $requestView = Invoke-DvRequest -Path $newRequest.Headers['location'] -CookieJar $mainCookie
  Assert-Dv ($requestView.Status -eq 200) 'request detail page is available'
  Assert-Dv ($requestView.Body -match 'Minimal and within scenario scope') 'minimality guard accepts the request'
  $requestId = Get-Token $requestView.Body 'request'

  $presented = Invoke-DvRequest -Method POST -Path '/request/present' -CookieJar $mainCookie -Form @{
    csrf    = $csrf
    request = $requestId
  }
  Assert-Dv ($presented.Status -eq 303) 'presentation redirects'
  $presentationView = Invoke-DvRequest -Path $presented.Headers['location'] -CookieJar $mainCookie
  Assert-Dv ($presentationView.Status -eq 200) 'presentation detail page is available'
  Assert-Dv ($presentationView.Body -match 'Local self-check result: <strong>PASS</strong>') 'presentation passes local self-check'
  $presentationId = Get-Token $presentationView.Body 'id'

  $verified = Invoke-DvRequest -Method POST -Path '/presentations/verify' -CookieJar $mainCookie -Form @{
    csrf = $csrf
    id   = $presentationId
  }
  Assert-Dv ($verified.Status -eq 303) 'presentation self-check redirects'

  $audit = Invoke-DvRequest -Path '/audit' -CookieJar $mainCookie
  Assert-Dv ($audit.Status -eq 200) 'GET /audit is available'
  Assert-Dv ($audit.Body -match 'Chain valid: yes') 'consent chain is valid'

  $statusPage = Invoke-DvRequest -Path '/status' -CookieJar $mainCookie
  Assert-Dv ($statusPage.Status -eq 200) 'GET /status is available'

  $location = Invoke-DvRequest -Path '/location' -CookieJar $mainCookie
  Assert-Dv ($location.Status -eq 200) 'GET /location is available'
  $csrf = Get-Token $location.Body 'csrf'
  $fogged = Invoke-DvRequest -Method POST -Path '/location/fog' -CookieJar $mainCookie -Form @{
    csrf        = $csrf
    lat         = '31.2304'
    lon         = '121.4737'
    hint        = 'did:web:clinic.example.org:issuer'
  }
  Assert-Dv ($fogged.Status -eq 303) 'location fog redirects'

  $safety = Invoke-DvRequest -Path '/safety' -CookieJar $mainCookie
  Assert-Dv ($safety.Status -eq 200) 'GET /safety is available'
  Assert-Dv ($safety.Body -match 'Queue locally \(nothing is sent\)') 'distress form says nothing is sent'
  $csrf = Get-Token $safety.Body 'csrf'
  $distress = Invoke-DvRequest -Method POST -Path '/safety/distress' -CookieJar $mainCookie -Form @{
    csrf = $csrf
    lat  = '31.2304'
    lon  = '121.4737'
  }
  Assert-Dv ($distress.Status -eq 303) 'distress queue redirects'
  $safetyAfter = Invoke-DvRequest -Path '/safety' -CookieJar $mainCookie
  Assert-Dv ($safetyAfter.Body -match 'Nothing was sent') 'distress flash states that nothing was sent'

  $backup = Invoke-DvRequest -Path '/backup/download' -CookieJar $mainCookie
  Assert-Dv ($backup.Status -eq 200) 'encrypted backup download is available'
  Assert-Dv ($backup.Body.Length -gt 1000) 'backup blob is non-trivial'

  $docs = Invoke-DvRequest -Path '/docs' -CookieJar $mainCookie
  Assert-Dv ($docs.Status -eq 200) 'GET /docs is available'
  Assert-Dv ($docs.Body -notmatch '(?i)decoy|duress|alternate passphrase|second, separate') 'docs page does not announce the second vault'

  $locked = Invoke-DvRequest -Method POST -Path '/lock' -CookieJar $mainCookie -Form @{ csrf = $csrf }
  Assert-Dv ($locked.Status -eq 303) 'lock redirects'
  $afterLock = Invoke-DvRequest -Path '/wallet' -CookieJar $mainCookie
  Assert-Dv ($afterLock.Status -eq 303 -and $afterLock.Headers['location'] -eq '/unlock') 'locked session returns to unlock'

  $decoyUnlockPage = Invoke-DvRequest -Path '/unlock'
  $decoyLogin = Get-Token $decoyUnlockPage.Body 'login'
  $decoyOpen = Invoke-DvRequest -Method POST -Path '/unlock' -CookieJar $decoyCookie -Form @{
    login      = $decoyLogin
    passphrase = 'decoy-pass'
  }
  Assert-Dv ($decoyOpen.Status -eq 303) 'alternate passphrase opens the second vault'
  $decoyWallet = Invoke-DvRequest -Path '/wallet' -CookieJar $decoyCookie
  Assert-Dv ($decoyWallet.Status -eq 200) 'second vault renders an ordinary wallet page'
  $decoyCsrf = Get-Token $decoyWallet.Body 'csrf'
  $decoyWrite = Invoke-DvRequest -Method POST -Path '/safety/checkin' -CookieJar $decoyCookie -Form @{ csrf = $decoyCsrf }
  Assert-Dv ($decoyWrite.Status -eq 303) 'write attempt in second vault is refused with redirect'
  $decoyEvents = Invoke-DvRequest -Path '/safety' -CookieJar $decoyCookie
  Assert-Dv ($decoyEvents.Body -match 'without write access') 'read-only marker is stated as a file property'
  $decoyBackup = Invoke-DvRequest -Path '/backup/download' -CookieJar $decoyCookie
  Assert-Dv ($decoyBackup.Body -match 'no copy to download') 'second vault has no downloadable backup'

  $decoyDocs = Invoke-DvRequest -Path '/docs' -CookieJar $decoyCookie
  Assert-Dv ($decoyDocs.Status -eq 200 -and $decoyDocs.Body -eq $docs.Body) 'docs page is identical in the second vault session'

  Write-Host "CHECKS: $script:checks"
  Write-Host "FAILURES: $script:failures"
} finally {
  if ($server) {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
  }
  Pop-Location
  Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
