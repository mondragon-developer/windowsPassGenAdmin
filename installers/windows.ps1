param([Parameter(Mandatory)][ValidateSet('sign-app','package','sign-setup','install','temporary')][string]$Phase)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
trap {
    Write-Host "::error title=Windows test package::$Phase stopped at line $($_.InvocationInfo.ScriptLineNumber). See the job log."
    exit 1
}
$app = Join-Path $PWD 'dist\SecurePass-Test.exe'
$setup = Join-Path $PWD 'packages\SecurePass-1.2.2-dev-Windows-x64-Test-Setup.exe'
$tools = Join-Path $env:RUNNER_TEMP 'azure-signing'
$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$signTool = Get-ChildItem "$kit\10.*\x64\signtool.exe" | Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signTool) { throw 'Windows SDK signing tools missing.' }

function Assert-Publisher([string]$File) {
    if ($Phase -eq 'temporary') {
        # The verifier only trusts the temporary leaf for this invocation.
        # No Windows trust store is changed.
        & $verifier verify -CAfile $publicPem -require-leaf-hash "sha256:$fingerprint" -in $File
        if ($LASTEXITCODE -ne 0) { throw 'Temporary Authenticode verification failed.' }
        Write-Host "::notice title=Temporary Authenticode verified::$([IO.Path]::GetFileName($File)) lab certificate SHA256 $fingerprint"
        return
    }
    & $signTool verify /pa /all /tw $File
    if ($LASTEXITCODE -ne 0) { throw 'Authenticode verification failed.' }
    $s = Get-AuthenticodeSignature -LiteralPath $File
    if ($s.Status -ne 'Valid' -or -not $s.TimeStamperCertificate) {
        throw 'Valid signature and timestamp required.'
    }
    # Compare the subject name of the verified signer to the v1.2.0 publisher.
    # Azure rotates leaf certificates, so a fixed thumbprint would expire.
    $name = $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $hash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($name)))
    if ($hash -ne '8a53ac968c12c11dee12acfe02f245857c2f05bd3c556ef005ab7a6f7f747fac') {
        throw 'Unexpected publisher.'
    }
    $cert = $s.SignerCertificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
    Write-Host "::notice title=Authenticode verified::$([IO.Path]::GetFileName($File)) publisher matches v1.2.0, timestamp present, certificate SHA256 $cert"
}

if ($Phase -in @('sign-app','sign-setup')) {
    if (-not ($env:AZURE_CLIENT_ID -and $env:AZURE_CLIENT_SECRET -and $env:AZURE_TENANT_ID)) {
        throw 'Azure signing credentials unavailable. No package will be uploaded.'
    }
    if ($Phase -eq 'sign-app') {
        $url = 'https://api.nuget.org/v3-flatcontainer/microsoft.artifactsigning.client/1.0.151/microsoft.artifactsigning.client.1.0.151.nupkg'
        $archive = "$tools.zip"
        Invoke-WebRequest -Uri $url -OutFile $archive
        if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne '35375a4bc4e1102da729fc3d8d9925f774c3baae6b8b7ff6398d948ca9ab0d8a') {
            throw 'Unexpected signing client hash.'
        }
        Expand-Archive $archive -DestinationPath $tools
        @{
            Endpoint = 'https://eus.codesigning.azure.net'
            ExcludeCredentials = @('ManagedIdentityCredential', 'WorkloadIdentityCredential',
                'SharedTokenCacheCredential', 'VisualStudioCredential', 'VisualStudioCodeCredential',
                'AzureCliCredential', 'AzurePowerShellCredential', 'AzureDeveloperCliCredential',
                'InteractiveBrowserCredential')
            CodeSigningAccountName = 'mondragon-developer'
            CertificateProfileName = 'securepass-signing'
        } | ConvertTo-Json | Set-Content "$tools\metadata.json" -Encoding utf8NoBOM
        $target = $app
    } else {
        $target = $setup
    }
    $report = & $signTool sign /v /fd SHA256 /tr 'http://timestamp.acs.microsoft.com' /td SHA256 /d 'SecurePass 1.2.2-dev Test' /dlib "$tools\bin\x64\Azure.CodeSigning.Dlib.dll" /dmdf "$tools\metadata.json" $target 2>&1
    if ($LASTEXITCODE -ne 0) {
        # Keep diagnostics on an allowlist. Never print the raw Azure response.
        $text = ($report | Out-String)
        $pattern = '(?i)AADSTS[0-9]+|0x[0-9a-f]{8}|\b(400|401|403|404|409|429|500|502|503)\b|Forbidden|unauthorized|expired|not found|timeout|not authorized|certificate profile|identity validation|suspended|disabled|revoked|unavailable|environmentcredential|timestamp server|AccountNotFound|CertificateProfileNotFound|AuthenticationFailed|invalid_client|invalid_grant|authorizationfailed|quota|unsupported|could not load|access denied|bad request|invalid signature|service principal|network error|connection failed|ClientSecretCredential'
        $codes = [regex]::Matches($text, $pattern) | ForEach-Object { $_.Value } | Select-Object -Unique
        Write-Host "::error title=Azure Artifact Signing::SignTool failed. Diagnostic categories $($codes -join ', ')"
        throw 'Azure signing failed.'
    }
    Assert-Publisher $target
    exit 0
}

function Build-Setup {
    Assert-Publisher $app
    $compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
    if (-not (Test-Path $compiler)) { $compiler = (Get-Command iscc.exe).Source }
    & $compiler /Qp 'installers\windows.iss'
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $setup)) { throw 'Setup build failed.' }
}

function Install-Setup {
    Assert-Publisher $setup
    $dest = Join-Path $env:RUNNER_TEMP 'SecurePass installed test'
    $p = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',"/DIR=`"$dest`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Setup exited with code $($p.ExitCode)" }
    $installed = Join-Path $dest 'SecurePass-Test.exe'
    Assert-Publisher $installed
    if ((Get-FileHash $app).Hash -ne (Get-FileHash $installed).Hash) { throw 'Installed app differs from signed build.' }
    "SP_BINARY=$installed" >> $env:GITHUB_ENV
    "SP_INSTALLER=$setup" >> $env:GITHUB_ENV
}

if ($Phase -eq 'package') {
    Build-Setup
} elseif ($Phase -eq 'install') {
    Install-Setup
} elseif ($Phase -eq 'temporary') {
    $archive = Join-Path $env:RUNNER_TEMP 'verifier.zip'
    $url = 'https://github.com/mtrojnar/osslsigncode/releases/download/2.16/osslsigncode-2.16-windows-amd64.zip'
    Invoke-WebRequest -Uri $url -OutFile $archive
    if ((Get-FileHash $archive).Hash -ne '125903750deb7b633c57a81fe3c6ae945a271c30e382b9413a2af4e4d6248ee3') {
        throw 'Unexpected verifier hash.'
    }
    $verifierDir = Join-Path $env:RUNNER_TEMP 'verifier'
    Expand-Archive $archive -DestinationPath $verifierDir
    $verifier = Join-Path $verifierDir 'osslsigncode-2.16-windows-amd64\osslsigncode.exe'
    $publicPem = Join-Path $env:RUNNER_TEMP 'securepass-lab.pem'
    $certArgs = @{
        Type = 'CodeSigningCert'
        Subject = 'CN=SecurePass 1.2.2-dev TEST ONLY'
        CertStoreLocation = 'Cert:\CurrentUser\My'
        NotAfter = (Get-Date).AddDays(21)
        KeyExportPolicy = 'NonExportable'
        KeyAlgorithm = 'RSA'
        KeyLength = 3072
        HashAlgorithm = 'SHA256'
    }
    $signer = New-SelfSignedCertificate @certArgs
    try {
        $fingerprint = $signer.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $signer.ExportCertificatePem() | Set-Content -LiteralPath $publicPem -Encoding ascii
        foreach ($file in @($app, $setup)) {
            if ($file -eq $setup) { Build-Setup }
            & $signTool sign /s My /sha1 $signer.Thumbprint /fd SHA256 /d 'SecurePass TEST ONLY' $file
            if ($LASTEXITCODE -ne 0) { throw 'Temporary signing failed.' }
            Assert-Publisher $file
        }
        "SP_TEST_CERT_SHA256=$fingerprint" >> $env:GITHUB_ENV
    } finally {
        # Delete only the non-exportable key and certificate created above.
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($signer.Thumbprint)" -DeleteKey
    }
    Install-Setup
}
