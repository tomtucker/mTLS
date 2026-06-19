#Requires -Version 7.0
<#
.SYNOPSIS
    Generates certificates for the mTLS POC using .NET cryptography APIs.
.DESCRIPTION
    Usage:
      .\generate-certs.ps1                        — full setup: CA + server + initial client
      .\generate-certs.ps1 -ClientName <name>     — add a new client cert signed by the existing CA

    No external tools required — uses .NET cryptography APIs available in PowerShell 7+.
    PowerShell 7 is free to install: https://aka.ms/powershell
#>

using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates
using namespace System.Net

param([string]$ClientName = "")

# $PSScriptRoot is the directory containing this script, regardless of where it is invoked from
$DIR = $PSScriptRoot
$PASSWORD = "changeme"

function New-ClientCert([string]$Name, [X509Certificate2]$CaCert) {
    Write-Host "==> Generating client certificate: $Name..."

    $key = [RSA]::Create(2048)
    $req = [CertificateRequest]::new(
        "CN=$Name,O=mTLS POC Client,C=US", $key,
        [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)

    # extendedKeyUsage=clientAuth restricts this cert to client authentication only.
    # Modern TLS stacks reject client certs that omit this or set it to serverAuth.
    $ekuOids = [OidCollection]::new()
    [void]$ekuOids.Add([Oid]::new("1.3.6.1.5.5.7.3.2"))   # clientAuth OID
    $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($ekuOids, $false))

    $serial = [byte[]]::new(8)
    [RandomNumberGenerator]::Fill($serial)

    $cert = $req.Create($CaCert, [DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(365), $serial)

    # CopyWithPrivateKey associates the private key with the cert so it can be exported as PFX.
    $certWithKey = $cert.CopyWithPrivateKey($key)

    # Bundle cert + private key into PKCS#12 (.pfx) — required by X509Certificate2 for client identity
    [IO.File]::WriteAllBytes((Join-Path $DIR "$Name.pfx"), [byte[]]$certWithKey.Export([X509ContentType]::Pfx, $PASSWORD))
    # DER-encoded public cert only — used by this script to sign future client certs
    [IO.File]::WriteAllBytes((Join-Path $DIR "$Name.crt"), [byte[]]$cert.Export([X509ContentType]::Cert))

    Write-Host "  $Name.pfx  -- Client cert + key  (password: $PASSWORD)"
    Write-Host ""
    Write-Host "  Add to AllowedClients in MtlsServer/appsettings.json:"
    Write-Host "  { `"Name`": `"$Name`", `"Thumbprint`": `"$($cert.Thumbprint)`" }"
}

# --- Add a single named client and exit ---
if ($ClientName -ne "") {
    $caPfxPath = Join-Path $DIR "ca.pfx"
    if (-not (Test-Path $caPfxPath)) {
        Write-Error "CA not found in $DIR. Run without arguments first for full setup."
        exit 1
    }
    # Reload CA with its private key so it can sign the new client cert
    $caCert = [X509Certificate2]::new($caPfxPath, $PASSWORD)
    New-ClientCert -Name $ClientName -CaCert $caCert
    exit 0
}

# --- Full setup: CA + server + initial client ---
if (Test-Path (Join-Path $DIR "ca.crt")) {
    Write-Error "CA already exists in $DIR."
    Write-Host "  To add a new client:      .\generate-certs.ps1 -ClientName <name>"
    Write-Host "  To start over (destroys all existing certs):"
    Write-Host "    Remove-Item (Join-Path '$DIR' 'ca.*'), (Join-Path '$DIR' '*.pfx'), (Join-Path '$DIR' '*.crt')"
    Write-Host "    .\generate-certs.ps1"
    exit 1
}

Write-Host "==> Generating CA..."
$caKey = [RSA]::Create(4096)
$caReq = [CertificateRequest]::new(
    "CN=mTLS-POC-CA,O=mTLS POC,C=US", $caKey,
    [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
# Mark as a CA cert that can sign other certificates
$caReq.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
$caReq.CertificateExtensions.Add([X509KeyUsageExtension]::new([X509KeyUsageFlags]::KeyCertSign, $false))
$caCert = $caReq.CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(3650))

# Save CA public cert (DER format) — loaded by X509Certificate2 for chain validation
[IO.File]::WriteAllBytes((Join-Path $DIR "ca.crt"), [byte[]]$caCert.Export([X509ContentType]::Cert))
# Save CA with private key so this script can sign new client certs later
[IO.File]::WriteAllBytes((Join-Path $DIR "ca.pfx"), [byte[]]$caCert.Export([X509ContentType]::Pfx, $PASSWORD))

Write-Host "==> Generating server certificate..."
$serverKey = [RSA]::Create(2048)
$serverReq = [CertificateRequest]::new(
    "CN=localhost,O=mTLS POC Server,C=US", $serverKey,
    [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)

# SAN required — modern TLS clients ignore CN and validate hostname against SANs only.
# extendedKeyUsage=serverAuth restricts this cert to server auth, mirroring clientAuth.
$sanBuilder = [SubjectAlternativeNameBuilder]::new()
$sanBuilder.AddDnsName("localhost")
$sanBuilder.AddIpAddress([IPAddress]::Loopback)
$serverReq.CertificateExtensions.Add($sanBuilder.Build())

$serverEkuOids = [OidCollection]::new()
[void]$serverEkuOids.Add([Oid]::new("1.3.6.1.5.5.7.3.1"))   # serverAuth OID
$serverReq.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($serverEkuOids, $false))

$serverSerial = [byte[]]::new(8)
[RandomNumberGenerator]::Fill($serverSerial)
$serverCert = $serverReq.Create($caCert, [DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(365), $serverSerial)
$serverCertWithKey = $serverCert.CopyWithPrivateKey($serverKey)

# Bundle cert + private key into PKCS#12 (.pfx) for .NET to load as X509Certificate2
[IO.File]::WriteAllBytes((Join-Path $DIR "server.pfx"), [byte[]]$serverCertWithKey.Export([X509ContentType]::Pfx, $PASSWORD))

Write-Host ""
Write-Host "Certificates written to $DIR:"
Write-Host "  ca.crt      -- Root CA (used to validate both sides)"
Write-Host "  ca.pfx      -- Root CA with private key (used by this script to sign new client certs)"
Write-Host "  server.pfx  -- Server cert + key  (password: $PASSWORD)"
Write-Host ""

New-ClientCert -Name "client" -CaCert $caCert
