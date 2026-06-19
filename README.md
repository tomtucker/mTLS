# mTLS POC (.NET)

A minimal proof-of-concept demonstrating mutual TLS (mTLS) between an ASP.NET Core server and a .NET console client using a locally generated certificate authority.

## Project Structure

```txt
mTLS/
├── mTLS.sln
├── certs/
│   ├── generate-certs.sh    # macOS/Linux: creates CA, server cert, and client cert via OpenSSL
│   ├── generate-certs.ps1   # Windows: same, using .NET cryptography APIs (no OpenSSL required)
│   ├── ca.crt               # Root CA certificate (trusted by both sides)
│   ├── ca.pfx               # Root CA with private key (used by scripts to sign new client certs)
│   ├── server.pfx           # Server certificate + private key (password: changeme)
│   └── client.pfx           # Client certificate + private key (password: changeme)
├── MtlsServer/
│   ├── MtlsServer.csproj
│   ├── appsettings.json     # Cert paths, passwords, and allowed client thumbprints
│   └── Program.cs           # Kestrel on :5001, requires client certificate
└── MtlsClient/
    ├── MtlsClient.csproj
    └── Program.cs           # Sends a request presenting the client certificate
```

## Prerequisites

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) — macOS: `brew install dotnet@8`, Windows: download from the link above
- OpenSSL 3.x — macOS/Linux only, required for `generate-certs.sh` — macOS: `brew install openssl@3`, Linux: available via the system package manager

**Windows:** Use `generate-certs.ps1` instead of the bash script — it uses .NET's built-in cryptography APIs and requires no additional tools. It requires [PowerShell 7+](https://aka.ms/powershell), which is free and separate from the Windows PowerShell 5.1 that ships with Windows. The .NET application code itself is fully cross-platform and requires no changes.

## Setup

Certificates are already generated in `certs/`. To regenerate them at any time:

```bash
# macOS/Linux
bash certs/generate-certs.sh
```

```powershell
# Windows (PowerShell 7+)
.\certs\generate-certs.ps1
```

Each script creates a local CA, a server cert with `localhost` SAN, and an initial client cert — all signed by the local CA. No system trust store is modified.

### Adding a new client

```bash
# macOS/Linux
bash certs/generate-certs.sh myservice
```

```powershell
# Windows (PowerShell 7+)
.\certs\generate-certs.ps1 -ClientName myservice
```

The name can be anything — `myservice`, `payments-api`, `client2`, etc. The script produces `certs/<name>.pfx` and prints the thumbprint and a ready-to-paste JSON entry:

```text
Add to AllowedClients in MtlsServer/appsettings.json:
{ "Name": "myservice", "Thumbprint": "4F3A..." }
```

Add that entry to `appsettings.json` to authorize the new client, then point a client app at the new PFX by replacing `"client.pfx"` with `"myservice.pfx"` in the `X509Certificate2` constructor for `clientCert` in [MtlsClient/Program.cs](MtlsClient/Program.cs).

## Running

Start the server in one terminal:

```bash
cd MtlsServer
dotnet run
```

Run the client in a second terminal:

```bash
cd MtlsClient
dotnet run
```

### Expected output (client)

```txt
Presenting client cert: CN=mtls-client, O=mTLS POC Client, C=US
Connecting to https://localhost:5001/...

HTTP 200 OK
{"message":"mTLS handshake successful","clientSubject":"CN=mtls-client, O=mTLS POC Client, C=US","clientThumbprint":"...","clientExpiry":"...","remoteIp":"127.0.0.1"}
```

A client whose thumbprint is not in `AllowedClients` completes the TLS handshake (the CA-signed cert is cryptographically valid) but receives a `403 Forbidden` at the application layer.

## How It Works

```txt
Client                                  Server (Kestrel :5001)
  |                                          |
  |--- TLS ClientHello ------------------->  |
  |<-- TLS ServerHello + server.pfx ------  |  (client validates via ca.crt)
  |--- client.pfx ----------------------->  |  (server validates via ca.crt)
  |         TLS handshake complete          |
  |--- GET / --------------------------->   |
  |<-- 200 OK + cert info ----------------  |
```

Both sides validate using `X509ChainTrustMode.CustomRootTrust` against `ca.crt`, so no certificate needs to be installed in the system keychain. The server uses `ClientCertificateMode.RequireCertificate` — connections without a valid client certificate are rejected at the TLS layer.

## Configuration

Server cert paths and the client allowlist are in [MtlsServer/appsettings.json](MtlsServer/appsettings.json). Client cert paths are constants at the top of [MtlsClient/Program.cs](MtlsClient/Program.cs).

### Per-client authorization

The server maintains an `AllowedClients` allowlist keyed by thumbprint. A cert signed by the CA passes TLS validation but still receives `403 Forbidden` if its thumbprint is not in the list. This is the key distinction from IP whitelisting: access is controlled per cryptographic identity, not per network location, and granting or revoking access to a specific client requires no firewall or network changes.

## Scope and Limitations

This POC is scoped to demonstrating mTLS as a replacement for IP whitelisting for API authentication. The goal is to show that each client can be given a cryptographic identity — a certificate — rather than being identified by network location.

**Certificate revocation is not implemented.** The server sets `RevocationMode = X509RevocationMode.NoCheck` and there is no CRL or OCSP infrastructure. This is intentional: certificate lifecycle management (issuance, renewal, revocation) is assumed to be owned by Server OPS and is out of scope for this POC. In practice, short cert lifetimes combined with OPS-controlled reissuance are the standard pattern at scale.
