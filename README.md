# mTLS POC (.NET)

A minimal proof-of-concept demonstrating mutual TLS (mTLS) between an ASP.NET Core server and a .NET console client using a locally generated certificate authority.

## Project Structure

```txt
mTLS/
├── mTLS.sln
├── certs/
│   ├── generate-certs.sh   # Creates CA, server cert, and client cert via OpenSSL
│   ├── ca.crt              # Root CA certificate (trusted by both sides)
│   ├── server.pfx          # Server certificate + private key (password: changeme)
│   └── client.pfx          # Client certificate + private key (password: changeme)
├── MtlsServer/
│   ├── MtlsServer.csproj
│   ├── appsettings.json    # Cert paths and passwords
│   └── Program.cs          # Kestrel on :5001, requires client certificate
└── MtlsClient/
    ├── MtlsClient.csproj
    └── Program.cs          # Sends a request presenting the client certificate
```

## Prerequisites

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (`brew install dotnet@8` on macOS)
- OpenSSL 3.x (`brew install openssl@3` on macOS — already used to generate the certificates)

**Windows:** The .NET code is fully cross-platform and requires no changes. The certificate generation script (`generate-certs.sh`) and the thumbprint command in the README are bash/OpenSSL and will not run in a standard Command Prompt or PowerShell session. Use [WSL](https://learn.microsoft.com/en-us/windows/wsl/install) or [Git Bash](https://git-scm.com/downloads) (both include OpenSSL) to run them.

## Setup

Certificates are already generated in `certs/`. To regenerate them at any time:

```bash
bash certs/generate-certs.sh
```

This creates a local CA, a server cert with `localhost` SAN, and an initial client cert — all signed by the local CA. No system trust store is modified.

### Adding a new client

Pass a name to the script to issue a new client cert from the existing CA:

```bash
bash certs/generate-certs.sh client2
```

This produces `certs/client2.pfx` (password: `changeme`). Point a client app at the new PFX by changing the `clientPfx` constant in its `Program.cs`.

The cert also needs to be added to the server's `AllowedClients` list in [MtlsServer/appsettings.json](MtlsServer/appsettings.json) before the server will authorize it. Get the thumbprint with:

```bash
openssl x509 -in certs/client2.crt -fingerprint -sha1 -noout | sed 's/.*=//' | tr -d ':'
```

Then add an entry to `appsettings.json`:

```json
"AllowedClients": [
  { "Name": "client",  "Thumbprint": "<existing thumbprint>" },
  { "Name": "client2", "Thumbprint": "<new thumbprint>" }
]
```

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
