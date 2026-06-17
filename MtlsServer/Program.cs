using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);
var certConfig = builder.Configuration.GetSection("CertPaths");

// mTLS requires two certs on each side:
//   serverCert — the identity this server PRESENTS to clients (cert + private key, hence .pfx)
//   caCert     — the CA used to VALIDATE client certificates during the TLS handshake
var serverCert = new X509Certificate2(certConfig["ServerPfx"]!, certConfig["ServerPassword"]);
var caCert = new X509Certificate2(certConfig["CaCrt"]!);

// Load the allowlist once at startup. Only Thumbprint is used for the access check —
// Name exists in configuration purely for human readability so you can tell which
// thumbprint belongs to which client without decoding the cert.
// Thumbprints are used rather than CNs because CN is free-text and not guaranteed unique.
var allowedThumbprints = builder.Configuration
    .GetSection("AllowedClients")
    .GetChildren()
    .Select(c => c["Thumbprint"]!)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

builder.WebHost.ConfigureKestrel(options =>
{
    options.ListenLocalhost(5001, listenOptions =>
    {
        listenOptions.UseHttps(serverCert, https =>
        {
            // RequireCertificate means the TLS handshake itself is rejected if the client
            // presents no certificate — the connection never reaches HTTP middleware.
            // AllowCertificate would let uncertified clients connect and leave enforcement
            // to application code.
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;

            // Called during the TLS handshake to validate the client's certificate.
            // .NET normally validates against the OS trust store; we override that here
            // because our CA is local and not installed system-wide. CustomRootTrust means
            // only ca.crt is trusted for this chain — the OS trust store is not consulted.
            // Returning false from this callback aborts the handshake with a TLS error.
            https.ClientCertificateValidation = (cert, _, _) =>
            {
                var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(caCert);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            };
        });
    });
});

var app = builder.Build();

app.MapGet("/", (HttpContext ctx) =>
{
    var cert = ctx.Connection.ClientCertificate!;

    // A cert that passes TLS validation is authenticated (signed by our CA) but not
    // necessarily authorized. We return 403 not 401 because the client identity is known —
    // it just isn't on the allowlist. Add the thumbprint to AllowedClients in configuration
    // to grant access without any network or firewall changes.
    if (!allowedThumbprints.Contains(cert.Thumbprint))
        return Results.Json(new { error = "Forbidden", thumbprint = cert.Thumbprint }, statusCode: 403);

    return Results.Ok(new
    {
        message = "mTLS handshake successful",
        clientSubject = cert.Subject,
        clientThumbprint = cert.Thumbprint,
        clientExpiry = cert.NotAfter.ToString("u"),
        // remoteIp is included to illustrate what IP whitelisting would rely on.
        // mTLS gives you the cert identity above regardless of where the request originates.
        remoteIp = ctx.Connection.RemoteIpAddress?.ToString()
    });
});

app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.Run();
