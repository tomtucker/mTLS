using System.Security.Cryptography.X509Certificates;

const string certsPath = "../certs";
const string password = "changeme";
const string serverUrl = "https://localhost:5001/";

// mTLS requires two certs on each side:
//   clientCert — the identity this client PRESENTS to the server (cert + private key, hence .pfx)
//   caCert     — the CA used to VALIDATE the server's certificate during the TLS handshake
var clientCert = new X509Certificate2(Path.Combine(certsPath, "client.pfx"), password);
var caCert = new X509Certificate2(Path.Combine(certsPath, "ca.crt"));

// POC only: in production use IHttpClientFactory with a named client to get connection
// pooling and lifetime management rather than constructing HttpClientHandler directly.
var handler = new HttpClientHandler();
handler.ClientCertificates.Add(clientCert);

// .NET normally validates the server cert against the OS trust store. Because our CA is
// local and not installed system-wide, we override that with a custom callback that builds
// the chain against ca.crt directly. CustomRootTrust means only our CA is trusted for this
// chain — the OS trust store is not consulted at all. Without this callback the request
// would fail with an untrusted certificate error.
handler.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
{
    var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(caCert);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    return chain.Build(new X509Certificate2(cert!));
};

using var client = new HttpClient(handler);

Console.WriteLine($"Presenting client cert: {clientCert.Subject}");
Console.WriteLine($"Connecting to {serverUrl}...\n");

try
{
    var response = await client.GetAsync(serverUrl);
    var body = await response.Content.ReadAsStringAsync();
    Console.WriteLine($"HTTP {(int)response.StatusCode} {response.ReasonPhrase}");
    Console.WriteLine(body);
}
catch (HttpRequestException ex)
{
    Console.Error.WriteLine($"Request failed: {ex.Message}");
    if (ex.InnerException is not null)
        Console.Error.WriteLine($"  Caused by: {ex.InnerException.Message}");
    Environment.Exit(1);
}
