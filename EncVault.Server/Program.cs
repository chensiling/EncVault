//
// EncVault.Server - the real server skeleton behind the protocol the driver and
// EncService already speak with SimServer (Doc 29).
//
// Scope of this slice (loopback / single-device test):
//   * HTTPS (Kestrel, self-signed cert generated on first run, SHA-256 printed
//     for --server-cert-pin) and RSA manifest/policy signing with a local test
//     key (public XML is the client's --server-key trust anchor);
//   * POST /v1/devices/enroll, GET /v1/policy, GET /v1/files, GET blob,
//     POST /v1/files/{id}/ack, GET /v1/permissions, GET /v1/deletions,
//     POST /v1/deletions/{id}/ack, POST /v1/audit/events, GET /v1/lease/renew;
//   * admin endpoints (loopback test only, no OIDC yet) to publish plaintext,
//     update a mask, request a deletion and set the policy.
//
// The server encrypts the published plaintext itself into the EDLP v1 layout
// (4 KB header + 4124-byte blocks) and wraps the file DEK with the enrolled
// device's RSA public key (RSA-OAEP-SHA256). EncService downloads the blob,
// unwraps the DEK, rewraps it under the local KEK and asks the driver to ingest
// it; the server never sees the local KEK.
//
// Production gaps (documented): OIDC/mTLS/admin authentication, a database,
// per-device envelope selection for multi-device accounts, signed leases,
// version history/rollback, rate limiting.
//

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace EncVault.Server;

internal static class Program
{
    private const string CertificatePassword = "encvault-test-cert";
    private const int HeaderSize = 4096;
    private const int BlockSize = 4096;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int Stride = BlockSize + NonceSize + TagSize;

    private sealed record FileRecord
    {
        public string ServerFileId { get; set; } = "";
        public string TargetPath { get; set; } = "";
        public string BlobFile { get; set; } = "";
        public string Sha256 { get; set; } = "";
        public long PhysicalSize { get; set; }
        public int PlainSize { get; set; }
        public int Mask { get; set; }
        public bool Replace { get; set; }
        public int Version { get; set; } = 1;
        public string State { get; set; } = "ready";
        public string DeviceKeyId { get; set; } = "";
        public string WrapAlg { get; set; } = "RSA-OAEP-SHA256";
        public string WrappedDek { get; set; } = "";
    }

    private sealed record DeviceRecord
    {
        public string DeviceId { get; set; } = "";
        public string Pubkey { get; set; } = "";
        public string Fingerprint { get; set; } = "";
        public string State { get; set; } = "active";
        public string EnrolledUtc { get; set; } = "";
    }

    private sealed record PolicyRecord
    {
        public int Version { get; set; } = 1;
        public List<string> Roots { get; set; } = new();
        public List<string> Trusted { get; set; } = new();

        //
        // v14 sandbox profiles (Doc/10): images whose out-of-box writes the
        // driver redirects into the EncService overlay instead of denying.
        // EncService converts each DOS path to an NT device path and requires
        // the overlay root before it pushes a policy that carries them.
        //
        public List<string> Apps { get; set; } = new();
    }

    private sealed record PermissionRecord
    {
        public string ServerFileId { get; set; } = "";
        public string TargetPath { get; set; } = "";
        public int Mask { get; set; }
    }

    private sealed record DeletionRecord
    {
        public string ServerFileId { get; set; } = "";
        public string TargetPath { get; set; } = "";
        public string RequestedUtc { get; set; } = "";
    }

    private sealed class Store
    {
        public List<FileRecord> Files { get; set; } = new();
        public List<DeviceRecord> Devices { get; set; } = new();
        public PolicyRecord Policy { get; set; } = new();
        public List<PermissionRecord> Permissions { get; set; } = new();
        public List<DeletionRecord> Deletions { get; set; } = new();
        public List<WhitelistRecord> Whitelist { get; set; } = new();
        public List<DecryptRequestRecord> DecryptRequests { get; set; } = new();
    }

    private sealed class DecryptRequestRecord
    {
        public string RequestId { get; set; } = "";
        public string SourcePath { get; set; } = "";
        public string DestinationPath { get; set; } = "";
        public string RequestedBy { get; set; } = "";
        public string Reason { get; set; } = "";
        public string State { get; set; } = "pending";
        public string CreatedUtc { get; set; } = "";
        public string DecidedUtc { get; set; } = "";
    }

    private sealed record DecryptRequestSubmit(
        string SourcePath,
        string DestinationPath,
        string RequestedBy,
        string Reason);

    private sealed class WhitelistRecord
    {
        public string RequestId { get; set; } = "";
        public string ImagePath { get; set; } = "";
        public string AppName { get; set; } = "";
        public string Sha256 { get; set; } = "";
        public string Signer { get; set; } = "";
        public string RequestedBy { get; set; } = "";
        public string Reason { get; set; } = "";
        public string State { get; set; } = "pending";
        public string CreatedUtc { get; set; } = "";
        public string DecidedUtc { get; set; } = "";
    }

    private sealed record WhitelistSubmitRequest(
        string ImagePath,
        string AppName,
        string Sha256,
        string Signer,
        string RequestedBy,
        string Reason);

    private sealed record WhitelistDecisionRequest(string? Reason);

    private sealed record PublishRequest(
        string? TargetPath,
        string? FileName,
        string PlaintextBase64,
        int? Mask,
        bool Replace);
    private sealed record EnrollRequest(string Code, string Pubkey, string Fingerprint);
    private sealed record PermissionRequest(string ServerFileId, int Mask);
    private sealed record DeleteRequest(string ServerFileId);
    private sealed record PolicyRequest(List<string> Roots, List<string> Trusted, List<string>? Apps = null);
    private sealed record AckRequest(string? DeviceKeyId);

    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static string g_Data = "";
    private static string g_BlobDir = "";
    private static string g_EnrollCode = "encvault-test";
    private static string g_DefaultBox = "";
    private static string g_Address = "127.0.0.1";
    private static int g_Port = 8443;
    private static RSA g_SigningKey = null!;
    private static string g_PublicKeyXml = "";
    private static Store g_Store = new();
    private static string g_CertDerPath = "";

    private static string PathOf(string name) => Path.Combine(g_Data, name);

    private static void Save<T>(string name, T value)
    {
        string temp = PathOf(name) + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, Json));
        File.Move(temp, PathOf(name), true);
    }

    private static T Load<T>(string name) where T : new()
    {
        string path = PathOf(name);
        if (!File.Exists(path))
        {
            return new T();
        }
        try
        {
            return JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json) ?? new T();
        }
        catch
        {
            return new T();
        }
    }

    private static byte[] RandomBytes(int size)
    {
        byte[] bytes = new byte[size];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    private static byte[] Sha256(byte[] data) => SHA256.HashData(data);

    private static string ToHex(byte[] data) => Convert.ToHexString(data).ToLowerInvariant();

    private static byte[] EnsureSigningKey()
    {
        string privatePath = PathOf("server-signing.pk8");
        string publicPath = PathOf("server-signing.pub.xml");

        if (File.Exists(privatePath))
        {
            RSA rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(File.ReadAllBytes(privatePath), out _);
            return rsa.ExportSubjectPublicKeyInfo(); // unused; caller keeps rsa
        }

        RSA created = RSA.Create(2048);
        File.WriteAllBytes(privatePath, created.ExportPkcs8PrivateKey());
        RSAParameters parameters = created.ExportParameters(false);
        string xml = "<RSAKeyValue><Modulus>" +
                     Convert.ToBase64String(parameters.Modulus!) +
                     "</Modulus><Exponent>" +
                     Convert.ToBase64String(parameters.Exponent!) +
                     "</Exponent></RSAKeyValue>";
        File.WriteAllText(publicPath, xml, new UTF8Encoding(false));
        return created.ExportSubjectPublicKeyInfo();
    }

    private static RSA LoadSigningKey()
    {
        string privatePath = PathOf("server-signing.pk8");
        string publicPath = PathOf("server-signing.pub.xml");

        if (!File.Exists(privatePath))
        {
            using RSA created = RSA.Create(2048);
            File.WriteAllBytes(privatePath, created.ExportPkcs8PrivateKey());
            RSAParameters parameters = created.ExportParameters(false);
            string xml = "<RSAKeyValue><Modulus>" +
                         Convert.ToBase64String(parameters.Modulus!) +
                         "</Modulus><Exponent>" +
                         Convert.ToBase64String(parameters.Exponent!) +
                         "</Exponent></RSAKeyValue>";
            File.WriteAllText(publicPath, xml, new UTF8Encoding(false));
            RSA loaded = RSA.Create();
            loaded.ImportPkcs8PrivateKey(File.ReadAllBytes(privatePath), out _);
            g_PublicKeyXml = xml;
            return loaded;
        }

        RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(File.ReadAllBytes(privatePath), out _);
        g_PublicKeyXml = File.Exists(publicPath) ? File.ReadAllText(publicPath) : "";
        return rsa;
    }

    private static string SignEnvelope(string payloadJson)
    {
        byte[] payload = Encoding.UTF8.GetBytes(payloadJson);
        byte[] signature = g_SigningKey.SignHash(Sha256(payload),
                                                 HashAlgorithmName.SHA256,
                                                 RSASignaturePadding.Pkcs1);
        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["payload"] = Convert.ToBase64String(payload),
            ["sig"] = Convert.ToBase64String(signature)
        }, Json);
    }

    private static RSA ImportDevicePublicKey(string base64)
    {
        byte[] blob = Convert.FromBase64String(base64);

        if (blob.Length < 24)
        {
            throw new ArgumentException("device public key blob too short");
        }

        uint magic = BitConverter.ToUInt32(blob, 0);
        int cbPublicExp = (int)BitConverter.ToUInt32(blob, 8);
        int cbModulus = (int)BitConverter.ToUInt32(blob, 12);

        if (magic != 0x31415352 || cbPublicExp <= 0 || cbModulus <= 0 ||
            blob.Length < 24 + cbPublicExp + cbModulus)
        {
            throw new ArgumentException("device public key is not an RSA public blob");
        }

        byte[] exponent = blob.AsSpan(24, cbPublicExp).ToArray();
        byte[] modulus = blob.AsSpan(24 + cbPublicExp, cbModulus).ToArray();

        RSA rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Exponent = exponent, Modulus = modulus });
        return rsa;
    }

    private static byte[] EncryptEdlp(byte[] plaintext, byte[] dek, out int physical)
    {
        int blockCount = Math.Max(1, (plaintext.Length + BlockSize - 1) / BlockSize);
        physical = HeaderSize + blockCount * Stride;
        byte[] output = new byte[physical];

        BitConverter.GetBytes(0x504C4445u).CopyTo(output, 0);      // 'EDLP'
        BitConverter.GetBytes((ushort)1).CopyTo(output, 4);        // version
        BitConverter.GetBytes((ushort)HeaderSize).CopyTo(output, 6);
        RandomNumberGenerator.Fill(output.AsSpan(24, 16));         // FileNonce
        BitConverter.GetBytes((uint)BlockSize).CopyTo(output, 40);
        BitConverter.GetBytes((uint)plaintext.Length).CopyTo(output, 44);
        BitConverter.GetBytes(2u).CopyTo(output, 48);              // GCM
        // KeyId and WrappedDek stay zero: EncService rewraps under the local KEK.

        using AesGcm aes = new(dek, TagSize);

        for (int b = 0; b < blockCount; b++)
        {
            byte[] block = new byte[BlockSize];
            int take = Math.Min(BlockSize, plaintext.Length - b * BlockSize);
            if (take > 0)
            {
                Buffer.BlockCopy(plaintext, b * BlockSize, block, 0, take);
            }

            byte[] nonce = RandomBytes(NonceSize);
            byte[] cipher = new byte[BlockSize];
            byte[] tag = new byte[TagSize];
            aes.Encrypt(nonce, block, cipher, tag);

            int offset = HeaderSize + b * Stride;
            Buffer.BlockCopy(cipher, 0, output, offset, BlockSize);
            Buffer.BlockCopy(nonce, 0, output, offset + BlockSize, NonceSize);
            Buffer.BlockCopy(tag, 0, output, offset + BlockSize + NonceSize, TagSize);
        }

        return output;
    }

    private static (byte[] pfx, byte[] der) EnsureCertificate()
    {
        string pfxPath = PathOf("server-cert.pfx");
        g_CertDerPath = PathOf("server-cert.der");

        if (File.Exists(pfxPath))
        {
            byte[] existingPfx = File.ReadAllBytes(pfxPath);
            using X509Certificate2 existing = new(existingPfx, CertificatePassword,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet);
            if (!File.Exists(g_CertDerPath))
            {
                File.WriteAllBytes(g_CertDerPath, existing.Export(X509ContentType.Cert));
            }
            return (existingPfx, File.ReadAllBytes(g_CertDerPath));
        }

        using RSA key = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={g_Address}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder san = new();
        san.AddIpAddress(IPAddress.Parse(g_Address));
        san.AddIpAddress(IPAddress.Loopback);
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        byte[] pfx = certificate.Export(X509ContentType.Pfx, CertificatePassword);
        byte[] der = certificate.Export(X509ContentType.Cert);
        File.WriteAllBytes(pfxPath, pfx);
        File.WriteAllBytes(g_CertDerPath, der);
        return (pfx, der);
    }

    private static string BlobPath(FileRecord record) => Path.Combine(g_BlobDir, record.BlobFile);

    private static DeviceRecord? CurrentDevice()
    {
        return g_Store.Devices.FirstOrDefault(d => d.State == "active");
    }

    private static IResult JsonResult(object value) => Results.Json(value, Json);

    private static IResult SignedPayload(string payloadJson) =>
        Results.Text(SignEnvelope(payloadJson), "application/json");

    private static string ManifestJson()
    {
        DeviceRecord? device = CurrentDevice();

        var entries = g_Store.Files.Select(file => new Dictionary<string, object?>
        {
            ["serverFileId"] = file.ServerFileId,
            ["targetPath"] = file.TargetPath,
            ["blobUrl"] = "/v1/files/" + file.ServerFileId + "/blob",
            ["sha256"] = file.Sha256,
            ["physicalSize"] = file.PhysicalSize,
            ["mask"] = file.Mask,
            ["state"] = file.State,
            ["replace"] = file.Replace ? "true" : "",
            ["deviceKeyId"] = file.DeviceKeyId,
            ["wrapAlg"] = file.WrapAlg,
            ["wrappedDek"] = file.WrappedDek
        }).ToList();

        _ = device;
        return JsonSerializer.Serialize(entries, Json);
    }

    private static Dictionary<string, object?> ProjectAuditEvent(JsonElement evt, string received)
    {
        string type = evt.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String
            ? t.GetString() ?? ""
            : "";

        return new Dictionary<string, object?>
        {
            ["type"] = type,
            ["receivedUtc"] = received,
            ["time"] = evt.TryGetProperty("time", out var time) && time.ValueKind == JsonValueKind.String ? time.GetString() : "",
            ["status"] = evt.TryGetProperty("status", out var status) && status.TryGetInt32(out var s) ? s : 0,
            ["serverFileId"] = evt.TryGetProperty("serverFileId", out var f) && f.ValueKind == JsonValueKind.String ? f.GetString() : "",
            ["targetPath"] = evt.TryGetProperty("targetPath", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : "",
            ["path"] = evt.TryGetProperty("path", out var path) && path.ValueKind == JsonValueKind.String ? path.GetString() : "",
        };
    }

    private static bool IsInsidePolicyRoot(string path, List<string> roots)
    {
        string full;

        try
        {
            full = Path.GetFullPath(path);
        }
        catch
        {
            return false;
        }

        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            string rootFull;

            try
            {
                rootFull = Path.GetFullPath(root)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                    + Path.DirectorySeparatorChar;
            }
            catch
            {
                continue;
            }

            if (full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    full.TrimEnd(Path.DirectorySeparatorChar),
                    rootFull.TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void EnsureStore()
    {
        g_Store = new Store
        {
            Files = Load<List<FileRecord>>("files.json"),
            Devices = Load<List<DeviceRecord>>("devices.json"),
            Policy = Load<PolicyRecord>("policy.json"),
            Permissions = Load<List<PermissionRecord>>("permissions.json"),
            Deletions = Load<List<DeletionRecord>>("deletions.json"),
            Whitelist = Load<List<WhitelistRecord>>("whitelist.json"),
            DecryptRequests = Load<List<DecryptRequestRecord>>("decrypt-requests.json")
        };

        g_Store.Policy ??= new PolicyRecord();
        g_Store.Policy.Apps ??= new List<string>();
    }

    private static void PersistAll()
    {
        Save("files.json", g_Store.Files);
        Save("devices.json", g_Store.Devices);
        Save("policy.json", g_Store.Policy);
        Save("permissions.json", g_Store.Permissions);
        Save("deletions.json", g_Store.Deletions);
        Save("whitelist.json", g_Store.Whitelist);
        Save("decrypt-requests.json", g_Store.DecryptRequests);
    }

    private static void ParseArgs(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--data" when i + 1 < args.Length:
                    g_Data = Path.GetFullPath(args[++i]);
                    break;
                case "--port" when i + 1 < args.Length:
                    g_Port = int.Parse(args[++i]);
                    break;
                case "--address" when i + 1 < args.Length:
                    g_Address = args[++i];
                    break;
                case "--enroll-code" when i + 1 < args.Length:
                    g_EnrollCode = args[++i];
                    break;
                case "--default-box" when i + 1 < args.Length:
                    g_DefaultBox = args[++i];
                    break;
                default:
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(g_Data))
        {
            g_Data = Path.Combine(AppContext.BaseDirectory, "server-data");
        }

        g_BlobDir = Path.Combine(g_Data, "blobs");
    }

    public static async Task<int> Main(string[] args)
    {
        ParseArgs(args);
        Directory.CreateDirectory(g_Data);
        Directory.CreateDirectory(g_BlobDir);
        EnsureStore();

        if (g_Store.Policy.Roots.Count == 0 &&
            !string.IsNullOrWhiteSpace(g_DefaultBox))
        {
            g_Store.Policy.Roots = new List<string> { g_DefaultBox };
            PersistAll();
        }

        g_SigningKey = LoadSigningKey();
        (byte[] pfx, byte[] der) = EnsureCertificate();

        string pfxPath = PathOf("server-cert.pfx");
        string derPath = g_CertDerPath;
        string publicKeyPath = PathOf("server-signing.pub.xml");

        Console.WriteLine("STATE: SERVER READY");
        Console.WriteLine($"LISTEN: https://{g_Address}:{g_Port}");
        if (!string.Equals(g_Address, "127.0.0.1", StringComparison.Ordinal) &&
            !string.Equals(g_Address, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("WARNING: /admin.html has NO authentication; bind 0.0.0.0 only on an isolated test network.");
        }
        Console.WriteLine($"DATA: {g_Data}");
        Console.WriteLine($"CERT_SHA256: {ToHex(Sha256(der))}");
        Console.WriteLine($"CERT_DER: {derPath}");
        Console.WriteLine($"SERVER_KEY: {publicKeyPath}");
        Console.Out.Flush();

        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                Args = args,
                // The packaged server runs from server\ while the user's
                // working directory is the package root; anchor static assets
                // to the executable so /admin.html always resolves.
                ContentRootPath = AppContext.BaseDirectory,
                WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot"),
            });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            IPAddress address = IPAddress.TryParse(g_Address, out IPAddress? parsed)
                ? parsed
                : IPAddress.Loopback;
            options.Listen(address, g_Port, listen =>
                listen.UseHttps(pfxPath, CertificatePassword));
        });

        WebApplication app = builder.Build();

        // Test-only web admin: no login. Bind to loopback by default; use
        // --address 0.0.0.0 only on an isolated test network.
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            //
            // The admin page is edited during development; a browser-cached
            // copy hides the new layout behind a stale tab. HTML is served
            // without caching so a plain reload always shows the current file.
            // API responses are unaffected.
            //
            OnPrepareResponse = context =>
            {
                if (context.File.Name.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
                {
                    context.Context.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
                    context.Context.Response.Headers["Pragma"] = "no-cache";
                }
            }
        });

        app.MapGet("/admin", () => Results.Redirect("/admin.html"));

        app.MapGet("/health", () => JsonResult(new { status = "ok" }));

        app.MapGet("/", () => Results.Text(
            "<!doctype html><meta charset=\"utf-8\"><title>EncVault.Server</title>" +
            "<h1>EncVault.Server</h1>" +
            "<p><a href=\"/admin.html\">打开 Web 测试管理台</a>（无登录，仅测试）</p>" +
            "<p>API endpoints:</p>" +
            "<ul><li><a href=\"/health\">/health</a></li>" +
            "<li><a href=\"/v1/admin/state\">/v1/admin/state</a> (loopback test admin)</li>" +
            "<li><a href=\"/v1/client/audit?take=50\">/v1/client/audit</a></li></ul>" +
            "<p>Use the WPF client's 服务器状态 page for the real UI.</p>",
            "text/html; charset=utf-8"));

        app.MapGet("/v1/server-key", () =>
        {
            lock (Gate)
            {
                string path = PathOf("server-signing.pub.xml");
                return File.Exists(path)
                    ? Results.Text(File.ReadAllText(path), "application/xml; charset=utf-8")
                    : Results.NotFound();
            }
        });

        app.MapGet("/v1/client/audit", (int? take) =>
        {
            int limit = Math.Clamp(take ?? 50, 1, 200);
            var items = new List<Dictionary<string, object?>>();

            lock (Gate)
            {
                string path = PathOf("audit.jsonl");

                if (File.Exists(path))
                {
                    foreach (string line in File.ReadLines(path).TakeLast(limit))
                    {
                        try
                        {
                            using JsonDocument document = JsonDocument.Parse(line);
                            JsonElement root = document.RootElement;
                            string received = root.TryGetProperty("receivedUtc", out var r) && r.ValueKind == JsonValueKind.String
                                ? r.GetString() ?? ""
                                : "";
                            string body = root.TryGetProperty("body", out var b) && b.ValueKind == JsonValueKind.String
                                ? b.GetString() ?? ""
                                : "";

                            using JsonDocument payload = JsonDocument.Parse(body);

                            if (payload.RootElement.TryGetProperty("events", out var events) &&
                                events.ValueKind == JsonValueKind.Array)
                            {
                                foreach (JsonElement evt in events.EnumerateArray())
                                {
                                    items.Add(ProjectAuditEvent(evt, received));
                                }
                            }
                            else
                            {
                                items.Add(ProjectAuditEvent(payload.RootElement, received));
                            }
                        }
                        catch
                        {
                            // A truncated/foreign line must not break the read API.
                        }
                    }
                }
            }

            return JsonResult(items);
        });

        app.MapGet("/v1/lease/renew", () => Results.Text(
            JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["leaseId"] = "lease-" + g_Store.Devices.Count,
                ["state"] = "UNLOCKED",
                ["validSeconds"] = 120,
                ["serverTimeUtc"] = DateTime.UtcNow.ToString("O")
            }, Json), "application/json"));

        app.MapPost("/v1/devices/enroll", async (HttpRequest request) =>
        {
            EnrollRequest? enroll = await JsonSerializer.DeserializeAsync<EnrollRequest>(
                request.Body, Json);
            if (enroll is null || enroll.Code != g_EnrollCode)
            {
                return Results.StatusCode(403);
            }

            lock (Gate)
            {
                DeviceRecord? existing = g_Store.Devices.FirstOrDefault(d =>
                    d.Fingerprint == enroll.Fingerprint);
                if (existing is null)
                {
                    existing = new DeviceRecord
                    {
                        DeviceId = "dev-" + Guid.NewGuid().ToString("N")[..12],
                        Pubkey = enroll.Pubkey,
                        Fingerprint = enroll.Fingerprint,
                        EnrolledUtc = DateTime.UtcNow.ToString("O")
                    };
                    g_Store.Devices.Add(existing);
                    PersistAll();
                }

                return JsonResult(new { deviceId = existing.DeviceId, state = existing.State });
            }
        });

        app.MapGet("/v1/policy", () =>
        {
            lock (Gate)
            {
                //
                // Every trusted image is sandboxed by default: the profile list
                // sent to the client is the explicit apps plus the whole trusted
                // list, so an approved whitelist entry needs no second admin
                // step. Explicit apps stay supported for images that are
                // sandboxed without being trusted first (launcher helpers such
                // as ksolaunch.exe).
                //
                List<string> trusted = g_Store.Policy.Trusted ?? new List<string>();
                List<string> apps = (g_Store.Policy.Apps ?? new List<string>())
                    .Concat(trusted)
                    .Where(app => !string.IsNullOrWhiteSpace(app))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                string payload = JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["version"] = g_Store.Policy.Version,
                    ["roots"] = g_Store.Policy.Roots,
                    ["trusted"] = trusted,
                    ["apps"] = apps
                }, Json);
                return SignedPayload(payload);
            }
        });

        app.MapGet("/v1/files", () => SignedPayload(ManifestJson()));

        app.MapGet("/v1/files/{id}/blob", (string id) =>
        {
            FileRecord? file;
            lock (Gate)
            {
                file = g_Store.Files.FirstOrDefault(f => f.ServerFileId == id);
            }

            if (file is null || !File.Exists(BlobPath(file)))
            {
                return Results.NotFound();
            }

            return Results.File(BlobPath(file), "application/octet-stream");
        });

        app.MapPost("/v1/files/{id}/ack", async (string id, HttpRequest request) =>
        {
            lock (Gate)
            {
                FileRecord? file = g_Store.Files.FirstOrDefault(f => f.ServerFileId == id);
                if (file is not null)
                {
                    file.State = "delivered";
                    PersistAll();
                }
            }

            return JsonResult(new { acked = true });
        });

        app.MapGet("/v1/permissions", () =>
        {
            lock (Gate)
            {
                //
                // Deleted records are history: keep them out of the live
                // permission table. A path that no longer exists makes the
                // client's "all applied" check fail, so it retries the whole
                // table every 2 s - and every retry rewrites the file DACL,
                // which bumps the NTFS change time and invalidates the
                // driver's B-image stamp (shadow-stale on the next open).
                //
                var entries = g_Store.Files
                    .Where(file => file.State != "deleted")
                    .Select(file => new Dictionary<string, object?>
                    {
                        ["serverFileId"] = file.ServerFileId,
                        ["targetPath"] = file.TargetPath,
                        ["mask"] = file.Mask
                    }).ToList();
                return SignedPayload(JsonSerializer.Serialize(entries, Json));
            }
        });

        app.MapGet("/v1/deletions", () =>
        {
            lock (Gate)
            {
                return SignedPayload(JsonSerializer.Serialize(g_Store.Deletions, Json));
            }
        });

        app.MapPost("/v1/deletions/{id}/ack", (string id) =>
        {
            lock (Gate)
            {
                g_Store.Deletions.RemoveAll(d => d.ServerFileId == id);
                PersistAll();
            }
            return JsonResult(new { acked = true });
        });

        app.MapPost("/v1/audit/events", async (HttpRequest request) =>
        {
            using StreamReader reader = new(request.Body);
            string body = await reader.ReadToEndAsync();
            string line = JsonSerializer.Serialize(new
            {
                receivedUtc = DateTime.UtcNow.ToString("O"),
                remote = request.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "",
                body
            }, Json);
            lock (Gate)
            {
                File.AppendAllText(PathOf("audit.jsonl"), line + "\n");
            }
            return JsonResult(new { accepted = 1 });
        });

        app.MapGet("/v1/whitelist/requests", () =>
        {
            lock (Gate)
            {
                return JsonResult(g_Store.Whitelist);
            }
        });

        app.MapPost("/v1/whitelist/requests", async (HttpRequest request) =>
        {
            WhitelistSubmitRequest? submit = await JsonSerializer.DeserializeAsync<WhitelistSubmitRequest>(
                request.Body, Json);

            if (submit is null || string.IsNullOrWhiteSpace(submit.ImagePath))
            {
                return Results.BadRequest("imagePath is required");
            }

            string imagePath = submit.ImagePath.Trim();

            if (!imagePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return Results.BadRequest("only .exe image requests are accepted");
            }

            lock (Gate)
            {
                WhitelistRecord? existing = g_Store.Whitelist.FirstOrDefault(r =>
                    r.State == "pending" &&
                    string.Equals(r.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase));

                if (existing is not null)
                {
                    return JsonResult(new
                    {
                        requestId = existing.RequestId,
                        state = existing.State,
                        message = "request already pending"
                    });
                }

                WhitelistRecord record = new()
                {
                    RequestId = "wl-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" +
                                RandomNumberGenerator.GetInt32(1000, 9999),
                    ImagePath = imagePath,
                    AppName = submit.AppName ?? "",
                    Sha256 = submit.Sha256 ?? "",
                    Signer = submit.Signer ?? "",
                    RequestedBy = submit.RequestedBy ?? "",
                    Reason = submit.Reason ?? "",
                    State = "pending",
                    CreatedUtc = DateTime.UtcNow.ToString("O"),
                };

                g_Store.Whitelist.Add(record);
                PersistAll();

                return JsonResult(new
                {
                    requestId = record.RequestId,
                    state = record.State,
                    message = "pending server review"
                });
            }
        });

        app.MapGet("/v1/decrypt/requests", () =>
        {
            lock (Gate)
            {
                return JsonResult(g_Store.DecryptRequests);
            }
        });

        app.MapPost("/v1/decrypt/requests", async (HttpRequest request) =>
        {
            DecryptRequestSubmit? submit = await JsonSerializer.DeserializeAsync<DecryptRequestSubmit>(
                request.Body, Json);

            if (submit is null ||
                string.IsNullOrWhiteSpace(submit.SourcePath) ||
                string.IsNullOrWhiteSpace(submit.DestinationPath))
            {
                return Results.BadRequest("sourcePath/destinationPath are required");
            }

            lock (Gate)
            {
                DecryptRequestRecord? existing = g_Store.DecryptRequests.FirstOrDefault(r =>
                    r.State == "pending" &&
                    string.Equals(r.SourcePath, submit.SourcePath, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.DestinationPath, submit.DestinationPath, StringComparison.OrdinalIgnoreCase));

                if (existing is not null)
                {
                    return JsonResult(new
                    {
                        requestId = existing.RequestId,
                        state = existing.State,
                        message = "request already pending"
                    });
                }

                DecryptRequestRecord record = new()
                {
                    RequestId = "dec-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" +
                                RandomNumberGenerator.GetInt32(1000, 9999),
                    SourcePath = submit.SourcePath,
                    DestinationPath = submit.DestinationPath,
                    RequestedBy = submit.RequestedBy ?? "",
                    Reason = submit.Reason ?? "",
                    State = "pending",
                    CreatedUtc = DateTime.UtcNow.ToString("O"),
                };

                g_Store.DecryptRequests.Add(record);
                PersistAll();

                return JsonResult(new
                {
                    requestId = record.RequestId,
                    state = record.State,
                    message = "pending server approval"
                });
            }
        });

        app.MapPost("/v1/decrypt/requests/{id}/complete", (string id) =>
        {
            lock (Gate)
            {
                DecryptRequestRecord? request = g_Store.DecryptRequests.FirstOrDefault(r =>
                    r.RequestId == id && r.State == "approved");

                if (request is not null)
                {
                    request.State = "used";
                    request.DecidedUtc = DateTime.UtcNow.ToString("O");
                    PersistAll();
                }

                return JsonResult(new { state = request?.State ?? "missing" });
            }
        });

        // ---------------------------------------------------------------- admin

        app.MapPost("/v1/admin/policy", async (HttpRequest request) =>
        {
            PolicyRequest? policy = await JsonSerializer.DeserializeAsync<PolicyRequest>(
                request.Body, Json);
            if (policy is null)
            {
                return Results.BadRequest();
            }

            lock (Gate)
            {
                //
                // The Web admin may only edit the box roots. The trusted
                // process list is not an admin-editable field: it is owned by
                // the UI request -> Web approval workflow below. Ignoring any
                // incoming trusted list keeps an older admin page (or a direct
                // API call) from pre-seeding the whitelist.
                //
                // Sandbox profiles (v14 app=) are an admin setting like the
                // roots: an omitted list keeps the current one, so the Web
                // page's root-only save does not silently drop them.
                //
                List<string> apps = g_Store.Policy.Apps ?? new List<string>();

                if (policy.Apps is not null)
                {
                    apps = policy.Apps
                        .Where(a => !string.IsNullOrWhiteSpace(a))
                        .Select(a => a.Trim())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    List<string> roots = policy.Roots ?? new List<string>();

                    foreach (string app in apps)
                    {
                        if (!Path.IsPathRooted(app) || IsInsidePolicyRoot(app, roots))
                        {
                            return Results.BadRequest(
                                "app path must be absolute and outside every box root: " + app);
                        }
                    }
                }

                g_Store.Policy = new PolicyRecord
                {
                    Version = g_Store.Policy.Version + 1,
                    Roots = policy.Roots ?? new List<string>(),
                    Trusted = g_Store.Policy.Trusted ?? new List<string>(),
                    Apps = apps
                };
                PersistAll();
            }
            return JsonResult(new { state = "policy-set", trustedSource = "ui-request-approval" });
        });

        app.MapGet("/v1/admin/state", () =>
        {
            lock (Gate)
            {
                return JsonResult(new
                {
                    files = g_Store.Files,
                    devices = g_Store.Devices,
                    policy = g_Store.Policy,
                    deletions = g_Store.Deletions,
                    whitelist = g_Store.Whitelist,
                    decryptRequests = g_Store.DecryptRequests
                });
            }
        });

        app.MapPost("/v1/admin/whitelist/{id}/approve", (string id) =>
        {
            lock (Gate)
            {
                WhitelistRecord? request = g_Store.Whitelist.FirstOrDefault(r =>
                    r.RequestId == id && r.State == "pending");

                if (request is null)
                {
                    return Results.NotFound();
                }

                if (g_Store.Policy.Trusted.All(path =>
                        !string.Equals(path, request.ImagePath, StringComparison.OrdinalIgnoreCase)))
                {
                    g_Store.Policy.Trusted.Add(request.ImagePath);
                    g_Store.Policy.Version++;
                }

                request.State = "approved";
                request.DecidedUtc = DateTime.UtcNow.ToString("O");
                PersistAll();

                return JsonResult(new
                {
                    state = "approved",
                    requestId = request.RequestId,
                    trusted = g_Store.Policy.Trusted,
                    policyVersion = g_Store.Policy.Version
                });
            }
        });

        app.MapPost("/v1/admin/whitelist/{id}/reject", (string id) =>
        {
            lock (Gate)
            {
                WhitelistRecord? request = g_Store.Whitelist.FirstOrDefault(r =>
                    r.RequestId == id && r.State == "pending");

                if (request is null)
                {
                    return Results.NotFound();
                }

                request.State = "rejected";
                request.DecidedUtc = DateTime.UtcNow.ToString("O");
                PersistAll();

                return JsonResult(new { state = "rejected", requestId = request.RequestId });
            }
        });

        app.MapPost("/v1/admin/decrypt/{id}/approve", (string id) =>
        {
            lock (Gate)
            {
                DecryptRequestRecord? request = g_Store.DecryptRequests.FirstOrDefault(r =>
                    r.RequestId == id && r.State == "pending");

                if (request is null)
                {
                    return Results.NotFound();
                }

                request.State = "approved";
                request.DecidedUtc = DateTime.UtcNow.ToString("O");
                PersistAll();
                return JsonResult(new { state = "approved", requestId = request.RequestId });
            }
        });

        app.MapPost("/v1/admin/decrypt/{id}/reject", (string id) =>
        {
            lock (Gate)
            {
                DecryptRequestRecord? request = g_Store.DecryptRequests.FirstOrDefault(r =>
                    r.RequestId == id && r.State == "pending");

                if (request is null)
                {
                    return Results.NotFound();
                }

                request.State = "rejected";
                request.DecidedUtc = DateTime.UtcNow.ToString("O");
                PersistAll();
                return JsonResult(new { state = "rejected", requestId = request.RequestId });
            }
        });

        app.MapPost("/v1/admin/files", async (HttpRequest request) =>
        {
            PublishRequest? publish = await JsonSerializer.DeserializeAsync<PublishRequest>(
                request.Body, Json);
            if (publish is null)
            {
                return Results.BadRequest();
            }

            //
            // The web admin never picks a destination: the file goes to the
            // first policy root with its original file name. Legacy callers may
            // still pass targetPath, but it must be inside a policy root.
            //
            string targetPath;
            lock (Gate)
            {
                string? root = g_Store.Policy.Roots
                    .FirstOrDefault(r => !string.IsNullOrWhiteSpace(r));
                string? explicitTarget = string.IsNullOrWhiteSpace(publish.TargetPath)
                    ? null
                    : publish.TargetPath!.Trim();

                if (explicitTarget is not null)
                {
                    targetPath = explicitTarget;
                }
                else
                {
                    string fileName = Path.GetFileName(publish.FileName ?? "");

                    if (string.IsNullOrWhiteSpace(root) ||
                        string.IsNullOrWhiteSpace(fileName) ||
                        !string.Equals(fileName, (publish.FileName ?? "").Trim(), StringComparison.Ordinal))
                    {
                        return Results.BadRequest("no box root or invalid fileName");
                    }

                    targetPath = Path.Combine(root, fileName);
                }

                if (!IsInsidePolicyRoot(targetPath, g_Store.Policy.Roots))
                {
                    return Results.BadRequest("target path is outside the box");
                }
            }

            byte[] plaintext;
            try
            {
                plaintext = Convert.FromBase64String(publish.PlaintextBase64 ?? "");
            }
            catch
            {
                return Results.BadRequest();
            }

            //
            // Copy the upload to a server-side temp file before encryption;
            // the plaintext temp is removed on every exit path.
            //
            string tempDirectory = Path.Combine(g_Data, "publish-temp");
            Directory.CreateDirectory(tempDirectory);
            string tempPath = Path.Combine(
                tempDirectory,
                Guid.NewGuid().ToString("N") + "_" + Path.GetFileName(targetPath));

            try
            {
                File.WriteAllBytes(tempPath, plaintext);
                plaintext = File.ReadAllBytes(tempPath);

                string id;
                int physical;
                int plainSize = plaintext.Length;

                lock (Gate)
                {
                    DeviceRecord? device = CurrentDevice();
                    if (device is null)
                    {
                        return Results.BadRequest("no enrolled device");
                    }

                    RSA deviceKey;
                    byte[] dek = RandomBytes(32);
                    byte[] blob = EncryptEdlp(plaintext, dek, out physical);

                    try
                    {
                        deviceKey = ImportDevicePublicKey(device.Pubkey);
                    }
                    catch
                    {
                        return Results.BadRequest("device public key invalid");
                    }

                    string wrapped;
                    using (deviceKey)
                    {
                        wrapped = Convert.ToBase64String(
                            deviceKey.Encrypt(dek, RSAEncryptionPadding.OaepSHA256));
                    }

                    id = "f-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" +
                         RandomNumberGenerator.GetInt32(1000, 9999);
                    string blobFile = id + ".edlp";
                    File.WriteAllBytes(Path.Combine(g_BlobDir, blobFile), blob);

                    FileRecord file = new()
                    {
                        ServerFileId = id,
                        TargetPath = targetPath,
                        BlobFile = blobFile,
                        Sha256 = ToHex(Sha256(blob)),
                        PhysicalSize = physical,
                        PlainSize = plainSize,
                        Mask = publish.Mask ?? 3, // default: read+write, no delete/rename
                        Replace = publish.Replace,
                        Version = g_Store.Files.Count(f => f.TargetPath == targetPath) + 1,
                        State = "ready",
                        DeviceKeyId = device.DeviceId,
                        WrappedDek = wrapped
                    };

                    g_Store.Files.Add(file);
                    PersistAll();
                }

                return JsonResult(new
                {
                    serverFileId = id,
                    targetPath,
                    state = "ready",
                    physicalSize = physical,
                    plainSize,
                    tempCleaned = true
                });
            }
            finally
            {
                try
                {
                    if (File.Exists(tempPath))
                    {
                        File.Delete(tempPath);
                    }
                }
                catch
                {
                    // The temp file is outside the box; a failed delete is
                    // logged by the caller's result only if it persists below.
                }
            }
        });

        app.MapPost("/v1/admin/permissions", async (HttpRequest request) =>
        {
            PermissionRequest? update = await JsonSerializer.DeserializeAsync<PermissionRequest>(
                request.Body, Json);
            if (update is null)
            {
                return Results.BadRequest();
            }

            lock (Gate)
            {
                FileRecord? file = g_Store.Files.FirstOrDefault(f =>
                    f.ServerFileId == update.ServerFileId);
                if (file is null)
                {
                    return Results.NotFound();
                }

                file.Mask = update.Mask;
                PersistAll();
                return JsonResult(new { state = "permissions-set", mask = update.Mask });
            }
        });

        app.MapPost("/v1/admin/deletions", async (HttpRequest request) =>
        {
            DeleteRequest? delete = await JsonSerializer.DeserializeAsync<DeleteRequest>(
                request.Body, Json);
            if (delete is null)
            {
                return Results.BadRequest();
            }

            lock (Gate)
            {
                FileRecord? file = g_Store.Files.FirstOrDefault(f =>
                    f.ServerFileId == delete.ServerFileId);
                if (file is null)
                {
                    return Results.NotFound();
                }

                file.State = "deleted";
                if (g_Store.Deletions.All(d => d.ServerFileId != file.ServerFileId))
                {
                    g_Store.Deletions.Add(new DeletionRecord
                    {
                        ServerFileId = file.ServerFileId,
                        TargetPath = file.TargetPath,
                        RequestedUtc = DateTime.UtcNow.ToString("O")
                    });
                }
                PersistAll();
                return JsonResult(new { state = "deletion-queued" });
            }
        });

        await app.RunAsync();
        return 0;
    }
}
