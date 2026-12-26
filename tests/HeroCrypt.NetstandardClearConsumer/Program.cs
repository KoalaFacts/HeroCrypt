using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HeroCrypt;
using HeroCrypt.Security;

// This runs on .NET 10 while loading the library's *netstandard2.0* assembly.
var assembly = typeof(SecureMemoryOperations).Assembly;
string? targetFramework = assembly.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName;
if (targetFramework != ".NETStandard,Version=v2.0")
{
    throw new InvalidOperationException("Unexpected HeroCrypt target: " + targetFramework);
}

byte[] data = Enumerable.Repeat((byte)0xA5, 1024).ToArray();
SecureMemoryOperations.SecureClear(data);
if (data.Any(value => value != 0))
{
    throw new InvalidOperationException("Array was not cleared.");
}

byte[] segment = Enumerable.Repeat((byte)0x5A, 20).ToArray();
SecureMemoryOperations.SecureClear(segment.AsSpan(4, 12));
if (segment.Take(4).Any(value => value != 0x5A)
    || segment.Skip(4).Take(12).Any(value => value != 0)
    || segment.Skip(16).Any(value => value != 0x5A))
{
    throw new InvalidOperationException("Span wipe modified an unrelated byte.");
}

var samples = new List<object>();
foreach ((int length, string expected) in new[]
{
    (1024, "D75EDC54BB5ACEE4CC8610568E82872CE79758AFD38C51DFE6CCFAB01C2D191F"),
    (16384, "96BF38F5A0D5DF76B3DE7EE5B137EB7AF5A1D86B5B1B0EAB2F91D18B76F035E8")
})
{
    var payload = new byte[length];
    for (int index = 0; index < payload.Length; index++)
    {
        payload[index] = (byte)(index % 251);
    }

    using var builder = HeroCryptBuilder.Blake2b().WithOutputLength(32);
    for (int warmup = 0; warmup < 2; warmup++)
    {
        if (Convert.ToHexString(builder.ComputeHash(payload.AsSpan())) != expected)
        {
            throw new InvalidOperationException("BLAKE2b warmup disagreed with Python hashlib.");
        }
    }

    for (int sample = 1; sample <= 3; sample++)
    {
        int g0 = GC.CollectionCount(0), g1 = GC.CollectionCount(1), g2 = GC.CollectionCount(2);
        long allocationBefore = GC.GetAllocatedBytesForCurrentThread();
        byte[] digest = builder.ComputeHash(payload.AsSpan());
        long allocatedBytes = GC.GetAllocatedBytesForCurrentThread() - allocationBefore;
        int delta0 = GC.CollectionCount(0) - g0, delta1 = GC.CollectionCount(1) - g1,
            delta2 = GC.CollectionCount(2) - g2;

        if (Convert.ToHexString(digest) != expected)
        {
            throw new InvalidOperationException("BLAKE2b output disagreed with Python hashlib.");
        }
        // An ordinary host collection is possible. The old netstandard path
        // forced 16 or 256 Gen2 collections for these sizes, respectively.
        if (delta2 >= 4)
        {
            throw new InvalidOperationException(
                $"Unexpected Gen2 collection count for {length} bytes: {delta2}.");
        }
        samples.Add(new
        {
            inputBytes = length,
            sample,
            gcGen0 = delta0,
            gcGen1 = delta1,
            gcGen2 = delta2,
            allocatedBytes,
            digest = expected
        });
    }
}

// Verify PBKDF2 and Scrypt do not silently downgrade to HMAC-SHA1 on netstandard2.0.
static void VerifyHex(string name, byte[] actual, string expectedHex)
{
    var actualHex = Convert.ToHexString(actual);
    if (!string.Equals(actualHex, expectedHex, StringComparison.Ordinal))
    {
        throw new InvalidOperationException($"{name} mismatch: expected {expectedHex}, got {actualHex}.");
    }
}

using (var pbkdf2Sha256Short = HeroCryptBuilder.Pbkdf2()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("salt"))
    .WithIterations(1)
    .WithOutputLength(32)
    .WithHashAlgorithm(HashAlgorithmName.SHA256)
    .AllowWeakParameters())
{
    VerifyHex("PBKDF2-SHA256 (c=1, short salt)", pbkdf2Sha256Short.DeriveKey(),
        "120FB6CFFCF8B32C43E7225256C4F837A86548C92CCC35480805987CB70BE17B");
}

using (var pbkdf2Sha256Long = HeroCryptBuilder.Pbkdf2()
    .WithPassword("passwordPASSWORDpassword")
    .WithSalt(Encoding.UTF8.GetBytes("saltSALTsaltSALTsaltSALTsaltSALTsalt"))
    .WithIterations(4096)
    .WithOutputLength(32)
    .WithHashAlgorithm(HashAlgorithmName.SHA256)
    .AllowWeakParameters())
{
    VerifyHex("PBKDF2-SHA256 (c=4096, 36-byte salt)", pbkdf2Sha256Long.DeriveKey(),
        "348C89DBCBD32B2F32D814B8116E84CF2B17347EBC1800181C4E2A1FB8DD53E1");
}

using (var pbkdf2Sha512 = HeroCryptBuilder.Pbkdf2()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("salt"))
    .WithIterations(1)
    .WithOutputLength(64)
    .WithHashAlgorithm(HashAlgorithmName.SHA512)
    .AllowWeakParameters())
{
    VerifyHex("PBKDF2-SHA512 (c=1)", pbkdf2Sha512.DeriveKey(),
        "867F70CF1ADE02CFF3752599A3A53DC4AF34C7A669815AE5D513554E1C8CF252C02D470A285A0501BAD999BFE943C08F050235D7D68B1DA55E63F73B60A57FCE");
}

using (var scryptVec1 = HeroCryptBuilder.Scrypt()
    .WithPassword((byte[])[])
    .WithSalt((byte[])[])
    .WithN(16)
    .WithR(1)
    .WithP(1)
    .WithOutputLength(64))
{
    VerifyHex("Scrypt RFC 7914 Vector 1", scryptVec1.DeriveKey(),
        "77D6576238657B203B19CA42C18A0497F16B4844E3074AE8DFDFFA3FEDE21442FCD0069DED0948F8326A753A0FC81F17E8D3E0FB2E0D3628CF35E20C38D18906");
}

using (var scryptVec2 = HeroCryptBuilder.Scrypt()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("NaCl"))
    .WithN(1024)
    .WithR(8)
    .WithP(16)
    .WithOutputLength(64))
{
    VerifyHex("Scrypt RFC 7914 Vector 2", scryptVec2.DeriveKey(),
        "FDBABE1C9D3472007856E7190D01E9FE7C6AD7CBC8237830E77376634B3731622EAF30D92E22A3886FF109279D9830DAC727AFB94A83EE6D8360CBDFA2CC0640");
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    source = "netstandard2.0 assembly on .NET 10 host",
    assemblyTargetFramework = targetFramework,
    assemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assembly.Location))),
    runtime = RuntimeInformation.FrameworkDescription,
    operatingSystem = RuntimeInformation.OSDescription,
    architecture = RuntimeInformation.ProcessArchitecture.ToString(),
    processorCount = Environment.ProcessorCount,
    warmupsPerInputSize = 2,
    samplesPerInputSize = 3,
    scope = "BLAKE2b-256 managed GC counts and allocations; not elapsed time, throughput, CLR/Mono legacy host, or proof of complete memory erasure",
    samples
}, new JsonSerializerOptions { WriteIndented = true }));
