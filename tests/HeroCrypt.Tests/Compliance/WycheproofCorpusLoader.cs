using System.Security.Cryptography;
using System.Text.Json;

namespace HeroCrypt.Tests.Compliance;

internal static class WycheproofCorpusLoader
{
    internal static JsonDocument Load(string fileName, string expectedSha256Hex, out int numberOfTests)
    {
        var resourceName = $"HeroCrypt.Tests.Fixtures.Wycheproof.{fileName}";
        using var stream = typeof(WycheproofCorpusLoader).Assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Missing embedded Wycheproof corpus resource: {resourceName}");

        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        var bytes = buffer.ToArray();

        var actualHash = Convert.ToHexString(SHA256.HashData(bytes));
        Assert.True(
            string.Equals(expectedSha256Hex, actualHash, StringComparison.OrdinalIgnoreCase),
            $"SHA-256 mismatch for {fileName}: expected {expectedSha256Hex}, got {actualHash}");

        var document = JsonDocument.Parse(bytes);
        numberOfTests = document.RootElement.GetProperty("numberOfTests").GetInt32();
        return document;
    }

    internal static byte[] ReadHex(JsonElement element, string propertyName)
    {
        return Convert.FromHexString(element.GetProperty(propertyName).GetString()!);
    }

    internal static string FormatFailure(string fileName, JsonElement test, string detail)
    {
        var tcId = test.GetProperty("tcId").GetInt32();
        var result = test.GetProperty("result").GetString() ?? "";
        var comment = test.TryGetProperty("comment", out var c) ? c.GetString() ?? "" : "";
        var flags = test.TryGetProperty("flags", out var f)
            ? string.Join(",", f.EnumerateArray().Select(x => x.GetString()))
            : "";
        return $"{fileName} tcId={tcId} result={result} flags=[{flags}] comment=\"{comment}\": {detail}";
    }

    internal static bool HasFlag(JsonElement test, string flag)
    {
        if (!test.TryGetProperty("flags", out var flags))
        {
            return false;
        }

        foreach (var item in flags.EnumerateArray())
        {
            if (string.Equals(item.GetString(), flag, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
