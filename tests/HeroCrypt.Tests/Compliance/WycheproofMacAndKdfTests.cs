using System.Security.Cryptography;
using HeroCrypt.Primitives.AesCmac;
using HeroCrypt.Primitives.Hkdf;

namespace HeroCrypt.Tests.Compliance;

[Trait("Category", TestCategories.COMPLIANCE)]
public class WycheproofMacAndKdfTests
{
    [Fact]
    public void HkdfSha256_MatchesPinnedWycheproofCorpus()
    {
        VerifyHkdfCorpus(
            "hkdf_sha256_test.json",
            "BB2B462A38B251CB52A2AEDE706D6D4B62B26864F4E80C95497507DDB07C5F1E",
            HashAlgorithmName.SHA256);
    }

    [Fact]
    public void HkdfSha384_MatchesPinnedWycheproofCorpus()
    {
        VerifyHkdfCorpus(
            "hkdf_sha384_test.json",
            "69FF6EA3657BB9C1B8CDFFBBB4E7832353D08FD15C0D9997B03F7A6B180E3678",
            HashAlgorithmName.SHA384);
    }

    [Fact]
    public void HkdfSha512_MatchesPinnedWycheproofCorpus()
    {
        VerifyHkdfCorpus(
            "hkdf_sha512_test.json",
            "BB9A21F4E86041CAF5D7792B030349F8FF289087F195B2FBC0FC0AFC39DECA6F",
            HashAlgorithmName.SHA512);
    }

    private static void VerifyHkdfCorpus(string file, string sha256, HashAlgorithmName hash)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var ikm = WycheproofCorpusLoader.ReadHex(test, "ikm");
                var salt = WycheproofCorpusLoader.ReadHex(test, "salt");
                var info = WycheproofCorpusLoader.ReadHex(test, "info");
                var size = test.GetProperty("size").GetInt32();
                var expectedOkm = WycheproofCorpusLoader.ReadHex(test, "okm");
                var result = test.GetProperty("result").GetString()!;

                if (result == "valid")
                {
                    var actual = HkdfCore.DeriveKeyStatic(ikm, salt, info, size, hash);
                    Assert.True(expectedOkm.AsSpan().SequenceEqual(actual),
                        WycheproofCorpusLoader.FormatFailure(file, test, "HKDF OKM mismatch"));
                }
                else
                {
                    Assert.ThrowsAny<ArgumentException>(() => HkdfCore.DeriveKeyStatic(ikm, salt, info, size, hash));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void HmacSha256_MatchesPinnedWycheproofCorpus()
    {
        VerifyHmacCorpus(
            "hmac_sha256_test.json",
            "2D201CFA61D1BF95E6F5D07D96634B4A348B31E8EAA277AD7C8D09677B7A743F",
            32,
            static (key, msg, dest, out written) => Crypto.TryComputeHmacSha256(key, msg, dest, out written),
            static (key, msg, tag) => Crypto.VerifyHmacSha256(key, msg, tag));
    }

    [Fact]
    public void HmacSha512_MatchesPinnedWycheproofCorpus()
    {
        VerifyHmacCorpus(
            "hmac_sha512_test.json",
            "B6C90477BDB4A6FC8EE3D1F7B2C0B69A8DFFFAB34718ABAA6CABD71CC2BA1207",
            64,
            static (key, msg, dest, out written) => Crypto.TryComputeHmacSha512(key, msg, dest, out written),
            static (key, msg, tag) => Crypto.VerifyHmacSha512(key, msg, tag));
    }

    private delegate bool TryComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten);
    private delegate bool VerifyMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> tag);

    private static void VerifyHmacCorpus(
        string file,
        string sha256,
        int fullMacLength,
        TryComputeMac compute,
        VerifyMac verify)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        var fullMac = new byte[fullMacLength];
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var tagBytes = group.GetProperty("tagSize").GetInt32() / 8;
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                Assert.True(compute(key, msg, fullMac, out var written),
                    WycheproofCorpusLoader.FormatFailure(file, test, "HMAC compute failed"));
                Assert.Equal(fullMacLength, written);

                var truncatedMatch = tag.Length <= fullMacLength &&
                                     CryptographicOperations.FixedTimeEquals(fullMac.AsSpan(0, tagBytes), tag);

                if (result == "valid")
                {
                    Assert.True(truncatedMatch, WycheproofCorpusLoader.FormatFailure(file, test, "HMAC tag mismatch"));
                    if (tag.Length == fullMacLength)
                    {
                        Assert.True(verify(key, msg, tag),
                            WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyHmac rejected valid full tag"));
                    }
                }
                else
                {
                    Assert.False(truncatedMatch, WycheproofCorpusLoader.FormatFailure(file, test, "HMAC unexpectedly matched invalid tag"));
                    Assert.False(verify(key, msg, tag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyHmac accepted invalid tag"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void AesCmac_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_cmac_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "C1B441008B5355D8070C50E2533F9C1230759015268C3770EA4B0D6D19F8F134",
            out var expectedCount);

        var cmac = new AesCmacCore();
        var seen = 0;
        var fullTag = new byte[16];

        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var tagBytes = group.GetProperty("tagSize").GetInt32() / 8;
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                if (key.Length is not (16 or 24 or 32))
                {
                    Assert.NotEqual("valid", result);
                    Assert.Throws<ArgumentException>(() => cmac.ComputeTag(fullTag, msg, key));
                    continue;
                }

                cmac.ComputeTag(fullTag, msg, key);
                var matches = tag.Length == tagBytes &&
                              tagBytes <= 16 &&
                              CryptographicOperations.FixedTimeEquals(fullTag.AsSpan(0, tagBytes), tag);

                if (result == "valid")
                {
                    Assert.True(matches, WycheproofCorpusLoader.FormatFailure(file, test, "AES-CMAC tag mismatch"));
                    if (tagBytes == 16)
                    {
                        Assert.True(cmac.VerifyTag(tag, msg, key),
                            WycheproofCorpusLoader.FormatFailure(file, test, "AesCmacCore.VerifyTag rejected valid tag"));
                    }
                }
                else
                {
                    Assert.False(matches, WycheproofCorpusLoader.FormatFailure(file, test, "AES-CMAC unexpectedly matched invalid tag"));
                    if (tagBytes == 16)
                    {
                        Assert.False(cmac.VerifyTag(tag, msg, key),
                            WycheproofCorpusLoader.FormatFailure(file, test, "AesCmacCore.VerifyTag accepted invalid tag"));
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }
}
