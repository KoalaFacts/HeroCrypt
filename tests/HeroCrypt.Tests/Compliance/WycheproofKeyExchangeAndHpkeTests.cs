using System.Security.Cryptography;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Primitives.Hpke;

namespace HeroCrypt.Tests.Compliance;

[Trait("Category", TestCategories.COMPLIANCE)]
public class WycheproofKeyExchangeAndHpkeTests
{
    [Fact]
    public void X25519_MatchesPinnedWycheproofCorpus()
    {
        const string file = "x25519_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "35C3F5231CF25CC640B524D403461DEEE9E49441D5D915A3A25B2C8FF5ADBE7D",
            out var expectedCount);

        var seen = 0;
        var output = new byte[32];
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var priv = WycheproofCorpusLoader.ReadHex(test, "private");
                var pub = WycheproofCorpusLoader.ReadHex(test, "public");
                var expectedShared = WycheproofCorpusLoader.ReadHex(test, "shared");
                var result = test.GetProperty("result").GetString()!;

                var isAllZero = expectedShared.Length == 32 && expectedShared.All(static b => b == 0);

                if (result == "valid")
                {
                    Assert.True(Curve25519Core.TryComputeSharedSecret(priv, pub, output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "TryComputeSharedSecret returned false"));
                    Assert.True(expectedShared.AsSpan().SequenceEqual(output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Shared secret mismatch"));
                }
                else if (isAllZero || WycheproofCorpusLoader.HasFlag(test, "ZeroSharedSecret"))
                {
                    // HeroCrypt strictly rejects all-zero shared secrets (low-order / small-subgroup points).
                    Assert.Throws<CryptographicException>(() => Curve25519Core.TryComputeSharedSecret(priv, pub, output));
                }
                else if (result == "acceptable")
                {
                    // Non-canonical public keys / twist points that yield non-zero secrets match expected shared bytes.
                    Assert.True(Curve25519Core.TryComputeSharedSecret(priv, pub, output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Acceptable non-zero X25519 failed"));
                    Assert.True(expectedShared.AsSpan().SequenceEqual(output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Acceptable shared secret mismatch"));
                }
                else
                {
                    try
                    {
                        var ok = Curve25519Core.TryComputeSharedSecret(priv, pub, output);
                        Assert.False(ok && expectedShared.AsSpan().SequenceEqual(output),
                            WycheproofCorpusLoader.FormatFailure(file, test, "Invalid X25519 unexpectedly matched"));
                    }
                    catch (ArgumentException)
                    {
                    }
                    catch (CryptographicException)
                    {
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void X448_MatchesPinnedWycheproofCorpus()
    {
        const string file = "x448_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "0F8F7199DBD47D1805CB9B13DFB29C207406BC786827BFD9BA7B73374B830FE5",
            out var expectedCount);

        var seen = 0;
        var output = new byte[56];
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var priv = WycheproofCorpusLoader.ReadHex(test, "private");
                var pub = WycheproofCorpusLoader.ReadHex(test, "public");
                var expectedShared = WycheproofCorpusLoader.ReadHex(test, "shared");
                var result = test.GetProperty("result").GetString()!;

                var isAllZero = expectedShared.Length == 56 && expectedShared.All(static b => b == 0);

                if (result == "valid")
                {
                    Assert.True(Curve448Core.TryComputeSharedSecret(priv, pub, output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "TryComputeSharedSecret returned false"));
                    Assert.True(expectedShared.AsSpan().SequenceEqual(output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Shared secret mismatch"));
                }
                else if (isAllZero || WycheproofCorpusLoader.HasFlag(test, "ZeroSharedSecret"))
                {
                    Assert.Throws<CryptographicException>(() => Curve448Core.TryComputeSharedSecret(priv, pub, output));
                }
                else if (result == "acceptable")
                {
                    Assert.True(Curve448Core.TryComputeSharedSecret(priv, pub, output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Acceptable non-zero X448 failed"));
                    Assert.True(expectedShared.AsSpan().SequenceEqual(output),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Acceptable shared secret mismatch"));
                }
                else
                {
                    try
                    {
                        var ok = Curve448Core.TryComputeSharedSecret(priv, pub, output);
                        Assert.False(ok && expectedShared.AsSpan().SequenceEqual(output),
                            WycheproofCorpusLoader.FormatFailure(file, test, "Invalid X448 unexpectedly matched"));
                    }
                    catch (ArgumentException)
                    {
                    }
                    catch (CryptographicException)
                    {
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void HpkeX25519_MatchesPinnedWycheproofCorpus()
    {
        const string file = "hpke_x25519_decrypt_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "191CAC36573D996FB792298A0368E4272DD4D761DCF628593EC129B553A48A58",
            out var expectedCount);

        var hpke = new HpkeCore();
        var seen = 0;
        var executed = 0;

        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var kemId = group.GetProperty("kemId").GetInt32();
            var kdfId = group.GetProperty("kdfId").GetInt32();
            var aeadId = group.GetProperty("aeadId").GetInt32();

            // HpkeCore currently implements DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 with AES-128/256-GCM or ChaCha20-Poly1305.
            var supported = kemId == (int)HpkeKemId.DhkemX25519HkdfSha256 &&
                            kdfId == (int)HpkeKdfId.HkdfSha256 &&
                            aeadId is (int)HpkeAeadId.Aes128Gcm or (int)HpkeAeadId.Aes256Gcm or (int)HpkeAeadId.ChaCha20Poly1305;

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                if (!supported)
                {
                    continue;
                }

                executed++;
                var suite = new HpkeCipherSuite((HpkeKemId)kemId, (HpkeKdfId)kdfId, (HpkeAeadId)aeadId);
                var skRm = WycheproofCorpusLoader.ReadHex(test, "skRm");
                var info = WycheproofCorpusLoader.ReadHex(test, "info");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var enc = WycheproofCorpusLoader.ReadHex(test, "enc");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var pt = WycheproofCorpusLoader.ReadHex(test, "pt");
                var result = test.GetProperty("result").GetString()!;

                if (result == "valid")
                {
                    var actualPt = hpke.OpenBase(suite, enc, skRm, ct, info, aad);
                    Assert.True(pt.AsSpan().SequenceEqual(actualPt),
                        WycheproofCorpusLoader.FormatFailure(file, test, "HPKE OpenBase plaintext mismatch"));
                }
                else if (result == "acceptable")
                {
                    // Acceptable edge cases (e.g., LongInfo, non-canonical enc, twist) may either match pt or reject.
                    try
                    {
                        var actualPt = hpke.OpenBase(suite, enc, skRm, ct, info, aad);
                        Assert.True(pt.AsSpan().SequenceEqual(actualPt),
                            WycheproofCorpusLoader.FormatFailure(file, test, "HPKE OpenBase acceptable plaintext mismatch"));
                    }
                    catch (CryptographicException)
                    {
                    }
                    catch (ArgumentException)
                    {
                    }
                }
                else
                {
                    try
                    {
                        _ = hpke.OpenBase(suite, enc, skRm, ct, info, aad);
                        Assert.Fail(WycheproofCorpusLoader.FormatFailure(file, test, "HPKE OpenBase unexpectedly accepted invalid vector"));
                    }
                    catch (CryptographicException)
                    {
                    }
                    catch (ArgumentException)
                    {
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
        Assert.Equal(47, executed);
    }
}
