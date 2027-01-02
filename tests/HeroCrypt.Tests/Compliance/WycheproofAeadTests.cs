using System.Security.Cryptography;
using HeroCrypt.Primitives.AesGcm;

namespace HeroCrypt.Tests.Compliance;

[Trait("Category", TestCategories.COMPLIANCE)]
public class WycheproofAeadTests
{
    [Fact]
    public void AesGcm_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_gcm_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "985E5ECC172E181EAF49E89508B9470DCF478002EB7E8559C707EB42DC97DFE7",
            out var expectedCount);

        var seen = 0;
        var executed = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var ivBits = group.GetProperty("ivSize").GetInt32();
            var tagBits = group.GetProperty("tagSize").GetInt32();
            var supported = ivBits == 96 && tagBits == 128;

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                if (!supported)
                {
                    if (iv.Length != 12)
                    {
                        var outPt = new byte[ct.Length];
                        Assert.Throws<ArgumentException>(() =>
                            Crypto.TryDecryptAesGcm(outPt, ct, tag, key, iv, aad));
                    }

                    if (tagBits == 128 && iv.Length > 0)
                    {
                        // ManagedAesGcm supports arbitrary SP 800-38D non-12B IVs via GHASH.
                        var managedNon12Pt = new byte[ct.Length];
                        var mNon12Ok = ManagedAesGcm.TryDecrypt(key, iv, ct, tag, managedNon12Pt, aad);
                        if (result == "valid")
                        {
                            Assert.True(mNon12Ok, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm (non-12B IV) failed"));
                            Assert.True(msg.AsSpan().SequenceEqual(managedNon12Pt), WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm (non-12B IV) plaintext mismatch"));
                        }
                        else
                        {
                            Assert.False(mNon12Ok, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm (non-12B IV) unexpectedly accepted"));
                        }
                    }

                    continue;
                }

                executed++;
                var pt = new byte[ct.Length];
                var managedPt = new byte[ct.Length];
                var ok = Crypto.TryDecryptAesGcm(pt, ct, tag, key, iv, aad);
                var managedOk = ManagedAesGcm.TryDecrypt(key, iv, ct, tag, managedPt, aad);

                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.TryDecryptAesGcm failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Crypto plaintext mismatch"));
                    Assert.True(managedOk, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm.TryDecrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(managedPt), WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[16];
                    Assert.True(Crypto.TryEncryptAesGcm(encCt, encTag, msg, key, iv, aad),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.TryEncryptAesGcm failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Crypto encrypt mismatch"));

                    var mCt = new byte[msg.Length];
                    var mTag = new byte[16];
                    ManagedAesGcm.Encrypt(key, iv, msg, mCt, mTag, aad);
                    Assert.True(ct.AsSpan().SequenceEqual(mCt) && tag.AsSpan().SequenceEqual(mTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.TryDecryptAesGcm unexpectedly accepted"));
                    Assert.False(managedOk, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedAesGcm.TryDecrypt unexpectedly accepted"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
        Assert.True(executed > 0);
    }

    [Fact]
    public void AesGcmSiv_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_gcm_siv_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "D96E4F8C0DB1A5E3B395907120F9D417D599507E7A08A1F60BABFF09AE276A8D",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                var pt = new byte[ct.Length];
                var ok = Crypto.TryDecryptAesGcmSiv(pt, ct, tag, key, iv, aad);

                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[16];
                    Assert.True(Crypto.TryEncryptAesGcmSiv(encCt, encTag, msg, key, iv, aad),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void AesCcm_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_ccm_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "E713A981DF1F261098245F4A1031A34A611DF93E0D83F4A6A2C1A13E9BA62D7B",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var ivBits = group.GetProperty("ivSize").GetInt32();
            var tagBits = group.GetProperty("tagSize").GetInt32();
            var ivBytes = ivBits / 8;
            var tagBytes = tagBits / 8;
            var validNonce = ivBytes is >= 7 and <= 13;
            var validTag = tagBytes is 4 or 6 or 8 or 10 or 12 or 14 or 16;

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                var pt = new byte[ct.Length];
                if (!validNonce || !validTag)
                {
                    Assert.NotEqual("valid", result);
                    try
                    {
                        var rejected = !Crypto.TryDecryptAesCcm(pt, ct, tag, key, iv, aad);
                        Assert.True(rejected, WycheproofCorpusLoader.FormatFailure(file, test, "Invalid CCM params unexpectedly accepted"));
                    }
                    catch (ArgumentException)
                    {
                    }
                    catch (CryptographicException)
                    {
                    }

                    continue;
                }

                var ok = Crypto.TryDecryptAesCcm(pt, ct, tag, key, iv, aad);
                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[tagBytes];
                    Assert.True(Crypto.TryEncryptAesCcm(encCt, encTag, msg, key, iv, aad, tagBytes),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void AesEax_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_eax_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "70BB17651A8F8A3D9BB4313A63CAD0F06EE6300F0C530760144052C09B595E40",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var tagBytes = group.GetProperty("tagSize").GetInt32() / 8;

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                var pt = new byte[ct.Length];
                if (iv.Length == 0)
                {
                    // HeroCrypt rejects empty nonces on AES-EAX by contract.
                    Assert.Throws<ArgumentException>(() => Crypto.TryDecryptAesEax(pt, ct, tag, key, iv, aad));
                    continue;
                }

                if (tagBytes < 1 || tagBytes > 16)
                {
                    Assert.NotEqual("valid", result);
                    continue;
                }

                var ok = Crypto.TryDecryptAesEax(pt, ct, tag, key, iv, aad);
                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[tagBytes];
                    Assert.True(Crypto.TryEncryptAesEax(encCt, encTag, msg, key, iv, aad, tagBytes),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void AesSivCmac_MatchesPinnedWycheproofCorpus()
    {
        const string file = "aes_siv_cmac_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "8619A04FBE63C0431CAAADE07F94C688261A0F3EE4850D761BEC1200B590930C",
            out var expectedCount);

        var seen = 0;
        var executed = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ctWithSiv = WycheproofCorpusLoader.ReadHex(test, "ct");
                var result = test.GetProperty("result").GetString()!;

                var ad = WycheproofCorpusLoader.ReadHex(test, "aad");
                // HeroCrypt's Crypto.TryEncryptAesSiv / TryDecryptAesSiv treat empty associatedData as an omitted
                // S2V component (S2V(K, plaintext)), whereas Wycheproof daead_test_schema_v1 always passes AD as
                // an explicit component (S2V(K, [AD], plaintext)) even when AD is 0 bytes.
                if (ad.Length == 0)
                {
                    continue;
                }

                executed++;

                if (ctWithSiv.Length < 16)
                {
                    Assert.NotEqual("valid", result);
                    continue;
                }

                var tag = ctWithSiv.AsSpan(0, 16);
                var ct = ctWithSiv.AsSpan(16);
                var pt = new byte[ct.Length];
                var ok = Crypto.TryDecryptAesSiv(pt, ct, tag, key, [], ad);

                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[16];
                    Assert.True(Crypto.TryEncryptAesSiv(encCt, encTag, msg, key, [], ad),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.SequenceEqual(encCt) && tag.SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
        Assert.True(executed > 0);
    }

    [Fact]
    public void ChaCha20Poly1305_MatchesPinnedWycheproofCorpus()
    {
        const string file = "chacha20_poly1305_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "FE61D25F90E1BDE4461D00EAFE61049E5F29BD999F36B766DF9CDA90906AD53D",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                var pt = new byte[ct.Length];
                if (iv.Length != 12)
                {
                    Assert.NotEqual("valid", result);
                    Assert.Throws<ArgumentException>(() => Crypto.TryDecryptChaCha20Poly1305(pt, ct, tag, key, iv, aad));
                    continue;
                }

                var ok = Crypto.TryDecryptChaCha20Poly1305(pt, ct, tag, key, iv, aad);
                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[16];
                    Assert.True(Crypto.TryEncryptChaCha20Poly1305(encCt, encTag, msg, key, iv, aad),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void XChaCha20Poly1305_MatchesPinnedWycheproofCorpus()
    {
        const string file = "xchacha20_poly1305_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "A79DE072571B90EB40C3A63CE0C7F75DCB4B62323C8870228E1F61DCC61D63A9",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var key = WycheproofCorpusLoader.ReadHex(test, "key");
                var iv = WycheproofCorpusLoader.ReadHex(test, "iv");
                var aad = WycheproofCorpusLoader.ReadHex(test, "aad");
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var ct = WycheproofCorpusLoader.ReadHex(test, "ct");
                var tag = WycheproofCorpusLoader.ReadHex(test, "tag");
                var result = test.GetProperty("result").GetString()!;

                var pt = new byte[ct.Length];
                if (iv.Length != 24)
                {
                    Assert.NotEqual("valid", result);
                    Assert.Throws<ArgumentException>(() => Crypto.TryDecryptXChaCha20Poly1305(pt, ct, tag, key, iv, aad));
                    continue;
                }

                var ok = Crypto.TryDecryptXChaCha20Poly1305(pt, ct, tag, key, iv, aad);
                if (result == "valid")
                {
                    Assert.True(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Decrypt failed"));
                    Assert.True(msg.AsSpan().SequenceEqual(pt), WycheproofCorpusLoader.FormatFailure(file, test, "Plaintext mismatch"));

                    var encCt = new byte[msg.Length];
                    var encTag = new byte[16];
                    Assert.True(Crypto.TryEncryptXChaCha20Poly1305(encCt, encTag, msg, key, iv, aad),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt failed"));
                    Assert.True(ct.AsSpan().SequenceEqual(encCt) && tag.AsSpan().SequenceEqual(encTag),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encrypt mismatch"));
                }
                else
                {
                    Assert.False(ok, WycheproofCorpusLoader.FormatFailure(file, test, "Unexpectedly accepted invalid vector"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }
}
