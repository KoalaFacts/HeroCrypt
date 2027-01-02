using System.Security.Cryptography;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;

namespace HeroCrypt.Tests.Compliance;

[Trait("Category", TestCategories.COMPLIANCE)]
public class WycheproofPqcTests
{
    [Fact]
    public void MlKem512_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemCorpus(
            "mlkem_512_test.json",
            "18BC5455D5BF8226B3AB1D1DEB51F3ED7C44B3D90039EB25416D40FA77E76F20",
            MLKemCore.SecurityLevel.MLKem512);
    }

    [Fact]
    public void MlKem768_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemCorpus(
            "mlkem_768_test.json",
            "C59C067AE794C343DF575DD90F6F7458F51881B11A22D6E9D8677C8D9EE21E90",
            MLKemCore.SecurityLevel.MLKem768);
    }

    [Fact]
    public void MlKem1024_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemCorpus(
            "mlkem_1024_test.json",
            "17C5B764D78C05522F1980FCB41D82ADD573F11DE5D13004AE0B83BF46D9C43A",
            MLKemCore.SecurityLevel.MLKem1024);
    }

    private static void VerifyMlKemCorpus(string file, string sha256, MLKemCore.SecurityLevel level)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        var nativeCore = new MLKemCore();
        var sharedSecret = new byte[32];

        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var seed = WycheproofCorpusLoader.ReadHex(test, "seed");
                var ek = test.TryGetProperty("ek", out var ekProp)
                    ? Convert.FromHexString(ekProp.GetString()!)
                    : [];
                var ct = WycheproofCorpusLoader.ReadHex(test, "c");
                var expectedK = WycheproofCorpusLoader.ReadHex(test, "K");
                var result = test.GetProperty("result").GetString()!;

                if (result == "valid")
                {
                    using var managed = ManagedMLKem.ImportPrivateSeed(level, seed);
                    Assert.True(ek.AsSpan().SequenceEqual(managed.ExportEncapsulationKey()),
                        WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLKem encapsulation key mismatch"));
                    managed.Decapsulate(ct, sharedSecret);
                    Assert.True(expectedK.AsSpan().SequenceEqual(sharedSecret),
                        WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLKem decapsulated shared secret mismatch"));

#if NET10_0_OR_GREATER
                    if (System.Security.Cryptography.MLKem.IsSupported)
                    {
                        using var native = nativeCore.ImportPrivateSeed(level, seed);
                        native.Decapsulate(ct, sharedSecret);
                        Assert.True(expectedK.AsSpan().SequenceEqual(sharedSecret),
                            WycheproofCorpusLoader.FormatFailure(file, test, "Native MLKemCore decapsulated shared secret mismatch"));
                    }
#endif
                }
                else
                {
                    // Invalid ML-KEM test vectors test wrong seed/ciphertext/ek lengths or malformed inputs.
                    var rejected = false;
                    try
                    {
                        using var managed = ManagedMLKem.ImportPrivateSeed(level, seed);
                        if (ek.Length > 0 && !ek.AsSpan().SequenceEqual(managed.ExportEncapsulationKey()))
                        {
                            // Also verify invalid encapsulation key is rejected on import when flagged.
                            Assert.ThrowsAny<Exception>(() => ManagedMLKem.ImportEncapsulationKey(level, ek));
                        }

                        managed.Decapsulate(ct, sharedSecret);
                        rejected = !expectedK.AsSpan().SequenceEqual(sharedSecret);
                    }
                    catch (ArgumentException)
                    {
                        rejected = true;
                    }
                    catch (CryptographicException)
                    {
                        rejected = true;
                    }

                    Assert.True(rejected, WycheproofCorpusLoader.FormatFailure(file, test, "Invalid ML-KEM vector unexpectedly succeeded"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void MlDsa44_Verify_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaCorpus(
            "mldsa_44_verify_test.json",
            "F70759C95146FF3057AE9708438F6E8D25BA822E3AF11D2E87BB20D9A9C39D0E",
            MLDsaCore.SecurityLevel.MLDsa44);
    }

    [Fact]
    public void MlDsa65_Verify_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaCorpus(
            "mldsa_65_verify_test.json",
            "1CA235F61928421A173A171780BEB00264AE9155DC33C52A11E1766CC7979034",
            MLDsaCore.SecurityLevel.MLDsa65);
    }

    [Fact]
    public void MlDsa87_Verify_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaCorpus(
            "mldsa_87_verify_test.json",
            "54ADFFE10F6DAD7941FFD97F77AD4E5C85CB3A54D44CF5CE1C95CB1757B9BA14",
            MLDsaCore.SecurityLevel.MLDsa87);
    }

    private static void VerifyMlDsaCorpus(string file, string sha256, MLDsaCore.SecurityLevel level)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var pk = WycheproofCorpusLoader.ReadHex(group, "publicKey");

            ManagedMLDsa.KeyState? keyState = null;
            var keyRejected = false;
            try
            {
                keyState = ManagedMLDsa.ImportRawPublicKey(level, pk);
            }
            catch (ArgumentException)
            {
                keyRejected = true;
            }
            catch (CryptographicException)
            {
                keyRejected = true;
            }

            using (keyState)
            {
                foreach (var test in group.GetProperty("tests").EnumerateArray())
                {
                    seen++;
                    var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                    var sig = WycheproofCorpusLoader.ReadHex(test, "sig");
                    var ctx = test.TryGetProperty("ctx", out var ctxProp)
                        ? Convert.FromHexString(ctxProp.GetString()!)
                        : [];
                    var result = test.GetProperty("result").GetString()!;

                    if (keyRejected)
                    {
                        Assert.NotEqual("valid", result);
                        continue;
                    }

                    if (ctx.Length > 255)
                    {
                        Assert.NotEqual("valid", result);
                        Assert.ThrowsAny<ArgumentException>(() => keyState!.VerifyData(msg, sig, ctx));
                        continue;
                    }

                    var managedOk = keyState!.VerifyData(msg, sig, ctx);
                    if (result == "valid")
                    {
                        Assert.True(managedOk, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLDsa.VerifyData rejected valid signature"));
                    }
                    else
                    {
                        Assert.False(managedOk, WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLDsa.VerifyData accepted invalid signature"));
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }
}
