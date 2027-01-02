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
                    if (MLKem.IsSupported)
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

    [Fact]
    public void MlKem512_KeyGenSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemKeyGenSeedCorpus(
            "mlkem_512_keygen_seed_test.json",
            "877AE6F5550D0E802086E5812BDBD23C16AFA31CD3BFF9669CD9661D3FBF2D85",
            MLKemCore.SecurityLevel.MLKem512);
    }

    [Fact]
    public void MlKem768_KeyGenSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemKeyGenSeedCorpus(
            "mlkem_768_keygen_seed_test.json",
            "FDE5ABE284396F4CB3C4610B90D680F0B57782E94C3365C97AEE59E24881EBE4",
            MLKemCore.SecurityLevel.MLKem768);
    }

    [Fact]
    public void MlKem1024_KeyGenSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemKeyGenSeedCorpus(
            "mlkem_1024_keygen_seed_test.json",
            "CD9241BF5D65A78E005866EA2C660615C17F50CAA9AFC2B96FD1573CC65617B5",
            MLKemCore.SecurityLevel.MLKem1024);
    }

    private static void VerifyMlKemKeyGenSeedCorpus(string file, string sha256, MLKemCore.SecurityLevel level)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var seed = WycheproofCorpusLoader.ReadHex(test, "seed");
                var expectedEk = WycheproofCorpusLoader.ReadHex(test, "ek");
                var expectedDk = WycheproofCorpusLoader.ReadHex(test, "dk");
                var result = test.GetProperty("result").GetString()!;

                if (result == "valid")
                {
                    using var state = ManagedMLKem.ImportPrivateSeed(level, seed);
                    Assert.True(expectedEk.AsSpan().SequenceEqual(state.ExportEncapsulationKey()),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Encapsulation key mismatch"));
                    Assert.True(expectedDk.AsSpan().SequenceEqual(state.ExportDecapsulationKey()),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Decapsulation key mismatch"));
                }
                else
                {
                    Assert.ThrowsAny<Exception>(() => ManagedMLKem.ImportPrivateSeed(level, seed));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void MlKem512_SemiExpandedDecaps_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemSemiExpandedDecapsCorpus(
            "mlkem_512_semi_expanded_decaps_test.json",
            "BB90C7997DC3695E52882608B7C79675A012C031DD50DC08E76C4775A762AD14",
            MLKemCore.SecurityLevel.MLKem512);
    }

    [Fact]
    public void MlKem768_SemiExpandedDecaps_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemSemiExpandedDecapsCorpus(
            "mlkem_768_semi_expanded_decaps_test.json",
            "E4438AB7D4DD7B6ACE7165E45AEED4403082F981F86300C8369F69D3D071060A",
            MLKemCore.SecurityLevel.MLKem768);
    }

    [Fact]
    public void MlKem1024_SemiExpandedDecaps_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlKemSemiExpandedDecapsCorpus(
            "mlkem_1024_semi_expanded_decaps_test.json",
            "A4A7C88152DF3D8D4B3F33AAD584167DFAFF67195CFDE08AAC4B981030B4D05C",
            MLKemCore.SecurityLevel.MLKem1024);
    }

    private static void VerifyMlKemSemiExpandedDecapsCorpus(string file, string sha256, MLKemCore.SecurityLevel level)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        var sharedSecret = new byte[32];
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var dk = WycheproofCorpusLoader.ReadHex(test, "dk");
                var ct = WycheproofCorpusLoader.ReadHex(test, "c");
                var result = test.GetProperty("result").GetString()!;

                if (result == "valid")
                {
                    var expectedK = WycheproofCorpusLoader.ReadHex(test, "K");
                    using var state = ManagedMLKem.ImportDecapsulationKey(level, dk);
                    state.Decapsulate(ct, sharedSecret);
                    Assert.True(expectedK.AsSpan().SequenceEqual(sharedSecret),
                        WycheproofCorpusLoader.FormatFailure(file, test, "Semi-expanded decapsulation shared secret mismatch"));
                }
                else
                {
                    var rejected = false;
                    try
                    {
                        using var state = ManagedMLKem.ImportDecapsulationKey(level, dk);
                        state.Decapsulate(ct, sharedSecret);
                    }
                    catch (ArgumentException)
                    {
                        rejected = true;
                    }
                    catch (CryptographicException)
                    {
                        rejected = true;
                    }

                    Assert.True(rejected, WycheproofCorpusLoader.FormatFailure(file, test, "Invalid semi-expanded decapsulation unexpectedly succeeded"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void MlDsa44_SignSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaSignSeedCorpus(
            "mldsa_44_sign_seed_test.json",
            "CC12DF1C6C7DD5591195151ED2AE98708BF5DE2DF24BB06DC00B031F7C60B8CD",
            MLDsaCore.SecurityLevel.MLDsa44);
    }

    [Fact]
    public void MlDsa65_SignSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaSignSeedCorpus(
            "mldsa_65_sign_seed_test.json",
            "E26B2BB9AB8D45ED570BA6828C7E40B6FA3E1545BB8BC2C449C77531760133E0",
            MLDsaCore.SecurityLevel.MLDsa65);
    }

    [Fact]
    public void MlDsa87_SignSeed_MatchesPinnedWycheproofCorpus()
    {
        VerifyMlDsaSignSeedCorpus(
            "mldsa_87_sign_seed_test.json",
            "6E801C2916FEE64E71CD845928513726CDBFE688EF41BE4544E472E4D8742C8E",
            MLDsaCore.SecurityLevel.MLDsa87);
    }

    private static void VerifyMlDsaSignSeedCorpus(string file, string sha256, MLDsaCore.SecurityLevel level)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        var executed = 0;
        var sigSize = level switch
        {
            MLDsaCore.SecurityLevel.MLDsa44 => 2420,
            MLDsaCore.SecurityLevel.MLDsa65 => 3309,
            MLDsaCore.SecurityLevel.MLDsa87 => 4627,
            _ => throw new ArgumentOutOfRangeException(nameof(level))
        };
        var actualSig = new byte[sigSize];

        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var seedHex = group.GetProperty("privateSeed").GetString()!;
            var seed = Convert.FromHexString(seedHex);

            ManagedMLDsa.KeyState? keyState = null;
            var keyRejected = false;
            try
            {
                keyState = ManagedMLDsa.ImportPrivateSeed(level, seed);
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
                    var result = test.GetProperty("result").GetString()!;

                    if (keyRejected)
                    {
                        Assert.NotEqual("valid", result);
                        continue;
                    }

                    // Hedged vectors supply an explicit 32-byte `rnd` randomizer.
                    if (test.TryGetProperty("rnd", out _))
                    {
                        continue;
                    }

                    var hasMsg = test.TryGetProperty("msg", out var msgProp);
                    var hasMu = test.TryGetProperty("mu", out var muProp);
                    var ctx = test.TryGetProperty("ctx", out var ctxProp)
                        ? Convert.FromHexString(ctxProp.GetString()!)
                        : [];

                    if (ctx.Length > 255)
                    {
                        Assert.NotEqual("valid", result);
                        var msgBytes = hasMsg ? Convert.FromHexString(msgProp.GetString()!) : [];
                        Assert.ThrowsAny<ArgumentException>(() => keyState!.SignData(msgBytes, actualSig, ctx, deterministic: true));
                        continue;
                    }

                    if (result != "valid")
                    {
                        continue;
                    }

                    var expectedSig = WycheproofCorpusLoader.ReadHex(test, "sig");
                    executed++;

                    if (hasMsg)
                    {
                        var msg = Convert.FromHexString(msgProp.GetString()!);
                        keyState!.SignData(msg, actualSig, ctx, deterministic: true);
                        Assert.True(expectedSig.AsSpan().SequenceEqual(actualSig),
                            WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLDsa.SignData deterministic mismatch"));
                    }
                    else if (hasMu)
                    {
                        var mu = Convert.FromHexString(muProp.GetString()!);
                        keyState!.SignMu(mu, actualSig, deterministic: true);
                        Assert.True(expectedSig.AsSpan().SequenceEqual(actualSig),
                            WycheproofCorpusLoader.FormatFailure(file, test, "ManagedMLDsa.SignMu deterministic mismatch"));
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
        Assert.True(executed > 0);
    }
}
