using System.Security.Cryptography;
using HeroCrypt.Operations;

namespace HeroCrypt.Tests.Compliance;

[Trait("Category", TestCategories.COMPLIANCE)]
public class WycheproofSignatureTests
{
    [Fact]
    public void Ed25519_MatchesPinnedWycheproofCorpus()
    {
        const string file = "ed25519_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "EA80FFEBAC085E21CB9D3E903E7FA2B448D96702DA5B31F061D0B83B430B74B3",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var rawPk = WycheproofCorpusLoader.ReadHex(group.GetProperty("publicKey"), "pk");
            var spkiPk = WycheproofCorpusLoader.ReadHex(group, "publicKeyDer");

            Ed25519KeyHandle? handle = null;
            var handleRejected = false;
            try
            {
                handle = Ed25519KeyHandle.ImportPublicKey(rawPk);
            }
            catch (CryptographicException)
            {
                handleRejected = true;
            }
            catch (ArgumentException)
            {
                handleRejected = true;
            }

            using (handle)
            {
                foreach (var test in group.GetProperty("tests").EnumerateArray())
                {
                    seen++;
                    var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                    var sig = WycheproofCorpusLoader.ReadHex(test, "sig");
                    var result = test.GetProperty("result").GetString()!;

                    bool rawOk;
                    try
                    {
                        rawOk = Crypto.VerifyEd25519(rawPk, msg, sig);
                    }
                    catch (CryptographicException) when (result != "valid")
                    {
                        rawOk = false;
                    }

                    bool spkiOk;
                    try
                    {
                        spkiOk = Crypto.VerifyEd25519(spkiPk, msg, sig);
                    }
                    catch (CryptographicException) when (result != "valid")
                    {
                        spkiOk = false;
                    }

                    if (result == "valid")
                    {
                        Assert.False(handleRejected, WycheproofCorpusLoader.FormatFailure(file, test, "Ed25519KeyHandle rejected valid public key"));
                        Assert.True(rawOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd25519 (raw) rejected valid signature"));
                        Assert.True(spkiOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd25519 (SPKI) rejected valid signature"));
                        Assert.True(handle!.Verify(msg, sig), WycheproofCorpusLoader.FormatFailure(file, test, "Ed25519KeyHandle.Verify rejected valid signature"));
                    }
                    else if (result == "acceptable" && WycheproofCorpusLoader.HasFlag(test, "MixedOrderPublicKey"))
                    {
                        // RFC 8032 standard verification allows mixed-order points; ensure raw, SPKI, and handle agree.
                        Assert.Equal(rawOk, spkiOk);
                        if (!handleRejected)
                        {
                            Assert.Equal(rawOk, handle!.Verify(msg, sig));
                        }
                    }
                    else
                    {
                        // Invalid signatures AND small-order/identity public keys must all be rejected.
                        Assert.False(rawOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd25519 (raw) accepted invalid signature"));
                        Assert.False(spkiOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd25519 (SPKI) accepted invalid signature"));
                        if (!handleRejected)
                        {
                            Assert.False(handle!.Verify(msg, sig), WycheproofCorpusLoader.FormatFailure(file, test, "Ed25519KeyHandle.Verify accepted invalid signature"));
                        }
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void Ed448_MatchesPinnedWycheproofCorpus()
    {
        const string file = "ed448_test.json";
        using var doc = WycheproofCorpusLoader.Load(
            file,
            "3B3C7995853DEB2FBBB49FBA0FD292F314DC081F9154BD33252F294CA211289A",
            out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var rawPk = WycheproofCorpusLoader.ReadHex(group.GetProperty("publicKey"), "pk");
            var spkiPk = WycheproofCorpusLoader.ReadHex(group, "publicKeyDer");

            Ed448KeyHandle? handle = null;
            var handleRejected = false;
            try
            {
                handle = Ed448KeyHandle.ImportPublicKey(rawPk);
            }
            catch (CryptographicException)
            {
                handleRejected = true;
            }
            catch (ArgumentException)
            {
                handleRejected = true;
            }

            using (handle)
            {
                foreach (var test in group.GetProperty("tests").EnumerateArray())
                {
                    seen++;
                    var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                    var sig = WycheproofCorpusLoader.ReadHex(test, "sig");
                    var result = test.GetProperty("result").GetString()!;

                    bool rawOk;
                    try
                    {
                        rawOk = Crypto.VerifyEd448(rawPk, msg, sig);
                    }
                    catch (CryptographicException) when (result != "valid")
                    {
                        rawOk = false;
                    }

                    bool spkiOk;
                    try
                    {
                        spkiOk = Crypto.VerifyEd448(spkiPk, msg, sig);
                    }
                    catch (CryptographicException) when (result != "valid")
                    {
                        spkiOk = false;
                    }

                    if (result == "valid")
                    {
                        Assert.False(handleRejected, WycheproofCorpusLoader.FormatFailure(file, test, "Ed448KeyHandle rejected valid public key"));
                        Assert.True(rawOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd448 (raw) rejected valid signature"));
                        Assert.True(spkiOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd448 (SPKI) rejected valid signature"));
                        Assert.True(handle!.Verify(msg, sig), WycheproofCorpusLoader.FormatFailure(file, test, "Ed448KeyHandle.Verify rejected valid signature"));
                    }
                    else
                    {
                        Assert.False(rawOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd448 (raw) accepted invalid signature"));
                        Assert.False(spkiOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEd448 (SPKI) accepted invalid signature"));
                        if (!handleRejected)
                        {
                            Assert.False(handle!.Verify(msg, sig), WycheproofCorpusLoader.FormatFailure(file, test, "Ed448KeyHandle.Verify accepted invalid signature"));
                        }
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void EcdsaP256_P1363_MatchesPinnedWycheproofCorpus()
    {
        VerifyEcdsaCorpus(
            "ecdsa_secp256r1_sha256_p1363_test.json",
            "C60DE693930E386C3A5472D08081623EF8504DECC54B38AC01EC6B2A2575C986",
            256,
            HashAlgorithmName.SHA256);
    }

    [Fact]
    public void EcdsaP384_P1363_MatchesPinnedWycheproofCorpus()
    {
        VerifyEcdsaCorpus(
            "ecdsa_secp384r1_sha384_p1363_test.json",
            "E27344BF6DAAE75FA19663620883809F91C79FC4B4420EFF9EAE8036B34476BE",
            384,
            HashAlgorithmName.SHA384);
    }

    [Fact]
    public void EcdsaP521_P1363_MatchesPinnedWycheproofCorpus()
    {
        VerifyEcdsaCorpus(
            "ecdsa_secp521r1_sha512_p1363_test.json",
            "D294CBE0485DFF0A2C53F6B363103DDB81C444E7E5EE44DF56549EA92B873840",
            521,
            HashAlgorithmName.SHA512);
    }

    private static void VerifyEcdsaCorpus(string file, string sha256, int curveBits, HashAlgorithmName hash)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var spki = WycheproofCorpusLoader.ReadHex(group, "publicKeyDer");
            using var handle = EcdsaKeyHandle.ImportPublicKey(spki, curveBits);

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var sig = WycheproofCorpusLoader.ReadHex(test, "sig");
                var result = test.GetProperty("result").GetString()!;

                var oneShotOk = Crypto.VerifyEcdsa(spki, msg, sig, curveBits, hash);
                var handleOk = handle.Verify(msg, sig, hash);

                if (result == "valid")
                {
                    Assert.True(oneShotOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEcdsa rejected valid signature"));
                    Assert.True(handleOk, WycheproofCorpusLoader.FormatFailure(file, test, "EcdsaKeyHandle.Verify rejected valid signature"));
                }
                else
                {
                    Assert.False(oneShotOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyEcdsa accepted invalid signature"));
                    Assert.False(handleOk, WycheproofCorpusLoader.FormatFailure(file, test, "EcdsaKeyHandle.Verify accepted invalid signature"));
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void RsaPkcs1_2048_Sha256_MatchesPinnedWycheproofCorpus()
    {
        VerifyRsaCorpus(
            "rsa_signature_2048_sha256_test.json",
            "94A917B01FF50FB874CFC05BF29B4AF44868D944A6558201CF18380DA93FB393",
            RSASignaturePadding.Pkcs1);
    }

    [Fact]
    public void RsaPss_2048_Sha256_MatchesPinnedWycheproofCorpus()
    {
        VerifyRsaCorpus(
            "rsa_pss_2048_sha256_mgf1_32_test.json",
            "7F6EFAFC160F4816B96CBF1C12188A31051D7E3F001E27505D9EDB5F2A0E325C",
            RSASignaturePadding.Pss);
    }

    private static void VerifyRsaCorpus(string file, string sha256, RSASignaturePadding padding)
    {
        using var doc = WycheproofCorpusLoader.Load(file, sha256, out var expectedCount);

        var seen = 0;
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var spki = WycheproofCorpusLoader.ReadHex(group, "publicKeyDer");
            using var handle = RsaKeyHandle.ImportPublicKey(spki);

            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                seen++;
                var msg = WycheproofCorpusLoader.ReadHex(test, "msg");
                var sig = WycheproofCorpusLoader.ReadHex(test, "sig");
                var result = test.GetProperty("result").GetString()!;

                var oneShotOk = Crypto.VerifyRsa(spki, msg, sig, HashAlgorithmName.SHA256, padding);
                var handleOk = handle.Verify(msg, sig, HashAlgorithmName.SHA256, padding);

                if (result == "valid")
                {
                    Assert.True(oneShotOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyRsa rejected valid signature"));
                    Assert.True(handleOk, WycheproofCorpusLoader.FormatFailure(file, test, "RsaKeyHandle.Verify rejected valid signature"));
                }
                else
                {
                    // Note: Wycheproof "acceptable" legacy PKCS#1/PSS variants (e.g., missing NULL) are checked strictly.
                    if (result == "invalid")
                    {
                        Assert.False(oneShotOk, WycheproofCorpusLoader.FormatFailure(file, test, "Crypto.VerifyRsa accepted invalid signature"));
                        Assert.False(handleOk, WycheproofCorpusLoader.FormatFailure(file, test, "RsaKeyHandle.Verify accepted invalid signature"));
                    }
                    else
                    {
                        // Acceptable cases may be accepted or rejected consistently by one-shot and handle APIs.
                        Assert.Equal(oneShotOk, handleOk);
                    }
                }
            }
        }

        Assert.Equal(expectedCount, seen);
    }

    [Fact]
    public void Rsa_UnreducedSignature_RejectedAcrossPlatforms()
    {
        var (pkcs8, spki) = Crypto.GenerateRsaKeyPair(2048);
        var msg = "canonical RSA signature test"u8;

        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(spki, out _);
        var modulus = rsa.ExportParameters(includePrivateParameters: false).Modulus!;
        Assert.Equal(256, modulus.Length);

        var maxBytes = new byte[modulus.Length];
        maxBytes.AsSpan().Fill(0xFF);

        using var handle = RsaKeyHandle.ImportPublicKey(spki);
        using var privHandle = RsaKeyHandle.ImportPrivateKey(pkcs8);

        foreach (var padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
        {
            Assert.False(Crypto.VerifyRsa(spki, msg, modulus, HashAlgorithmName.SHA256, padding));
            Assert.False(Crypto.VerifyRsa(spki, msg, maxBytes, HashAlgorithmName.SHA256, padding));
            Assert.False(handle.Verify(msg, modulus, HashAlgorithmName.SHA256, padding));
            Assert.False(handle.Verify(msg, maxBytes, HashAlgorithmName.SHA256, padding));
            Assert.False(privHandle.Verify(msg, modulus, HashAlgorithmName.SHA256, padding));
            Assert.False(Crypto.VerifyRsa(rsa, msg, modulus, HashAlgorithmName.SHA256, padding));
            Assert.False(Crypto.VerifyRsa(rsa, msg, maxBytes, HashAlgorithmName.SHA256, padding));
        }
    }
}
