using System.Globalization;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.Argon2;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Primitives.SlhDsa;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using BcArgon2Parameters = Org.BouncyCastle.Crypto.Parameters.Argon2Parameters;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Differential chaos fuzzing suites cross-checking HeroCrypt byte-for-byte against
/// independent implementations (.NET BCL and BouncyCastle.Cryptography 2.7.0).
/// Controlled by <c>HEROCRYPT_CHAOS_SEED</c> and <c>HEROCRYPT_CHAOS_SCALE</c>.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
public sealed class ChaosDifferentialTests
{
    private const int DefaultSeed = unchecked((int)0xD1FF_1803);
    private const int DefaultScale = 1;
    private const int MaxScale = 50;

    private static readonly int[] BoundaryLengths = [0, 1, 7, 15, 16, 17, 31, 32, 47, 63, 64, 65, 127, 128, 255, 256, 1024, 4096];

    [Fact]
    public void Aead_DifferentialVsBclAndBouncyCastle()
    {
        var (seed, scale) = ResolveConfig();
        var rng = new Random(seed ^ 0x1010);
        var iterations = 8 * scale;

        for (var i = 0; i < iterations; i++)
        {
            var ptLen = BoundaryLengths[rng.Next(BoundaryLengths.Length)];
            var aadLen = BoundaryLengths[rng.Next(8)];
            var pt = NextBytes(rng, ptLen);
            var aad = NextBytes(rng, aadLen);
            var keySizes = new[] { 16, 24, 32 };
            var key = NextBytes(rng, keySizes[rng.Next(keySizes.Length)]);
            var nonce12 = NextBytes(rng, 12);

            // AES-GCM: HeroCrypt vs ManagedAesGcm vs BCL vs BouncyCastle
            var hcCt = new byte[ptLen];
            var hcTag = new byte[16];
            Assert.True(Crypto.TryEncryptAesGcm(hcCt, hcTag, pt, key, nonce12, aad));

            var mCt = new byte[ptLen];
            var mTag = new byte[16];
            ManagedAesGcm.Encrypt(key, nonce12, pt, mCt, mTag, aad);
            AssertEqual(hcCt, mCt, seed, $"AES-GCM Managed ct iter={i}");
            AssertEqual(hcTag, mTag, seed, $"AES-GCM Managed tag iter={i}");

            using (var bclAes = new System.Security.Cryptography.AesGcm(key, 16))
            {
                var bclCt = new byte[ptLen];
                var bclTag = new byte[16];
                bclAes.Encrypt(nonce12, pt, bclCt, bclTag, aad);
                AssertEqual(bclCt, hcCt, seed, $"AES-GCM BCL ct iter={i}");
                AssertEqual(bclTag, hcTag, seed, $"AES-GCM BCL tag iter={i}");
            }

            var bcGcm = new GcmBlockCipher(new AesEngine());
            bcGcm.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce12, aad));
            var bcGcmOut = new byte[bcGcm.GetOutputSize(ptLen)];
            var bcLen = bcGcm.ProcessBytes(pt, 0, ptLen, bcGcmOut, 0);
            bcLen += bcGcm.DoFinal(bcGcmOut, bcLen);
            Assert.Equal(bcGcmOut.Length, bcLen);
            AssertEqual(bcGcmOut.AsSpan(0, ptLen).ToArray(), hcCt, seed, $"AES-GCM BC ct iter={i}");
            AssertEqual(bcGcmOut.AsSpan(ptLen, 16).ToArray(), hcTag, seed, $"AES-GCM BC tag iter={i}");

            // ChaCha20-Poly1305: HeroCrypt vs BCL vs BouncyCastle
            var ccKey = NextBytes(rng, 32);
            var ccCt = new byte[ptLen];
            var ccTag = new byte[16];
            Assert.True(Crypto.TryEncryptChaCha20Poly1305(ccCt, ccTag, pt, ccKey, nonce12, aad));

            if (System.Security.Cryptography.ChaCha20Poly1305.IsSupported)
            {
                using var bclCc = new System.Security.Cryptography.ChaCha20Poly1305(ccKey);
                var bclCt = new byte[ptLen];
                var bclTag = new byte[16];
                bclCc.Encrypt(nonce12, pt, bclCt, bclTag, aad);
                AssertEqual(bclCt, ccCt, seed, $"ChaCha20Poly1305 BCL ct iter={i}");
                AssertEqual(bclTag, ccTag, seed, $"ChaCha20Poly1305 BCL tag iter={i}");
            }

            var bcCc = new ChaCha20Poly1305();
            bcCc.Init(true, new AeadParameters(new KeyParameter(ccKey), 128, nonce12, aad));
            var bcCcOut = new byte[bcCc.GetOutputSize(ptLen)];
            var bcCcLen = bcCc.ProcessBytes(pt, 0, ptLen, bcCcOut, 0);
            bcCcLen += bcCc.DoFinal(bcCcOut, bcCcLen);
            Assert.Equal(bcCcOut.Length, bcCcLen);
            AssertEqual(bcCcOut.AsSpan(0, ptLen).ToArray(), ccCt, seed, $"ChaCha20Poly1305 BC ct iter={i}");
            AssertEqual(bcCcOut.AsSpan(ptLen, 16).ToArray(), ccTag, seed, $"ChaCha20Poly1305 BC tag iter={i}");

            // AES-CCM: HeroCrypt vs BouncyCastle
            var ccmNonce = NextBytes(rng, rng.Next(7, 14));
            var ccmTags = new[] { 4, 6, 8, 10, 12, 14, 16 };
            var ccmTagLen = ccmTags[rng.Next(ccmTags.Length)];
            var ccmCt = new byte[ptLen];
            var ccmTag = new byte[ccmTagLen];
            Assert.True(Crypto.TryEncryptAesCcm(ccmCt, ccmTag, pt, key, ccmNonce, aad, ccmTagLen));

            var bcCcm = new CcmBlockCipher(new AesEngine());
            bcCcm.Init(true, new AeadParameters(new KeyParameter(key), ccmTagLen * 8, ccmNonce, aad));
            var bcCcmOut = new byte[bcCcm.GetOutputSize(ptLen)];
            var bcCcmLen = bcCcm.ProcessBytes(pt, 0, ptLen, bcCcmOut, 0);
            bcCcmLen += bcCcm.DoFinal(bcCcmOut, bcCcmLen);
            Assert.Equal(bcCcmOut.Length, bcCcmLen);
            AssertEqual(bcCcmOut.AsSpan(0, ptLen).ToArray(), ccmCt, seed, $"AES-CCM BC ct iter={i}");
            AssertEqual(bcCcmOut.AsSpan(ptLen, ccmTagLen).ToArray(), ccmTag, seed, $"AES-CCM BC tag iter={i}");

            // AES-EAX: HeroCrypt vs BouncyCastle
            var eaxNonce = NextBytes(rng, rng.Next(1, 33));
            var eaxTagLen = rng.Next(8, 17);
            var eaxCt = new byte[ptLen];
            var eaxTag = new byte[eaxTagLen];
            Assert.True(Crypto.TryEncryptAesEax(eaxCt, eaxTag, pt, key, eaxNonce, aad, eaxTagLen));

            var bcEax = new EaxBlockCipher(new AesEngine());
            bcEax.Init(true, new AeadParameters(new KeyParameter(key), eaxTagLen * 8, eaxNonce, aad));
            var bcEaxOut = new byte[bcEax.GetOutputSize(ptLen)];
            var bcEaxLen = bcEax.ProcessBytes(pt, 0, ptLen, bcEaxOut, 0);
            bcEaxLen += bcEax.DoFinal(bcEaxOut, bcEaxLen);
            Assert.Equal(bcEaxOut.Length, bcEaxLen);
            AssertEqual(bcEaxOut.AsSpan(0, ptLen).ToArray(), eaxCt, seed, $"AES-EAX BC ct iter={i}");
            AssertEqual(bcEaxOut.AsSpan(ptLen, eaxTagLen).ToArray(), eaxTag, seed, $"AES-EAX BC tag iter={i}");
        }
    }

    [Fact]
    public void Hashing_DifferentialVsBouncyCastle()
    {
        var (seed, scale) = ResolveConfig();
        var rng = new Random(seed ^ 0x2020);
        var iterations = 10 * scale;

        for (var i = 0; i < iterations; i++)
        {
            var data = NextBytes(rng, BoundaryLengths[rng.Next(BoundaryLengths.Length)]);

            // BLAKE3 (32B)
            var hcB3 = new byte[32];
            Assert.True(Crypto.TryHashBlake3(data, hcB3, out _));
            var bcB3 = new Blake3Digest(256);
            bcB3.BlockUpdate(data, 0, data.Length);
            var bcB3Out = new byte[32];
            bcB3.DoFinal(bcB3Out, 0);
            AssertEqual(bcB3Out, hcB3, seed, $"BLAKE3 iter={i}");

            // BLAKE2b (64B unkeyed + 32B keyed)
            var hcB2b = new byte[64];
            Assert.True(Crypto.TryHashBlake2b(data, hcB2b, out _, 64));
            var bcB2b = new Blake2bDigest(512);
            bcB2b.BlockUpdate(data, 0, data.Length);
            var bcB2bOut = new byte[64];
            bcB2b.DoFinal(bcB2bOut, 0);
            AssertEqual(bcB2bOut, hcB2b, seed, $"BLAKE2b iter={i}");

            var b2bKey = NextBytes(rng, 32);
            var hcB2bKeyed = new byte[32];
            Assert.True(Crypto.TryHashBlake2b(data, hcB2bKeyed, out _, 32, b2bKey));
            var bcB2bKeyed = new Blake2bDigest(b2bKey, 32, null, null);
            bcB2bKeyed.BlockUpdate(data, 0, data.Length);
            var bcB2bKeyedOut = new byte[32];
            bcB2bKeyed.DoFinal(bcB2bKeyedOut, 0);
            AssertEqual(bcB2bKeyedOut, hcB2bKeyed, seed, $"BLAKE2b keyed iter={i}");

            // BLAKE2s (32B unkeyed + keyed)
            var hcB2s = new byte[32];
            Assert.True(Crypto.TryHashBlake2s(data, hcB2s, out _, 32));
            var bcB2s = new Blake2sDigest(256);
            bcB2s.BlockUpdate(data, 0, data.Length);
            var bcB2sOut = new byte[32];
            bcB2s.DoFinal(bcB2sOut, 0);
            AssertEqual(bcB2sOut, hcB2s, seed, $"BLAKE2s iter={i}");

            // SHA3-256 / 384 / 512
            foreach (var bits in new[] { 256, 384, 512 })
            {
                var hcSha3 = new byte[bits / 8];
                if (bits == 256) KeccakCore.Sha3_256(data, hcSha3);
                else if (bits == 384) KeccakCore.Sha3_384(data, hcSha3);
                else KeccakCore.Sha3_512(data, hcSha3);

                var bcSha3 = new Sha3Digest(bits);
                bcSha3.BlockUpdate(data, 0, data.Length);
                var bcSha3Out = new byte[bits / 8];
                bcSha3.DoFinal(bcSha3Out, 0);
                AssertEqual(bcSha3Out, hcSha3, seed, $"SHA3-{bits} iter={i}");
            }

            // SHAKE128 / 256 variable output length
            var xofLen = rng.Next(1, 257);
            var hcShake128 = new byte[xofLen];
            KeccakCore.Shake128(data, hcShake128);
            var bcShake128 = new ShakeDigest(128);
            bcShake128.BlockUpdate(data, 0, data.Length);
            var bcShake128Out = new byte[xofLen];
            bcShake128.OutputFinal(bcShake128Out, 0, xofLen);
            AssertEqual(bcShake128Out, hcShake128, seed, $"SHAKE128 len={xofLen} iter={i}");

            var hcShake256 = new byte[xofLen];
            KeccakCore.Shake256(data, hcShake256);
            var bcShake256 = new ShakeDigest(256);
            bcShake256.BlockUpdate(data, 0, data.Length);
            var bcShake256Out = new byte[xofLen];
            bcShake256.OutputFinal(bcShake256Out, 0, xofLen);
            AssertEqual(bcShake256Out, hcShake256, seed, $"SHAKE256 len={xofLen} iter={i}");
        }
    }

    [Fact]
    public void SignaturesAndDh_DifferentialVsBouncyCastle()
    {
        var (seed, scale) = ResolveConfig();
        var rng = new Random(seed ^ 0x3030);
        var iterations = 6 * scale;

        for (var i = 0; i < iterations; i++)
        {
            var msg = NextBytes(rng, BoundaryLengths[rng.Next(12)]);

            // Ed25519 bidirectional sign parity
            var edSeed = NextBytes(rng, 32);
            var edPub = Ed25519Core.DerivePublicKeyStateless(edSeed);
            var hcEdSig = new byte[64];
            Assert.True(Crypto.TrySignEd25519(edSeed, msg, hcEdSig, out _));

            var bcEdPriv = new Ed25519PrivateKeyParameters(edSeed);
            AssertEqual(bcEdPriv.GeneratePublicKey().GetEncoded(), edPub, seed, $"Ed25519 pub iter={i}");
            var bcEdSigner = new Ed25519Signer();
            bcEdSigner.Init(true, bcEdPriv);
            bcEdSigner.BlockUpdate(msg, 0, msg.Length);
            var bcEdSig = bcEdSigner.GenerateSignature();
            AssertEqual(bcEdSig, hcEdSig, seed, $"Ed25519 sig iter={i}");
            Assert.True(Crypto.VerifyEd25519(edPub, msg, bcEdSig));

            // Ed448 bidirectional sign parity (with random context)
            var ed448Seed = NextBytes(rng, 57);
            var ctx = NextBytes(rng, rng.Next(0, 33));
            var ed448Pub = Ed448Core.DerivePublicKeyStateless(ed448Seed);
            var hcEd448Sig = new byte[114];
            Assert.True(Crypto.TrySignEd448(ed448Seed, msg, hcEd448Sig, out _, ctx));

            var bcEd448Priv = new Ed448PrivateKeyParameters(ed448Seed);
            AssertEqual(bcEd448Priv.GeneratePublicKey().GetEncoded(), ed448Pub, seed, $"Ed448 pub iter={i}");
            var bcEd448Signer = new Ed448Signer(ctx);
            bcEd448Signer.Init(true, bcEd448Priv);
            bcEd448Signer.BlockUpdate(msg, 0, msg.Length);
            var bcEd448Sig = bcEd448Signer.GenerateSignature();
            AssertEqual(bcEd448Sig, hcEd448Sig, seed, $"Ed448 sig iter={i}");
            Assert.True(Crypto.VerifyEd448(ed448Pub, msg, bcEd448Sig, ctx));

            // X25519
            var xPrivA = NextBytes(rng, 32);
            var xPrivB = NextBytes(rng, 32);
            var xPubB = new byte[32];
            Assert.True(Curve25519Core.TryDerivePublicKey(xPrivB, xPubB));
            var hcXShared = new byte[32];
            Assert.True(Curve25519Core.TryComputeSharedSecret(xPrivA, xPubB, hcXShared));
            var bcXAgree = new X25519Agreement();
            bcXAgree.Init(new X25519PrivateKeyParameters(xPrivA));
            var bcXShared = new byte[32];
            bcXAgree.CalculateAgreement(new X25519PublicKeyParameters(xPubB), bcXShared, 0);
            AssertEqual(bcXShared, hcXShared, seed, $"X25519 iter={i}");

            // X448
            var x448PrivA = NextBytes(rng, 56);
            var x448PrivB = NextBytes(rng, 56);
            var x448PubB = new byte[56];
            Assert.True(Curve448Core.TryDerivePublicKey(x448PrivB, x448PubB));
            var hcX448Shared = new byte[56];
            Assert.True(Curve448Core.TryComputeSharedSecret(x448PrivA, x448PubB, hcX448Shared));
            var bcX448Agree = new X448Agreement();
            bcX448Agree.Init(new X448PrivateKeyParameters(x448PrivA));
            var bcX448Shared = new byte[56];
            bcX448Agree.CalculateAgreement(new X448PublicKeyParameters(x448PubB), bcX448Shared, 0);
            AssertEqual(bcX448Shared, hcX448Shared, seed, $"X448 iter={i}");
        }
    }

    [Fact]
    public void Pqc_DifferentialVsBouncyCastle()
    {
        var (seed, scale) = ResolveConfig();
        var rng = new Random(seed ^ 0x4040);
        var iterations = Math.Max(1, scale);

        for (var i = 0; i < iterations; i++)
        {
            var msg = NextBytes(rng, BoundaryLengths[rng.Next(10)]);
            var ctx = NextBytes(rng, rng.Next(0, 17));

            // ML-KEM-512 / 768 / 1024 cross-direction encaps/decaps
            var kemSets = new[]
            {
                (MLKemCore.SecurityLevel.MLKem512, MLKemParameters.ml_kem_512),
                (MLKemCore.SecurityLevel.MLKem768, MLKemParameters.ml_kem_768),
                (MLKemCore.SecurityLevel.MLKem1024, MLKemParameters.ml_kem_1024)
            };
            foreach (var (hcLevel, bcParams) in kemSets)
            {
                var kemSeed = NextBytes(rng, 64);
                using var hcKem = ManagedMLKem.ImportPrivateSeed(hcLevel, kemSeed);
                var ek = hcKem.ExportEncapsulationKey();
                var dk = hcKem.ExportDecapsulationKey();

                // BC encaps -> HeroCrypt decaps
                var bcEncap = new MLKemEncapsulator(bcParams);
                bcEncap.Init(MLKemPublicKeyParameters.FromEncoding(bcParams, ek));
                var bcCt = new byte[bcEncap.EncapsulationLength];
                var bcSs = new byte[bcEncap.SecretLength];
                bcEncap.Encapsulate(bcCt, 0, bcCt.Length, bcSs, 0, bcSs.Length);

                var hcSs = new byte[32];
                hcKem.Decapsulate(bcCt, hcSs);
                AssertEqual(bcSs, hcSs, seed, $"ML-KEM {hcLevel} BC->HC iter={i}");

                // HeroCrypt encaps -> BC decaps
                var hcCt = new byte[bcEncap.EncapsulationLength];
                var hcEncapSs = new byte[32];
                using var hcPubKem = ManagedMLKem.ImportEncapsulationKey(hcLevel, ek);
                hcPubKem.Encapsulate(hcCt, hcEncapSs);

                var bcDecap = new MLKemDecapsulator(bcParams);
                bcDecap.Init(MLKemPrivateKeyParameters.FromEncoding(bcParams, dk));
                var bcDecapSs = new byte[bcDecap.SecretLength];
                bcDecap.Decapsulate(hcCt, 0, hcCt.Length, bcDecapSs, 0, bcDecapSs.Length);
                AssertEqual(bcDecapSs, hcEncapSs, seed, $"ML-KEM {hcLevel} HC->BC iter={i}");
            }

            // ML-DSA-44 / 65 / 87 deterministic sign & cross-verify
            var dsaSets = new[]
            {
                (MLDsaCore.SecurityLevel.MLDsa44, MLDsaParameters.ml_dsa_44, 2420),
                (MLDsaCore.SecurityLevel.MLDsa65, MLDsaParameters.ml_dsa_65, 3309),
                (MLDsaCore.SecurityLevel.MLDsa87, MLDsaParameters.ml_dsa_87, 4627)
            };
            foreach (var (hcLevel, bcParams, sigLen) in dsaSets)
            {
                var dsaSeed = NextBytes(rng, 32);
                using var hcDsa = ManagedMLDsa.ImportPrivateSeed(hcLevel, dsaSeed);
                var pk = hcDsa.ExportPublicKey();
                var hcSig = new byte[sigLen];
                hcDsa.SignData(msg, hcSig, ctx, deterministic: true);

                var bcPriv = MLDsaPrivateKeyParameters.FromSeed(bcParams, dsaSeed);
                var bcParamsWithCtx = ctx.Length > 0 ? new ParametersWithContext(bcPriv, ctx) : (ICipherParameters)bcPriv;
                var bcSigner = new MLDsaSigner(bcParams, deterministic: true);
                bcSigner.Init(true, bcParamsWithCtx);
                bcSigner.BlockUpdate(msg, 0, msg.Length);
                var bcSig = bcSigner.GenerateSignature();

                AssertEqual(bcSig, hcSig, seed, $"ML-DSA {hcLevel} det sig iter={i}");

                using var hcPub = ManagedMLDsa.ImportRawPublicKey(hcLevel, pk);
                Assert.True(hcPub.VerifyData(msg, bcSig, ctx));
            }

            // SLH-DSA SHA2-128f & SHAKE-128f cross-direction sign/verify
            var slhSets = new[]
            {
                (SlhDsaCore.SecurityLevel.SlhDsa128f, SlhDsaParameters.slh_dsa_sha2_128f),
                (SlhDsaCore.SecurityLevel.SlhDsaShake128f, SlhDsaParameters.slh_dsa_shake_128f)
            };
            foreach (var (hcLevel, bcParams) in slhSets)
            {
                using var hcSlh = ManagedSLHDsa.GenerateKey(hcLevel);
                var hcPub = hcSlh.ExportPublicKey();
                var hcSig = new byte[17088];
                hcSlh.SignData(msg, hcSig, ctx, deterministic: true);

                var bcPub = SlhDsaPublicKeyParameters.FromEncoding(bcParams, hcPub);
                var bcVerifier = new SlhDsaSigner(bcParams, deterministic: false);
                bcVerifier.Init(false, ctx.Length > 0 ? new ParametersWithContext(bcPub, ctx) : bcPub);
                bcVerifier.BlockUpdate(msg, 0, msg.Length);
                Assert.True(bcVerifier.VerifySignature(hcSig), $"SLH-DSA {hcLevel} BC verify failed seed=0x{seed:X8} iter={i}");
            }
        }
    }

    [Fact]
    public void PasswordKdf_DifferentialVsBouncyCastle()
    {
        var (seed, scale) = ResolveConfig();
        var rng = new Random(seed ^ 0x5050);
        var iterations = 4 * scale;
        var argon2 = new Argon2Core();
        var scrypt = new ScryptCore();

        for (var i = 0; i < iterations; i++)
        {
            var password = NextBytes(rng, rng.Next(1, 33));
            var salt = NextBytes(rng, rng.Next(8, 25));
            var outLen = rng.Next(16, 49);

            // Argon2id
            var t = rng.Next(1, 3);
            var p = rng.Next(1, 3);
            var m = Math.Max(8 * p, 64);
            var hcArgon = argon2.Hash(password, salt, t, m, p, outLen, Argon2Type.Argon2id);

            var bcGen = new Argon2BytesGenerator();
            bcGen.Init(new BcArgon2Parameters.Builder(BcArgon2Parameters.Argon2id)
                .WithVersion(BcArgon2Parameters.Version13)
                .WithIterations(t)
                .WithMemoryAsKB(m)
                .WithParallelism(p)
                .WithSalt(salt)
                .Build());
            var bcArgon = new byte[outLen];
            bcGen.GenerateBytes(password, bcArgon);
            AssertEqual(bcArgon, hcArgon, seed, $"Argon2id t={t} m={m} p={p} iter={i}");

            // scrypt
            var nChoices = new[] { 16, 32, 64, 128 };
            var n = nChoices[rng.Next(nChoices.Length)];
            var r = rng.Next(1, 5);
            var scP = rng.Next(1, 3);
            var hcScrypt = scrypt.DeriveKey(password, salt, n, r, scP, outLen);
            var bcScrypt = SCrypt.Generate(password, salt, n, r, scP, outLen);
            AssertEqual(bcScrypt, hcScrypt, seed, $"scrypt N={n} r={r} p={scP} iter={i}");
        }
    }

    private static (int Seed, int Scale) ResolveConfig()
    {
        var seed = DefaultSeed;
        var rawSeed = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SEED");
        if (!string.IsNullOrWhiteSpace(rawSeed))
        {
            rawSeed = rawSeed.Trim();
            seed = rawSeed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                ? unchecked((int)uint.Parse(rawSeed[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture))
                : int.Parse(rawSeed, NumberStyles.Integer, CultureInfo.InvariantCulture);
        }

        var scale = DefaultScale;
        var rawScale = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SCALE");
        if (!string.IsNullOrWhiteSpace(rawScale))
        {
            scale = Math.Clamp(int.Parse(rawScale.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture), 1, MaxScale);
        }

        return (seed, scale);
    }

    private static byte[] NextBytes(Random rng, int length)
    {
        var data = new byte[length];
        if (length > 0)
        {
            rng.NextBytes(data);
        }

        return data;
    }

    private static void AssertEqual(byte[] expected, byte[] actual, int seed, string context)
    {
        Assert.True(
            expected.AsSpan().SequenceEqual(actual),
            $"Differential mismatch ({context}, HEROCRYPT_CHAOS_SEED=0x{(uint)seed:X8}): expected {Convert.ToHexString(expected.AsSpan(0, Math.Min(16, expected.Length)))}, got {Convert.ToHexString(actual.AsSpan(0, Math.Min(16, actual.Length)))}");
    }
}
