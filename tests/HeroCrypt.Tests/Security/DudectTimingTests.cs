using System.Diagnostics;
using System.Runtime.CompilerServices;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Dudect-style Welch's t-test statistical timing harness verifying no gross data-dependent
/// early-exit timing leaks in constant-time primitives and core cryptographic entrypoints.
/// Uses a single shared candidate buffer mutated outside the timing window so Class A and Class B
/// execute on identical memory addresses, cache lines, and TLB entries.
/// Set <c>HEROCRYPT_DUDECT_STRICT=1</c> on quiet dedicated hardware to also enforce strict Welch's |t| bounds.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
public sealed class DudectTimingTests
{
    private readonly ITestOutputHelper output;

    public DudectTimingTests(ITestOutputHelper output)
    {
        this.output = output;
    }

    private static bool IsStrictMode =>
        string.Equals(Environment.GetEnvironmentVariable("HEROCRYPT_DUDECT_STRICT"), "1", StringComparison.Ordinal);

    [Fact]
    public void DudectHarness_DetectsIntentionalEarlyExitLeak()
    {
        const int bufferSize = 4096;
        var baseline = new byte[bufferSize];
        var candidate = new byte[bufferSize];

        // Warm up JIT.
        for (var i = 0; i < 200; i++)
        {
            candidate[0] = 0xFF;
            candidate[bufferSize - 1] = 0x00;
            _ = LeakyCompare(baseline, candidate);
            candidate[0] = 0x00;
            candidate[bufferSize - 1] = 0xFF;
            _ = LeakyCompare(baseline, candidate);
        }

        var (t, meanA, meanB) = MeasureWelchT(
            sampleCount: 1000,
            batchSize: 32,
            seed: 0x0D0DEC01,
            setupA: () =>
            {
                candidate[0] = 0xFF;
                candidate[bufferSize - 1] = 0x00;
            },
            setupB: () =>
            {
                candidate[0] = 0x00;
                candidate[bufferSize - 1] = 0xFF;
            },
            operation: () => _ = LeakyCompare(baseline, candidate));

        var ratio = meanB / Math.Max(1e-9, meanA);
        output.WriteLine($"Calibration intentional early-exit leak: t={t:F2}, meanA={meanA:F1}, meanB={meanB:F1}, ratio={ratio:F2}x");
        Assert.True(Math.Abs(t) > 4.5, $"Dudect harness failed to detect intentional early-exit leak (t={t:F2}).");
        Assert.True(meanB > meanA * 2.5, $"Dudect harness expected meanB >> meanA for early-exit leak (meanA={meanA:F1}, meanB={meanB:F1}).");
    }

    [Fact]
    public void ConstantTimeOperations_DudectWelchT_NoGrossTimingLeak()
    {
        const int bufferSize = 4096;
        var baseline = new byte[bufferSize];
        var candidate = new byte[bufferSize];

        for (var i = 0; i < 300; i++)
        {
            candidate[0] = 0x80;
            candidate[bufferSize - 1] = 0x00;
            _ = Crypto.ConstantTimeEquals(baseline, candidate);
            _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, candidate);
            candidate[0] = 0x00;
            candidate[bufferSize - 1] = 0x80;
            _ = Crypto.ConstantTimeEquals(baseline, candidate);
            _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, candidate);
        }

        var (tCrypto, meanCryptoA, meanCryptoB) = MeasureWelchT(
            sampleCount: 1000,
            batchSize: 32,
            seed: 0x0D0DEC02,
            setupA: () =>
            {
                candidate[0] = 0x80;
                candidate[bufferSize - 1] = 0x00;
            },
            setupB: () =>
            {
                candidate[0] = 0x00;
                candidate[bufferSize - 1] = 0x80;
            },
            operation: () => _ = Crypto.ConstantTimeEquals(baseline, candidate));

        var (tSimd, meanSimdA, meanSimdB) = MeasureWelchT(
            sampleCount: 1000,
            batchSize: 32,
            seed: 0x0D0DEC03,
            setupA: () =>
            {
                candidate[0] = 0x80;
                candidate[bufferSize - 1] = 0x00;
            },
            setupB: () =>
            {
                candidate[0] = 0x00;
                candidate[bufferSize - 1] = 0x80;
            },
            operation: () => _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, candidate));

        var ratioCrypto = ComputeRatio(meanCryptoA, meanCryptoB);
        var ratioSimd = ComputeRatio(meanSimdA, meanSimdB);
        output.WriteLine($"Crypto.ConstantTimeEquals: t={tCrypto:F2}, ratio={ratioCrypto:F3}x (meanA={meanCryptoA:F1}, meanB={meanCryptoB:F1})");
        output.WriteLine($"SimdConstantTimeOperations.ConstantTimeArrayEquals: t={tSimd:F2}, ratio={ratioSimd:F3}x (meanA={meanSimdA:F1}, meanB={meanSimdB:F1})");

        Assert.True(ratioCrypto < 1.35, $"Gross timing ratio detected in Crypto.ConstantTimeEquals (ratio={ratioCrypto:F3}x, t={tCrypto:F2}).");
        Assert.True(ratioSimd < 1.35, $"Gross timing ratio detected in SimdConstantTimeOperations.ConstantTimeArrayEquals (ratio={ratioSimd:F3}x, t={tSimd:F2}).");

        if (IsStrictMode)
        {
            Assert.True(Math.Abs(tCrypto) < 10.0, $"Strict Welch's t exceeded in Crypto.ConstantTimeEquals (t={tCrypto:F2}).");
            Assert.True(Math.Abs(tSimd) < 10.0, $"Strict Welch's t exceeded in SimdConstantTimeOperations.ConstantTimeArrayEquals (t={tSimd:F2}).");
        }
    }

    [Fact]
    [Trait("Category", TestCategories.SLOW)]
    public void Primitives_DudectWelchT_DiagnosticSuite()
    {
        // 1. Ed25519 signing: low-weight seed vs random seed
        var lowSeed = new byte[32];
        var rng = new Random(0x0D0DEC04);
        var randSeed = new byte[32];
        rng.NextBytes(randSeed);
        var msg = new byte[64];
        rng.NextBytes(msg);
        var sigBuf = new byte[64];
        using var lowHandle = Ed25519KeyHandle.ImportPrivateKey(lowSeed);
        using var randHandle = Ed25519KeyHandle.ImportPrivateKey(randSeed);

        for (var i = 0; i < 64; i++)
        {
            lowHandle.TrySign(msg, sigBuf, out _);
            randHandle.TrySign(msg, sigBuf, out _);
        }

        var activeHandle = lowHandle;
        var (tEd25519, edMeanA, edMeanB) = MeasureWelchT(
            sampleCount: 400,
            batchSize: 2,
            seed: 0x0D0DEC05,
            setupA: () => activeHandle = lowHandle,
            setupB: () => activeHandle = randHandle,
            operation: () => activeHandle.TrySign(msg, sigBuf, out _));

        // 2. ManagedAesGcm tag verification: shared tag buffer mutated at byte 0 vs byte 15
        var key = new byte[32];
        var nonce = new byte[12];
        var pt = new byte[256];
        var ct = new byte[256];
        var validTag = new byte[16];
        var tagBuf = new byte[16];
        var outPt = new byte[256];
        rng.NextBytes(key);
        rng.NextBytes(nonce);
        rng.NextBytes(pt);
        ManagedAesGcm.Encrypt(key, nonce, pt, ct, validTag);

        for (var i = 0; i < 200; i++)
        {
            validTag.CopyTo(tagBuf, 0);
            tagBuf[0] ^= 0xFF;
            _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBuf, outPt);
            validTag.CopyTo(tagBuf, 0);
            tagBuf[15] ^= 0xFF;
            _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBuf, outPt);
        }

        var (tAesGcm, aesMeanA, aesMeanB) = MeasureWelchT(
            sampleCount: 800,
            batchSize: 8,
            seed: 0x0D0DEC06,
            setupA: () =>
            {
                validTag.AsSpan().CopyTo(tagBuf);
                tagBuf[0] ^= 0xFF;
            },
            setupB: () =>
            {
                validTag.AsSpan().CopyTo(tagBuf);
                tagBuf[15] ^= 0xFF;
            },
            operation: () => _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBuf, outPt));

        // 3. ManagedMLKem-768 decapsulation: shared ciphertext buffer (valid vs tampered implicit rejection)
        var kemSeed = new byte[64];
        rng.NextBytes(kemSeed);
        using var kemState = ManagedMLKem.ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, kemSeed);
        var validCt = new byte[1088];
        var ctBuf = new byte[1088];
        var ss = new byte[32];
        kemState.Encapsulate(validCt, ss);
        var validByte0 = validCt[0];
        validCt.CopyTo(ctBuf, 0);

        for (var i = 0; i < 32; i++)
        {
            ctBuf[0] = validByte0;
            kemState.Decapsulate(ctBuf, ss);
            ctBuf[0] = (byte)(validByte0 ^ 0xFF);
            kemState.Decapsulate(ctBuf, ss);
        }

        var (tMlKem, kemMeanA, kemMeanB) = MeasureWelchT(
            sampleCount: 200,
            batchSize: 1,
            seed: 0x0D0DEC07,
            setupA: () => ctBuf[0] = validByte0,
            setupB: () => ctBuf[0] = (byte)(validByte0 ^ 0xFF),
            operation: () => kemState.Decapsulate(ctBuf, ss));

        var ratioEd25519 = ComputeRatio(edMeanA, edMeanB);
        var ratioAesGcm = ComputeRatio(aesMeanA, aesMeanB);
        var ratioMlKem = ComputeRatio(kemMeanA, kemMeanB);

        output.WriteLine($"Ed25519KeyHandle.TrySign: t={tEd25519:F2}, ratio={ratioEd25519:F3}x");
        output.WriteLine($"ManagedAesGcm.TryDecrypt: t={tAesGcm:F2}, ratio={ratioAesGcm:F3}x");
        output.WriteLine($"ManagedMLKem.Decapsulate: t={tMlKem:F2}, ratio={ratioMlKem:F3}x");

        Assert.True(ratioEd25519 < 1.50, $"Gross timing ratio detected in Ed25519KeyHandle.TrySign (ratio={ratioEd25519:F3}x, t={tEd25519:F2}).");
        Assert.True(ratioAesGcm < 1.50, $"Gross timing ratio detected in ManagedAesGcm.TryDecrypt (ratio={ratioAesGcm:F3}x, t={tAesGcm:F2}).");
        Assert.True(ratioMlKem < 1.50, $"Gross timing ratio detected in ManagedMLKem.Decapsulate (ratio={ratioMlKem:F3}x, t={tMlKem:F2}).");

        if (IsStrictMode)
        {
            Assert.True(Math.Abs(tEd25519) < 15.0, $"Strict Welch's t exceeded in Ed25519KeyHandle.TrySign (t={tEd25519:F2}).");
            Assert.True(Math.Abs(tAesGcm) < 15.0, $"Strict Welch's t exceeded in ManagedAesGcm.TryDecrypt (t={tAesGcm:F2}).");
            Assert.True(Math.Abs(tMlKem) < 15.0, $"Strict Welch's t exceeded in ManagedMLKem.Decapsulate (t={tMlKem:F2}).");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool LeakyCompare(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }

        return true;
    }

    private static (double WelchT, double MeanA, double MeanB) MeasureWelchT(
        int sampleCount,
        int batchSize,
        int seed,
        Action setupA,
        Action setupB,
        Action operation)
    {
        var samplesA = new long[sampleCount];
        var samplesB = new long[sampleCount];
        var countA = 0;
        var countB = 0;
        var rng = new Random(seed);

        while (countA < sampleCount || countB < sampleCount)
        {
            var runA = countB >= sampleCount || (countA < sampleCount && rng.Next(2) == 0);
            if (runA)
            {
                setupA();
                var start = Stopwatch.GetTimestamp();
                for (var i = 0; i < batchSize; i++)
                {
                    operation();
                }

                samplesA[countA++] = Stopwatch.GetTimestamp() - start;
            }
            else
            {
                setupB();
                var start = Stopwatch.GetTimestamp();
                for (var i = 0; i < batchSize; i++)
                {
                    operation();
                }

                samplesB[countB++] = Stopwatch.GetTimestamp() - start;
            }
        }

        return ComputeCroppedWelchT(samplesA, samplesB, keepPercentile: 0.90);
    }

    private static (double WelchT, double MeanA, double MeanB) ComputeCroppedWelchT(long[] samplesA, long[] samplesB, double keepPercentile)
    {
        Array.Sort(samplesA);
        Array.Sort(samplesB);

        var keepA = Math.Max(2, (int)(samplesA.Length * keepPercentile));
        var keepB = Math.Max(2, (int)(samplesB.Length * keepPercentile));

        var (meanA, varA) = ComputeWelfordStats(samplesA.AsSpan(0, keepA));
        var (meanB, varB) = ComputeWelfordStats(samplesB.AsSpan(0, keepB));

        var denom = Math.Sqrt((varA / keepA) + (varB / keepB));
        var t = denom == 0.0 ? 0.0 : (meanA - meanB) / denom;
        return (t, meanA, meanB);
    }

    private static double ComputeRatio(double meanA, double meanB) =>
        Math.Max(meanA, meanB) / Math.Max(1e-9, Math.Min(meanA, meanB));

    private static (double Mean, double Variance) ComputeWelfordStats(ReadOnlySpan<long> values)
    {
        var mean = 0.0;
        var m2 = 0.0;
        for (var i = 0; i < values.Length; i++)
        {
            var x = (double)values[i];
            var delta = x - mean;
            mean += delta / (i + 1);
            var delta2 = x - mean;
            m2 += delta * delta2;
        }

        return (mean, m2 / (values.Length - 1));
    }
}
