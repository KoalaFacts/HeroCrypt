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
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
public sealed class DudectTimingTests
{
    private readonly ITestOutputHelper output;

    public DudectTimingTests(ITestOutputHelper output)
    {
        this.output = output;
    }

    [Fact]
    public void DudectHarness_DetectsIntentionalEarlyExitLeak()
    {
        const int bufferSize = 4096;
        var baseline = new byte[bufferSize];
        var diffFirst = new byte[bufferSize];
        var diffLast = new byte[bufferSize];
        diffFirst[0] = 0xFF;
        diffLast[bufferSize - 1] = 0xFF;

        // Warm up JIT.
        for (var i = 0; i < 200; i++)
        {
            _ = LeakyCompare(baseline, diffFirst);
            _ = LeakyCompare(baseline, diffLast);
        }

        var t = MeasureWelchT(
            sampleCount: 1500,
            batchSize: 8,
            seed: 0x0D0DEC01,
            () => _ = LeakyCompare(baseline, diffFirst),
            () => _ = LeakyCompare(baseline, diffLast));

        output.WriteLine($"Calibration intentional early-exit leak |t| = {Math.Abs(t):F2} (t = {t:F2})");
        Assert.True(Math.Abs(t) > 4.5, $"Dudect harness failed to detect intentional early-exit leak (t={t:F2}).");
    }

    [Fact]
    public void ConstantTimeOperations_DudectWelchT_NoGrossTimingLeak()
    {
        const int bufferSize = 256;
        var baseline = new byte[bufferSize];
        var diffFirst = new byte[bufferSize];
        var diffLast = new byte[bufferSize];
        diffFirst[0] = 0x80;
        diffLast[bufferSize - 1] = 0x80;

        for (var i = 0; i < 500; i++)
        {
            _ = Crypto.ConstantTimeEquals(baseline, diffFirst);
            _ = Crypto.ConstantTimeEquals(baseline, diffLast);
            _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, diffFirst);
            _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, diffLast);
        }

        var tCrypto = MeasureWelchT(
            sampleCount: 1500,
            batchSize: 16,
            seed: 0x0D0DEC02,
            () => _ = Crypto.ConstantTimeEquals(baseline, diffFirst),
            () => _ = Crypto.ConstantTimeEquals(baseline, diffLast));

        var tSimd = MeasureWelchT(
            sampleCount: 1500,
            batchSize: 16,
            seed: 0x0D0DEC03,
            () => _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, diffFirst),
            () => _ = SimdConstantTimeOperations.ConstantTimeArrayEquals(baseline, diffLast));

        output.WriteLine($"Crypto.ConstantTimeEquals t = {tCrypto:F2}; SimdConstantTimeOperations.ConstantTimeArrayEquals t = {tSimd:F2}");

        Assert.True(Math.Abs(tCrypto) < 10.0, $"Gross timing leak detected in Crypto.ConstantTimeEquals (t={tCrypto:F2}).");
        Assert.True(Math.Abs(tSimd) < 10.0, $"Gross timing leak detected in SimdConstantTimeOperations.ConstantTimeArrayEquals (t={tSimd:F2}).");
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

        var tEd25519 = MeasureWelchT(
            sampleCount: 400,
            batchSize: 2,
            seed: 0x0D0DEC05,
            () => lowHandle.TrySign(msg, sigBuf, out _),
            () => randHandle.TrySign(msg, sigBuf, out _));

        // 2. ManagedAesGcm tag verification: tag mismatch at byte 0 vs byte 15
        var key = new byte[32];
        var nonce = new byte[12];
        var pt = new byte[256];
        var ct = new byte[256];
        var tag = new byte[16];
        var outPt = new byte[256];
        rng.NextBytes(key);
        rng.NextBytes(nonce);
        rng.NextBytes(pt);
        ManagedAesGcm.Encrypt(key, nonce, pt, ct, tag);
        var tagBad0 = (byte[])tag.Clone();
        var tagBad15 = (byte[])tag.Clone();
        tagBad0[0] ^= 0xFF;
        tagBad15[15] ^= 0xFF;

        for (var i = 0; i < 200; i++)
        {
            _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBad0, outPt);
            _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBad15, outPt);
        }

        var tAesGcm = MeasureWelchT(
            sampleCount: 800,
            batchSize: 4,
            seed: 0x0D0DEC06,
            () => _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBad0, outPt),
            () => _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tagBad15, outPt));

        // 3. ManagedMLKem-768 decapsulation: valid ciphertext vs tampered ciphertext (implicit rejection)
        var kemSeed = new byte[64];
        rng.NextBytes(kemSeed);
        using var kemState = ManagedMLKem.ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, kemSeed);
        var validCt = new byte[1088];
        var ss = new byte[32];
        kemState.Encapsulate(validCt, ss);
        var badCt = (byte[])validCt.Clone();
        badCt[0] ^= 0xFF;

        for (var i = 0; i < 32; i++)
        {
            kemState.Decapsulate(validCt, ss);
            kemState.Decapsulate(badCt, ss);
        }

        var tMlKem = MeasureWelchT(
            sampleCount: 200,
            batchSize: 1,
            seed: 0x0D0DEC07,
            () => kemState.Decapsulate(validCt, ss),
            () => kemState.Decapsulate(badCt, ss));

        output.WriteLine($"Ed25519KeyHandle.TrySign t = {tEd25519:F2}; ManagedAesGcm.TryDecrypt t = {tAesGcm:F2}; ManagedMLKem.Decapsulate t = {tMlKem:F2}");

        Assert.True(Math.Abs(tEd25519) < 15.0, $"Gross timing leak detected in Ed25519KeyHandle.TrySign (t={tEd25519:F2}).");
        Assert.True(Math.Abs(tAesGcm) < 15.0, $"Gross timing leak detected in ManagedAesGcm.TryDecrypt (t={tAesGcm:F2}).");
        Assert.True(Math.Abs(tMlKem) < 15.0, $"Gross timing leak detected in ManagedMLKem.Decapsulate (t={tMlKem:F2}).");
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

    private static double MeasureWelchT(int sampleCount, int batchSize, int seed, Action classA, Action classB)
    {
        var samplesA = new long[sampleCount];
        var samplesB = new long[sampleCount];
        var countA = 0;
        var countB = 0;
        var rng = new Random(seed);

        while (countA < sampleCount || countB < sampleCount)
        {
            var runA = countB >= sampleCount || (countA < sampleCount && (rng.Next(2) == 0));
            if (runA)
            {
                var start = Stopwatch.GetTimestamp();
                for (var i = 0; i < batchSize; i++)
                {
                    classA();
                }

                samplesA[countA++] = Stopwatch.GetTimestamp() - start;
            }
            else
            {
                var start = Stopwatch.GetTimestamp();
                for (var i = 0; i < batchSize; i++)
                {
                    classB();
                }

                samplesB[countB++] = Stopwatch.GetTimestamp() - start;
            }
        }

        return ComputeCroppedWelchT(samplesA, samplesB, keepPercentile: 0.90);
    }

    private static double ComputeCroppedWelchT(long[] samplesA, long[] samplesB, double keepPercentile)
    {
        Array.Sort(samplesA);
        Array.Sort(samplesB);

        var keepA = Math.Max(2, (int)(samplesA.Length * keepPercentile));
        var keepB = Math.Max(2, (int)(samplesB.Length * keepPercentile));

        var (meanA, varA) = ComputeWelfordStats(samplesA.AsSpan(0, keepA));
        var (meanB, varB) = ComputeWelfordStats(samplesB.AsSpan(0, keepB));

        var denom = Math.Sqrt((varA / keepA) + (varB / keepB));
        return denom == 0.0 ? 0.0 : (meanA - meanB) / denom;
    }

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
