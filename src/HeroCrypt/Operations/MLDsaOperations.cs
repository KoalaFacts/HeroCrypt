using System.Security.Cryptography;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
#if !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using HeroCrypt.Primitives.Hybrid;
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// NIST FIPS 204 ML-DSA parameter sets supported by <see cref="MLDsaOperations"/>.
/// </summary>
public enum MLDsaSecurityLevel
{
    /// <summary>ML-DSA-44: ~128-bit post-quantum security, compact signatures (2420 bytes).</summary>
    MLDsa44 = 44,

    /// <summary>ML-DSA-65: ~192-bit post-quantum security, balanced (3309 bytes).</summary>
    MLDsa65 = 65,

    /// <summary>ML-DSA-87: ~256-bit post-quantum security, maximum security (4627 bytes).</summary>
    MLDsa87 = 87
}

/// <summary>
/// Disposable binary ML-DSA key pair holding DER (PKCS#8 / SPKI) and raw FIPS 204 key representations.
/// Disposing clears the private key buffers in place and releases the underlying native handle.
/// </summary>
public sealed class MLDsaBinaryKeyPair : IDisposable
{
#if NET10_0_OR_GREATER
    private SystemMLDsa? key;
#endif
    private byte[]? pkcs8PrivateKey;
    private byte[]? privateSeed;
    private bool disposed;

    /// <summary>
    /// Gets the FIPS 204 parameter set of this key pair.
    /// </summary>
    public MLDsaSecurityLevel Level { get; }

    /// <summary>
    /// Gets the DER-encoded SubjectPublicKeyInfo (SPKI) public key bytes.
    /// </summary>
    public byte[] SubjectPublicKeyInfo { get; }

    /// <summary>
    /// Gets the raw FIPS 204 ML-DSA public key bytes.
    /// </summary>
    public byte[] PublicKey { get; }

    /// <summary>
    /// Gets the exact signature size in bytes for this key pair's parameter set.
    /// </summary>
    public int SignatureSizeInBytes { get; }

    /// <summary>
    /// Gets the DER-encoded PKCS#8 PrivateKeyInfo bytes.
    /// The returned buffer is securely cleared in place when <see cref="Dispose"/> is called.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] Pkcs8PrivateKey
    {
        get
        {
            ThrowIfDisposed();
            return pkcs8PrivateKey!;
        }
    }

    /// <summary>
    /// Gets the 32-byte FIPS 204 ML-DSA private seed.
    /// The returned buffer is securely cleared in place when <see cref="Dispose"/> is called.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PrivateSeed
    {
        get
        {
            ThrowIfDisposed();
            return privateSeed!;
        }
    }

#if NET10_0_OR_GREATER
    internal MLDsaBinaryKeyPair(
        SystemMLDsa key,
        MLDsaSecurityLevel level,
        byte[] pkcs8PrivateKey,
        byte[] privateSeed,
        byte[] subjectPublicKeyInfo,
        byte[] publicKey)
    {
        this.key = key;
        Level = level;
        this.pkcs8PrivateKey = pkcs8PrivateKey;
        this.privateSeed = privateSeed;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        PublicKey = publicKey;
        SignatureSizeInBytes = key.Algorithm.SignatureSizeInBytes;
    }
#else
    internal MLDsaBinaryKeyPair(
        MLDsaSecurityLevel level,
        byte[] pkcs8PrivateKey,
        byte[] privateSeed,
        byte[] subjectPublicKeyInfo,
        byte[] publicKey,
        int signatureSizeInBytes)
    {
        Level = level;
        this.pkcs8PrivateKey = pkcs8PrivateKey;
        this.privateSeed = privateSeed;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        PublicKey = publicKey;
        SignatureSizeInBytes = signatureSizeInBytes;
    }
#endif

    /// <summary>
    /// Signs <paramref name="data"/> directly using the cached native key handle without re-importing.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
    {
        ThrowIfDisposed();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

#if NET10_0_OR_GREATER
        var signature = new byte[SignatureSizeInBytes];
        key!.SignData(data, signature, context);
        return signature;
#else
        throw new PlatformNotSupportedException(MLDsaOperations.UnsupportedPlatformMessage);
#endif
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> context = default)
    {
        ThrowIfDisposed();
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

#if NET10_0_OR_GREATER
        if (destination.Length < SignatureSizeInBytes)
        {
            bytesWritten = 0;
            return false;
        }

        key!.SignData(data, destination[..SignatureSizeInBytes], context);
        bytesWritten = SignatureSizeInBytes;
        return true;
#else
        bytesWritten = 0;
        throw new PlatformNotSupportedException(MLDsaOperations.UnsupportedPlatformMessage);
#endif
    }

    /// <summary>
    /// Securely clears all private key buffers in place and releases the underlying native key handle.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            if (pkcs8PrivateKey != null)
            {
                SecureMemoryOperations.SecureClear(pkcs8PrivateKey);
                pkcs8PrivateKey = null;
            }

            if (privateSeed != null)
            {
                SecureMemoryOperations.SecureClear(privateSeed);
                privateSeed = null;
            }

#if NET10_0_OR_GREATER
            key?.Dispose();
            key = null;
#endif
            disposed = true;
        }
    }

    private void ThrowIfDisposed()
    {
#if NET8_0_OR_GREATER
        ObjectDisposedException.ThrowIf(disposed, this);
#else
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(MLDsaBinaryKeyPair));
        }
#endif
    }
}

/// <summary>
/// Stateless, lock-free, binary <see cref="ReadOnlySpan{T}"/> hot-path operations for NIST FIPS 204 ML-DSA
/// (ML-DSA-44, ML-DSA-65, and ML-DSA-87) without UTF-8 or PEM round-trips.
/// </summary>
/// <remarks>
/// <para>
/// This API is available across all target frameworks so callers can probe <see cref="IsSupported"/>
/// uniformly. On target frameworks prior to .NET 10, <see cref="IsSupported"/> returns <see langword="false"/>
/// and cryptographic operations throw <see cref="PlatformNotSupportedException"/>.
/// </para>
/// <para>
/// <b>Exception Contract:</b> Invalid key formats (empty input, malformed DER, trailing DER bytes,
/// wrong raw key length, or mismatched parameter set) always throw <see cref="ArgumentException"/>,
/// <see cref="ArgumentOutOfRangeException"/>, or <see cref="CryptographicException"/>.
/// <see cref="Verify"/> returns <see langword="false"/> only when the public key is valid and the
/// signature fails cryptographic verification (including wrong signature length).
/// </para>
/// </remarks>
public static class MLDsaOperations
{
    internal const string UnsupportedPlatformMessage =
        "ML-DSA is not supported on this platform. " +
        "Requires .NET 10+ with Windows CNG PQC support or OpenSSL 3.5+.";

    /// <summary>
    /// Returns <see langword="true"/> if native ML-DSA is supported on the current runtime and OS.
    /// This method is side-effect free and safe to call on all target frameworks.
    /// </summary>
    /// <returns><see langword="true"/> on .NET 10+ when the OS provides ML-DSA; otherwise <see langword="false"/>.</returns>
    public static bool IsSupported()
    {
#if NET10_0_OR_GREATER
        return SystemMLDsa.IsSupported;
#else
        return false;
#endif
    }

    /// <summary>
    /// Generates a new binary ML-DSA key pair returning PKCS#8 DER, SPKI DER, raw public key, and 32-byte private seed.
    /// </summary>
    /// <param name="level">The FIPS 204 parameter set (default: <see cref="MLDsaSecurityLevel.MLDsa65"/>).</param>
    /// <returns>A disposable <see cref="MLDsaBinaryKeyPair"/> whose <see cref="MLDsaBinaryKeyPair.Dispose"/> clears private material.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="level"/> is not a valid ML-DSA parameter set.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-DSA is not supported on this runtime or OS.</exception>
    public static MLDsaBinaryKeyPair GenerateKeyPair(MLDsaSecurityLevel level = MLDsaSecurityLevel.MLDsa65)
    {
        ValidateSecurityLevel(level);
#if NET10_0_OR_GREATER
        EnsureSupportedAndAllowed();

        var algorithm = ToAlgorithm(level);
        var key = SystemMLDsa.GenerateKey(algorithm);
        byte[]? pkcs8 = null;
        byte[]? seed = null;
        try
        {
            pkcs8 = key.ExportPkcs8PrivateKey();
            seed = key.ExportMLDsaPrivateSeed();
            var spki = key.ExportSubjectPublicKeyInfo();
            var rawPublic = key.ExportMLDsaPublicKey();

            var result = new MLDsaBinaryKeyPair(key, level, pkcs8, seed, spki, rawPublic);
            key = null!;
            pkcs8 = null;
            seed = null;
            return result;
        }
        finally
        {
            key?.Dispose();
            if (pkcs8 != null)
            {
                SecureMemoryOperations.SecureClear(pkcs8);
            }

            if (seed != null)
            {
                SecureMemoryOperations.SecureClear(seed);
            }
        }
#else
        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
#endif
    }

    /// <summary>
    /// Signs <paramref name="data"/> using a binary ML-DSA private key (PKCS#8 DER, or raw seed / raw private key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="privateKey"/> is empty or <paramref name="context"/> exceeds 255 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="privateKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-DSA is not supported on this runtime or OS.</exception>
    public static byte[] Sign(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        if (privateKey.IsEmpty)
        {
            throw new ArgumentException("Private key cannot be empty.", nameof(privateKey));
        }

        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

#if NET10_0_OR_GREATER
        EnsureSupportedAndAllowed();

        using var key = ImportPrivateKey(privateKey, expectedLevel);
        var signature = new byte[key.Algorithm.SignatureSizeInBytes];
        key.SignData(data, signature, context);
        return signature;
#else
        _ = data;
        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
#endif
    }

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/> using a binary ML-DSA private key.
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    public static bool TrySign(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        if (privateKey.IsEmpty)
        {
            throw new ArgumentException("Private key cannot be empty.", nameof(privateKey));
        }

        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

#if NET10_0_OR_GREATER
        EnsureSupportedAndAllowed();

        using var key = ImportPrivateKey(privateKey, expectedLevel);
        var required = key.Algorithm.SignatureSizeInBytes;
        if (destination.Length < required)
        {
            bytesWritten = 0;
            return false;
        }

        key.SignData(data, destination[..required], context);
        bytesWritten = required;
        return true;
#else
        _ = data;
        _ = destination;
        bytesWritten = 0;
        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
#endif
    }

    /// <summary>
    /// Verifies an ML-DSA signature using a binary public key (SPKI DER, or raw FIPS 204 public key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="publicKey">SubjectPublicKeyInfo DER public key, or raw ML-DSA public key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the key is valid and the signature is invalid or wrong length.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="publicKey"/> is empty or <paramref name="context"/> exceeds 255 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="expectedLevel"/> is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="publicKey"/> is malformed, has trailing DER bytes, or does not match <paramref name="expectedLevel"/>.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-DSA is not supported on this runtime or OS.</exception>
    public static bool Verify(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
    {
        if (publicKey.IsEmpty)
        {
            throw new ArgumentException("Public key cannot be empty.", nameof(publicKey));
        }

        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }

        if (expectedLevel.HasValue)
        {
            ValidateSecurityLevel(expectedLevel.Value);
        }

#if NET10_0_OR_GREATER
        EnsureSupportedAndAllowed();

        using var key = ImportPublicKey(publicKey, expectedLevel);
        if (signature.Length != key.Algorithm.SignatureSizeInBytes)
        {
            return false;
        }

        return key.VerifyData(data, signature, context);
#else
        _ = data;
        _ = signature;
        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
#endif
    }

    private static void ValidateSecurityLevel(MLDsaSecurityLevel level)
    {
        if (level is not (MLDsaSecurityLevel.MLDsa44 or MLDsaSecurityLevel.MLDsa65 or MLDsaSecurityLevel.MLDsa87))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.");
        }
    }

#if NET10_0_OR_GREATER
    private static void EnsureSupportedAndAllowed()
    {
        SecurityPolicy.CurrentPolicy.ValidateSignature("ML-DSA");

        if (!SystemMLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
        }
    }

    private static MLDsaAlgorithm ToAlgorithm(MLDsaSecurityLevel level)
    {
        return level switch
        {
            MLDsaSecurityLevel.MLDsa44 => MLDsaAlgorithm.MLDsa44,
            MLDsaSecurityLevel.MLDsa65 => MLDsaAlgorithm.MLDsa65,
            MLDsaSecurityLevel.MLDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
        };
    }

    private static SystemMLDsa ImportPrivateKey(ReadOnlySpan<byte> privateKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var expectedAlgorithm = ToAlgorithm(expectedLevel.Value);
            if (privateKey.Length == expectedAlgorithm.PrivateSeedSizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPrivateSeed(expectedAlgorithm, privateKey);
            }

            if (privateKey.Length == expectedAlgorithm.PrivateKeySizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPrivateKey(expectedAlgorithm, privateKey);
            }
        }

        PqcPemHelper.ValidateExactDerSequence(privateKey);
        var key = SystemMLDsa.ImportPkcs8PrivateKey(privateKey);
        try
        {
            if (expectedLevel.HasValue && key.Algorithm != ToAlgorithm(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA private key parameter set does not match the expected security level.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static SystemMLDsa ImportPublicKey(ReadOnlySpan<byte> publicKey, MLDsaSecurityLevel? expectedLevel)
    {
        if (expectedLevel.HasValue)
        {
            var expectedAlgorithm = ToAlgorithm(expectedLevel.Value);
            if (publicKey.Length == expectedAlgorithm.PublicKeySizeInBytes)
            {
                return SystemMLDsa.ImportMLDsaPublicKey(expectedAlgorithm, publicKey);
            }
        }

        PqcPemHelper.ValidateExactDerSequence(publicKey);
        var key = SystemMLDsa.ImportSubjectPublicKeyInfo(publicKey);
        try
        {
            if (expectedLevel.HasValue && key.Algorithm != ToAlgorithm(expectedLevel.Value))
            {
                throw new CryptographicException("ML-DSA public key parameter set does not match the expected security level.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
#if !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
#endif
}
