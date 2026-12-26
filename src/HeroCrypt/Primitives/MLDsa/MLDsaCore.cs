#if NET10_0_OR_GREATER
#if !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;
using SystemMLDsa = System.Security.Cryptography.MLDsa;

namespace HeroCrypt.Primitives.MLDsa;

/// <summary>
/// ML-DSA (Module-Lattice-Based Digital Signature Algorithm) wrapper for .NET 10+.
/// Implements NIST FIPS 204 standard using .NET's native post-quantum cryptography support.
/// </summary>
/// <remarks>
/// <para>
/// ML-DSA (formerly CRYSTALS-Dilithium) provides quantum-resistant digital signatures based on
/// the hardness of the Module Learning With Errors (MLWE) and Module Short Integer Solution (MSIS) problems.
/// </para>
/// <para><b>Standard:</b> NIST FIPS 204</para>
/// <para><b>Security Basis:</b> MLWE and MSIS hardness assumptions</para>
/// <para><b>Platform Support:</b></para>
/// <list type="bullet">
///   <item>
///     <term>Windows</term>
///     <description>
///       Requires Windows CNG (Cryptography Next Generation) with PQC support.
///       Available in Windows 11 version 24H2 or later, and Windows Server 2025+.
///       Earlier Windows versions will return <c>IsSupported() = false</c>.
///     </description>
///   </item>
///   <item>
///     <term>Linux</term>
///     <description>
///       Requires OpenSSL 3.5+ with the PQC (oqsprovider) enabled.
///       Most distributions ship with older OpenSSL versions; check with <c>openssl version</c>.
///     </description>
///   </item>
///   <item>
///     <term>macOS</term>
///     <description>
///       <b>Not supported.</b> Apple's Security framework does not include post-quantum
///       cryptographic algorithms. <c>IsSupported()</c> will return <c>false</c>.
///     </description>
///   </item>
/// </list>
/// <para>
/// Always check <see cref="IsSupported"/> before using ML-DSA operations to ensure
/// the current platform has the required cryptographic support.
/// </para>
/// </remarks>
public sealed class MLDsaCore
{
    private const string UnsupportedPlatformMessage =
        "ML-DSA is not supported on this platform. " +
        "Requires .NET 10+ with Windows CNG PQC support or OpenSSL 3.5+.";

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="MLDsaCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public MLDsaCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// ML-DSA security levels (FIPS 204).
    /// </summary>
    public enum SecurityLevel
    {
        /// <summary>ML-DSA-44 (Dilithium2): ~128-bit post-quantum security, compact signatures.</summary>
        MLDsa44,

        /// <summary>ML-DSA-65 (Dilithium3): ~192-bit post-quantum security, balanced.</summary>
        MLDsa65,

        /// <summary>ML-DSA-87 (Dilithium5): ~256-bit post-quantum security, maximum security.</summary>
        MLDsa87
    }

    /// <summary>
    /// Represents an ML-DSA key pair for signing and verification.
    /// </summary>
    public sealed class MLDsaKeyPair : IDisposable
    {
        private SystemMLDsa? key;
        private bool disposed;

        /// <summary>
        /// Gets the public key in SubjectPublicKeyInfo PEM format.
        /// </summary>
        public string PublicKeyPem { get; }

        /// <summary>
        /// Gets the secret key in PKCS#8 PEM format on demand.
        /// </summary>
        /// <remarks>
        /// This property exports the private key lazily so managed strings containing private key
        /// material are never materialized unless explicitly requested. Prefer
        /// <see cref="ExportPkcs8PrivateKey"/> or <see cref="ExportPrivateKey()"/> when
        /// zeroizable byte buffers are desired.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string SecretKeyPem => ExportSecretKeyPem();

        /// <summary>
        /// Gets the security level of this key pair.
        /// </summary>
        public SecurityLevel Level { get; }

        /// <summary>
        /// Gets the signature size in bytes for this key pair's parameter set.
        /// </summary>
        public int SignatureSizeInBytes { get; }

        /// <summary>
        /// Gets the raw public key size in bytes for this key pair's parameter set.
        /// </summary>
        public int PublicKeySizeInBytes { get; }

        /// <summary>
        /// Gets the raw private key size in bytes for this key pair's parameter set.
        /// </summary>
        public int PrivateKeySizeInBytes { get; }

        internal MLDsaKeyPair(SystemMLDsa key, SecurityLevel level)
        {
            ArgumentNullException.ThrowIfNull(key);

            try
            {
                this.key = key;
                Level = level;
                SignatureSizeInBytes = key.Algorithm.SignatureSizeInBytes;
                PublicKeySizeInBytes = key.Algorithm.PublicKeySizeInBytes;
                PrivateKeySizeInBytes = key.Algorithm.PrivateKeySizeInBytes;
                PublicKeyPem = key.ExportSubjectPublicKeyInfoPem();
            }
            catch
            {
                this.key = null;
                key.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Exports the secret key in PKCS#8 PEM format.
        /// </summary>
        /// <returns>The PKCS#8 PEM-encoded private key.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string ExportSecretKeyPem()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportPkcs8PrivateKeyPem();
        }

        /// <summary>
        /// Exports the public key in DER-encoded SubjectPublicKeyInfo format.
        /// </summary>
        /// <returns>The SubjectPublicKeyInfo DER bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportSubjectPublicKeyInfo()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportSubjectPublicKeyInfo();
        }

        /// <summary>
        /// Attempts to export the public key in DER-encoded SubjectPublicKeyInfo format into a span.
        /// </summary>
        /// <param name="destination">The buffer to receive the DER bytes.</param>
        /// <param name="bytesWritten">The number of bytes written to <paramref name="destination"/>.</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public bool TryExportSubjectPublicKeyInfo(Span<byte> destination, out int bytesWritten)
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.TryExportSubjectPublicKeyInfo(destination, out bytesWritten);
        }

        /// <summary>
        /// Exports the private key in DER-encoded PKCS#8 PrivateKeyInfo format.
        /// </summary>
        /// <returns>The PKCS#8 DER bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPkcs8PrivateKey()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportPkcs8PrivateKey();
        }

        /// <summary>
        /// Attempts to export the private key in DER-encoded PKCS#8 PrivateKeyInfo format into a span.
        /// </summary>
        /// <param name="destination">The buffer to receive the DER bytes.</param>
        /// <param name="bytesWritten">The number of bytes written to <paramref name="destination"/>.</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.TryExportPkcs8PrivateKey(destination, out bytesWritten);
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA public key bytes.
        /// </summary>
        /// <returns>The raw public key bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPublicKey()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportMLDsaPublicKey();
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA public key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the public key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPublicKey(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportMLDsaPublicKey(destination);
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA private key bytes.
        /// </summary>
        /// <returns>The raw private key bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateKey()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportMLDsaPrivateKey();
        }

        /// <summary>
        /// Exports the raw FIPS 204 ML-DSA private key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the private key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateKey(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportMLDsaPrivateKey(destination);
        }

        /// <summary>
        /// Exports the 32-byte FIPS 204 ML-DSA private seed when supported by the key.
        /// </summary>
        /// <returns>The 32-byte private seed. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateSeed()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportMLDsaPrivateSeed();
        }

        /// <summary>
        /// Exports the 32-byte FIPS 204 ML-DSA private seed into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the 32-byte private seed.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateSeed(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportMLDsaPrivateSeed(destination);
        }

        /// <summary>
        /// Signs data using this key pair.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns>The signature.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is null.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        /// <exception cref="CryptographicException">Thrown if signing fails.</exception>
        public byte[] Sign(byte[] data, byte[]? context = null)
        {
            ArgumentNullException.ThrowIfNull(data);
            return Sign(data.AsSpan(), context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
        }

        /// <summary>
        /// Signs data and returns the signature as a byte array.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns>The signature.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        public byte[] Sign(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
        {
            var activeKey = GetKeyOrThrow();
            ValidateContext(context);

            var signature = new byte[activeKey.Algorithm.SignatureSizeInBytes];
            activeKey.SignData(data, signature, context);
            return signature;
        }

        /// <summary>
        /// Signs data directly into the caller-provided destination span.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="destination">The buffer to receive the signature.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes or <paramref name="destination"/> has an invalid length.</exception>
        public void Sign(ReadOnlySpan<byte> data, Span<byte> destination, ReadOnlySpan<byte> context = default)
        {
            var activeKey = GetKeyOrThrow();
            ValidateContext(context);
            activeKey.SignData(data, destination, context);
        }

        /// <summary>
        /// Attempts to sign data directly into the caller-provided destination span.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="destination">The buffer to receive the signature.</param>
        /// <param name="bytesWritten">The number of signature bytes written on success.</param>
        /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
        /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="context"/> exceeds 255 bytes.</exception>
        public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> context = default)
        {
            var activeKey = GetKeyOrThrow();
            ValidateContext(context);

            var required = activeKey.Algorithm.SignatureSizeInBytes;
            if (destination.Length < required)
            {
                bytesWritten = 0;
                return false;
            }

            activeKey.SignData(data, destination[..required], context);
            bytesWritten = required;
            return true;
        }

        /// <summary>
        /// Securely disposes of the underlying native key material.
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                key?.Dispose();
                key = null;
                disposed = true;
            }
        }

        private SystemMLDsa GetKeyOrThrow()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return key ?? throw new InvalidOperationException("Key is not available.");
        }
    }

    /// <summary>
    /// Checks if ML-DSA is supported on the current platform.
    /// </summary>
    /// <returns><see langword="true"/> if ML-DSA is available; otherwise <see langword="false"/>.</returns>
    public bool IsSupported()
    {
        _ = policy;
        return SystemMLDsa.IsSupported;
    }

    /// <summary>
    /// Generates a new ML-DSA key pair for the specified security level.
    /// </summary>
    /// <param name="level">The desired security level.</param>
    /// <returns>A new ML-DSA key pair.</returns>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-DSA is not supported on this platform.</exception>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public MLDsaKeyPair GenerateKeyPair(SecurityLevel level = SecurityLevel.MLDsa65)
    {
        EnsureSupportedAndAllowed();

        var algorithm = ToMLDsaAlgorithm(level);
        var key = SystemMLDsa.GenerateKey(algorithm);
        return new MLDsaKeyPair(key, level);
    }

    /// <summary>
    /// Signs data using a PKCS#8 private key PEM, enforcing that the imported key matches <paramref name="securityBits"/>.
    /// </summary>
    /// <param name="privateKeyPem">The private key in PEM format (<c>PRIVATE KEY</c>).</param>
    /// <param name="data">The data to sign.</param>
    /// <param name="securityBits">The required security level in bits (128 for ML-DSA-44, 192 for ML-DSA-65, 256 for ML-DSA-87).</param>
    /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
    /// <returns>The signature.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="privateKeyPem"/> or <paramref name="data"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="securityBits"/> is not positive.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="privateKeyPem"/> is not a valid <c>PRIVATE KEY</c> PEM block or context exceeds 255 bytes.</exception>
    /// <exception cref="CryptographicException">Thrown if the key parameter set does not match <paramref name="securityBits"/> or signing fails.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-DSA is not supported.</exception>
    public byte[] Sign(string privateKeyPem, byte[] data, int securityBits, byte[]? context = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (securityBits <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(securityBits), securityBits, "Security bits must be positive.");
        }

        var expectedLevel = GetRecommendedLevel(securityBits);
        return Sign(privateKeyPem, data.AsSpan(), expectedLevel, context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Signs data using a PKCS#8 private key PEM, enforcing that the imported key matches <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="privateKeyPem">The private key in PEM format (<c>PRIVATE KEY</c>).</param>
    /// <param name="data">The data to sign.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string for domain separation (max 255 bytes).</param>
    /// <returns>The signature.</returns>
    public byte[] Sign(string privateKeyPem, ReadOnlySpan<byte> data, SecurityLevel expectedLevel, ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var keyPair = ImportPrivateKey(privateKeyPem, expectedLevel);
        return keyPair.Sign(data, context);
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, byte[] data, byte[] signature, byte[]? context = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);

        return Verify(
            publicKeyPem,
            data.AsSpan(),
            signature.AsSpan(),
            context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key, enforcing that the key matches <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, byte[] data, byte[] signature, SecurityLevel expectedLevel, byte[]? context = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);

        return Verify(
            publicKeyPem,
            data.AsSpan(),
            signature.AsSpan(),
            expectedLevel,
            context is null ? ReadOnlySpan<byte>.Empty : context.AsSpan());
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key with a span-based API.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(string publicKeyPem, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportPublicKey(publicKeyPem);
        return key.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Verifies a signature using a <c>PUBLIC KEY</c> PEM key with a span-based API, enforcing <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool Verify(
        string publicKeyPem,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        SecurityLevel expectedLevel,
        ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportPublicKey(publicKeyPem, expectedLevel);
        return key.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Verifies a signature using a raw FIPS 204 ML-DSA public key.
    /// </summary>
    /// <param name="level">The ML-DSA parameter set.</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes.</param>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">Optional context string used during signing (max 255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise <see langword="false"/>.</returns>
    public bool VerifyRaw(
        SecurityLevel level,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
    {
        ValidateContext(context);
        using var key = ImportRawPublicKey(level, publicKey);
        return key.VerifyData(data, signature, context);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces <paramref name="expectedLevel"/>.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="expectedLevel">The required ML-DSA parameter set.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKey(string publicKeyPem, SecurityLevel expectedLevel)
    {
        _ = ToMLDsaAlgorithm(expectedLevel);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, expectedLevel);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLDsaAlgorithm(expectedLevel.Value);
        }

        EnsureSupportedAndAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        var key = SystemMLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        try
        {
            if (expectedLevel.HasValue)
            {
                ValidateLevel(key, expectedLevel.Value);
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 204 ML-DSA public key.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="publicKey">The raw public key bytes.</param>
    /// <returns>A disposable ML-DSA instance for verification.</returns>
    public SystemMLDsa ImportRawPublicKey(SecurityLevel level, ReadOnlySpan<byte> publicKey)
    {
        var algorithm = ToMLDsaAlgorithm(level);
        EnsureSupportedAndAllowed();
        return SystemMLDsa.ImportMLDsaPublicKey(algorithm, publicKey);
    }

    /// <summary>
    /// Imports a private key from a strict <c>PRIVATE KEY</c> PKCS#8 PEM block.
    /// </summary>
    /// <param name="privateKeyPem">The PKCS#8 private key in PEM format.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateKey(string privateKeyPem, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLDsaAlgorithm(expectedLevel.Value);
        }

        var der = PqcPemHelper.DecodePem(privateKeyPem, PqcPemHelper.PrivateKeyLabel, nameof(privateKeyPem));
        try
        {
            return ImportPrivateKeyFromDer(der, expectedLevel);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(der);
        }
    }

    /// <summary>
    /// Imports a private key from DER-encoded PKCS#8 PrivateKeyInfo bytes.
    /// </summary>
    /// <param name="pkcs8PrivateKey">The PKCS#8 DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateKeyFromDer(ReadOnlySpan<byte> pkcs8PrivateKey, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLDsaAlgorithm(expectedLevel.Value);
        }

        EnsureSupportedAndAllowed();
        PqcPemHelper.ValidateExactDerSequence(pkcs8PrivateKey);

        var key = SystemMLDsa.ImportPkcs8PrivateKey(pkcs8PrivateKey);
        try
        {
            var actualLevel = ToSecurityLevel(key.Algorithm);
            if (expectedLevel.HasValue)
            {
                ValidateLevel(key, expectedLevel.Value);
            }

            return new MLDsaKeyPair(key, actualLevel);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 204 ML-DSA private key.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="privateKey">The raw private key bytes.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportRawPrivateKey(SecurityLevel level, ReadOnlySpan<byte> privateKey)
    {
        var algorithm = ToMLDsaAlgorithm(level);
        EnsureSupportedAndAllowed();

        var key = SystemMLDsa.ImportMLDsaPrivateKey(algorithm, privateKey);
        return new MLDsaKeyPair(key, level);
    }

    /// <summary>
    /// Imports a 32-byte FIPS 204 ML-DSA private seed.
    /// </summary>
    /// <param name="level">The ML-DSA security level.</param>
    /// <param name="seed">The 32-byte private seed.</param>
    /// <returns>A disposable <see cref="MLDsaKeyPair"/>.</returns>
    public MLDsaKeyPair ImportPrivateSeed(SecurityLevel level, ReadOnlySpan<byte> seed)
    {
        var algorithm = ToMLDsaAlgorithm(level);
        EnsureSupportedAndAllowed();

        var key = SystemMLDsa.ImportMLDsaPrivateSeed(algorithm, seed);
        return new MLDsaKeyPair(key, level);
    }

    internal static void ValidateLevel(SystemMLDsa key, SecurityLevel level)
    {
        if (key.Algorithm != ToMLDsaAlgorithm(level))
        {
            throw new CryptographicException("ML-DSA key parameter set does not match the selected security level.");
        }
    }

    /// <summary>
    /// Gets recommended security level based on required security bits.
    /// </summary>
    /// <param name="securityBits">Desired post-quantum security level in bits.</param>
    /// <returns>Recommended ML-DSA security level.</returns>
    public static SecurityLevel GetRecommendedLevel(int securityBits)
    {
        return securityBits switch
        {
            <= 128 => SecurityLevel.MLDsa44,
            <= 192 => SecurityLevel.MLDsa65,
            _ => SecurityLevel.MLDsa87
        };
    }

    /// <summary>
    /// Gets information about a specific security level.
    /// </summary>
    /// <param name="level">The security level.</param>
    /// <returns>Tuple of (security bits, signature size, description).</returns>
    public static (int SecurityBits, int SignatureSize, string Description) GetLevelInfo(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLDsa44 => (128, 2420, "ML-DSA-44: ~128-bit post-quantum security, compact signatures"),
            SecurityLevel.MLDsa65 => (192, 3309, "ML-DSA-65: ~192-bit post-quantum security, recommended"),
            SecurityLevel.MLDsa87 => (256, 4627, "ML-DSA-87: ~256-bit post-quantum security, maximum"),
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

    internal static MLDsaAlgorithm ToMLDsaAlgorithm(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLDsa44 => MLDsaAlgorithm.MLDsa44,
            SecurityLevel.MLDsa65 => MLDsaAlgorithm.MLDsa65,
            SecurityLevel.MLDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

    internal static SecurityLevel ToSecurityLevel(MLDsaAlgorithm algorithm)
    {
        if (algorithm == MLDsaAlgorithm.MLDsa44)
        {
            return SecurityLevel.MLDsa44;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa65)
        {
            return SecurityLevel.MLDsa65;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa87)
        {
            return SecurityLevel.MLDsa87;
        }

        throw new NotSupportedException($"Unsupported ML-DSA algorithm: {algorithm.Name}");
    }

    private void EnsureSupportedAndAllowed()
    {
        policy.ValidateSignature("ML-DSA");

        if (!SystemMLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
        }
    }

    private static void ValidateContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be 255 bytes or less.", nameof(context));
        }
    }
}
#if !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
#endif
