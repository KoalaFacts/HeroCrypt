#if NET10_0_OR_GREATER
#if !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-KEM PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Security;
using SystemMLKem = System.Security.Cryptography.MLKem;

namespace HeroCrypt.Primitives.MLKem;

/// <summary>
/// ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism) wrapper for .NET 10+.
/// Implements NIST FIPS 203 standard using .NET's native post-quantum cryptography support.
/// </summary>
/// <remarks>
/// <para>
/// ML-KEM (formerly CRYSTALS-Kyber) provides quantum-resistant key encapsulation for secure
/// key exchange, protecting against "harvest now, decrypt later" attacks.
/// </para>
/// <para><b>Standard:</b> NIST FIPS 203</para>
/// <para><b>Security Basis:</b> Module Learning With Errors (MLWE) problem</para>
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
/// Always check <see cref="IsSupported"/> before using ML-KEM operations to ensure
/// the current platform has the required cryptographic support.
/// </para>
/// </remarks>
public sealed class MLKemCore
{
    private const string UnsupportedPlatformMessage =
        "ML-KEM is not supported on this platform. " +
        "Requires .NET 10+ with Windows CNG PQC support or OpenSSL 3.5+.";

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="MLKemCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public MLKemCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// ML-KEM security levels (FIPS 203).
    /// </summary>
    public enum SecurityLevel
    {
        /// <summary>ML-KEM-512: ~128-bit post-quantum security, smallest keys/ciphertext.</summary>
        MLKem512,

        /// <summary>ML-KEM-768: ~192-bit post-quantum security, balanced performance.</summary>
        MLKem768,

        /// <summary>ML-KEM-1024: ~256-bit post-quantum security, maximum security.</summary>
        MLKem1024
    }

    /// <summary>
    /// Represents an ML-KEM key pair with public and secret keys.
    /// </summary>
    public sealed class MLKemKeyPair : IDisposable
    {
        private SystemMLKem? key;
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
        /// <see cref="ExportPkcs8PrivateKey"/> or <see cref="ExportDecapsulationKey()"/> when
        /// zeroizable byte buffers are desired.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public string SecretKeyPem => ExportSecretKeyPem();

        /// <summary>
        /// Gets the security level of this key pair.
        /// </summary>
        public SecurityLevel Level { get; }

        /// <summary>
        /// Gets the ciphertext size in bytes for this key pair's parameter set.
        /// </summary>
        public int CiphertextSizeInBytes { get; }

        /// <summary>
        /// Gets the shared secret size in bytes for this key pair's parameter set.
        /// </summary>
        public int SharedSecretSizeInBytes { get; }

        /// <summary>
        /// Gets the raw encapsulation (public) key size in bytes for this key pair's parameter set.
        /// </summary>
        public int EncapsulationKeySizeInBytes { get; }

        /// <summary>
        /// Gets the raw decapsulation (private) key size in bytes for this key pair's parameter set.
        /// </summary>
        public int DecapsulationKeySizeInBytes { get; }

        internal MLKemKeyPair(SystemMLKem key, SecurityLevel level)
        {
            ArgumentNullException.ThrowIfNull(key);

            try
            {
                this.key = key;
                Level = level;
                CiphertextSizeInBytes = key.Algorithm.CiphertextSizeInBytes;
                SharedSecretSizeInBytes = key.Algorithm.SharedSecretSizeInBytes;
                EncapsulationKeySizeInBytes = key.Algorithm.EncapsulationKeySizeInBytes;
                DecapsulationKeySizeInBytes = key.Algorithm.DecapsulationKeySizeInBytes;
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
        /// Exports the raw FIPS 203 encapsulation (public) key bytes.
        /// </summary>
        /// <returns>The raw encapsulation key bytes.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportEncapsulationKey()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportEncapsulationKey();
        }

        /// <summary>
        /// Exports the raw FIPS 203 encapsulation (public) key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the encapsulation key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportEncapsulationKey(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportEncapsulationKey(destination);
        }

        /// <summary>
        /// Exports the raw FIPS 203 decapsulation (private) key bytes.
        /// </summary>
        /// <returns>The raw decapsulation key bytes. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportDecapsulationKey()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportDecapsulationKey();
        }

        /// <summary>
        /// Exports the raw FIPS 203 decapsulation (private) key into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the decapsulation key.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportDecapsulationKey(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportDecapsulationKey(destination);
        }

        /// <summary>
        /// Exports the 64-byte FIPS 203 private seed (<c>d || z</c>) when supported by the key.
        /// </summary>
        /// <returns>The 64-byte private seed. Clear this array after use.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public byte[] ExportPrivateSeed()
        {
            var activeKey = GetKeyOrThrow();
            return activeKey.ExportPrivateSeed();
        }

        /// <summary>
        /// Exports the 64-byte FIPS 203 private seed (<c>d || z</c>) into the provided span.
        /// </summary>
        /// <param name="destination">The buffer to receive the 64-byte private seed.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        public void ExportPrivateSeed(Span<byte> destination)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.ExportPrivateSeed(destination);
        }

        /// <summary>
        /// Decapsulates a ciphertext to recover the shared secret.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decapsulate.</param>
        /// <returns>The shared secret (32 bytes).</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="ciphertext"/> is null.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public byte[] Decapsulate(byte[] ciphertext)
        {
            ArgumentNullException.ThrowIfNull(ciphertext);
            return Decapsulate(ciphertext.AsSpan());
        }

        /// <summary>
        /// Decapsulates a ciphertext span to recover the shared secret.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decapsulate.</param>
        /// <returns>The shared secret (32 bytes).</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
        {
            var activeKey = GetKeyOrThrow();
            var sharedSecret = new byte[activeKey.Algorithm.SharedSecretSizeInBytes];
            try
            {
                activeKey.Decapsulate(ciphertext, sharedSecret);
                return sharedSecret;
            }
            catch
            {
                SecureMemoryOperations.SecureClear(sharedSecret);
                throw;
            }
        }

        /// <summary>
        /// Decapsulates a ciphertext into the caller-provided shared secret buffer.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decapsulate.</param>
        /// <param name="sharedSecret">The destination buffer for the shared secret.</param>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if buffer lengths do not match the algorithm sizes.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            var activeKey = GetKeyOrThrow();
            activeKey.Decapsulate(ciphertext, sharedSecret);
        }

        /// <summary>
        /// Attempts to decapsulate a ciphertext into the caller-provided shared secret buffer.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decapsulate.</param>
        /// <param name="sharedSecret">The destination buffer for the shared secret.</param>
        /// <param name="bytesWritten">The number of shared secret bytes written on success.</param>
        /// <returns><see langword="true"/> if decapsulation succeeded; <see langword="false"/> if <paramref name="sharedSecret"/> is too small.</returns>
        /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="ciphertext"/> length is invalid.</exception>
        /// <exception cref="CryptographicException">Thrown if decapsulation fails.</exception>
        public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret, out int bytesWritten)
        {
            var activeKey = GetKeyOrThrow();
            var required = activeKey.Algorithm.SharedSecretSizeInBytes;
            if (sharedSecret.Length < required)
            {
                bytesWritten = 0;
                return false;
            }

            activeKey.Decapsulate(ciphertext, sharedSecret[..required]);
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

        private SystemMLKem GetKeyOrThrow()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return key ?? throw new InvalidOperationException("Key is not available.");
        }
    }

    /// <summary>
    /// Result of an encapsulation operation containing both the ciphertext and shared secret.
    /// </summary>
    public sealed class EncapsulationResult : IDisposable
    {
        private byte[] sharedSecret;
        private bool disposed;

        /// <summary>
        /// Gets the ciphertext to send to the recipient.
        /// </summary>
        public byte[] Ciphertext { get; }

        /// <summary>
        /// Gets the shared secret (32 bytes).
        /// </summary>
        /// <exception cref="ObjectDisposedException">Thrown if accessed after disposal.</exception>
        public byte[] SharedSecret
        {
            get
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                return sharedSecret;
            }
            private set => sharedSecret = value;
        }

        internal EncapsulationResult(byte[] ciphertext, byte[] sharedSecret)
        {
            Ciphertext = ciphertext ?? throw new ArgumentNullException(nameof(ciphertext));
            this.sharedSecret = sharedSecret ?? throw new ArgumentNullException(nameof(sharedSecret));
        }

        /// <summary>
        /// Securely disposes of the shared secret.
        /// </summary>
        public void Dispose()
        {
            if (!disposed)
            {
                if (sharedSecret != null)
                {
                    SecureMemoryOperations.SecureClear(sharedSecret);
                    sharedSecret = [];
                }
                disposed = true;
            }
        }
    }

    /// <summary>
    /// Checks if ML-KEM is supported on the current platform.
    /// </summary>
    /// <returns><see langword="true"/> if ML-KEM is available; otherwise <see langword="false"/>.</returns>
    public bool IsSupported()
    {
        _ = policy;
        return SystemMLKem.IsSupported;
    }

    /// <summary>
    /// Generates a new ML-KEM key pair for the specified security level.
    /// </summary>
    /// <param name="level">The desired security level.</param>
    /// <returns>A new ML-KEM key pair.</returns>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-KEM is not supported on this platform.</exception>
    /// <exception cref="CryptographicException">Thrown if key generation fails.</exception>
    public MLKemKeyPair GenerateKeyPair(SecurityLevel level = SecurityLevel.MLKem768)
    {
        EnsureSupportedAndAllowed();

        var algorithm = ToMLKemAlgorithm(level);
        var key = SystemMLKem.GenerateKey(algorithm);
        return new MLKemKeyPair(key, level);
    }

    /// <summary>
    /// Encapsulates a shared secret using the recipient's SubjectPublicKeyInfo PEM key.
    /// </summary>
    /// <param name="publicKeyPem">The recipient's public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <returns>An encapsulation result containing the ciphertext and shared secret.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="publicKeyPem"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="publicKeyPem"/> is not a valid <c>PUBLIC KEY</c> PEM block.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if ML-KEM is not supported on this platform.</exception>
    /// <exception cref="CryptographicException">Thrown if encapsulation fails.</exception>
    public EncapsulationResult Encapsulate(string publicKeyPem)
    {
        using var key = ImportPublicKey(publicKeyPem);
        return Encapsulate(key);
    }

    /// <summary>
    /// Encapsulates a shared secret using a public key that must match the specified security level.
    /// </summary>
    /// <param name="publicKeyPem">Recipient public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="level">Required ML-KEM parameter set.</param>
    /// <returns>The encapsulated shared secret and ciphertext.</returns>
    public EncapsulationResult Encapsulate(string publicKeyPem, SecurityLevel level)
    {
        using var key = ImportPublicKey(publicKeyPem, level);
        return Encapsulate(key);
    }

    /// <summary>
    /// Encapsulates a shared secret using a raw FIPS 203 encapsulation key.
    /// </summary>
    /// <param name="level">The ML-KEM parameter set.</param>
    /// <param name="encapsulationKey">The raw encapsulation key bytes.</param>
    /// <returns>An encapsulation result containing the ciphertext and shared secret.</returns>
    public EncapsulationResult Encapsulate(SecurityLevel level, ReadOnlySpan<byte> encapsulationKey)
    {
        using var key = ImportEncapsulationKey(level, encapsulationKey);
        return Encapsulate(key);
    }

    /// <summary>
    /// Encapsulates a shared secret using a raw FIPS 203 encapsulation key directly into caller buffers.
    /// </summary>
    /// <param name="level">The ML-KEM parameter set.</param>
    /// <param name="encapsulationKey">The raw encapsulation key bytes.</param>
    /// <param name="ciphertext">Destination buffer for the ciphertext.</param>
    /// <param name="sharedSecret">Destination buffer for the shared secret.</param>
    public void Encapsulate(
        SecurityLevel level,
        ReadOnlySpan<byte> encapsulationKey,
        Span<byte> ciphertext,
        Span<byte> sharedSecret)
    {
        using var key = ImportEncapsulationKey(level, encapsulationKey);
        key.Encapsulate(ciphertext, sharedSecret);
    }

    /// <summary>
    /// Attempts to encapsulate a shared secret using a PEM public key directly into caller buffers.
    /// </summary>
    /// <param name="publicKeyPem">Recipient public key in PEM format (<c>PUBLIC KEY</c>).</param>
    /// <param name="ciphertext">Destination buffer for the ciphertext.</param>
    /// <param name="sharedSecret">Destination buffer for the shared secret.</param>
    /// <param name="ciphertextBytesWritten">Number of ciphertext bytes written on success.</param>
    /// <param name="sharedSecretBytesWritten">Number of shared secret bytes written on success.</param>
    /// <param name="expectedLevel">Optional required ML-KEM parameter set.</param>
    /// <returns><see langword="true"/> if destination buffers were large enough; otherwise <see langword="false"/>.</returns>
    public bool TryEncapsulate(
        string publicKeyPem,
        Span<byte> ciphertext,
        Span<byte> sharedSecret,
        out int ciphertextBytesWritten,
        out int sharedSecretBytesWritten,
        SecurityLevel? expectedLevel = null)
    {
        using var key = expectedLevel.HasValue
            ? ImportPublicKey(publicKeyPem, expectedLevel.Value)
            : ImportPublicKey(publicKeyPem);

        var requiredCt = key.Algorithm.CiphertextSizeInBytes;
        var requiredSs = key.Algorithm.SharedSecretSizeInBytes;
        if (ciphertext.Length < requiredCt || sharedSecret.Length < requiredSs)
        {
            ciphertextBytesWritten = 0;
            sharedSecretBytesWritten = 0;
            return false;
        }

        key.Encapsulate(ciphertext[..requiredCt], sharedSecret[..requiredSs]);
        ciphertextBytesWritten = requiredCt;
        sharedSecretBytesWritten = requiredSs;
        return true;
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block without constraining the level.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <returns>A disposable ML-KEM instance for encapsulation.</returns>
    public SystemMLKem ImportPublicKey(string publicKeyPem)
    {
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der);
    }

    /// <summary>
    /// Imports a public key from a strict <c>PUBLIC KEY</c> PEM block and enforces the specified security level.
    /// </summary>
    /// <param name="publicKeyPem">The SubjectPublicKeyInfo public key in PEM format.</param>
    /// <param name="level">The required ML-KEM security level.</param>
    /// <returns>A disposable ML-KEM instance for encapsulation.</returns>
    public SystemMLKem ImportPublicKey(string publicKeyPem, SecurityLevel level)
    {
        _ = ToMLKemAlgorithm(level);
        var der = PqcPemHelper.DecodePem(publicKeyPem, PqcPemHelper.PublicKeyLabel, nameof(publicKeyPem));
        return ImportPublicKeyFromDer(der, level);
    }

    /// <summary>
    /// Imports a public key from DER-encoded SubjectPublicKeyInfo bytes.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="expectedLevel">Optional required ML-KEM parameter set.</param>
    /// <returns>A disposable ML-KEM instance for encapsulation.</returns>
    public SystemMLKem ImportPublicKeyFromDer(ReadOnlySpan<byte> subjectPublicKeyInfo, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLKemAlgorithm(expectedLevel.Value);
        }

        EnsureSupportedAndAllowed();
        PqcPemHelper.ValidateExactDerSequence(subjectPublicKeyInfo);

        var key = SystemMLKem.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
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
    /// Imports a raw FIPS 203 encapsulation (public) key.
    /// </summary>
    /// <param name="level">The ML-KEM security level.</param>
    /// <param name="encapsulationKey">The raw encapsulation key bytes.</param>
    /// <returns>A disposable ML-KEM instance for encapsulation.</returns>
    public SystemMLKem ImportEncapsulationKey(SecurityLevel level, ReadOnlySpan<byte> encapsulationKey)
    {
        var algorithm = ToMLKemAlgorithm(level);
        EnsureSupportedAndAllowed();
        return SystemMLKem.ImportEncapsulationKey(algorithm, encapsulationKey);
    }

    /// <summary>
    /// Imports a private key from a strict <c>PRIVATE KEY</c> PKCS#8 PEM block.
    /// </summary>
    /// <param name="privateKeyPem">The PKCS#8 private key in PEM format.</param>
    /// <param name="expectedLevel">Optional required ML-KEM parameter set.</param>
    /// <returns>A disposable <see cref="MLKemKeyPair"/>.</returns>
    public MLKemKeyPair ImportPrivateKey(string privateKeyPem, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLKemAlgorithm(expectedLevel.Value);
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
    /// <param name="expectedLevel">Optional required ML-KEM parameter set.</param>
    /// <returns>A disposable <see cref="MLKemKeyPair"/>.</returns>
    public MLKemKeyPair ImportPrivateKeyFromDer(ReadOnlySpan<byte> pkcs8PrivateKey, SecurityLevel? expectedLevel = null)
    {
        if (expectedLevel.HasValue)
        {
            _ = ToMLKemAlgorithm(expectedLevel.Value);
        }

        EnsureSupportedAndAllowed();
        PqcPemHelper.ValidateExactDerSequence(pkcs8PrivateKey);

        var key = SystemMLKem.ImportPkcs8PrivateKey(pkcs8PrivateKey);
        try
        {
            var actualLevel = ToSecurityLevel(key.Algorithm);
            if (expectedLevel.HasValue)
            {
                ValidateLevel(key, expectedLevel.Value);
            }

            return new MLKemKeyPair(key, actualLevel);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a raw FIPS 203 decapsulation (private) key.
    /// </summary>
    /// <param name="level">The ML-KEM security level.</param>
    /// <param name="decapsulationKey">The raw decapsulation key bytes.</param>
    /// <returns>A disposable <see cref="MLKemKeyPair"/>.</returns>
    public MLKemKeyPair ImportDecapsulationKey(SecurityLevel level, ReadOnlySpan<byte> decapsulationKey)
    {
        var algorithm = ToMLKemAlgorithm(level);
        EnsureSupportedAndAllowed();

        var key = SystemMLKem.ImportDecapsulationKey(algorithm, decapsulationKey);
        return new MLKemKeyPair(key, level);
    }

    /// <summary>
    /// Imports a 64-byte FIPS 203 private seed (<c>d || z</c>).
    /// </summary>
    /// <param name="level">The ML-KEM security level.</param>
    /// <param name="seed">The 64-byte private seed.</param>
    /// <returns>A disposable <see cref="MLKemKeyPair"/>.</returns>
    public MLKemKeyPair ImportPrivateSeed(SecurityLevel level, ReadOnlySpan<byte> seed)
    {
        var algorithm = ToMLKemAlgorithm(level);
        EnsureSupportedAndAllowed();

        var key = SystemMLKem.ImportPrivateSeed(algorithm, seed);
        return new MLKemKeyPair(key, level);
    }

    internal static void ValidateLevel(SystemMLKem key, SecurityLevel level)
    {
        if (key.Algorithm != ToMLKemAlgorithm(level))
        {
            throw new CryptographicException("ML-KEM key parameter set does not match the selected security level.");
        }
    }

    /// <summary>
    /// Gets recommended security level based on required security bits.
    /// </summary>
    /// <param name="securityBits">Desired post-quantum security level in bits.</param>
    /// <returns>Recommended ML-KEM security level.</returns>
    public static SecurityLevel GetRecommendedLevel(int securityBits)
    {
        return securityBits switch
        {
            <= 128 => SecurityLevel.MLKem512,
            <= 192 => SecurityLevel.MLKem768,
            _ => SecurityLevel.MLKem1024
        };
    }

    /// <summary>
    /// Gets information about a specific security level.
    /// </summary>
    /// <param name="level">The security level.</param>
    /// <returns>Tuple of (security bits, description).</returns>
    public static (int SecurityBits, string Description) GetLevelInfo(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLKem512 => (128, "ML-KEM-512: ~128-bit post-quantum security, smallest keys"),
            SecurityLevel.MLKem768 => (192, "ML-KEM-768: ~192-bit post-quantum security, recommended"),
            SecurityLevel.MLKem1024 => (256, "ML-KEM-1024: ~256-bit post-quantum security, maximum"),
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

    internal static MLKemAlgorithm ToMLKemAlgorithm(SecurityLevel level)
    {
        return level switch
        {
            SecurityLevel.MLKem512 => MLKemAlgorithm.MLKem512,
            SecurityLevel.MLKem768 => MLKemAlgorithm.MLKem768,
            SecurityLevel.MLKem1024 => MLKemAlgorithm.MLKem1024,
            _ => throw new ArgumentException($"Unknown security level: {level}", nameof(level))
        };
    }

    internal static SecurityLevel ToSecurityLevel(MLKemAlgorithm algorithm)
    {
        if (algorithm == MLKemAlgorithm.MLKem512)
        {
            return SecurityLevel.MLKem512;
        }

        if (algorithm == MLKemAlgorithm.MLKem768)
        {
            return SecurityLevel.MLKem768;
        }

        if (algorithm == MLKemAlgorithm.MLKem1024)
        {
            return SecurityLevel.MLKem1024;
        }

        throw new NotSupportedException($"Unsupported ML-KEM algorithm: {algorithm.Name}");
    }

    private void EnsureSupportedAndAllowed()
    {
        policy.ValidateKeyAgreement("ML-KEM");

        if (!SystemMLKem.IsSupported)
        {
            throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
        }
    }

    private static EncapsulationResult Encapsulate(SystemMLKem key)
    {
        var sharedSecret = new byte[key.Algorithm.SharedSecretSizeInBytes];
        try
        {
            var ciphertext = new byte[key.Algorithm.CiphertextSizeInBytes];
            key.Encapsulate(ciphertext, sharedSecret);
            return new EncapsulationResult(ciphertext, sharedSecret);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            throw;
        }
    }
}
#if !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
#endif
