namespace HeroCrypt.Operations;

/// <summary>
/// Specifies the OpenPGP algorithm ID for an algorithm enum value.
/// </summary>
/// <remarks>
/// <para>
/// OpenPGP (RFC 4880, RFC 9580) uses specific byte IDs to identify algorithms
/// in packet headers and other structures. This attribute maps general algorithm
/// enum values to their corresponding OpenPGP wire-format IDs.
/// </para>
/// <para>
/// Use <see cref="ExtensionsToPgpAlgorithmId"/> to retrieve the PGP ID for an algorithm
/// or to look up an algorithm by its PGP ID.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// // Get PGP ID for an algorithm
/// byte pgpId = HashingAlgorithm.Sha256.GetPgpId(); // Returns 8
///
/// // Look up algorithm by PGP ID
/// var algo = ExtensionsToPgpAlgorithmId.GetHashingAlgorithmByPgpId(8); // Returns Sha256
/// </code>
/// </example>
[AttributeUsage(AttributeTargets.Field, AllowMultiple = false)]
public sealed class PgpAlgorithmIdAttribute : Attribute
{
    /// <summary>
    /// Gets the OpenPGP algorithm ID.
    /// </summary>
    public byte Id { get; }

    /// <summary>
    /// Gets the RFC that defines this algorithm ID.
    /// </summary>
    public string? Rfc { get; set; }

    /// <summary>
    /// Initializes a new instance with the specified PGP algorithm ID.
    /// </summary>
    /// <param name="id">The OpenPGP algorithm ID (0-255).</param>
    public PgpAlgorithmIdAttribute(byte id)
    {
        Id = id;
    }
}

/// <summary>
/// Extension methods for retrieving OpenPGP algorithm IDs from enum values.
/// </summary>
public static class ExtensionsToPgpAlgorithmId
{
#pragma warning disable CS0618 // OpenPGP wire format requires mapping legacy/deprecated algorithm IDs
#pragma warning disable IDE0010 // Unmapped algorithm values intentionally fall through to default
    /// <summary>
    /// Gets the OpenPGP algorithm ID for a hashing algorithm.
    /// </summary>
    /// <param name="algorithm">The hashing algorithm.</param>
    /// <returns>The PGP algorithm ID.</returns>
    /// <exception cref="ArgumentException">If the algorithm has no PGP ID.</exception>
    public static byte GetPgpId(this HashingAlgorithm algorithm)
        => TryGetPgpId(algorithm, out var id)
            ? id
            : throw new ArgumentException($"No PGP algorithm ID defined for {algorithm}", nameof(algorithm));

    /// <summary>
    /// Tries to get the OpenPGP algorithm ID for a hashing algorithm.
    /// </summary>
    public static bool TryGetPgpId(this HashingAlgorithm algorithm, out byte id)
    {
        switch (algorithm)
        {
            case HashingAlgorithm.Md5: id = 1; return true;
            case HashingAlgorithm.Sha1: id = 2; return true;
            case HashingAlgorithm.Ripemd160: id = 3; return true;
            case HashingAlgorithm.Sha256: id = 8; return true;
            case HashingAlgorithm.Sha384: id = 9; return true;
            case HashingAlgorithm.Sha512: id = 10; return true;
            case HashingAlgorithm.Sha224: id = 11; return true;
            case HashingAlgorithm.Sha3_256: id = 12; return true;
            case HashingAlgorithm.Sha3_512: id = 14; return true;
            default: id = 0; return false;
        }
    }

    /// <summary>
    /// Gets the hashing algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static HashingAlgorithm GetHashingAlgorithmByPgpId(byte pgpId)
        => TryGetHashingAlgorithmByPgpId(pgpId, out var algo)
            ? algo
            : throw new ArgumentException($"Unknown PGP hash algorithm ID: {pgpId}", nameof(pgpId));

    /// <summary>
    /// Tries to get the hashing algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static bool TryGetHashingAlgorithmByPgpId(byte pgpId, out HashingAlgorithm algorithm)
    {
        switch (pgpId)
        {
            case 1: algorithm = HashingAlgorithm.Md5; return true;
            case 2: algorithm = HashingAlgorithm.Sha1; return true;
            case 3: algorithm = HashingAlgorithm.Ripemd160; return true;
            case 8: algorithm = HashingAlgorithm.Sha256; return true;
            case 9: algorithm = HashingAlgorithm.Sha384; return true;
            case 10: algorithm = HashingAlgorithm.Sha512; return true;
            case 11: algorithm = HashingAlgorithm.Sha224; return true;
            case 12: algorithm = HashingAlgorithm.Sha3_256; return true;
            case 14: algorithm = HashingAlgorithm.Sha3_512; return true;
            default: algorithm = default; return false;
        }
    }

    /// <summary>
    /// Gets the OpenPGP algorithm ID for a symmetric cipher algorithm.
    /// </summary>
    public static byte GetPgpId(this SymmetricCipherAlgorithm algorithm)
        => TryGetPgpId(algorithm, out var id)
            ? id
            : throw new ArgumentException($"No PGP algorithm ID defined for {algorithm}", nameof(algorithm));

    /// <summary>
    /// Tries to get the OpenPGP algorithm ID for a symmetric cipher algorithm.
    /// </summary>
    public static bool TryGetPgpId(this SymmetricCipherAlgorithm algorithm, out byte id)
    {
        switch (algorithm)
        {
            case SymmetricCipherAlgorithm.Plaintext: id = 0; return true;
            case SymmetricCipherAlgorithm.Idea: id = 1; return true;
            case SymmetricCipherAlgorithm.TripleDes: id = 2; return true;
            case SymmetricCipherAlgorithm.Cast5: id = 3; return true;
            case SymmetricCipherAlgorithm.Blowfish: id = 4; return true;
            case SymmetricCipherAlgorithm.Aes128: id = 7; return true;
            case SymmetricCipherAlgorithm.Aes192: id = 8; return true;
            case SymmetricCipherAlgorithm.Aes256: id = 9; return true;
            case SymmetricCipherAlgorithm.Twofish: id = 10; return true;
            case SymmetricCipherAlgorithm.Camellia128: id = 11; return true;
            case SymmetricCipherAlgorithm.Camellia192: id = 12; return true;
            case SymmetricCipherAlgorithm.Camellia256: id = 13; return true;
            default: id = 0; return false;
        }
    }

    /// <summary>
    /// Gets the symmetric cipher algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static SymmetricCipherAlgorithm GetSymmetricCipherAlgorithmByPgpId(byte pgpId)
        => TryGetSymmetricCipherAlgorithmByPgpId(pgpId, out var algo)
            ? algo
            : throw new ArgumentException($"Unknown PGP symmetric algorithm ID: {pgpId}", nameof(pgpId));

    /// <summary>
    /// Tries to get the symmetric cipher algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static bool TryGetSymmetricCipherAlgorithmByPgpId(byte pgpId, out SymmetricCipherAlgorithm algorithm)
    {
        switch (pgpId)
        {
            case 0: algorithm = SymmetricCipherAlgorithm.Plaintext; return true;
            case 1: algorithm = SymmetricCipherAlgorithm.Idea; return true;
            case 2: algorithm = SymmetricCipherAlgorithm.TripleDes; return true;
            case 3: algorithm = SymmetricCipherAlgorithm.Cast5; return true;
            case 4: algorithm = SymmetricCipherAlgorithm.Blowfish; return true;
            case 7: algorithm = SymmetricCipherAlgorithm.Aes128; return true;
            case 8: algorithm = SymmetricCipherAlgorithm.Aes192; return true;
            case 9: algorithm = SymmetricCipherAlgorithm.Aes256; return true;
            case 10: algorithm = SymmetricCipherAlgorithm.Twofish; return true;
            case 11: algorithm = SymmetricCipherAlgorithm.Camellia128; return true;
            case 12: algorithm = SymmetricCipherAlgorithm.Camellia192; return true;
            case 13: algorithm = SymmetricCipherAlgorithm.Camellia256; return true;
            default: algorithm = default; return false;
        }
    }

    /// <summary>
    /// Gets the OpenPGP algorithm ID for a signature/public-key algorithm.
    /// </summary>
    public static byte GetPgpId(this SignatureAlgorithm algorithm)
        => TryGetPgpId(algorithm, out var id)
            ? id
            : throw new ArgumentException($"No PGP algorithm ID defined for {algorithm}", nameof(algorithm));

    /// <summary>
    /// Tries to get the OpenPGP algorithm ID for a signature algorithm.
    /// </summary>
    public static bool TryGetPgpId(this SignatureAlgorithm algorithm, out byte id)
    {
        switch (algorithm)
        {
            case SignatureAlgorithm.RsaSha256:
            case SignatureAlgorithm.RsaSha384:
            case SignatureAlgorithm.RsaSha512:
            case SignatureAlgorithm.RsaPssSha256:
            case SignatureAlgorithm.RsaPssSha384:
            case SignatureAlgorithm.RsaPssSha512:
                id = 1;
                return true;
            case SignatureAlgorithm.EcdsaP256Sha256:
            case SignatureAlgorithm.EcdsaP384Sha384:
            case SignatureAlgorithm.EcdsaP521Sha512:
                id = 19;
                return true;
            case SignatureAlgorithm.Ed25519:
                id = 27;
                return true;
            case SignatureAlgorithm.Ed448:
                id = 28;
                return true;
            default:
                id = 0;
                return false;
        }
    }

    /// <summary>
    /// Gets the signature algorithm for an OpenPGP public-key algorithm ID.
    /// </summary>
    /// <remarks>
    /// OpenPGP public-key algorithm IDs 1 (RSA) and 19 (ECDSA) do not encode hash, padding, or curve size,
    /// so this method returns the canonical default variant (<see cref="SignatureAlgorithm.RsaSha256"/>
    /// and <see cref="SignatureAlgorithm.EcdsaP256Sha256"/>, respectively).
    /// </remarks>
    public static SignatureAlgorithm GetSignatureAlgorithmByPgpId(byte pgpId)
        => TryGetSignatureAlgorithmByPgpId(pgpId, out var algo)
            ? algo
            : throw new ArgumentException($"Unknown PGP public-key algorithm ID: {pgpId}", nameof(pgpId));

    /// <summary>
    /// Tries to get the signature algorithm for an OpenPGP public-key algorithm ID.
    /// </summary>
    /// <remarks>
    /// OpenPGP public-key algorithm IDs 1 (RSA) and 19 (ECDSA) do not encode hash, padding, or curve size,
    /// so this method returns the canonical default variant (<see cref="SignatureAlgorithm.RsaSha256"/>
    /// and <see cref="SignatureAlgorithm.EcdsaP256Sha256"/>, respectively).
    /// </remarks>
    public static bool TryGetSignatureAlgorithmByPgpId(byte pgpId, out SignatureAlgorithm algorithm)
    {
        switch (pgpId)
        {
            case 1: algorithm = SignatureAlgorithm.RsaSha256; return true;
            case 19: algorithm = SignatureAlgorithm.EcdsaP256Sha256; return true;
            case 27: algorithm = SignatureAlgorithm.Ed25519; return true;
            case 28: algorithm = SignatureAlgorithm.Ed448; return true;
            default: algorithm = default; return false;
        }
    }

    /// <summary>
    /// Gets the OpenPGP algorithm ID for a compression algorithm.
    /// </summary>
    public static byte GetPgpId(this CompressionAlgorithm algorithm)
        => TryGetPgpId(algorithm, out var id)
            ? id
            : throw new ArgumentException($"No PGP algorithm ID defined for {algorithm}", nameof(algorithm));

    /// <summary>
    /// Tries to get the OpenPGP algorithm ID for a compression algorithm.
    /// </summary>
    public static bool TryGetPgpId(this CompressionAlgorithm algorithm, out byte id)
    {
        switch (algorithm)
        {
            case CompressionAlgorithm.Uncompressed: id = 0; return true;
            case CompressionAlgorithm.Zip: id = 1; return true;
            case CompressionAlgorithm.Zlib: id = 2; return true;
            case CompressionAlgorithm.Bzip2: id = 3; return true;
            default: id = 0; return false;
        }
    }

    /// <summary>
    /// Gets the compression algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static CompressionAlgorithm GetCompressionAlgorithmByPgpId(byte pgpId)
        => TryGetCompressionAlgorithmByPgpId(pgpId, out var algo)
            ? algo
            : throw new ArgumentException($"Unknown PGP compression algorithm ID: {pgpId}", nameof(pgpId));

    /// <summary>
    /// Tries to get the compression algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static bool TryGetCompressionAlgorithmByPgpId(byte pgpId, out CompressionAlgorithm algorithm)
    {
        switch (pgpId)
        {
            case 0: algorithm = CompressionAlgorithm.Uncompressed; return true;
            case 1: algorithm = CompressionAlgorithm.Zip; return true;
            case 2: algorithm = CompressionAlgorithm.Zlib; return true;
            case 3: algorithm = CompressionAlgorithm.Bzip2; return true;
            default: algorithm = default; return false;
        }
    }

    /// <summary>
    /// Gets the OpenPGP algorithm ID for an AEAD algorithm.
    /// </summary>
    public static byte GetPgpId(this AeadAlgorithm algorithm)
        => TryGetPgpId(algorithm, out var id)
            ? id
            : throw new ArgumentException($"No PGP algorithm ID defined for {algorithm}", nameof(algorithm));

    /// <summary>
    /// Tries to get the OpenPGP algorithm ID for an AEAD algorithm.
    /// </summary>
    public static bool TryGetPgpId(this AeadAlgorithm algorithm, out byte id)
    {
        switch (algorithm)
        {
            case AeadAlgorithm.Eax: id = 1; return true;
            case AeadAlgorithm.Ocb: id = 2; return true;
            case AeadAlgorithm.Gcm: id = 3; return true;
            default: id = 0; return false;
        }
    }

    /// <summary>
    /// Gets the AEAD algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static AeadAlgorithm GetAeadAlgorithmByPgpId(byte pgpId)
        => TryGetAeadAlgorithmByPgpId(pgpId, out var algo)
            ? algo
            : throw new ArgumentException($"Unknown PGP AEAD algorithm ID: {pgpId}", nameof(pgpId));

    /// <summary>
    /// Tries to get the AEAD algorithm for an OpenPGP algorithm ID.
    /// </summary>
    public static bool TryGetAeadAlgorithmByPgpId(byte pgpId, out AeadAlgorithm algorithm)
    {
        switch (pgpId)
        {
            case 1: algorithm = AeadAlgorithm.Eax; return true;
            case 2: algorithm = AeadAlgorithm.Ocb; return true;
            case 3: algorithm = AeadAlgorithm.Gcm; return true;
            default: algorithm = default; return false;
        }
    }
#pragma warning restore IDE0010
#pragma warning restore CS0618
}
