using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Format of an ECDSA private key encoded in ASN.1 DER.
/// </summary>
internal enum EcPrivateKeyFormat
{
    /// <summary>RFC 5208 PKCS#8 PrivateKeyInfo wrapping an RFC 5915 ECPrivateKey.</summary>
    Pkcs8,

    /// <summary>RFC 5915 / SEC1 standalone ECPrivateKey.</summary>
    Sec1
}

/// <summary>
/// Pure-managed strict ASN.1 DER codec for RFC 5280 SPKI, RFC 5208 PKCS#8, and RFC 5915 SEC1 keys.
/// </summary>
internal static class Asn1KeyCodec
{
    /// <summary>OID for rsaEncryption (PKCS#1 / RFC 3279 / RFC 8017).</summary>
    public const string RsaEncryptionOid = "1.2.840.113549.1.1.1";

    /// <summary>OID for id-ecPublicKey (RFC 5480).</summary>
    public const string EcPublicKeyOid = "1.2.840.10045.2.1";

    /// <summary>OID for NIST P-256 / secp256r1 / prime256v1.</summary>
    public const string NistP256Oid = "1.2.840.10045.3.1.7";

    /// <summary>OID for NIST P-384 / secp384r1.</summary>
    public const string NistP384Oid = "1.3.132.0.34";

    /// <summary>OID for NIST P-521 / secp521r1.</summary>
    public const string NistP521Oid = "1.3.132.0.35";

    private static readonly Asn1Tag Pkcs8AttributesTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag EcParametersTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag EcPublicKeyTag = new(TagClass.ContextSpecific, 1, isConstructed: true);

    /// <summary>
    /// Gets the canonical NIST named curve OID for the given curve size in bits.
    /// </summary>
    public static string GetExpectedCurveOid(int curveSizeBits) => curveSizeBits switch
    {
        256 => NistP256Oid,
        384 => NistP384Oid,
        521 => NistP521Oid,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Gets the exact coordinate length in bytes for a supported NIST curve.
    /// </summary>
    public static int GetCurveCoordinateLength(int curveSizeBits) => curveSizeBits switch
    {
        256 => 32,
        384 => 48,
        521 => 66,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Gets the exact IEEE P1363 signature length (r || s) in bytes for a supported NIST curve.
    /// </summary>
    public static int GetEcdsaSignatureLength(int curveSizeBits) => GetCurveCoordinateLength(curveSizeBits) * 2;

    /// <summary>
    /// Gets the canonical JOSE hash algorithm for a supported NIST curve.
    /// </summary>
    public static HashAlgorithmName GetRecommendedEcdsaHashAlgorithm(int curveSizeBits) => curveSizeBits switch
    {
        256 => HashAlgorithmName.SHA256,
        384 => HashAlgorithmName.SHA384,
        521 => HashAlgorithmName.SHA512,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Securely clears all sensitive private RSA parameter buffers.
    /// </summary>
    public static void ClearRsaParameters(ref RSAParameters parameters)
    {
        if (parameters.D is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.D);
            parameters.D = null;
        }

        if (parameters.P is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.P);
            parameters.P = null;
        }

        if (parameters.Q is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.Q);
            parameters.Q = null;
        }

        if (parameters.DP is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.DP);
            parameters.DP = null;
        }

        if (parameters.DQ is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.DQ);
            parameters.DQ = null;
        }

        if (parameters.InverseQ is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.InverseQ);
            parameters.InverseQ = null;
        }
    }

    /// <summary>
    /// Securely clears sensitive private EC parameter buffers.
    /// </summary>
    public static void ClearEcParameters(ref ECParameters parameters)
    {
        if (parameters.D is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.D);
            parameters.D = null;
        }
    }

    /// <summary>
    /// Validates an RSA RFC 5280 SubjectPublicKeyInfo DER buffer without allocating key parameter arrays.
    /// </summary>
    public static void ValidateRsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki)
    {
        if (spki.IsEmpty)
        {
            throw new CryptographicException("RSA SubjectPublicKeyInfo cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            ParseRsaSubjectPublicKeyInfoCore(rented.AsMemory(0, spki.Length), extractParameters: false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Decodes and strictly validates an RSA RFC 5280 SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static RSAParameters DecodeRsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki)
    {
        if (spki.IsEmpty)
        {
            throw new CryptographicException("RSA SubjectPublicKeyInfo cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            return ParseRsaSubjectPublicKeyInfoCore(rented.AsMemory(0, spki.Length), extractParameters: true);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Validates an RSA RFC 5208 PKCS#8 PrivateKeyInfo DER buffer without returning key parameter arrays.
    /// </summary>
    public static void ValidateRsaPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8)
    {
        if (pkcs8.IsEmpty)
        {
            throw new CryptographicException("RSA PKCS#8 private key cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(pkcs8.Length);
        try
        {
            pkcs8.CopyTo(rented);
            ParseRsaPkcs8PrivateKeyCore(rented.AsMemory(0, pkcs8.Length), extractParameters: false);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, pkcs8.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Decodes and strictly validates an RSA RFC 5208 PKCS#8 PrivateKeyInfo DER buffer.
    /// </summary>
    public static RSAParameters DecodeRsaPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8)
    {
        if (pkcs8.IsEmpty)
        {
            throw new CryptographicException("RSA PKCS#8 private key cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(pkcs8.Length);
        try
        {
            pkcs8.CopyTo(rented);
            return ParseRsaPkcs8PrivateKeyCore(rented.AsMemory(0, pkcs8.Length), extractParameters: true);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, pkcs8.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Encodes RSA public parameters into RFC 5280 SubjectPublicKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeRsaSubjectPublicKeyInfo(RSAParameters parameters)
    {
        if (parameters.Modulus is null || parameters.Modulus.Length == 0)
        {
            throw new ArgumentException("RSA modulus is required.", nameof(parameters));
        }

        if (parameters.Exponent is null || parameters.Exponent.Length == 0)
        {
            throw new ArgumentException("RSA public exponent is required.", nameof(parameters));
        }

        var bitLength = GetUnsignedBitLength(parameters.Modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.");
        }

        var innerWriter = new AsnWriter(AsnEncodingRules.DER);
        using (innerWriter.PushSequence())
        {
            innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Modulus));
            innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Exponent));
        }

        var rsaPublicKeyBytes = innerWriter.Encode();

        var outerWriter = new AsnWriter(AsnEncodingRules.DER);
        using (outerWriter.PushSequence())
        {
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteObjectIdentifier(RsaEncryptionOid);
                outerWriter.WriteNull();
            }

            outerWriter.WriteBitString(rsaPublicKeyBytes, unusedBitCount: 0);
        }

        return outerWriter.Encode();
    }

    /// <summary>
    /// Encodes RSA private parameters into RFC 5208 PKCS#8 PrivateKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeRsaPkcs8PrivateKey(RSAParameters parameters)
    {
        if (parameters.Modulus is null || parameters.Exponent is null ||
            parameters.D is null || parameters.P is null || parameters.Q is null ||
            parameters.DP is null || parameters.DQ is null || parameters.InverseQ is null)
        {
            throw new ArgumentException("All RSA private CRT parameters are required.", nameof(parameters));
        }

        var bitLength = GetUnsignedBitLength(parameters.Modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.");
        }

        var innerWriter = new AsnWriter(AsnEncodingRules.DER);
        byte[]? innerBytes = null;
        try
        {
            using (innerWriter.PushSequence())
            {
                innerWriter.WriteInteger(0);
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Modulus));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Exponent));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.D));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.P));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Q));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.DP));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.DQ));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.InverseQ));
            }

            innerBytes = new byte[innerWriter.GetEncodedLength()];
            innerWriter.Encode(innerBytes);

            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteInteger(0);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteObjectIdentifier(RsaEncryptionOid);
                    outerWriter.WriteNull();
                }

                outerWriter.WriteOctetString(innerBytes);
            }

            return outerWriter.Encode();
        }
        finally
        {
            if (innerBytes is not null)
            {
                SecureMemoryOperations.SecureClear(innerBytes);
            }
        }
    }

    /// <summary>
    /// Validates an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer for the specified NIST curve.
    /// </summary>
    public static void ValidateEcdsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki, int expectedCurveSizeBits)
    {
        var expectedCurveOid = GetExpectedCurveOid(expectedCurveSizeBits);
        var coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (spki.IsEmpty)
        {
            throw new CryptographicException("ECDSA SubjectPublicKeyInfo cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            ParseEcdsaSubjectPublicKeyInfoCore(
                rented.AsMemory(0, spki.Length),
                expectedCurveSizeBits,
                expectedCurveOid,
                coordLen,
                extractParameters: false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Decodes and strictly validates an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static ECParameters DecodeEcdsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki, int expectedCurveSizeBits)
    {
        var expectedCurveOid = GetExpectedCurveOid(expectedCurveSizeBits);
        var coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (spki.IsEmpty)
        {
            throw new CryptographicException("ECDSA SubjectPublicKeyInfo cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            return ParseEcdsaSubjectPublicKeyInfoCore(
                rented.AsMemory(0, spki.Length),
                expectedCurveSizeBits,
                expectedCurveOid,
                coordLen,
                extractParameters: true);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Strictly validates an ECDSA private key (PKCS#8 or SEC1) for the expected NIST curve and reports its format.
    /// </summary>
    public static EcPrivateKeyFormat InspectEcdsaPrivateKey(ReadOnlySpan<byte> privateKey, int expectedCurveSizeBits)
    {
        var expectedCurveOid = GetExpectedCurveOid(expectedCurveSizeBits);
        var coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (privateKey.IsEmpty)
        {
            throw new CryptographicException("ECDSA private key cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(privateKey.Length);
        try
        {
            privateKey.CopyTo(rented);
            ParseEcdsaPrivateKeyCore(
                rented.AsMemory(0, privateKey.Length),
                expectedCurveSizeBits,
                expectedCurveOid,
                coordLen,
                extractParameters: false,
                out var format);
            return format;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, privateKey.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Decodes and strictly validates an ECDSA private key (PKCS#8 or SEC1) for the expected NIST curve.
    /// </summary>
    public static ECParameters DecodeEcdsaPrivateKey(ReadOnlySpan<byte> privateKey, int expectedCurveSizeBits)
    {
        var expectedCurveOid = GetExpectedCurveOid(expectedCurveSizeBits);
        var coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (privateKey.IsEmpty)
        {
            throw new CryptographicException("ECDSA private key cannot be empty.");
        }

        var rented = ArrayPool<byte>.Shared.Rent(privateKey.Length);
        try
        {
            privateKey.CopyTo(rented);
            return ParseEcdsaPrivateKeyCore(
                rented.AsMemory(0, privateKey.Length),
                expectedCurveSizeBits,
                expectedCurveOid,
                coordLen,
                extractParameters: true,
                out _);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, privateKey.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Encodes ECDSA public parameters into RFC 5280 SubjectPublicKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(ECParameters parameters, int curveSizeBits)
    {
        var curveOid = GetExpectedCurveOid(curveSizeBits);
        var coordLen = GetCurveCoordinateLength(curveSizeBits);

        if (parameters.Q.X is null || parameters.Q.Y is null)
        {
            throw new ArgumentException("ECDSA public key point coordinates X and Y are required.", nameof(parameters));
        }

        var point = EncodeUncompressedPoint(parameters.Q.X, parameters.Q.Y, coordLen);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(EcPublicKeyOid);
                writer.WriteObjectIdentifier(curveOid);
            }

            writer.WriteBitString(point, unusedBitCount: 0);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Encodes ECDSA private parameters into RFC 5208 PKCS#8 PrivateKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeEcdsaPkcs8PrivateKey(ECParameters parameters, int curveSizeBits)
    {
        var curveOid = GetExpectedCurveOid(curveSizeBits);
        var coordLen = GetCurveCoordinateLength(curveSizeBits);

        if (parameters.D is null || parameters.D.Length == 0 || parameters.D.Length > coordLen)
        {
            throw new ArgumentException("ECDSA private scalar D is missing or has an invalid length.", nameof(parameters));
        }

        Span<byte> paddedD = stackalloc byte[coordLen];
        byte[]? innerBytes = null;
        try
        {
            CopyLeftPadded(parameters.D, paddedD);

            var innerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (innerWriter.PushSequence())
            {
                innerWriter.WriteInteger(1);
                innerWriter.WriteOctetString(paddedD);

                if (parameters.Q.X is not null && parameters.Q.Y is not null)
                {
                    var point = EncodeUncompressedPoint(parameters.Q.X, parameters.Q.Y, coordLen);
                    using (innerWriter.PushSequence(EcPublicKeyTag))
                    {
                        innerWriter.WriteBitString(point, unusedBitCount: 0);
                    }
                }
            }

            innerBytes = new byte[innerWriter.GetEncodedLength()];
            innerWriter.Encode(innerBytes);

            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteInteger(0);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteObjectIdentifier(EcPublicKeyOid);
                    outerWriter.WriteObjectIdentifier(curveOid);
                }

                outerWriter.WriteOctetString(innerBytes);
            }

            return outerWriter.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(paddedD);
            if (innerBytes is not null)
            {
                SecureMemoryOperations.SecureClear(innerBytes);
            }
        }
    }

    /// <summary>
    /// Encodes ECDSA private parameters into RFC 5915 / SEC1 ECPrivateKey DER format.
    /// </summary>
    public static byte[] EncodeEcdsaSec1PrivateKey(ECParameters parameters, int curveSizeBits)
    {
        var curveOid = GetExpectedCurveOid(curveSizeBits);
        var coordLen = GetCurveCoordinateLength(curveSizeBits);

        if (parameters.D is null || parameters.D.Length == 0 || parameters.D.Length > coordLen)
        {
            throw new ArgumentException("ECDSA private scalar D is missing or has an invalid length.", nameof(parameters));
        }

        Span<byte> paddedD = stackalloc byte[coordLen];
        try
        {
            CopyLeftPadded(parameters.D, paddedD);

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.WriteOctetString(paddedD);

                using (writer.PushSequence(EcParametersTag))
                {
                    writer.WriteObjectIdentifier(curveOid);
                }

                if (parameters.Q.X is not null && parameters.Q.Y is not null)
                {
                    var point = EncodeUncompressedPoint(parameters.Q.X, parameters.Q.Y, coordLen);
                    using (writer.PushSequence(EcPublicKeyTag))
                    {
                        writer.WriteBitString(point, unusedBitCount: 0);
                    }
                }
            }

            return writer.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(paddedD);
        }
    }

    private static RSAParameters ParseRsaSubjectPublicKeyInfoCore(ReadOnlyMemory<byte> spki, bool extractParameters)
    {
        try
        {
            var reader = new AsnReader(spki, AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("RSA SubjectPublicKeyInfo contains trailing bytes.");
            }

            var algReader = seqReader.ReadSequence();
            var algOid = algReader.ReadObjectIdentifier();
            if (!string.Equals(algOid, RsaEncryptionOid, StringComparison.Ordinal))
            {
                throw new CryptographicException($"Expected RSA algorithm OID '{RsaEncryptionOid}', got '{algOid}'.");
            }

            if (!algReader.HasData)
            {
                throw new CryptographicException("RSA AlgorithmIdentifier is missing mandatory NULL parameter.");
            }

            algReader.ReadNull();
            algReader.ThrowIfNotEmpty();

            if (!seqReader.TryReadPrimitiveBitString(out var unusedBitCount, out var pubKeyBits))
            {
                throw new CryptographicException("RSA SubjectPublicKeyInfo BIT STRING must be primitive DER.");
            }

            if (unusedBitCount != 0)
            {
                throw new CryptographicException($"RSA SubjectPublicKeyInfo BIT STRING must have 0 unused bits, got {unusedBitCount}.");
            }

            seqReader.ThrowIfNotEmpty();

            var innerReader = new AsnReader(pubKeyBits, AsnEncodingRules.DER);
            var rsaPubReader = innerReader.ReadSequence();
            if (innerReader.HasData)
            {
                throw new CryptographicException("RSAPublicKey contains trailing bytes.");
            }

            var modulusSpan = ReadPositiveUnsignedInteger(rsaPubReader, "modulus");
            var exponentSpan = ReadPositiveUnsignedInteger(rsaPubReader, "publicExponent");
            rsaPubReader.ThrowIfNotEmpty();

            ValidateRsaModulusBitLength(modulusSpan);

            if (!extractParameters)
            {
                return default;
            }

            return new RSAParameters
            {
                Modulus = modulusSpan.ToArray(),
                Exponent = exponentSpan.ToArray()
            };
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid RSA SubjectPublicKeyInfo ASN.1 DER encoding.", ex);
        }
    }

    private static RSAParameters ParseRsaPkcs8PrivateKeyCore(ReadOnlyMemory<byte> pkcs8, bool extractParameters)
    {
        byte[]? d = null;
        byte[]? p = null;
        byte[]? q = null;
        byte[]? dp = null;
        byte[]? dq = null;
        byte[]? inverseQ = null;

        try
        {
            var reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("RSA PKCS#8 PrivateKeyInfo contains trailing bytes.");
            }

            if (!seqReader.TryReadInt32(out var version) || version != 0)
            {
                throw new CryptographicException("RSA PKCS#8 PrivateKeyInfo version must be 0.");
            }

            var algReader = seqReader.ReadSequence();
            var algOid = algReader.ReadObjectIdentifier();
            if (!string.Equals(algOid, RsaEncryptionOid, StringComparison.Ordinal))
            {
                throw new CryptographicException($"Expected RSA algorithm OID '{RsaEncryptionOid}', got '{algOid}'.");
            }

            if (!algReader.HasData)
            {
                throw new CryptographicException("RSA AlgorithmIdentifier is missing mandatory NULL parameter.");
            }

            algReader.ReadNull();
            algReader.ThrowIfNotEmpty();

            if (!seqReader.TryReadPrimitiveOctetString(out var keyOctets))
            {
                throw new CryptographicException("RSA PKCS#8 privateKey OCTET STRING must be primitive DER.");
            }

            if (seqReader.HasData && seqReader.PeekTag() == Pkcs8AttributesTag)
            {
                _ = seqReader.ReadSetOf(Pkcs8AttributesTag);
            }

            seqReader.ThrowIfNotEmpty();

            var innerReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
            var rsaReader = innerReader.ReadSequence();
            if (innerReader.HasData)
            {
                throw new CryptographicException("RSAPrivateKey contains trailing bytes.");
            }

            if (!rsaReader.TryReadInt32(out var rsaVersion) || rsaVersion != 0)
            {
                throw new CryptographicException("PKCS#1 RSAPrivateKey version must be 0.");
            }

            var modulusSpan = ReadPositiveUnsignedInteger(rsaReader, "modulus");
            var exponentSpan = ReadPositiveUnsignedInteger(rsaReader, "publicExponent");
            var dSpan = ReadPositiveUnsignedInteger(rsaReader, "privateExponent");
            var pSpan = ReadPositiveUnsignedInteger(rsaReader, "prime1");
            var qSpan = ReadPositiveUnsignedInteger(rsaReader, "prime2");
            var dpSpan = ReadPositiveUnsignedInteger(rsaReader, "exponent1");
            var dqSpan = ReadPositiveUnsignedInteger(rsaReader, "exponent2");
            var inverseQSpan = ReadPositiveUnsignedInteger(rsaReader, "coefficient");
            rsaReader.ThrowIfNotEmpty();

            ValidateRsaModulusBitLength(modulusSpan);

            var modLen = modulusSpan.Length;
            var halfLen = (modLen + 1) / 2;

            if (dSpan.Length > modLen)
            {
                throw new CryptographicException("RSA private exponent exceeds modulus length.");
            }

            if (pSpan.Length > halfLen || qSpan.Length > halfLen ||
                dpSpan.Length > halfLen || dqSpan.Length > halfLen || inverseQSpan.Length > halfLen)
            {
                throw new CryptographicException("RSA CRT parameter exceeds half modulus length.");
            }

            if (!extractParameters)
            {
                return default;
            }

            d = AllocateLeftPadded(dSpan, modLen);
            p = AllocateLeftPadded(pSpan, halfLen);
            q = AllocateLeftPadded(qSpan, halfLen);
            dp = AllocateLeftPadded(dpSpan, halfLen);
            dq = AllocateLeftPadded(dqSpan, halfLen);
            inverseQ = AllocateLeftPadded(inverseQSpan, halfLen);

            return new RSAParameters
            {
                Modulus = modulusSpan.ToArray(),
                Exponent = exponentSpan.ToArray(),
                D = d,
                P = p,
                Q = q,
                DP = dp,
                DQ = dq,
                InverseQ = inverseQ
            };
        }
        catch (AsnContentException ex)
        {
            ClearBuffers(d, p, q, dp, dq, inverseQ);
            throw new CryptographicException("Invalid RSA PKCS#8 PrivateKeyInfo ASN.1 DER encoding.", ex);
        }
        catch
        {
            ClearBuffers(d, p, q, dp, dq, inverseQ);
            throw;
        }
    }

    private static ECParameters ParseEcdsaSubjectPublicKeyInfoCore(
        ReadOnlyMemory<byte> spki,
        int expectedCurveSizeBits,
        string expectedCurveOid,
        int coordLen,
        bool extractParameters)
    {
        try
        {
            var reader = new AsnReader(spki, AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("ECDSA SubjectPublicKeyInfo contains trailing bytes.");
            }

            var algReader = seqReader.ReadSequence();
            var algOid = algReader.ReadObjectIdentifier();
            if (!string.Equals(algOid, EcPublicKeyOid, StringComparison.Ordinal))
            {
                throw new CryptographicException($"Expected EC public key OID '{EcPublicKeyOid}', got '{algOid}'.");
            }

            if (!algReader.HasData || algReader.PeekTag() != Asn1Tag.ObjectIdentifier)
            {
                throw new CryptographicException("ECDSA AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
            }

            var curveOid = algReader.ReadObjectIdentifier();
            algReader.ThrowIfNotEmpty();

            if (!string.Equals(curveOid, expectedCurveOid, StringComparison.Ordinal))
            {
                throw new CryptographicException(
                    $"ECDSA curve OID mismatch: expected '{expectedCurveOid}' (P-{expectedCurveSizeBits}), got '{curveOid}'.");
            }

            if (!seqReader.TryReadPrimitiveBitString(out var unusedBitCount, out var pointBits))
            {
                throw new CryptographicException("ECDSA SubjectPublicKeyInfo BIT STRING must be primitive DER.");
            }

            if (unusedBitCount != 0)
            {
                throw new CryptographicException($"ECDSA SubjectPublicKeyInfo BIT STRING must have 0 unused bits, got {unusedBitCount}.");
            }

            seqReader.ThrowIfNotEmpty();

            var pointSpan = pointBits.Span;
            ValidateUncompressedPoint(pointSpan, coordLen);

            if (!extractParameters)
            {
                return default;
            }

            return new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(expectedCurveSizeBits),
                Q = new ECPoint
                {
                    X = pointSpan.Slice(1, coordLen).ToArray(),
                    Y = pointSpan.Slice(1 + coordLen, coordLen).ToArray()
                }
            };
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid ECDSA SubjectPublicKeyInfo ASN.1 DER encoding.", ex);
        }
    }

    private static ECParameters ParseEcdsaPrivateKeyCore(
        ReadOnlyMemory<byte> privateKey,
        int expectedCurveSizeBits,
        string expectedCurveOid,
        int coordLen,
        bool extractParameters,
        out EcPrivateKeyFormat format)
    {
        try
        {
            var reader = new AsnReader(privateKey, AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("ECDSA private key contains trailing bytes.");
            }

            if (!seqReader.TryReadInt32(out var version))
            {
                throw new CryptographicException("ECDSA private key has invalid version integer.");
            }

            if (version == 0)
            {
                format = EcPrivateKeyFormat.Pkcs8;
                return ParseEcdsaPkcs8Body(seqReader, expectedCurveSizeBits, expectedCurveOid, coordLen, extractParameters);
            }

            if (version == 1)
            {
                format = EcPrivateKeyFormat.Sec1;
                return ParseSec1Body(seqReader, outerCurveOid: null, expectedCurveSizeBits, expectedCurveOid, coordLen, extractParameters);
            }

            throw new CryptographicException($"Unsupported ECDSA private key version: {version}. Expected 0 (PKCS#8) or 1 (SEC1).");
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid ECDSA private key ASN.1 DER encoding.", ex);
        }
    }

    private static ECParameters ParseEcdsaPkcs8Body(
        AsnReader pkcs8SeqReader,
        int expectedCurveSizeBits,
        string expectedCurveOid,
        int coordLen,
        bool extractParameters)
    {
        var algReader = pkcs8SeqReader.ReadSequence();
        var algOid = algReader.ReadObjectIdentifier();
        if (!string.Equals(algOid, EcPublicKeyOid, StringComparison.Ordinal))
        {
            throw new CryptographicException($"Expected EC private key algorithm OID '{EcPublicKeyOid}', got '{algOid}'.");
        }

        if (!algReader.HasData || algReader.PeekTag() != Asn1Tag.ObjectIdentifier)
        {
            throw new CryptographicException("ECDSA PKCS#8 AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
        }

        var curveOid = algReader.ReadObjectIdentifier();
        algReader.ThrowIfNotEmpty();

        if (!string.Equals(curveOid, expectedCurveOid, StringComparison.Ordinal))
        {
            throw new CryptographicException(
                $"ECDSA curve OID mismatch: expected '{expectedCurveOid}' (P-{expectedCurveSizeBits}), got '{curveOid}'.");
        }

        if (!pkcs8SeqReader.TryReadPrimitiveOctetString(out var keyOctets))
        {
            throw new CryptographicException("ECDSA PKCS#8 privateKey OCTET STRING must be primitive DER.");
        }

        if (pkcs8SeqReader.HasData && pkcs8SeqReader.PeekTag() == Pkcs8AttributesTag)
        {
            _ = pkcs8SeqReader.ReadSetOf(Pkcs8AttributesTag);
        }

        pkcs8SeqReader.ThrowIfNotEmpty();

        var innerReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
        var ecSeqReader = innerReader.ReadSequence();
        if (innerReader.HasData)
        {
            throw new CryptographicException("Inner RFC 5915 ECPrivateKey contains trailing bytes.");
        }

        if (!ecSeqReader.TryReadInt32(out var innerVersion) || innerVersion != 1)
        {
            throw new CryptographicException("Inner RFC 5915 ECPrivateKey version must be 1.");
        }

        return ParseSec1Body(ecSeqReader, curveOid, expectedCurveSizeBits, expectedCurveOid, coordLen, extractParameters);
    }

    private static ECParameters ParseSec1Body(
        AsnReader ecSeqReader,
        string? outerCurveOid,
        int expectedCurveSizeBits,
        string expectedCurveOid,
        int coordLen,
        bool extractParameters)
    {
        byte[]? d = null;
        try
        {
            if (!ecSeqReader.TryReadPrimitiveOctetString(out var rawDMemory))
            {
                throw new CryptographicException("ECPrivateKey privateKey OCTET STRING must be primitive DER.");
            }

            var rawDSpan = rawDMemory.Span;
            if (rawDSpan.Length == 0 || rawDSpan.Length > coordLen || IsAllZero(rawDSpan))
            {
                throw new CryptographicException($"ECPrivateKey scalar length {rawDSpan.Length} is invalid for P-{expectedCurveSizeBits}.");
            }

            string? innerCurveOid = null;
            if (ecSeqReader.HasData && ecSeqReader.PeekTag() == EcParametersTag)
            {
                var paramReader = ecSeqReader.ReadSequence(EcParametersTag);
                if (!paramReader.HasData || paramReader.PeekTag() != Asn1Tag.ObjectIdentifier)
                {
                    throw new CryptographicException("ECPrivateKey parameters must specify a named curve OID; explicit parameters are rejected.");
                }

                innerCurveOid = paramReader.ReadObjectIdentifier();
                paramReader.ThrowIfNotEmpty();
            }

            if (outerCurveOid is null)
            {
                if (innerCurveOid is null)
                {
                    throw new CryptographicException("Standalone SEC1 ECPrivateKey must specify a named curve OID in [0] parameters.");
                }

                if (!string.Equals(innerCurveOid, expectedCurveOid, StringComparison.Ordinal))
                {
                    throw new CryptographicException(
                        $"ECDSA curve OID mismatch: expected '{expectedCurveOid}' (P-{expectedCurveSizeBits}), got '{innerCurveOid}'.");
                }
            }
            else if (innerCurveOid is not null && !string.Equals(innerCurveOid, outerCurveOid, StringComparison.Ordinal))
            {
                throw new CryptographicException(
                    $"ECDSA inner curve OID '{innerCurveOid}' does not match outer PKCS#8 curve OID '{outerCurveOid}'.");
            }

            ReadOnlySpan<byte> pointSpan = default;
            var hasPublicKey = false;
            if (ecSeqReader.HasData && ecSeqReader.PeekTag() == EcPublicKeyTag)
            {
                var pubReader = ecSeqReader.ReadSequence(EcPublicKeyTag);
                if (!pubReader.TryReadPrimitiveBitString(out var unusedBitCount, out var pubBits))
                {
                    throw new CryptographicException("ECPrivateKey publicKey BIT STRING must be primitive DER.");
                }

                if (unusedBitCount != 0)
                {
                    throw new CryptographicException($"ECPrivateKey publicKey BIT STRING must have 0 unused bits, got {unusedBitCount}.");
                }

                pubReader.ThrowIfNotEmpty();
                pointSpan = pubBits.Span;
                ValidateUncompressedPoint(pointSpan, coordLen);
                hasPublicKey = true;
            }

            ecSeqReader.ThrowIfNotEmpty();

            if (!extractParameters)
            {
                return default;
            }

            d = AllocateLeftPadded(rawDSpan, coordLen);

            var ecParams = new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(expectedCurveSizeBits),
                D = d
            };

            if (hasPublicKey)
            {
                ecParams.Q = new ECPoint
                {
                    X = pointSpan.Slice(1, coordLen).ToArray(),
                    Y = pointSpan.Slice(1 + coordLen, coordLen).ToArray()
                };
            }

            return ecParams;
        }
        catch
        {
            if (d is not null)
            {
                SecureMemoryOperations.SecureClear(d);
            }

            throw;
        }
    }

    private static ReadOnlySpan<byte> ReadPositiveUnsignedInteger(AsnReader reader, string fieldName)
    {
        var raw = reader.ReadIntegerBytes().Span;
        if (raw.Length == 0)
        {
            throw new CryptographicException($"ASN.1 INTEGER '{fieldName}' is empty.");
        }

        if ((raw[0] & 0x80) != 0)
        {
            throw new CryptographicException($"ASN.1 INTEGER '{fieldName}' must be positive.");
        }

        if (raw[0] == 0)
        {
            if (raw.Length == 1)
            {
                throw new CryptographicException($"ASN.1 INTEGER '{fieldName}' must be strictly positive.");
            }

            raw = raw.Slice(1);
        }

        if (raw.Length == 0 || IsAllZero(raw))
        {
            throw new CryptographicException($"ASN.1 INTEGER '{fieldName}' must be strictly positive.");
        }

        return raw;
    }

    private static void ValidateRsaModulusBitLength(ReadOnlySpan<byte> modulus)
    {
        var bitLength = GetUnsignedBitLength(modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.");
        }

        if (bitLength > InputValidator.MAX_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA key size {bitLength} bits exceeds the maximum supported {InputValidator.MAX_KEY_SIZE_BITS} bits.");
        }
    }

    private static void ValidateUncompressedPoint(ReadOnlySpan<byte> point, int coordLen)
    {
        var expectedLength = 1 + (2 * coordLen);
        if (point.Length != expectedLength || point[0] != 0x04)
        {
            throw new CryptographicException(
                $"ECDSA public key must be an uncompressed point (0x04 || X || Y) of exact length {expectedLength} bytes.");
        }
    }

    private static byte[] EncodeUncompressedPoint(byte[] x, byte[] y, int coordLen)
    {
        if (x.Length == 0 || x.Length > coordLen || y.Length == 0 || y.Length > coordLen)
        {
            throw new ArgumentException($"ECDSA point coordinates must be at most {coordLen} bytes.");
        }

        var point = new byte[1 + (2 * coordLen)];
        point[0] = 0x04;
        CopyLeftPadded(x, point.AsSpan(1, coordLen));
        CopyLeftPadded(y, point.AsSpan(1 + coordLen, coordLen));
        return point;
    }

    private static int GetUnsignedBitLength(ReadOnlySpan<byte> unsignedBigEndian)
    {
        var stripped = StripLeadingZeros(unsignedBigEndian);
        if (stripped.Length == 0 || (stripped.Length == 1 && stripped[0] == 0))
        {
            return 0;
        }

        var topBits = 0;
        var leading = stripped[0];
        while (leading != 0)
        {
            topBits++;
            leading >>= 1;
        }

        return ((stripped.Length - 1) * 8) + topBits;
    }

    private static ReadOnlySpan<byte> StripLeadingZeros(ReadOnlySpan<byte> bytes)
    {
        var i = 0;
        while (i < bytes.Length - 1 && bytes[i] == 0)
        {
            i++;
        }

        return bytes.Slice(i);
    }

    private static byte[] AllocateLeftPadded(ReadOnlySpan<byte> source, int targetLength)
    {
        var result = new byte[targetLength];
        CopyLeftPadded(source, result);
        return result;
    }

    private static void CopyLeftPadded(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        destination.Clear();
        source.CopyTo(destination.Slice(destination.Length - source.Length));
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static void ClearBuffers(params byte[]?[] buffers)
    {
        foreach (var buffer in buffers)
        {
            if (buffer is not null)
            {
                SecureMemoryOperations.SecureClear(buffer);
            }
        }
    }
}
