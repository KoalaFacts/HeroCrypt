using HeroCrypt.Hardware;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Tests for PGP algorithm ID mappings, hardware capability detection, PKCS#1 padding checks, and facade symmetry.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class PgpAlgorithmIdTests
{
    [Fact]
    public void SignatureAlgorithm_ForwardAndCanonicalReverseMappings_AreDeterministic()
    {
        Assert.Equal((byte)1, SignatureAlgorithm.RsaSha256.GetPgpId());
        Assert.Equal((byte)1, SignatureAlgorithm.RsaSha384.GetPgpId());
        Assert.Equal((byte)1, SignatureAlgorithm.RsaSha512.GetPgpId());
        Assert.Equal((byte)1, SignatureAlgorithm.RsaPssSha256.GetPgpId());
        Assert.Equal((byte)1, SignatureAlgorithm.RsaPssSha384.GetPgpId());
        Assert.Equal((byte)1, SignatureAlgorithm.RsaPssSha512.GetPgpId());
        Assert.Equal((byte)19, SignatureAlgorithm.EcdsaP256Sha256.GetPgpId());
        Assert.Equal((byte)19, SignatureAlgorithm.EcdsaP384Sha384.GetPgpId());
        Assert.Equal((byte)19, SignatureAlgorithm.EcdsaP521Sha512.GetPgpId());
        Assert.Equal((byte)27, SignatureAlgorithm.Ed25519.GetPgpId());
        Assert.Equal((byte)28, SignatureAlgorithm.Ed448.GetPgpId());

        Assert.Equal(SignatureAlgorithm.RsaSha256, ExtensionsToPgpAlgorithmId.GetSignatureAlgorithmByPgpId(1));
        Assert.Equal(SignatureAlgorithm.EcdsaP256Sha256, ExtensionsToPgpAlgorithmId.GetSignatureAlgorithmByPgpId(19));
        Assert.Equal(SignatureAlgorithm.Ed25519, ExtensionsToPgpAlgorithmId.GetSignatureAlgorithmByPgpId(27));
        Assert.Equal(SignatureAlgorithm.Ed448, ExtensionsToPgpAlgorithmId.GetSignatureAlgorithmByPgpId(28));
        Assert.False(ExtensionsToPgpAlgorithmId.TryGetSignatureAlgorithmByPgpId(255, out _));
    }

    [Fact]
    public void HashingSymmetricCompressionAead_RoundTripExpectedIds()
    {
        Assert.Equal((byte)8, HashingAlgorithm.Sha256.GetPgpId());
        Assert.Equal(HashingAlgorithm.Sha256, ExtensionsToPgpAlgorithmId.GetHashingAlgorithmByPgpId(8));
        Assert.Equal((byte)9, SymmetricCipherAlgorithm.Aes256.GetPgpId());
        Assert.Equal(SymmetricCipherAlgorithm.Aes256, ExtensionsToPgpAlgorithmId.GetSymmetricCipherAlgorithmByPgpId(9));
        Assert.Equal((byte)2, CompressionAlgorithm.Zlib.GetPgpId());
        Assert.Equal(CompressionAlgorithm.Zlib, ExtensionsToPgpAlgorithmId.GetCompressionAlgorithmByPgpId(2));
        Assert.Equal((byte)3, AeadAlgorithm.Gcm.GetPgpId());
        Assert.Equal(AeadAlgorithm.Gcm, ExtensionsToPgpAlgorithmId.GetAeadAlgorithmByPgpId(3));
    }

    [Fact]
    public void HardwareAccelerationDetector_GetCapabilities_ReturnsValidSummary()
    {
        var capabilities = HardwareAccelerationDetector.GetCapabilities();
        Assert.NotNull(capabilities);
        Assert.True(capabilities.ProcessorCount > 0);
        Assert.NotEmpty(capabilities.ToString());
    }

    [Fact]
    public void ConstantTimeOperations_ValidatePkcs1Padding_EnforcesType1FFAndNonNegativeLength()
    {
        byte[] validType1 = [0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xAA, 0xBB];
        Assert.Equal((byte)1, ConstantTimeOperations.ValidatePkcs1Padding(validType1, 2));
        Assert.Equal((byte)0, ConstantTimeOperations.ValidatePkcs1Padding(validType1, -1));

        byte[] invalidType1 = [0x00, 0x01, 0xFF, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xAA, 0xBB];
        Assert.Equal((byte)0, ConstantTimeOperations.ValidatePkcs1Padding(invalidType1, 2));

        byte[] validType2 = [0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0xAA, 0xBB];
        Assert.Equal((byte)1, ConstantTimeOperations.ValidatePkcs1Padding(validType2, 2));
    }

    [Fact]
    public void HeroCryptBuilder_ExposesAesGcmAndXEdDsa()
    {
        using var aesGcm = HeroCryptBuilder.AesGcm();
        using var xeddsa = HeroCryptBuilder.XEdDsa();
        Assert.NotNull(aesGcm);
        Assert.NotNull(xeddsa);
    }
}
