using System.Security.Cryptography;
using HeroCrypt.Primitives.AesCfb;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.AesCfb;

/// <summary>
/// Comprehensive tests for <see cref="AesCfbCore"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class AesCfbCoreTests
{
    private readonly AesCfbCore core = new();

    [Fact]
    public void Encrypt_Aes128_MatchesNistSp80038ACfb128Vector()
    {
        // NIST SP 800-38A Section F.3.13 (CFB128-AES128.Encrypt)
        var key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        var iv = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var plaintext = Convert.FromHexString(
            "6bc1bee22e409f96e93d7e117393172a" +
            "ae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52ef" +
            "f69f2445df4f9b17ad2b417be66c3710");
        var expected = Convert.FromHexString(
            "3b3fd92eb72dad20333449f8e83cfb4a" +
            "c8a64537a0b3a93fcde3cdad9f1ce58b" +
            "26751f67a3cbb140b1808cf187a4f4df" +
            "c04b05357c5d1c0eeac4c66f9ff7f2e6");

        var ciphertext = core.Encrypt(plaintext, key, iv);
        var decrypted = core.Decrypt(ciphertext, key, iv);

        CryptoAssertions.AssertBytesEqual(expected, ciphertext);
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_Aes192_MatchesNistSp80038ACfb128Vector()
    {
        // NIST SP 800-38A Section F.3.15 (CFB128-AES192.Encrypt)
        var key = Convert.FromHexString("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
        var iv = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var plaintext = Convert.FromHexString(
            "6bc1bee22e409f96e93d7e117393172a" +
            "ae2d8a571e03ac9c9eb76fac45af8e51");
        var expected = Convert.FromHexString(
            "cdc80d6fddf18cab34c25909c99a4174" +
            "67ce7f7f81173621961a2b70171d3d7a");

        var ciphertext = core.Encrypt(plaintext, key, iv);
        var decrypted = core.Decrypt(ciphertext, key, iv);

        CryptoAssertions.AssertBytesEqual(expected, ciphertext);
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_Aes256_MatchesNistSp80038ACfb128Vector()
    {
        // NIST SP 800-38A Section F.3.17 (CFB128-AES256.Encrypt)
        var key = Convert.FromHexString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        var iv = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var plaintext = Convert.FromHexString(
            "6bc1bee22e409f96e93d7e117393172a" +
            "ae2d8a571e03ac9c9eb76fac45af8e51");
        var expected = Convert.FromHexString(
            "dc7e84bfda79164b7ecd8486985d3860" +
            "39ffed143b28b1c832113c6331e5407b");

        var ciphertext = core.Encrypt(plaintext, key, iv);
        var decrypted = core.Decrypt(ciphertext, key, iv);

        CryptoAssertions.AssertBytesEqual(expected, ciphertext);
        CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(47)]
    [InlineData(128)]
    public void EncryptDecrypt_SpanAndArrayOverloads_RoundTrip(int length)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(AesCfbCore.BlockSize);
        var plaintext = RandomNumberGenerator.GetBytes(length);

        var ctArray = core.Encrypt(plaintext, key, iv);
        var ctSpan = core.Encrypt(plaintext.AsSpan(), key.AsSpan(), iv.AsSpan());
        Assert.Equal(length, ctArray.Length);
        CryptoAssertions.AssertBytesEqual(ctArray, ctSpan);

        var ptArray = core.Decrypt(ctArray, key, iv);
        var ptSpan = core.Decrypt(ctSpan.AsSpan(), key.AsSpan(), iv.AsSpan());
        CryptoAssertions.AssertBytesEqual(plaintext, ptArray);
        CryptoAssertions.AssertBytesEqual(plaintext, ptSpan);
    }

    [Fact]
    public void EncryptDecrypt_InvalidIvOrNullArgs_Throw()
    {
        var key = new byte[16];
        var iv = new byte[16];
        var data = new byte[8];

        Assert.Throws<ArgumentException>(() => core.Encrypt(data, key, new byte[15]));
        Assert.Throws<ArgumentException>(() => core.Decrypt(data, key, new byte[17]));
        Assert.Throws<ArgumentException>(() => core.Encrypt(data.AsSpan(), key.AsSpan(), new byte[12].AsSpan()));
        Assert.Throws<ArgumentException>(() => core.Decrypt(data.AsSpan(), key.AsSpan(), new byte[12].AsSpan()));
        Assert.Throws<ArgumentNullException>(() => core.Encrypt(null!, key, iv));
        Assert.Throws<ArgumentNullException>(() => core.Encrypt(data, null!, iv));
        Assert.Throws<ArgumentNullException>(() => core.Encrypt(data, key, null!));
        Assert.Throws<ArgumentNullException>(() => core.Decrypt(null!, key, iv));
        Assert.Throws<ArgumentNullException>(() => core.Decrypt(data, null!, iv));
        Assert.Throws<ArgumentNullException>(() => core.Decrypt(data, key, null!));
    }
}
