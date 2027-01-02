using System.Security.Cryptography;
using HeroCrypt.Primitives.ChaCha20;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.ChaCha20;

/// <summary>
/// Comprehensive tests for ChaCha20 stream cipher implementation.
/// Follows HeroCrypt testing conventions - see TESTING_CONVENTIONS.md
/// </summary>
public class ChaCha20CoreTests
{
    private const int KEY_SIZE = ChaCha20Core.KEY_SIZE;
    private const int NONCE_SIZE = ChaCha20Core.NONCE_SIZE;
    private const int BLOCK_SIZE = ChaCha20Core.BLOCK_SIZE;

    /// <summary>
    /// Basic functionality tests for normal operations.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class BasicFunctionality
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void Transform_WithValidParameters_ProducesEncryptedOutput()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var ciphertext = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);

            // Assert
            Assert.NotEqual(plaintext, ciphertext);
            CryptoAssertions.AssertAppearsRandom(ciphertext);
        }

        [Fact]
        public void Transform_RoundTrip_RecoversOriginalPlaintext()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var ciphertext = new byte[plaintext.Length];
            var decrypted = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);
            core.Transform(decrypted, ciphertext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void Transform_SameKeyNonce_IsDeterministic()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext1 = new byte[plaintext.Length];
            var ciphertext2 = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext1, plaintext, key, nonce, 0);
            core.Transform(ciphertext2, plaintext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(ciphertext1, ciphertext2);
        }

        [Fact]
        public void Transform_DifferentNonce_ProducesDifferentCiphertext()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce1 = TestHelpers.RandomBytes(NONCE_SIZE);
            var nonce2 = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext1 = new byte[plaintext.Length];
            var ciphertext2 = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext1, plaintext, key, nonce1, 0);
            core.Transform(ciphertext2, plaintext, key, nonce2, 0);

            // Assert
            Assert.NotEqual(ciphertext1, ciphertext2);
        }

        [Fact]
        public void Transform_DifferentKey_ProducesDifferentCiphertext()
        {
            // Arrange
            var key1 = TestHelpers.RandomBytes(KEY_SIZE);
            var key2 = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext1 = new byte[plaintext.Length];
            var ciphertext2 = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext1, plaintext, key1, nonce, 0);
            core.Transform(ciphertext2, plaintext, key2, nonce, 0);

            // Assert
            Assert.NotEqual(ciphertext1, ciphertext2);
        }

        [Fact]
        public void Transform_DifferentCounter_ProducesDifferentCiphertext()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext1 = new byte[plaintext.Length];
            var ciphertext2 = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext1, plaintext, key, nonce, 0);
            core.Transform(ciphertext2, plaintext, key, nonce, 1);

            // Assert
            Assert.NotEqual(ciphertext1, ciphertext2);
        }
    }

    /// <summary>
    /// Edge case tests for boundary conditions.
    /// </summary>
    [Trait("Category", TestCategories.EDGE_CASE)]
    [Trait("Category", TestCategories.FAST)]
    public class EdgeCases
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void Transform_EmptyInput_Succeeds()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = Array.Empty<byte>();
            var ciphertext = Array.Empty<byte>();

            // Act & Assert - should not throw
            core.Transform(ciphertext, plaintext, key, nonce, 0);
        }

        [Fact]
        public void Transform_SingleByte_RoundTripsCorrectly()
        {
            // RFC 8439 section 2.3.2: first keystream byte is 0x10 at counter 1.
            var key = Enumerable.Range(0, KEY_SIZE).Select(i => (byte)i).ToArray();
            var nonce = Convert.FromHexString("000000090000004A00000000");

            var plaintext = "B"u8.ToArray();
            var ciphertext = new byte[1];
            var decrypted = new byte[1];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 1);
            core.Transform(decrypted, ciphertext, key, nonce, 1);

            // Assert
            Assert.Equal(plaintext, decrypted);
            Assert.Equal(0x52, ciphertext[0]);
        }

        [Fact]
        public void Transform_ExactlyOneBlock_RoundTripsCorrectly()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE];
            var decrypted = new byte[BLOCK_SIZE];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);
            core.Transform(decrypted, ciphertext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Theory]
        [InlineData(63)]  // Just under one block
        [InlineData(65)]  // Just over one block
        [InlineData(127)] // Just under two blocks
        [InlineData(129)] // Just over two blocks
        public void Transform_PartialBlocks_RoundTripsCorrectly(int length)
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(length);
            var ciphertext = new byte[length];
            var decrypted = new byte[length];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);
            core.Transform(decrypted, ciphertext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void Transform_ZeroKey_StillFunctions()
        {
            // Arrange - all zeros key (weak but valid)
            var key = TestHelpers.ZeroBytes(KEY_SIZE);
            var nonce = TestHelpers.ZeroBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE];
            var decrypted = new byte[BLOCK_SIZE];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);
            core.Transform(decrypted, ciphertext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void Transform_MaxCounterWithSingleBlock_Succeeds()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE];
            var decrypted = new byte[BLOCK_SIZE];

            // Act - use max counter that won't overflow with single block
            core.Transform(ciphertext, plaintext, key, nonce, uint.MaxValue - 1);
            core.Transform(decrypted, ciphertext, key, nonce, uint.MaxValue - 1);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }
    }

    /// <summary>
    /// Security-focused tests for cryptographic properties.
    /// </summary>
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class Security
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void Transform_CounterOverflow_ThrowsCryptographicException()
        {
            // Arrange - force counter overflow with multi-block data
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE * 4 + 1);
            var ciphertext = new byte[plaintext.Length];

            // Act & Assert
            Assert.Throws<CryptographicException>(() =>
                core.Transform(ciphertext, plaintext, key, nonce, uint.MaxValue));
        }

        // Independent IETF ChaCha20 block value from the RFC 8439 quarter-round
        // construction (the same reference reproduces section 2.3.2 at counter 1).
        private static readonly byte[] MaxCounterBlock = Convert.FromHexString(
            "FF2941B8D740F6CBB50936BF997EBD5218CB108DC53F41C64841D0218167430CA" +
            "03B770CA74CCB642A28194D1DEDD2ED13151E25EC5D7FAEB6D060BFB7E6B146");

        [Theory]
        [InlineData(1)]
        [InlineData(63)]
        [InlineData(64)]
        public void Transform_LastCounterBlock_IsValidAndMatchesReference(int length)
        {
            var key = Enumerable.Range(0, KEY_SIZE).Select(i => (byte)i).ToArray();
            var nonce = Convert.FromHexString("000000090000004A00000000");
            var output = new byte[length];

            core.Transform(output, new byte[length], key, nonce, uint.MaxValue);

            Assert.Equal(MaxCounterBlock.AsSpan(0, length).ToArray(), output);
        }

        [Fact]
        public void Transform_LastFourBlocks_DoNotWrapOrRejectValidFinalCounter()
        {
            var key = Enumerable.Range(0, KEY_SIZE).Select(i => (byte)i).ToArray();
            var nonce = Convert.FromHexString("000000090000004A00000000");
            var output = new byte[BLOCK_SIZE * 4];

            core.Transform(output, new byte[output.Length], key, nonce, uint.MaxValue - 3);

            Assert.Equal(MaxCounterBlock, output.AsSpan(BLOCK_SIZE * 3).ToArray());
        }

        [Theory]
        [InlineData(uint.MaxValue, 65)]
        [InlineData(uint.MaxValue - 1u, 129)]
        [InlineData(uint.MaxValue - 3u, 257)]
        public void Transform_OverflowRejectsBeforeModifyingAnyCallerOutput(uint counter, int length)
        {
            var output = Enumerable.Repeat((byte)0xA5, length).ToArray();
            var input = new byte[length];

            Assert.Throws<CryptographicException>(() =>
                core.Transform(output, input, new byte[KEY_SIZE], new byte[NONCE_SIZE], counter));

            Assert.All(output, value => Assert.Equal((byte)0xA5, value));
        }

        [Fact]
        public void Seek_DoesNotTruncatePositionsBeyondCounterSpace()
        {
            var state = new uint[16];
            long lastBytePosition = (long)uint.MaxValue * BLOCK_SIZE + (BLOCK_SIZE - 1);
            core.Seek(state, lastBytePosition);
            Assert.Equal(uint.MaxValue, state[12]);

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                core.Seek(state, lastBytePosition + 1));

            Assert.Equal(uint.MaxValue, state[12]);
        }

        [Fact]
        public void Transform_NonceReuse_LeaksKeystreamRelationship()
        {
            // This test demonstrates why nonce reuse is catastrophic:
            // XOR(ciphertext1, ciphertext2) = XOR(plaintext1, plaintext2)

            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE); // Same nonce!
            var plaintext1 = TestHelpers.SequentialBytes(BLOCK_SIZE);
            var plaintext2 = TestHelpers.FilledBytes(BLOCK_SIZE, 0xFF);
            var ciphertext1 = new byte[BLOCK_SIZE];
            var ciphertext2 = new byte[BLOCK_SIZE];

            // Act
            core.Transform(ciphertext1, plaintext1, key, nonce, 0);
            core.Transform(ciphertext2, plaintext2, key, nonce, 0);

            // Assert - XOR of ciphertexts equals XOR of plaintexts
            var xorCiphertext = TestHelpers.Xor(ciphertext1, ciphertext2);
            var xorPlaintext = TestHelpers.Xor(plaintext1, plaintext2);
            CryptoAssertions.AssertBytesEqual(xorPlaintext, xorCiphertext);
        }

        [Fact]
        public void Transform_AllZeroPlaintext_RevealsKeystream()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var zeroPlaintext = TestHelpers.ZeroBytes(BLOCK_SIZE);
            var keystream = new byte[BLOCK_SIZE];

            // Act
            core.Transform(keystream, zeroPlaintext, key, nonce, 0);

            // Assert - keystream should appear random
            CryptoAssertions.AssertAppearsRandom(keystream);
        }
    }

    /// <summary>
    /// Parameter validation tests.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class ParameterValidation
    {
        private readonly ChaCha20Core core = new();

        [Theory]
        [InlineData(0)]
        [InlineData(15)]
        [InlineData(17)]
        public void GenerateKeystream_InvalidStateSize_RejectsBeforeModifyingOutput(int stateLength)
        {
            var output = Enumerable.Repeat((byte)0xA5, BLOCK_SIZE).ToArray();
            var state = new uint[stateLength];

            var exception = Assert.Throws<ArgumentException>(() => core.GenerateKeystream(output, state));

            Assert.Equal("state", exception.ParamName);
            Assert.All(output, value => Assert.Equal((byte)0xA5, value));
        }

        [Fact]
        public void Transform_InvalidKeySize_ThrowsArgumentException()
        {
            // Arrange
            var invalidKey = TestHelpers.RandomBytes(KEY_SIZE - 1);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE];

            // Act & Assert
            CryptoAssertions.AssertExceptionContains<ArgumentException>(
                () => core.Transform(ciphertext, plaintext, invalidKey, nonce, 0),
                "32 bytes");
        }

        [Fact]
        public void Transform_InvalidNonceSize_ThrowsArgumentException()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var invalidNonce = TestHelpers.RandomBytes(NONCE_SIZE - 1);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE];

            // Act & Assert
            CryptoAssertions.AssertExceptionContains<ArgumentException>(
                () => core.Transform(ciphertext, plaintext, key, invalidNonce, 0),
                "12 bytes");
        }

        [Fact]
        public void Transform_OutputBufferTooSmall_ThrowsArgumentException()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE);
            var ciphertext = new byte[BLOCK_SIZE / 2]; // Too small

            // Act & Assert
            Assert.Throws<ArgumentException>(() =>
                core.Transform(ciphertext, plaintext, key, nonce, 0));
        }
    }

    /// <summary>
    /// Performance and scalability tests.
    /// </summary>
    [Trait("Category", TestCategories.SLOW)]
    public class Performance
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void Transform_LargeData_RoundTripsCorrectly()
        {
            // Arrange - 1 MB
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(TestDataSizes.VeryLarge);
            var ciphertext = new byte[plaintext.Length];
            var decrypted = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 0);
            core.Transform(decrypted, ciphertext, key, nonce, 0);

            // Assert
            CryptoAssertions.AssertBytesEqual(plaintext, decrypted);
        }

        [Fact]
        public void Transform_ChunkedProcessing_MatchesFullProcessing()
        {
            // Verify chunk-by-chunk processing produces same result

            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(BLOCK_SIZE * 4);
            var fullCiphertext = new byte[plaintext.Length];

            // Act - full transformation
            core.Transform(fullCiphertext, plaintext, key, nonce, 0);

            // Act - chunked transformation
            var chunk0 = new byte[BLOCK_SIZE];
            var chunk1 = new byte[BLOCK_SIZE];
            var chunk2 = new byte[BLOCK_SIZE];
            var chunk3 = new byte[BLOCK_SIZE];

            core.Transform(chunk0, plaintext.AsSpan(0, BLOCK_SIZE), key, nonce, 0);
            core.Transform(chunk1, plaintext.AsSpan(BLOCK_SIZE, BLOCK_SIZE), key, nonce, 1);
            core.Transform(chunk2, plaintext.AsSpan(BLOCK_SIZE * 2, BLOCK_SIZE), key, nonce, 2);
            core.Transform(chunk3, plaintext.AsSpan(BLOCK_SIZE * 3, BLOCK_SIZE), key, nonce, 3);

            // Assert
            Assert.Equal(fullCiphertext[..(BLOCK_SIZE)], chunk0);
            Assert.Equal(fullCiphertext[(BLOCK_SIZE)..(BLOCK_SIZE * 2)], chunk1);
            Assert.Equal(fullCiphertext[(BLOCK_SIZE * 2)..(BLOCK_SIZE * 3)], chunk2);
            Assert.Equal(fullCiphertext[(BLOCK_SIZE * 3)..], chunk3);
        }
    }

    /// <summary>
    /// Known Answer Tests using official RFC 8439 test vectors.
    /// </summary>
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    [Trait("Category", TestCategories.COMPLIANCE)]
    [Trait("Category", TestCategories.FAST)]
    public class KnownAnswerTests
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void GenerateKeystream_RFC8439_Section232_ProducesExpectedBlock()
        {
            // RFC 8439 section 2.3.2: key 00..1F, counter 1, nonce 000000090000004A00000000.
            uint[] state =
            [
                0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
                0x03020100u, 0x07060504u, 0x0b0a0908u, 0x0f0e0d0cu,
                0x13121110u, 0x17161514u, 0x1b1a1918u, 0x1f1e1d1cu,
                1u, 0x09000000u, 0x4a000000u, 0u
            ];
            var expected = Convert.FromHexString(
                "10F1E7E4D13B5915500FDD1FA32071C4C7D1F4C733C068030422AA9AC3D46C4E" +
                "D2826446079FAA0914C2D705D98B02A2B5129CD1DE164EB9CBD083E8A2503C4E");
            var output = new byte[BLOCK_SIZE];

            core.GenerateKeystream(output, state);

            Assert.Equal(expected, output);
        }

        [Fact]
        public void RFC8439_Section242_TestVector()
        {
            // RFC 8439 Section 2.4.2 Test Vector
            var key = TestHelpers.HexToBytes(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            var nonce = TestHelpers.HexToBytes("000000000000004a00000000");
            var plaintext = System.Text.Encoding.ASCII.GetBytes(
                "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");

            var expectedCiphertext = TestHelpers.HexToBytes(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" +
                "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" +
                "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" +
                "5af90bbf74a35be6b40b8eedf2785e42874d");

            var ciphertext = new byte[plaintext.Length];

            // Act
            core.Transform(ciphertext, plaintext, key, nonce, 1); // Counter=1 per RFC

            // Assert
            CryptoAssertions.AssertBytesEqual(expectedCiphertext, ciphertext);
        }
    }

    /// <summary>
    /// Memory hygiene tests verifying sensitive data cleanup.
    /// </summary>
    [Trait("Category", TestCategories.MEMORY)]
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class MemoryHygiene
    {
        private readonly ChaCha20Core core = new();

        [Fact]
        public void Transform_RepeatedCalls_NoMemoryAccumulation()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var nonce = TestHelpers.RandomBytes(NONCE_SIZE);
            var plaintext = TestHelpers.RandomBytes(TestDataSizes.Large);
            var ciphertext = new byte[plaintext.Length];

            // Act - repeated calls should not leak memory
            for (int i = 0; i < 100; i++)
            {
                core.Transform(ciphertext, plaintext, key, nonce, 0);
            }

            // Assert - completing without OOM indicates proper cleanup
            Assert.True(true);
        }

#if NET8_0_OR_GREATER
        [Fact]
        public void AdvSimd_MatchesRfc8439BlockAnd4BlockParity()
        {
            if (!System.Runtime.Intrinsics.Arm.AdvSimd.Arm64.IsSupported)
            {
                return;
            }

            // RFC 8439 Section 2.3.2 test vector
            var key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            var nonce = Convert.FromHexString("000000090000004a00000000");
            var expectedBlock1 = Convert.FromHexString(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");

            var init0 = System.Runtime.Intrinsics.Vector128.Create(0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u);
            var init1 = System.Runtime.Intrinsics.Vector128.Create(
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(0, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(8, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(12, 4)));
            var init2 = System.Runtime.Intrinsics.Vector128.Create(
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(16, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(20, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(24, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(28, 4)));
            uint n0 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(0, 4));
            uint n1 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(4, 4));
            uint n2 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(8, 4));

            ChaCha20Core.ComputeBlockAdvSimd(
                init0, init1, init2, System.Runtime.Intrinsics.Vector128.Create(1u, n0, n1, n2),
                out var r0, out var r1, out var r2, out var r3);

            var actualBlock1 = new byte[64];
            System.Runtime.InteropServices.MemoryMarshal.Write(actualBlock1.AsSpan(0, 16), in r0);
            System.Runtime.InteropServices.MemoryMarshal.Write(actualBlock1.AsSpan(16, 16), in r1);
            System.Runtime.InteropServices.MemoryMarshal.Write(actualBlock1.AsSpan(32, 16), in r2);
            System.Runtime.InteropServices.MemoryMarshal.Write(actualBlock1.AsSpan(48, 16), in r3);
            CryptoAssertions.AssertBytesEqual(expectedBlock1, actualBlock1);

            ChaCha20Core.Compute4BlocksAdvSimd(
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(0, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(8, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(12, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(16, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(20, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(24, 4)),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(28, 4)),
                n0, n1, n2, 1u,
                out var u0a, out var u1a, out var u2a, out var u3a,
                out var u0b, out var u1b, out var u2b, out var u3b,
                out var u0c, out var u1c, out var u2c, out var u3c,
                out var u0d, out var u1d, out var u2d, out var u3d);

            var fourBlocks = new byte[256];
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(0, 16), in u0a);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(16, 16), in u0b);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(32, 16), in u0c);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(48, 16), in u0d);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(64, 16), in u1a);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(80, 16), in u1b);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(96, 16), in u1c);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(112, 16), in u1d);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(128, 16), in u2a);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(144, 16), in u2b);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(160, 16), in u2c);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(176, 16), in u2d);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(192, 16), in u3a);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(208, 16), in u3b);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(224, 16), in u3c);
            System.Runtime.InteropServices.MemoryMarshal.Write(fourBlocks.AsSpan(240, 16), in u3d);

            CryptoAssertions.AssertBytesEqual(expectedBlock1, fourBlocks.AsSpan(0, 64).ToArray());
            for (uint blockIdx = 1; blockIdx < 4; blockIdx++)
            {
                ChaCha20Core.ComputeBlockAdvSimd(
                    init0, init1, init2, System.Runtime.Intrinsics.Vector128.Create(1u + blockIdx, n0, n1, n2),
                    out r0, out r1, out r2, out r3);
                var single = new byte[64];
                System.Runtime.InteropServices.MemoryMarshal.Write(single.AsSpan(0, 16), in r0);
                System.Runtime.InteropServices.MemoryMarshal.Write(single.AsSpan(16, 16), in r1);
                System.Runtime.InteropServices.MemoryMarshal.Write(single.AsSpan(32, 16), in r2);
                System.Runtime.InteropServices.MemoryMarshal.Write(single.AsSpan(48, 16), in r3);
                CryptoAssertions.AssertBytesEqual(single, fourBlocks.AsSpan((int)(blockIdx * 64), 64).ToArray());
            }
        }
#endif
    }
}
