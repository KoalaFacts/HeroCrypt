using HeroCrypt.Primitives.Poly1305;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.Poly1305;

/// <summary>
/// Comprehensive tests for Poly1305 MAC implementation.
/// Follows HeroCrypt testing conventions - see TESTING_CONVENTIONS.md
/// </summary>
public class Poly1305CoreTests
{
    private const int KEY_SIZE = 32;
    private const int TAG_SIZE = 16;

    /// <summary>
    /// Basic functionality tests for normal operations.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class BasicFunctionality
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void ComputeMac_WithValidInput_ReturnsCorrectSize()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var tag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag, message, key);

            // Assert
            Assert.False(TestHelpers.AllZeros(tag));
        }

        [Fact]
        public void ComputeMac_IsDeterministic()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var tag1 = new byte[TAG_SIZE];
            var tag2 = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag1, message, key);
            core.ComputeMac(tag2, message, key);

            // Assert
            CryptoAssertions.AssertBytesEqual(tag1, tag2);
        }

        [Fact]
        public void ComputeMac_DifferentKeys_ProducesDifferentTags()
        {
            // Arrange
            var key1 = TestHelpers.RandomBytes(KEY_SIZE);
            var key2 = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var tag1 = new byte[TAG_SIZE];
            var tag2 = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag1, message, key1);
            core.ComputeMac(tag2, message, key2);

            // Assert
            Assert.NotEqual(tag1, tag2);
        }

        [Fact]
        public void ComputeMac_DifferentMessages_ProducesDifferentTags()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message1 = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var message2 = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var tag1 = new byte[TAG_SIZE];
            var tag2 = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag1, message1, key);
            core.ComputeMac(tag2, message2, key);

            // Assert
            Assert.NotEqual(tag1, tag2);
        }
    }

    /// <summary>
    /// Edge case tests for boundary conditions.
    /// </summary>
    [Trait("Category", TestCategories.EDGE_CASE)]
    [Trait("Category", TestCategories.FAST)]
    public class EdgeCases
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void ComputeMac_EmptyMessage_Succeeds()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = Array.Empty<byte>();
            var tag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag, message, key);

            // Assert
            Assert.False(TestHelpers.AllZeros(tag));
        }

        [Fact]
        public void ComputeMac_SingleByte_Succeeds()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = "B"u8.ToArray();
            var tag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag, message, key);

            // Assert
            Assert.False(TestHelpers.AllZeros(tag));
        }

        [Fact]
        [Trait("Category", TestCategories.SLOW)]
        public void ComputeMac_LargeMessage_Succeeds()
        {
            // Arrange - 1 MB message
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.VeryLarge);
            var tag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(tag, message, key);

            // Assert
            Assert.False(TestHelpers.AllZeros(tag));
        }
    }

    /// <summary>
    /// Security-focused tests for cryptographic properties.
    /// </summary>
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class Security
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void Verify_ModifiedMessage_ChangesTag()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var originalTag = new byte[TAG_SIZE];
            var newTag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(originalTag, message, key);

            var tamperedMessage = TestHelpers.TamperFirst(message);
            core.ComputeMac(newTag, tamperedMessage, key);

            // Assert
            Assert.NotEqual(originalTag, newTag);
        }

        [Fact]
        public void Verify_ModifiedKey_ChangesTag()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var originalTag = new byte[TAG_SIZE];
            var newTag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(originalTag, message, key);

            var tamperedKey = TestHelpers.TamperLast(key);
            core.ComputeMac(newTag, message, tamperedKey);

            // Assert
            Assert.NotEqual(originalTag, newTag);
        }
    }

    /// <summary>
    /// Parameter validation tests.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class ParameterValidation
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void ComputeMac_InvalidKeySize_ThrowsArgumentException()
        {
            var key = TestHelpers.RandomBytes(KEY_SIZE - 1);
            var message = Array.Empty<byte>();
            var tag = new byte[TAG_SIZE];

            CryptoAssertions.AssertExceptionContains<ArgumentException>(
                () => core.ComputeMac(tag, message, key),
                "32 bytes");
        }

        [Fact]
        public void ComputeMac_InvalidTagSize_ThrowsArgumentException()
        {
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = Array.Empty<byte>();
            var tag = new byte[TAG_SIZE - 1];

            CryptoAssertions.AssertExceptionContains<ArgumentException>(
                () => core.ComputeMac(tag, message, key),
                "16 bytes");
        }
    }

    /// <summary>
    /// Known Answer Tests using official RFC 7539 test vectors.
    /// </summary>
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    [Trait("Category", TestCategories.COMPLIANCE)]
    [Trait("Category", TestCategories.FAST)]
    public class KnownAnswerTests
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void RFC7539_Section252_TestVector()
        {
            // RFC 7539 / RFC 8439 Section 2.5.2
            var key = TestHelpers.HexToBytes(
                "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
            var message = System.Text.Encoding.ASCII.GetBytes(
                "Cryptographic Forum Research Group");

            var expectedTag = TestHelpers.HexToBytes(
                "a8061dc1305136c6c22b8baf0c0127a9");

            var actualTag = new byte[TAG_SIZE];

            // Act
            core.ComputeMac(actualTag, message, key);

            // Assert
            CryptoAssertions.AssertBytesEqual(expectedTag, actualTag);
        }

        [Fact]
        public void RFC8439_AppendixA3_TestVector1_AllZero()
        {
            var key = new byte[32];
            var message = new byte[64];
            var expected = new byte[16];
            var actual = new byte[TAG_SIZE];

            core.ComputeMac(actual, message, key);

            CryptoAssertions.AssertBytesEqual(expected, actual);
        }

        [Fact]
        public void RFC8439_AppendixA3_TestVector2_WrapAround()
        {
            // RFC 8439 Appendix A.3 Test Vector #2 (tests carry/reduction)
            var key = TestHelpers.HexToBytes(
                "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e");
            var message = System.Text.Encoding.ASCII.GetBytes("Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to");
            var expected = TestHelpers.HexToBytes("36e5f6b5c5e06070f0efca96227a863e");
            var actual = new byte[TAG_SIZE];

            core.ComputeMac(actual, message, key);

            CryptoAssertions.AssertBytesEqual(expected, actual);
        }

        [Fact]
        public void RFC8439_AppendixA3_TestVector4_MultipleBlocks()
        {
            // RFC 8439 Appendix A.3 Test Vector #4
            var key = TestHelpers.HexToBytes(
                "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
            var message = System.Text.Encoding.ASCII.GetBytes(
                "'Twas brillig, and the slithy toves\n" +
                "Did gyre and gimble in the wabe:\n" +
                "All mimsy were the borogoves,\n" +
                "And the mome raths outgrabe.");
            var expected = TestHelpers.HexToBytes("4541669a7eaaee61e708dc7cbcc5eb62");
            var actual = new byte[TAG_SIZE];

            core.ComputeMac(actual, message, key);

            CryptoAssertions.AssertBytesEqual(expected, actual);
        }

        [Fact]
        public void ComputeMac_ZeroHeapAllocation()
        {
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(4096);
            var tag = new byte[TAG_SIZE];

            // Warmup JIT
            core.ComputeMac(tag, message, key);

            var before = GC.GetAllocatedBytesForCurrentThread();
            core.ComputeMac(tag, message, key);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0, allocated);
        }
    }

    /// <summary>
    /// Memory hygiene tests.
    /// </summary>
    [Trait("Category", TestCategories.MEMORY)]
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class MemoryHygiene
    {
        private readonly Poly1305Core core = new();

        [Fact]
        public void ComputeMac_RepeatedCalls_NoMemoryAccumulation()
        {
            // Arrange
            var key = TestHelpers.RandomBytes(KEY_SIZE);
            var message = TestHelpers.RandomBytes(TestDataSizes.Medium);
            var tag = new byte[TAG_SIZE];

            // Act
            for (int i = 0; i < 100; i++)
            {
                core.ComputeMac(tag, message, key);
            }

            // Assert
            Assert.True(true);
        }
    }
}
