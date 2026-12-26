using System.Collections.Concurrent;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Poly1305;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Tests for <see cref="SecurityPolicy"/> and <see cref="SecurityPolicyOptions"/>.
/// </summary>
public class SecurityPolicyTests
{
    public class PublicApiCompatibilityTests
    {
        [Fact]
        public void ExistingFactoryAndBalloonOverloadsRemainAvailable()
        {
            Assert.NotNull(typeof(Ed25519Builder).GetMethod(nameof(Ed25519Builder.Create), Type.EmptyTypes));
            Assert.NotNull(typeof(Secp256k1Builder).GetMethod(nameof(Secp256k1Builder.Create), Type.EmptyTypes));
            Assert.NotNull(typeof(BalloonHashing).GetMethod(nameof(BalloonHashing.Hash),
            [
                typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>),
                typeof(int), typeof(int), typeof(int), typeof(HashAlgorithmName?)
            ]));
        }
    }

    /// <summary>
    /// Thread safety tests for SecurityPolicy.
    /// Verifies that AsyncLocal-based scoping works correctly across parallel execution contexts.
    /// </summary>
    [Trait("Category", TestCategories.THREAD_SAFETY)]
    public class ThreadSafetyTests
    {
        private const int ConcurrentOperations = 100;
        private const int ThreadCount = 10;

        [Fact]
        public void Override_InParallelThreads_EachThreadSeesOwnValue()
        {
            // Arrange
            var results = new ConcurrentDictionary<int, SecurityLevel>();
            var levels = new[]
            {
                SecurityLevel.None,
                SecurityLevel.Standard,
                SecurityLevel.Strict,
                SecurityLevel.Compliance
            };

            // Act - Each thread overrides to a different level
            Parallel.For(0, ConcurrentOperations, new ParallelOptions { MaxDegreeOfParallelism = ThreadCount }, i =>
            {
                var expectedLevel = levels[i % levels.Length];
                using (SecurityPolicy.Override(expectedLevel))
                {
                    // Small delay to increase chance of interleaving
                    Thread.SpinWait(100);

                    // Each thread should see its own override, not another thread's
                    results[i] = SecurityPolicy.Current;
                }
            });

            // Assert - Each thread saw its assigned level
            for (int i = 0; i < ConcurrentOperations; i++)
            {
                var expectedLevel = levels[i % levels.Length];
                Assert.Equal(expectedLevel, results[i]);
            }
        }

        [Fact]
        public void Override_DoesNotLeakBetweenThreads()
        {
            // Arrange
            var beforeOverride = new ConcurrentBag<SecurityLevel>();
            var duringOverride = new ConcurrentBag<SecurityLevel>();
            var afterOverride = new ConcurrentBag<SecurityLevel>();
            var barrier = new Barrier(ThreadCount);

            // Act
            Parallel.For(0, ThreadCount, new ParallelOptions { MaxDegreeOfParallelism = ThreadCount }, i =>
            {
                // Capture before any override
                beforeOverride.Add(SecurityPolicy.Current);

                barrier.SignalAndWait(); // Sync all threads

                if (i == 0)
                {
                    // Only thread 0 overrides
                    using (SecurityPolicy.Override(SecurityLevel.Compliance))
                    {
                        duringOverride.Add(SecurityPolicy.Current);
                        barrier.SignalAndWait(); // Let other threads check
                        barrier.SignalAndWait(); // Wait for others to finish checking
                    }
                }
                else
                {
                    barrier.SignalAndWait(); // Wait for thread 0 to set override
                    // Other threads should NOT see thread 0's override
                    duringOverride.Add(SecurityPolicy.Current);
                    barrier.SignalAndWait(); // Signal done checking
                }

                afterOverride.Add(SecurityPolicy.Current);
            });

            // Assert
            // Thread 0 should have seen Compliance, others should have seen Standard (default)
            Assert.Contains(SecurityLevel.Compliance, duringOverride);
            Assert.Equal(1, duringOverride.Count(l => l == SecurityLevel.Compliance));
            Assert.Equal(ThreadCount - 1, duringOverride.Count(l => l == SecurityLevel.Standard));
        }

        [Fact]
        public void NestedOverrides_InParallelThreads_WorkCorrectly()
        {
            // Arrange
            var outerResults = new ConcurrentDictionary<int, SecurityLevel>();
            var innerResults = new ConcurrentDictionary<int, SecurityLevel>();
            var afterInnerResults = new ConcurrentDictionary<int, SecurityLevel>();

            // Act
            Parallel.For(0, ConcurrentOperations, new ParallelOptions { MaxDegreeOfParallelism = ThreadCount }, i =>
            {
                using (SecurityPolicy.Override(SecurityLevel.Strict))
                {
                    outerResults[i] = SecurityPolicy.Current;

                    using (SecurityPolicy.Override(SecurityLevel.Compliance))
                    {
                        innerResults[i] = SecurityPolicy.Current;
                    }

                    // After inner scope, should be back to outer level
                    afterInnerResults[i] = SecurityPolicy.Current;
                }
            });

            // Assert - All operations should have consistent results
            Assert.All(outerResults.Values, level => Assert.Equal(SecurityLevel.Strict, level));
            Assert.All(innerResults.Values, level => Assert.Equal(SecurityLevel.Compliance, level));
            Assert.All(afterInnerResults.Values, level => Assert.Equal(SecurityLevel.Strict, level));
        }

        [Fact]
        public async Task Override_FlowsCorrectlyThroughAsyncAwaitAsync()
        {
            // Arrange & Act
            SecurityLevel beforeAsync;
            SecurityLevel duringAsync;
            SecurityLevel afterAwait;

            using (SecurityPolicy.Override(SecurityLevel.Compliance))
            {
                beforeAsync = SecurityPolicy.Current;

                await Task.Delay(10, TestContext.Current.CancellationToken); // Cross async boundary

                duringAsync = SecurityPolicy.Current;
            }

            afterAwait = SecurityPolicy.Current;

            // Assert - AsyncLocal should flow through await
            Assert.Equal(SecurityLevel.Compliance, beforeAsync);
            Assert.Equal(SecurityLevel.Compliance, duringAsync);
            Assert.Equal(SecurityLevel.Standard, afterAwait); // Back to default
        }

        [Fact]
        public async Task Override_InParallelAsyncTasks_EachTaskSeesOwnValueAsync()
        {
            // Arrange
            var results = new ConcurrentDictionary<int, SecurityLevel>();
            var levels = new[]
            {
                SecurityLevel.None,
                SecurityLevel.Standard,
                SecurityLevel.Strict,
                SecurityLevel.Compliance
            };

            // Act
            var tasks = Enumerable.Range(0, ConcurrentOperations).Select(async i =>
            {
                var expectedLevel = levels[i % levels.Length];
                using (SecurityPolicy.Override(expectedLevel))
                {
                    await Task.Delay(Random.Shared.Next(1, 10)); // Random delay
                    results[i] = SecurityPolicy.Current;
                }
            });

            await Task.WhenAll(tasks);

            // Assert
            for (int i = 0; i < ConcurrentOperations; i++)
            {
                var expectedLevel = levels[i % levels.Length];
                Assert.Equal(expectedLevel, results[i]);
            }
        }

        [Fact]
        public void WithLevel_InParallelThreads_EachThreadSeesOwnValue()
        {
            // Arrange
            var results = new ConcurrentDictionary<int, SecurityLevel>();
            var levels = new[]
            {
                SecurityLevel.None,
                SecurityLevel.Standard,
                SecurityLevel.Strict,
                SecurityLevel.Compliance
            };

            // Act
            Parallel.For(0, ConcurrentOperations, new ParallelOptions { MaxDegreeOfParallelism = ThreadCount }, i =>
            {
                var expectedLevel = levels[i % levels.Length];
                SecurityPolicy.WithLevel(expectedLevel, () =>
                {
                    Thread.SpinWait(100);
                    results[i] = SecurityPolicy.Current;
                });
            });

            // Assert
            for (int i = 0; i < ConcurrentOperations; i++)
            {
                var expectedLevel = levels[i % levels.Length];
                Assert.Equal(expectedLevel, results[i]);
            }
        }

        [Fact]
        public void WithLevelFunc_InParallelThreads_ReturnsCorrectValues()
        {
            // Arrange
            var results = new ConcurrentDictionary<int, (SecurityLevel seen, int computed)>();

            // Act
            Parallel.For(0, ConcurrentOperations, new ParallelOptions { MaxDegreeOfParallelism = ThreadCount }, i =>
            {
                var level = (SecurityLevel)(i % 4);
                var result = SecurityPolicy.WithLevel(level, () =>
                {
                    Thread.SpinWait(100);
                    return (SecurityPolicy.Current, i * 2);
                });
                results[i] = result;
            });

            // Assert
            for (int i = 0; i < ConcurrentOperations; i++)
            {
                var expectedLevel = (SecurityLevel)(i % 4);
                Assert.Equal(expectedLevel, results[i].seen);
                Assert.Equal(i * 2, results[i].computed);
            }
        }
    }

    /// <summary>
    /// Tests for SecurityPolicy scope behavior.
    /// </summary>
    public class ScopeTests
    {
        [Fact]
        public void Override_RestoresPreviousLevel_WhenDisposed()
        {
            // Arrange
            var originalLevel = SecurityPolicy.Current;

            // Act
            using (SecurityPolicy.Override(SecurityLevel.Compliance))
            {
                Assert.Equal(SecurityLevel.Compliance, SecurityPolicy.Current);
            }

            // Assert
            Assert.Equal(originalLevel, SecurityPolicy.Current);
        }

        [Fact]
        public void NestedOverrides_RestoreCorrectly()
        {
            // Arrange
            var originalLevel = SecurityPolicy.Current;

            // Act & Assert
            using (SecurityPolicy.Override(SecurityLevel.Strict))
            {
                Assert.Equal(SecurityLevel.Strict, SecurityPolicy.Current);

                using (SecurityPolicy.Override(SecurityLevel.Compliance))
                {
                    Assert.Equal(SecurityLevel.Compliance, SecurityPolicy.Current);

                    using (SecurityPolicy.Override(SecurityLevel.None))
                    {
                        Assert.Equal(SecurityLevel.None, SecurityPolicy.Current);
                    }

                    Assert.Equal(SecurityLevel.Compliance, SecurityPolicy.Current);
                }

                Assert.Equal(SecurityLevel.Strict, SecurityPolicy.Current);
            }

            Assert.Equal(originalLevel, SecurityPolicy.Current);
        }

        [Fact]
        public void ComplianceScope_SetsComplianceLevel()
        {
            using (SecurityPolicy.ComplianceScope())
            {
                Assert.Equal(SecurityLevel.Compliance, SecurityPolicy.Current);
            }
        }

        [Fact]
        public void LegacyScope_SetsNoneLevel()
        {
            using (SecurityPolicy.LegacyScope())
            {
                Assert.Equal(SecurityLevel.None, SecurityPolicy.Current);
            }
        }

        [Fact]
        public void TestingScope_SetsNoneLevel()
        {
            using (SecurityPolicy.TestingScope())
            {
                Assert.Equal(SecurityLevel.None, SecurityPolicy.Current);
            }
        }
    }

    /// <summary>
    /// Tests for SecurityPolicyOptions validation behavior.
    /// </summary>
    public class ValidationTests
    {
        [Fact]
        public void Default_HasStandardLevel()
        {
            Assert.Equal(SecurityLevel.Standard, SecurityPolicyOptions.Default.Level);
        }

        [Fact]
        public void Testing_HasNoneLevel()
        {
            Assert.Equal(SecurityLevel.None, SecurityPolicyOptions.Testing.Level);
        }

        [Fact]
        public void ValidateHash_Sha256_AllowedAtAllLevels()
        {
            var levels = new[]
            {
                SecurityLevel.None,
                SecurityLevel.Standard,
                SecurityLevel.Strict,
                SecurityLevel.Compliance
            };

            foreach (var level in levels)
            {
                var policy = new SecurityPolicyOptions(level);
                var exception = Record.Exception(() => policy.ValidateHash("SHA256"));
                Assert.Null(exception);
            }
        }

        [Fact]
        public void ValidateHash_Sha1_BlockedAtStandardAndAbove()
        {
            var policy = new SecurityPolicyOptions(SecurityLevel.Standard);
            Assert.Throws<SecurityPolicyException>(() => policy.ValidateHash("SHA1"));
        }

        [Fact]
        public void ValidateHash_Sha1_AllowedAtNoneLevel()
        {
            var policy = new SecurityPolicyOptions(SecurityLevel.None);
            var exception = Record.Exception(() => policy.ValidateHash("SHA1"));
            Assert.Null(exception);
        }

        [Fact]
        public void GetEffective_ReturnsProvidedOptions_WhenNotNull()
        {
            var options = new SecurityPolicyOptions(SecurityLevel.Compliance);
            var effective = SecurityPolicy.GetEffective(options);
            Assert.Same(options, effective);
        }

        [Fact]
        public void GetEffective_ReturnsCurrentPolicy_WhenNull()
        {
            using (SecurityPolicy.Override(SecurityLevel.Strict))
            {
                var effective = SecurityPolicy.GetEffective(null);
                Assert.Equal(SecurityLevel.Strict, effective.Level);
            }
        }
    }
    /// <summary>
    /// Verifies that scoped defaults reach public cryptographic operations.
    /// </summary>
    public class GlobalPolicyIntegrationTests
    {
        [Fact]
        public void CompliancePolicy_BlocksEd25519AcrossBuilders()
        {
            using var allowed = Ed25519Builder.Create(SecurityPolicyOptions.Testing);
            var (privateKey, publicKey) = allowed.GenerateKeyPair();
            var message = new byte[] { 1 };
            var signature = allowed.WithPrivateKey(privateKey).WithMessage(message).Sign();

            using var blockedPrimitive = Ed25519Builder.Create(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.GenerateKeyPair());
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.WithPrivateKey(privateKey).WithMessage(message).Sign());
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.WithPublicKey(publicKey).WithSignature(signature).Verify());

            using var signer = HeroCryptBuilder.Sign().WithEd25519().WithPrivateKey(privateKey)
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => signer.Sign(message));

            using var verifier = HeroCryptBuilder.Verify().WithEd25519().WithPublicKey(publicKey)
                .WithSignature(signature).WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => verifier.Verify(message));
        }

        [Fact]
        public void CompliancePolicy_BlocksSecp256k1AcrossBuilders()
        {
            using var allowed = Secp256k1Builder.Create(SecurityPolicyOptions.Testing);
            var (privateKey, publicKey) = allowed.GenerateKeyPair();
            var hash = new byte[32];
            var signature = allowed.WithPrivateKey(privateKey).WithMessageHash(hash).Sign();

            using var blockedPrimitive = Secp256k1Builder.Create(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.GenerateKeyPair());
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.WithPrivateKey(privateKey).WithMessageHash(hash).Sign());
            Assert.Throws<SecurityPolicyException>(() => blockedPrimitive.WithPublicKey(publicKey).WithSignature(signature).Verify());

            using var signer = HeroCryptBuilder.Sign().WithSecp256k1().WithPrivateKey(privateKey)
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => signer.Sign(hash));

            using var verifier = HeroCryptBuilder.Verify().WithSecp256k1().WithPublicKey(publicKey)
                .WithSignature(signature).WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => verifier.Verify(hash));
        }

        [Fact]
        public void ComplianceScope_BlocksDefaultSignatureBuilder_ButExplicitPolicyOverridesIt()
        {
            using var keySource = Ed25519Builder.Create(SecurityPolicyOptions.Testing);
            var (privateKey, _) = keySource.GenerateKeyPair();
            var message = new byte[] { 1 };

            using var scope = SecurityPolicy.ComplianceScope();
            using var blocked = HeroCryptBuilder.Sign().WithEd25519().WithPrivateKey(privateKey);
            Assert.Throws<SecurityPolicyException>(() => blocked.Sign(message));

            using var allowed = HeroCryptBuilder.Sign().WithEd25519().WithPrivateKey(privateKey)
                .WithSecurityPolicy(SecurityPolicyOptions.Testing);
            Assert.Equal(64, allowed.Sign(message).Length);
        }

        [Theory]
        [InlineData(KeyDerivationAlgorithm.BalloonSha256)]
        [InlineData(KeyDerivationAlgorithm.BalloonSha512)]
        public void CompliancePolicy_BlocksBalloonThroughKeyDerivationBuilder(KeyDerivationAlgorithm algorithm)
        {
            using var builder = HeroCryptBuilder.DeriveKey()
                .WithAlgorithm(algorithm)
                .WithPassword("audit password")
                .WithSalt(new byte[16])
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);

            Assert.Throws<SecurityPolicyException>(builder.DeriveKey);
        }

        [Fact]
        public void CompliancePolicy_BlocksDirectBalloonHash()
        {
            Assert.Throws<SecurityPolicyException>(() => BalloonHashing.Hash(
                [1], [2], policy: SecurityPolicyOptions.Compliance));

            using var scope = SecurityPolicy.ComplianceScope();
            Assert.Throws<SecurityPolicyException>(() => BalloonHashing.Hash([1], [2]));
        }

        [Fact]
        public void StandardPolicy_BlocksRsaOaepSha1ForEncryptionAndDecryption()
        {
            using var keySource = RsaBuilder.Create(SecurityPolicyOptions.Testing);
            var (privateKey, publicKey) = keySource.GenerateKeyPair();
            var plaintext = new byte[] { 1 };

            using var allowed = RsaBuilder.Create(SecurityPolicyOptions.Testing)
                .WithPublicKey(publicKey).WithData(plaintext).WithHashAlgorithm(HashAlgorithmName.SHA1);
            var ciphertext = allowed.Encrypt();

            using var blockedEncrypt = RsaBuilder.Create(SecurityPolicyOptions.Default)
                .WithPublicKey(publicKey).WithData(plaintext).WithHashAlgorithm(HashAlgorithmName.SHA1);
            Assert.Throws<SecurityPolicyException>(blockedEncrypt.Encrypt);

            using var blockedDecrypt = RsaBuilder.Create(SecurityPolicyOptions.Compliance)
                .WithPrivateKey(privateKey).WithData(ciphertext).WithHashAlgorithm(HashAlgorithmName.SHA1);
            Assert.Throws<SecurityPolicyException>(blockedDecrypt.Decrypt);
        }

        [Fact]
        public void CompliancePolicy_BlocksPoly1305ButAllowsHmacSha256()
        {
            var key = new byte[32];
            var message = new byte[] { 1 };
            using var allowed = Poly1305Builder.Create(SecurityPolicyOptions.Testing).WithKey(key);
            var tag = allowed.ComputeMac(message);

            using var blocked = Poly1305Builder.Create(SecurityPolicyOptions.Compliance).WithKey(key);
            Assert.Throws<SecurityPolicyException>(() => blocked.ComputeMac(message));
            Assert.Throws<SecurityPolicyException>(() => blocked.VerifyMac(tag, message));

            using var signer = HeroCryptBuilder.Sign().WithPoly1305().WithKey(key)
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => signer.Sign(message));

            using var verifier = HeroCryptBuilder.Verify().WithPoly1305().WithKey(key)
                .WithSignature(tag).WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => verifier.Verify(message));

            using var hmac = HeroCryptBuilder.Sign().WithHmacSha256().WithKey(key)
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Equal(32, hmac.Sign(message).Length);
        }

        [Fact]
        public void ComplianceScope_BlocksBlake2bInDefaultHashBuilder()
        {
            using var scope = SecurityPolicy.ComplianceScope();
            using var builder = HeroCryptBuilder.Hash().WithBlake2b256();

            Assert.Throws<SecurityPolicyException>(() => builder.ComputeHash([1, 2, 3]));
        }

        [Fact]
        public void CompliancePolicy_BlocksChaChaAeadInBothDirections()
        {
            var key = new byte[32];
            var plaintext = new byte[] { 1, 2, 3 };
            var chacha = new ChaCha20Poly1305Core().Encrypt(plaintext, key);
            var xchacha = new XChaCha20Poly1305Core().Encrypt(plaintext, key);

            Assert.Throws<SecurityPolicyException>(() => new ChaCha20Poly1305Core(SecurityPolicyOptions.Compliance).Encrypt(plaintext, key));
            Assert.Throws<SecurityPolicyException>(() => new ChaCha20Poly1305Core(SecurityPolicyOptions.Compliance).Decrypt(chacha.Ciphertext, key, chacha.Nonce));
            Assert.Throws<SecurityPolicyException>(() => new XChaCha20Poly1305Core(SecurityPolicyOptions.Compliance).Encrypt(plaintext, key));
            Assert.Throws<SecurityPolicyException>(() => new XChaCha20Poly1305Core(SecurityPolicyOptions.Compliance).Decrypt(xchacha.Ciphertext, key, xchacha.Nonce));
        }

        [Fact]
        public void CompliancePolicy_BlocksScryptCore()
        {
            Assert.Throws<SecurityPolicyException>(() =>
                new ScryptCore(SecurityPolicyOptions.Compliance).DeriveKey([1], [2], 2, 1, 1, 32));
        }

        [Theory]
        [InlineData(EncryptionAlgorithm.X25519ChaCha20Poly1305)]
        [InlineData(EncryptionAlgorithm.X25519XChaCha20Poly1305)]
        [InlineData(EncryptionAlgorithm.X25519AesGcm)]
        public void BuilderPolicy_ReachesHybridEncryptionAndDecryption(EncryptionAlgorithm algorithm)
        {
            var curve = new Curve25519Core(SecurityPolicyOptions.Testing);
            var privateKey = curve.GeneratePrivateKey();
            var publicKey = curve.DerivePublicKey(privateKey);
            var plaintext = new byte[] { 1, 2, 3 };

            using var blockedEncryption = HeroCryptBuilder.Encrypt()
                .WithAlgorithm(algorithm).WithKey(publicKey).WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => blockedEncryption.Encrypt(plaintext));

            using var scope = SecurityPolicy.ComplianceScope();
            using var permittedEncryption = HeroCryptBuilder.Encrypt()
                .WithAlgorithm(algorithm).WithKey(publicKey).WithSecurityPolicy(SecurityPolicyOptions.Testing);
            var encrypted = permittedEncryption.Encrypt(plaintext);

            using var blockedDecryption = HeroCryptBuilder.Decrypt()
                .WithAlgorithm(algorithm).WithKey(privateKey).FromEncryptionResult(encrypted)
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => blockedDecryption.Decrypt(encrypted.Ciphertext));

            using var permittedDecryption = HeroCryptBuilder.Decrypt()
                .WithAlgorithm(algorithm).WithKey(privateKey).FromEncryptionResult(encrypted)
                .WithSecurityPolicy(SecurityPolicyOptions.Testing);
            Assert.Equal(plaintext, permittedDecryption.Decrypt(encrypted.Ciphertext));
        }

        [Fact]
        public void ChangingPolicyAfterDeterministicMode_BlocksEncryption()
        {
#pragma warning disable CS0618 // This regression test exercises the legacy deterministic API.
            using var builder = HeroCryptBuilder.Encrypt()
                .WithAesGcm().WithKey(new byte[32])
                .WithSecurityPolicy(SecurityPolicyOptions.Testing)
                .WithDeterministicMode()
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance);
#pragma warning restore CS0618

            Assert.Throws<InvalidOperationException>(() => builder.Encrypt([1, 2, 3]));
        }

        [Fact]
        public void StrictPolicy_BlocksWeakAlgorithmsNonAeadAndShortKeys()
        {
            var strict = SecurityPolicyOptions.Strict;

            // Non-AEAD / legacy stream / sub-256-bit / RSA PKCS#1 v1.5
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-CBC"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-ECB"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-CFB"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-CTR"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("CHACHA20"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("HC-128"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("HC-256"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("RABBIT"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("XSALSA20"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-128"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("AES-192"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSymmetric("RSAPKCS1V15"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateHash("RIPEMD-160"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateHash("SHA-224"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKdf("PBKDF2-SHA1"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKdf("HKDF-SHA1"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKdf("BCRYPT"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKdf("ARGON2D"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSignature("HMACSHA1"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateSignature("RSASHA256"));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKeySize("AES-GCM", 128));
            Assert.Throws<SecurityPolicyException>(() => strict.ValidateKeySize("RSA", 2048));

            // Allowed under Strict
            Assert.Null(Record.Exception(() => strict.ValidateSymmetric("AES-256")));
            Assert.Null(Record.Exception(() => strict.ValidateSymmetric("AES-GCM")));
            Assert.Null(Record.Exception(() => strict.ValidateSymmetric("CHACHA20-POLY1305")));
            Assert.Null(Record.Exception(() => strict.ValidateHash("SHA-256")));
            Assert.Null(Record.Exception(() => strict.ValidateKdf("ARGON2ID")));
            Assert.Null(Record.Exception(() => strict.ValidateSignature("RSAPSSSHA256")));
            Assert.Null(Record.Exception(() => strict.ValidateKeySize("AES-GCM", 256)));
            Assert.Null(Record.Exception(() => strict.ValidateKeySize("RSA", 3072)));

            // Even if AllowDeterministicNonSiv was toggled, Strict forbids deterministic non-SIV
            var strictWithFlag = strict with { AllowDeterministicNonSiv = true };
            Assert.Throws<InvalidOperationException>(() =>
                new ChaCha20Poly1305Core(strictWithFlag).Encrypt([1, 2, 3], new byte[32], deterministicMode: true));
        }

        [Fact]
        public void CompliancePolicy_BlocksNonFipsAndAllowsFipsApproved()
        {
            var compliance = SecurityPolicyOptions.Compliance;

            // Non-FIPS must be blocked
            foreach (var blocked in new[]
            {
                "AES-OCB", "AES-SIV", "CHACHA20", "CHACHA20-POLY1305", "XCHACHA20-POLY1305",
                "HC-128", "HC-256", "RABBIT", "XSALSA20", "RSAPKCS1V15", "RSA-PKCS1V15"
            })
            {
                Assert.Throws<SecurityPolicyException>(() => compliance.ValidateSymmetric(blocked));
            }
            Assert.Throws<SecurityPolicyException>(() => compliance.ValidateKdf("ARGON2"));
            Assert.Throws<SecurityPolicyException>(() => compliance.ValidateKdf("ARGON2ID"));
            Assert.Throws<SecurityPolicyException>(() => compliance.ValidateSignature("RSAPKCS1V15"));

            // FIPS-approved must stay allowed
            foreach (var allowed in new[] { "AES-GCM", "AES-CCM", "AES-CBC", "AES-128", "AES-256" })
            {
                Assert.Null(Record.Exception(() => compliance.ValidateSymmetric(allowed)));
            }
            foreach (var allowed in new[] { "SHA-256", "SHA-384", "SHA-512" })
            {
                Assert.Null(Record.Exception(() => compliance.ValidateHash(allowed)));
            }
            Assert.Null(Record.Exception(() => compliance.ValidateKdf("PBKDF2-SHA256")));
            Assert.Null(Record.Exception(() => compliance.ValidateKdf("HKDF-SHA256")));
            Assert.Null(Record.Exception(() => compliance.ValidateSignature("RSAPSSSHA256")));
            Assert.Null(Record.Exception(() => compliance.ValidateSignature("ECDSAP256SHA256")));
            Assert.Null(Record.Exception(() => compliance.ValidateKeySize("RSA", 2048)));
        }

        [Theory]
        [InlineData(SecurityLevel.Strict)]
        [InlineData(SecurityLevel.Compliance)]
        [Obsolete]
        public void HashBuilder_AllowLegacyAlgorithms_CannotOverrideStrictOrCompliance(SecurityLevel level)
        {
            using var scope = SecurityPolicy.Override(level);
            using var builder = HeroCryptBuilder.Hash().AllowLegacyAlgorithms();

            Assert.Throws<SecurityPolicyException>(builder.WithMd5);
            Assert.Throws<SecurityPolicyException>(builder.WithSha1);
        }

        [Fact]
        [Obsolete]
        public void HashBuilder_AllowLegacyAlgorithms_DoesNotBypassComplianceForBlake2b()
        {
            using var scope = SecurityPolicy.ComplianceScope();
            using var builder = HeroCryptBuilder.Hash().AllowLegacyAlgorithms().WithBlake2b256();

            Assert.Throws<SecurityPolicyException>(() => builder.ComputeHash([1, 2, 3]));
        }

        [Fact]
        public void Builders_EvaluateCurrentPolicyDynamically_NotAtConstruction()
        {
            using var keySource = Ed25519Builder.Create(SecurityPolicyOptions.Testing);
            var (privateKey, publicKey) = keySource.GenerateKeyPair();
            var message = new byte[] { 1, 2, 3 };
            var signature = keySource.WithPrivateKey(privateKey).WithMessage(message).Sign();

            using var hasher = HeroCryptBuilder.Hash().WithBlake2b256();
            using var signer = HeroCryptBuilder.Sign().WithEd25519().WithPrivateKey(privateKey);
            using var verifier = HeroCryptBuilder.Verify().WithEd25519().WithPublicKey(publicKey).WithSignature(signature);
            using var kdf = HeroCryptBuilder.DeriveKey().WithArgon2id().WithPassword("pw").WithSalt(new byte[16]);

            using (SecurityPolicy.ComplianceScope())
            {
                Assert.Throws<SecurityPolicyException>(() => hasher.ComputeHash(message));
                Assert.Throws<SecurityPolicyException>(() => signer.Sign(message));
                Assert.Throws<SecurityPolicyException>(() => verifier.Verify(message));
                Assert.Throws<SecurityPolicyException>(kdf.DeriveKey);
            }

            // Outside the scope, Standard policy applies again
            Assert.Equal(32, hasher.ComputeHash(message).Length);
            Assert.Equal(64, signer.Sign(message).Length);
            Assert.True(verifier.Verify(message));
        }
    }
}

[CollectionDefinition("Global security policy", DisableParallelization = true)]
public sealed class GlobalSecurityPolicyCollection;

[Collection("Global security policy")]
public class GlobalSecurityPolicyDefaultTests
{
    [Fact]
    public async Task GlobalOptions_ArePreservedAndVisibleToExistingWorkersAsync()
    {
        var previous = Defaults.SecurityPolicy;
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var worker = Task.Run(async () =>
        {
            ready.SetResult();
            await release.Task;
            return SecurityPolicy.CurrentPolicy;
        });

        try
        {
            await ready.Task;
            var options = SecurityPolicyOptions.Default with { AllowDeterministicNonSiv = true };
            Defaults.SecurityPolicy = options;
            Assert.Same(options, Defaults.SecurityPolicy);
            release.SetResult();
            Assert.Same(options, await worker);

            Defaults.SecurityLevel = SecurityLevel.Strict;
            Assert.Equal(SecurityLevel.Strict, Defaults.SecurityLevel);
            Assert.True(Defaults.SecurityPolicy.AllowDeterministicNonSiv);
        }
        finally
        {
            release.TrySetResult();
            Defaults.SecurityPolicy = previous;
        }
    }
}
