using System.Runtime.CompilerServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Poly1305;

/// <summary>
/// High-performance, constant-time Poly1305 message authentication code implementation.
/// Implements RFC 8439 using radix-2^26 (poly1305-donna-32) arithmetic with zero heap
/// allocations and full key/state zeroization in <c>finally</c>.
/// </summary>
internal sealed class Poly1305Core
{
    /// <summary>
    /// Key size in bytes
    /// </summary>
    public const int KEY_SIZE = 32;

    /// <summary>
    /// Tag size in bytes
    /// </summary>
    public const int TAG_SIZE = 16;

    /// <summary>
    /// Block size in bytes
    /// </summary>
    public const int BLOCK_SIZE = 16;

    private const uint LimbMask = 0x3ffffffu;
    private const uint FullBlockHighBit = 1u << 24;

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="Poly1305Core"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Poly1305Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Computes Poly1305 MAC for the given message
    /// </summary>
    /// <param name="tag">16-byte output tag</param>
    /// <param name="message">Message to authenticate</param>
    /// <param name="key">32-byte key</param>
    public void ComputeMac(Span<byte> tag, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
        => ComputeMacCore(tag, message, [], key, isAead: false);

    /// <summary>
    /// Computes the RFC 8439 AEAD Poly1305 tag without concatenating AAD,
    /// ciphertext, padding and lengths into a message-sized temporary buffer.
    /// Each partial AAD/ciphertext block is zero-padded to a full 16-byte
    /// Poly1305 block before appending the full-block Poly1305 high bit.
    /// </summary>
    internal void ComputeAeadMac(Span<byte> tag, ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key)
        => ComputeMacCore(tag, associatedData, ciphertext, key, isAead: true);

    /// <summary>
    /// Verifies a Poly1305 MAC in constant time.
    /// </summary>
    /// <param name="tag">Expected tag</param>
    /// <param name="message">Message to verify</param>
    /// <param name="key">32-byte key</param>
    /// <returns>True if verification succeeds</returns>
    public bool VerifyMac(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
    {
        policy.ValidateSignature("POLY1305");
        if (tag.Length != TAG_SIZE)
        {
            return false;
        }

        Span<byte> computedTag = stackalloc byte[TAG_SIZE];
        try
        {
            ComputeMac(computedTag, message, key);
            return SecureMemoryOperations.ConstantTimeEquals(tag, computedTag);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(computedTag);
        }
    }

    private void ComputeMacCore(Span<byte> tag, ReadOnlySpan<byte> first,
        ReadOnlySpan<byte> second, ReadOnlySpan<byte> key, bool isAead)
    {
        policy.ValidateSignature("POLY1305");
        if (tag.Length != TAG_SIZE)
        {
            throw new ArgumentException($"Tag must be {TAG_SIZE} bytes", nameof(tag));
        }

        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        // Stack-allocated mutable state: r[0..4], s[0..3] (= 5*r[1..4]), h[0..4], pad[0..3].
        // Guaranteed zeroization via SecureMemoryOperations.SecureClear in finally.
        Span<uint> r = stackalloc uint[5];
        Span<uint> s = stackalloc uint[4];
        Span<uint> h = stackalloc uint[5];
        Span<byte> partialBlock = stackalloc byte[BLOCK_SIZE];
        Span<byte> lengths = stackalloc byte[BLOCK_SIZE];

        try
        {
            // Clamp r per RFC 8439 directly into 26-bit limbs.
            r[0] = BinaryHelpers.ReadUInt32LittleEndian(key, 0) & 0x3ffffffu;
            r[1] = (BinaryHelpers.ReadUInt32LittleEndian(key, 3) >> 2) & 0x3ffff03u;
            r[2] = (BinaryHelpers.ReadUInt32LittleEndian(key, 6) >> 4) & 0x3ffc0ffu;
            r[3] = (BinaryHelpers.ReadUInt32LittleEndian(key, 9) >> 6) & 0x3f03fffu;
            r[4] = (BinaryHelpers.ReadUInt32LittleEndian(key, 12) >> 8) & 0x00fffffu;

            s[0] = r[1] * 5;
            s[1] = r[2] * 5;
            s[2] = r[3] * 5;
            s[3] = r[4] * 5;

            AccumulateBlocks(h, r, s, first, partialBlock, padFinalBlock: isAead);
            if (isAead)
            {
                AccumulateBlocks(h, r, s, second, partialBlock, padFinalBlock: true);

                // RFC 8439 length block: two unsigned little-endian 64-bit lengths.
                BinaryHelpers.WriteUInt64LittleEndian(lengths[..8], (ulong)first.Length);
                BinaryHelpers.WriteUInt64LittleEndian(lengths[8..], (ulong)second.Length);
                ProcessBlock(h, r, s, lengths, FullBlockHighBit);
            }

            FinalizeTag(h, key.Slice(16, 16), tag);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(r);
            SecureMemoryOperations.SecureClear(s);
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(partialBlock);
            SecureMemoryOperations.SecureClear(lengths);
        }
    }

    private static void AccumulateBlocks(Span<uint> h, ReadOnlySpan<uint> r, ReadOnlySpan<uint> s,
        ReadOnlySpan<byte> input, Span<byte> partialBlock, bool padFinalBlock)
    {
        int offset = 0;
        while (input.Length - offset >= BLOCK_SIZE)
        {
            ProcessBlock(h, r, s, input.Slice(offset, BLOCK_SIZE), FullBlockHighBit);
            offset += BLOCK_SIZE;
        }

        int remaining = input.Length - offset;
        if (remaining > 0)
        {
            partialBlock.Clear();
            input.Slice(offset, remaining).CopyTo(partialBlock);
            uint hibit;
            if (padFinalBlock)
            {
                hibit = FullBlockHighBit;
            }
            else
            {
                partialBlock[remaining] = 1;
                hibit = 0;
            }

            ProcessBlock(h, r, s, partialBlock, hibit);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ProcessBlock(Span<uint> h, ReadOnlySpan<uint> r, ReadOnlySpan<uint> s,
        ReadOnlySpan<byte> block, uint hibit)
    {
        uint h0 = h[0] + (BinaryHelpers.ReadUInt32LittleEndian(block, 0) & LimbMask);
        uint h1 = h[1] + ((BinaryHelpers.ReadUInt32LittleEndian(block, 3) >> 2) & LimbMask);
        uint h2 = h[2] + ((BinaryHelpers.ReadUInt32LittleEndian(block, 6) >> 4) & LimbMask);
        uint h3 = h[3] + ((BinaryHelpers.ReadUInt32LittleEndian(block, 9) >> 6) & LimbMask);
        uint h4 = h[4] + ((BinaryHelpers.ReadUInt32LittleEndian(block, 12) >> 8) | hibit);

        uint r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        uint s1 = s[0], s2 = s[1], s3 = s[2], s4 = s[3];

        ulong d0 = ((ulong)h0 * r0) + ((ulong)h1 * s4) + ((ulong)h2 * s3) + ((ulong)h3 * s2) + ((ulong)h4 * s1);
        ulong d1 = ((ulong)h0 * r1) + ((ulong)h1 * r0) + ((ulong)h2 * s4) + ((ulong)h3 * s3) + ((ulong)h4 * s2);
        ulong d2 = ((ulong)h0 * r2) + ((ulong)h1 * r1) + ((ulong)h2 * r0) + ((ulong)h3 * s4) + ((ulong)h4 * s3);
        ulong d3 = ((ulong)h0 * r3) + ((ulong)h1 * r2) + ((ulong)h2 * r1) + ((ulong)h3 * r0) + ((ulong)h4 * s4);
        ulong d4 = ((ulong)h0 * r4) + ((ulong)h1 * r3) + ((ulong)h2 * r2) + ((ulong)h3 * r1) + ((ulong)h4 * r0);

        ulong c;
        c = d0 >> 26; h0 = (uint)d0 & LimbMask;
        d1 += c; c = d1 >> 26; h1 = (uint)d1 & LimbMask;
        d2 += c; c = d2 >> 26; h2 = (uint)d2 & LimbMask;
        d3 += c; c = d3 >> 26; h3 = (uint)d3 & LimbMask;
        d4 += c; c = d4 >> 26; h4 = (uint)d4 & LimbMask;
        h0 += (uint)c * 5; c = h0 >> 26; h0 &= LimbMask;
        h1 += (uint)c;

        h[0] = h0;
        h[1] = h1;
        h[2] = h2;
        h[3] = h3;
        h[4] = h4;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void FinalizeTag(Span<uint> h, ReadOnlySpan<byte> padKey, Span<byte> tag)
    {
        uint h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        // Fully carry h
        uint c;
        c = h1 >> 26; h1 &= LimbMask;
        h2 += c; c = h2 >> 26; h2 &= LimbMask;
        h3 += c; c = h3 >> 26; h3 &= LimbMask;
        h4 += c; c = h4 >> 26; h4 &= LimbMask;
        h0 += c * 5; c = h0 >> 26; h0 &= LimbMask;
        h1 += c;

        // Compute g = h + 5 - 2^130 = h - p
        uint g0 = h0 + 5; c = g0 >> 26; g0 &= LimbMask;
        uint g1 = h1 + c; c = g1 >> 26; g1 &= LimbMask;
        uint g2 = h2 + c; c = g2 >> 26; g2 &= LimbMask;
        uint g3 = h3 + c; c = g3 >> 26; g3 &= LimbMask;
        uint g4 = h4 + c - (1u << 26);

        // Constant-time select: h if h < p (g4 sign bit set), g if h >= p (g4 sign bit clear).
        uint mask = (g4 >> 31) - 1u;
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // Pack 5x26-bit limbs into 4x32-bit words
        h0 = h0 | (h1 << 26);
        h1 = (h1 >> 6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 << 8);

        // Add s (mod 2^128)
        ulong f;
        f = (ulong)h0 + BinaryHelpers.ReadUInt32LittleEndian(padKey, 0);
        h0 = (uint)f;
        f = (ulong)h1 + BinaryHelpers.ReadUInt32LittleEndian(padKey, 4) + (f >> 32);
        h1 = (uint)f;
        f = (ulong)h2 + BinaryHelpers.ReadUInt32LittleEndian(padKey, 8) + (f >> 32);
        h2 = (uint)f;
        f = (ulong)h3 + BinaryHelpers.ReadUInt32LittleEndian(padKey, 12) + (f >> 32);
        h3 = (uint)f;

        BinaryHelpers.WriteUInt32LittleEndian(tag, 0, h0);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 4, h1);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 8, h2);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 12, h3);

        // Clear local state written back into caller's stackalloc frame via finally.
        h[0] = h0;
        h[1] = h1;
        h[2] = h2;
        h[3] = h3;
        h[4] = h4;
    }
}
