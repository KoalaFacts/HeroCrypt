using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Secp256k1;

/// <summary>SEC 2 secp256k1 field and point operations.</summary>
/// <remarks>
/// Scalar multiplication uses a branchless fixed-iteration Montgomery ladder over complete
/// homogeneous projective addition/doubling formulas (Renes-Costello-Batina 2015, Algorithms 7 &amp; 9)
/// backed by fixed-width 8x32-bit stack-allocated field elements (zero heap allocations and
/// zero secret-dependent branches). Scalar inversion and BigInteger conversion remain variable-time.
/// </remarks>
internal static class Secp256k1Math
{
    internal static readonly BigInteger FieldPrime = Parse("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
    internal static readonly BigInteger Order = Parse("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    internal static readonly BigInteger HalfOrder = Order >> 1;
    internal static readonly Point Generator = new(
        Parse("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
        Parse("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"), BigInteger.One);

    internal readonly struct Point(BigInteger x, BigInteger y, BigInteger z)
    {
        internal BigInteger X { get; } = x;
        internal BigInteger Y { get; } = y;
        internal BigInteger Z { get; } = z;
        internal bool IsInfinity => Z.IsZero;
    }

    /// <summary>
    /// 256-bit field element mod p = 2^256 - 2^32 - 977 stored in 8 little-endian uint limbs.
    /// Value-type only (no heap allocation, no secret-dependent branching).
    /// </summary>
    private struct Fe
    {
        public uint V0, V1, V2, V3, V4, V5, V6, V7;

        /// <summary>Gets the additive identity (zero) field element.</summary>
        internal static Fe Zero => default;
        /// <summary>Gets the multiplicative identity (one) field element.</summary>
        internal static Fe One => new() { V0 = 1 };

        /// <summary>Clears all limb values to zero using volatile writes.</summary>
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref V0, 0);
            Volatile.Write(ref V1, 0);
            Volatile.Write(ref V2, 0);
            Volatile.Write(ref V3, 0);
            Volatile.Write(ref V4, 0);
            Volatile.Write(ref V5, 0);
            Volatile.Write(ref V6, 0);
            Volatile.Write(ref V7, 0);
            Thread.MemoryBarrier();
        }
    }

    /// <summary>Homogeneous projective point (X : Y : Z) with x = X/Z, y = Y/Z, infinity = (0 : Y : 0).</summary>
    private struct ProjPoint
    {
        public Fe X, Y, Z;

        /// <summary>Gets the projective point at infinity.</summary>
        internal static ProjPoint Infinity => new() { Y = Fe.One };

        /// <summary>Clears all projective coordinates to zero.</summary>
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            X.Clear();
            Y.Clear();
            Z.Clear();
        }
    }

    // p = 2^256 - 0x1000003D1
    private const uint P0 = 0xFFFFFC2Fu;
    private const uint P1 = 0xFFFFFFFEu;
    private const uint P2 = 0xFFFFFFFFu;
    private const uint P3 = 0xFFFFFFFFu;
    private const uint P4 = 0xFFFFFFFFu;
    private const uint P5 = 0xFFFFFFFFu;
    private const uint P6 = 0xFFFFFFFFu;
    private const uint P7 = 0xFFFFFFFFu;

    internal static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        var result = value % modulus;
        return result.Sign < 0 ? result + modulus : result;
    }

    internal static BigInteger ReadScalar(ReadOnlySpan<byte> bytes)
    {
        // The extra zero byte makes the little-endian BigInteger positive on .NET Standard 2.0.
        var littleEndian = new byte[bytes.Length + 1];
        for (var i = 0; i < bytes.Length; i++)
            littleEndian[i] = bytes[bytes.Length - 1 - i];
        try
        {
            return new BigInteger(littleEndian);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(littleEndian);
        }
    }

    internal static byte[] EncodeScalar(BigInteger value)
    {
        var bytes = value.ToByteArray();
        try
        {
            var output = new byte[32];
            for (var i = 0; i < output.Length && i < bytes.Length; i++)
                output[31 - i] = bytes[i];
            return output;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(bytes);
        }
    }

    /// <summary>
    /// Constant-time, branchless scalar multiplication using a fixed 256-bit Montgomery ladder
    /// with Renes-Costello-Batina complete homogeneous projective formulas for a = 0, b = 7.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    internal static Point Multiply(Point point, BigInteger scalar)
    {
        byte[] scalarBytes = EncodeScalar(Mod(scalar, Order));
        try
        {
            return Multiply(point, scalarBytes);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(scalarBytes);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static Point Multiply(Point point, ReadOnlySpan<byte> scalarBigEndian)
    {
        var affine = ToAffine(point);
        if (affine.IsInfinity)
        {
            return default;
        }

        byte[] xBytes = EncodeScalar(affine.X);
        byte[] yBytes = EncodeScalar(affine.Y);

        ProjPoint r0 = ProjPoint.Infinity;
        ProjPoint r1 = new()
        {
            X = FeFromBigEndian(xBytes),
            Y = FeFromBigEndian(yBytes),
            Z = Fe.One
        };

        try
        {
            uint swap = 0;
            for (int byteIdx = 0; byteIdx < 32; byteIdx++)
            {
                uint b = scalarBigEndian[byteIdx];
                for (int bitIdx = 7; bitIdx >= 0; bitIdx--)
                {
                    uint bit = (b >> bitIdx) & 1u;
                    swap ^= bit;
                    CSwap(ref r0, ref r1, swap);
                    swap = bit;

                    r1 = AddComplete(r0, r1);
                    r0 = DoubleComplete(r0);
                }
            }

            CSwap(ref r0, ref r1, swap);

            // Convert homogeneous projective (X : Y : Z) back to affine Point (x, y, 1) or infinity.
            if (FeIsZero(r0.Z))
            {
                return default;
            }

            Fe invZ = FeInv(r0.Z);
            Fe x = FeMul(r0.X, invZ);
            Fe y = FeMul(r0.Y, invZ);
            invZ.Clear();

            FeToBigEndian(x, xBytes);
            FeToBigEndian(y, yBytes);
            x.Clear();
            y.Clear();

            return new Point(ReadScalar(xBytes), ReadScalar(yBytes), BigInteger.One);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(xBytes);
            SecureMemoryOperations.SecureClear(yBytes);
            r0.Clear();
            r1.Clear();
        }
    }

    internal static Point Add(Point left, Point right)
    {
        if (left.IsInfinity) return right;
        if (right.IsInfinity) return left;
        var z1Squared = Field(left.Z * left.Z);
        var z2Squared = Field(right.Z * right.Z);
        var u1 = Field(left.X * z2Squared);
        var u2 = Field(right.X * z1Squared);
        var s1 = Field(left.Y * right.Z * z2Squared);
        var s2 = Field(right.Y * left.Z * z1Squared);
        var h = Field(u2 - u1);
        var r = Field(s2 - s1);
        if (h.IsZero) return r.IsZero ? Double(left) : default;
        var hSquared = Field(h * h);
        var hCubed = Field(h * hSquared);
        var u1HSquared = Field(u1 * hSquared);
        var x = Field(r * r - hCubed - 2 * u1HSquared);
        var y = Field(r * (u1HSquared - x) - s1 * hCubed);
        var z = Field(h * left.Z * right.Z);
        return new Point(x, y, z);
    }

    internal static Point ToAffine(Point point)
    {
        if (point.IsInfinity) return point;
        var inverse = BigInteger.ModPow(point.Z, FieldPrime - 2, FieldPrime);
        var squared = Field(inverse * inverse);
        return new Point(Field(point.X * squared), Field(point.Y * squared * inverse), BigInteger.One);
    }

    internal static bool TryDecode(ReadOnlySpan<byte> encoded, out Point point)
    {
        point = default;
        BigInteger x;
        BigInteger y;
        if (encoded.Length == 33 && encoded[0] is 2 or 3)
        {
            x = ReadScalar(encoded.Slice(1, 32));
            if (x >= FieldPrime) return false;
            var squaredY = Field(x * x * x + 7);
            y = BigInteger.ModPow(squaredY, (FieldPrime + 1) / 4, FieldPrime);
            if (Field(y * y) != squaredY) return false;
            if (y.IsEven != (encoded[0] == 2)) y = FieldPrime - y;
        }
        else if (encoded.Length == 65 && encoded[0] == 4)
        {
            x = ReadScalar(encoded.Slice(1, 32));
            y = ReadScalar(encoded.Slice(33, 32));
            if (x >= FieldPrime || y >= FieldPrime || Field(y * y) != Field(x * x * x + 7))
                return false;
        }
        else
        {
            return false;
        }

        // secp256k1 has cofactor one; every finite point on the curve is in its prime-order subgroup.
        point = new Point(x, y, BigInteger.One);
        return true;
    }

    internal static Point Decode(ReadOnlySpan<byte> encoded)
    {
        if (!TryDecode(encoded, out var point))
        {
            throw new ArgumentException("Public key is not a canonical secp256k1 point.", nameof(encoded));
        }

        return point;
    }

    internal static byte[] Encode(Point point, bool compressed)
    {
        var affine = ToAffine(point);
        if (affine.IsInfinity) throw new ArgumentException("The point at infinity cannot be encoded.", nameof(point));
        var encoded = new byte[compressed ? 33 : 65];
        encoded[0] = compressed ? (byte)(affine.Y.IsEven ? 2 : 3) : (byte)4;
        EncodeScalar(affine.X).CopyTo(encoded, 1);
        if (!compressed) EncodeScalar(affine.Y).CopyTo(encoded, 33);
        return encoded;
    }

    private static Point Double(Point point)
    {
        if (point.IsInfinity || point.Y.IsZero) return default;
        var xx = Field(point.X * point.X);
        var yy = Field(point.Y * point.Y);
        var yyyy = Field(yy * yy);
        var s = Field(4 * point.X * yy);
        var m = Field(3 * xx);
        var x = Field(m * m - 2 * s);
        var y = Field(m * (s - x) - 8 * yyyy);
        return new Point(x, y, Field(2 * point.Y * point.Z));
    }

    // Renes-Costello-Batina (2015) Algorithm 7: complete projective addition for a = 0, b3 = 21.
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static ProjPoint AddComplete(ProjPoint p, ProjPoint q)
    {
        Fe t0 = FeMul(p.X, q.X);
        Fe t1 = FeMul(p.Y, q.Y);
        Fe t2 = FeMul(p.Z, q.Z);
        Fe t3 = FeAdd(p.X, p.Y);
        Fe t4 = FeAdd(q.X, q.Y);
        t3 = FeMul(t3, t4);
        t4 = FeAdd(t0, t1);
        t3 = FeSub(t3, t4);
        t4 = FeAdd(p.Y, p.Z);
        Fe x3 = FeAdd(q.Y, q.Z);
        t4 = FeMul(t4, x3);
        x3 = FeAdd(t1, t2);
        t4 = FeSub(t4, x3);
        x3 = FeAdd(p.X, p.Z);
        Fe y3 = FeAdd(q.X, q.Z);
        x3 = FeMul(x3, y3);
        y3 = FeAdd(t0, t2);
        y3 = FeSub(x3, y3);
        x3 = FeAdd(t0, t0);
        t0 = FeAdd(x3, t0);
        t2 = FeMulSmall(t2, 21u);
        Fe z3 = FeAdd(t1, t2);
        t1 = FeSub(t1, t2);
        y3 = FeMulSmall(y3, 21u);
        x3 = FeMul(t4, y3);
        t2 = FeMul(t3, t1);
        x3 = FeSub(t2, x3);
        y3 = FeMul(y3, t0);
        t1 = FeMul(t1, z3);
        y3 = FeAdd(t1, y3);
        t0 = FeMul(t0, t3);
        z3 = FeMul(z3, t4);
        z3 = FeAdd(z3, t0);
        return new ProjPoint { X = x3, Y = y3, Z = z3 };
    }

    // Renes-Costello-Batina (2015) Algorithm 9: complete projective doubling for a = 0, b3 = 21.
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static ProjPoint DoubleComplete(ProjPoint p)
    {
        Fe t0 = FeMul(p.Y, p.Y);
        Fe z3 = FeAdd(t0, t0);
        z3 = FeAdd(z3, z3);
        z3 = FeAdd(z3, z3);
        Fe t1 = FeMul(p.Y, p.Z);
        Fe t2 = FeMul(p.Z, p.Z);
        t2 = FeMulSmall(t2, 21u);
        Fe x3 = FeMul(t2, z3);
        Fe y3 = FeAdd(t0, t2);
        z3 = FeMul(t1, z3);
        t1 = FeAdd(t2, t2);
        t2 = FeAdd(t1, t2);
        t0 = FeSub(t0, t2);
        y3 = FeMul(t0, y3);
        y3 = FeAdd(x3, y3);
        t1 = FeMul(p.X, p.Y);
        x3 = FeMul(t0, t1);
        x3 = FeAdd(x3, x3);
        return new ProjPoint { X = x3, Y = y3, Z = z3 };
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void CSwap(ref ProjPoint a, ref ProjPoint b, uint swap)
    {
        uint mask = 0u - swap;
        CSwapFe(ref a.X, ref b.X, mask);
        CSwapFe(ref a.Y, ref b.Y, mask);
        CSwapFe(ref a.Z, ref b.Z, mask);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CSwapFe(ref Fe a, ref Fe b, uint mask)
    {
        uint t;
        t = mask & (a.V0 ^ b.V0); a.V0 ^= t; b.V0 ^= t;
        t = mask & (a.V1 ^ b.V1); a.V1 ^= t; b.V1 ^= t;
        t = mask & (a.V2 ^ b.V2); a.V2 ^= t; b.V2 ^= t;
        t = mask & (a.V3 ^ b.V3); a.V3 ^= t; b.V3 ^= t;
        t = mask & (a.V4 ^ b.V4); a.V4 ^= t; b.V4 ^= t;
        t = mask & (a.V5 ^ b.V5); a.V5 ^= t; b.V5 ^= t;
        t = mask & (a.V6 ^ b.V6); a.V6 ^= t; b.V6 ^= t;
        t = mask & (a.V7 ^ b.V7); a.V7 ^= t; b.V7 ^= t;
    }

    private static bool FeIsZero(in Fe a)
        => (a.V0 | a.V1 | a.V2 | a.V3 | a.V4 | a.V5 | a.V6 | a.V7) == 0u;

    private static Fe FeFromBigEndian(ReadOnlySpan<byte> b)
    {
        return new Fe
        {
            V7 = ReadU32BE(b, 0),
            V6 = ReadU32BE(b, 4),
            V5 = ReadU32BE(b, 8),
            V4 = ReadU32BE(b, 12),
            V3 = ReadU32BE(b, 16),
            V2 = ReadU32BE(b, 20),
            V1 = ReadU32BE(b, 24),
            V0 = ReadU32BE(b, 28)
        };
    }

    private static void FeToBigEndian(in Fe a, Span<byte> b)
    {
        WriteU32BE(b, 0, a.V7);
        WriteU32BE(b, 4, a.V6);
        WriteU32BE(b, 8, a.V5);
        WriteU32BE(b, 12, a.V4);
        WriteU32BE(b, 16, a.V3);
        WriteU32BE(b, 20, a.V2);
        WriteU32BE(b, 24, a.V1);
        WriteU32BE(b, 28, a.V0);
    }

    private static uint ReadU32BE(ReadOnlySpan<byte> b, int offset)
        => ((uint)b[offset] << 24) | ((uint)b[offset + 1] << 16) | ((uint)b[offset + 2] << 8) | b[offset + 3];

    private static void WriteU32BE(Span<byte> b, int offset, uint v)
    {
        b[offset] = (byte)(v >> 24);
        b[offset + 1] = (byte)(v >> 16);
        b[offset + 2] = (byte)(v >> 8);
        b[offset + 3] = (byte)v;
    }

    private static Fe FeAdd(in Fe a, in Fe b)
    {
        ulong s = (ulong)a.V0 + b.V0; uint r0 = (uint)s;
        s = (s >> 32) + a.V1 + b.V1; uint r1 = (uint)s;
        s = (s >> 32) + a.V2 + b.V2; uint r2 = (uint)s;
        s = (s >> 32) + a.V3 + b.V3; uint r3 = (uint)s;
        s = (s >> 32) + a.V4 + b.V4; uint r4 = (uint)s;
        s = (s >> 32) + a.V5 + b.V5; uint r5 = (uint)s;
        s = (s >> 32) + a.V6 + b.V6; uint r6 = (uint)s;
        s = (s >> 32) + a.V7 + b.V7; uint r7 = (uint)s;
        uint carry = (uint)(s >> 32);

        // Add carry * (2^32 + 977) if carry == 1 (branchless: mask = 0 or 0xFFFFFFFF).
        uint mask = 0u - carry;
        return ReduceOnce(r0, r1, r2, r3, r4, r5, r6, r7, mask & 1u);
    }

    private static Fe FeSub(in Fe a, in Fe b)
    {
        long d = (long)a.V0 - b.V0; uint r0 = (uint)d;
        d = (d >> 32) + a.V1 - b.V1; uint r1 = (uint)d;
        d = (d >> 32) + a.V2 - b.V2; uint r2 = (uint)d;
        d = (d >> 32) + a.V3 - b.V3; uint r3 = (uint)d;
        d = (d >> 32) + a.V4 - b.V4; uint r4 = (uint)d;
        d = (d >> 32) + a.V5 - b.V5; uint r5 = (uint)d;
        d = (d >> 32) + a.V6 - b.V6; uint r6 = (uint)d;
        d = (d >> 32) + a.V7 - b.V7; uint r7 = (uint)d;
        uint borrow = (uint)((d >> 32) & 1L); // 1 if negative, 0 otherwise

        uint mask = 0u - borrow;
        ulong s = (ulong)r0 + (P0 & mask); r0 = (uint)s;
        s = (s >> 32) + r1 + (P1 & mask); r1 = (uint)s;
        s = (s >> 32) + r2 + (P2 & mask); r2 = (uint)s;
        s = (s >> 32) + r3 + (P3 & mask); r3 = (uint)s;
        s = (s >> 32) + r4 + (P4 & mask); r4 = (uint)s;
        s = (s >> 32) + r5 + (P5 & mask); r5 = (uint)s;
        s = (s >> 32) + r6 + (P6 & mask); r6 = (uint)s;
        s = (s >> 32) + r7 + (P7 & mask); r7 = (uint)s;
        return new Fe { V0 = r0, V1 = r1, V2 = r2, V3 = r3, V4 = r4, V5 = r5, V6 = r6, V7 = r7 };
    }

    private static Fe FeMulSmall(in Fe a, uint k)
    {
        ulong p = (ulong)a.V0 * k; uint r0 = (uint)p;
        p = (p >> 32) + (ulong)a.V1 * k; uint r1 = (uint)p;
        p = (p >> 32) + (ulong)a.V2 * k; uint r2 = (uint)p;
        p = (p >> 32) + (ulong)a.V3 * k; uint r3 = (uint)p;
        p = (p >> 32) + (ulong)a.V4 * k; uint r4 = (uint)p;
        p = (p >> 32) + (ulong)a.V5 * k; uint r5 = (uint)p;
        p = (p >> 32) + (ulong)a.V6 * k; uint r6 = (uint)p;
        p = (p >> 32) + (ulong)a.V7 * k; uint r7 = (uint)p;
        ulong hi = p >> 32;

        // Fold hi * (2^32 + 977)
        ulong c = r0 + (hi * 977UL); r0 = (uint)c;
        c = (c >> 32) + r1 + hi; r1 = (uint)c;
        c = (c >> 32) + r2; r2 = (uint)c;
        c = (c >> 32) + r3; r3 = (uint)c;
        c = (c >> 32) + r4; r4 = (uint)c;
        c = (c >> 32) + r5; r5 = (uint)c;
        c = (c >> 32) + r6; r6 = (uint)c;
        c = (c >> 32) + r7; r7 = (uint)c;
        return ReduceOnce(r0, r1, r2, r3, r4, r5, r6, r7, (uint)(c >> 32));
    }

    private static Fe FeMul(in Fe a, in Fe b)
    {
        Span<uint> av = [a.V0, a.V1, a.V2, a.V3, a.V4, a.V5, a.V6, a.V7];
        Span<uint> bv = [b.V0, b.V1, b.V2, b.V3, b.V4, b.V5, b.V6, b.V7];

        // Schoolbook 8x8 -> 16-limb product (little-endian).
        Span<uint> prod = stackalloc uint[16];
        Span<uint> r = stackalloc uint[9];
        try
        {
            for (int i = 0; i < 8; i++)
            {
                ulong carry = 0;
                ulong ai = av[i];
                for (int j = 0; j < 8; j++)
                {
                    ulong cur = prod[i + j] + (ai * bv[j]) + carry;
                    prod[i + j] = (uint)cur;
                    carry = cur >> 32;
                }
                prod[i + 8] = (uint)carry;
            }

            // Fold high 256 bits via 2^256 ≡ 2^32 + 977 (mod p):
            // r[0..8] = prod[0..7] + prod[8..15] * 977
            ulong c = 0;
            for (int i = 0; i < 8; i++)
            {
                ulong cur = prod[i] + (prod[i + 8] * 977UL) + c;
                r[i] = (uint)cur;
                c = cur >> 32;
            }
            r[8] = (uint)c;

            // Add prod[8..15] * 2^32 into r[1..9]
            ulong c2 = 0;
            for (int i = 0; i < 8; i++)
            {
                ulong cur = r[i + 1] + (ulong)prod[i + 8] + c2;
                r[i + 1] = (uint)cur;
                c2 = cur >> 32;
            }
            uint r9 = (uint)c2;

            // Second fold of top 33 bits (r[8] + r9 * 2^32) * (2^32 + 977)
            ulong k0 = r[8] * 977UL;
            ulong k1 = r9 * 977UL;
            c = r[0] + k0; r[0] = (uint)c;
            c = (c >> 32) + r[1] + k1 + r[8]; r[1] = (uint)c;
            c = (c >> 32) + r[2] + r9; r[2] = (uint)c;
            c = (c >> 32) + r[3]; r[3] = (uint)c;
            c = (c >> 32) + r[4]; r[4] = (uint)c;
            c = (c >> 32) + r[5]; r[5] = (uint)c;
            c = (c >> 32) + r[6]; r[6] = (uint)c;
            c = (c >> 32) + r[7]; r[7] = (uint)c;

            return ReduceOnce(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], (uint)(c >> 32));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(av);
            SecureMemoryOperations.SecureClear(bv);
            SecureMemoryOperations.SecureClear(prod);
            SecureMemoryOperations.SecureClear(r);
        }
    }

    private static Fe FeInv(in Fe a)
    {
        // Fermat inversion: a^(p - 2) mod p using fixed square-and-multiply.
        // p - 2 = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D (public constant).
        Fe result = Fe.One;
        Fe baseVal = a;
        Span<uint> exp = [0xFFFFFC2Du, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu];
        for (int i = 7; i >= 0; i--)
        {
            uint word = exp[i];
            for (int bit = 31; bit >= 0; bit--)
            {
                result = FeMul(result, result);
                if (((word >> bit) & 1u) != 0)
                {
                    result = FeMul(result, baseVal);
                }
            }
        }
        return result;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Fe ReduceOnce(uint r0, uint r1, uint r2, uint r3, uint r4, uint r5, uint r6, uint r7, uint carry)
    {
        // Fold carry * (2^32 + 977)
        ulong fold = carry;
        ulong s = r0 + (fold * 977UL); r0 = (uint)s;
        s = (s >> 32) + r1 + fold; r1 = (uint)s;
        s = (s >> 32) + r2; r2 = (uint)s;
        s = (s >> 32) + r3; r3 = (uint)s;
        s = (s >> 32) + r4; r4 = (uint)s;
        s = (s >> 32) + r5; r5 = (uint)s;
        s = (s >> 32) + r6; r6 = (uint)s;
        s = (s >> 32) + r7; r7 = (uint)s;
        // Branchless conditional subtract of p: compute r - p, select r - p if no borrow.
        long d = (long)r0 - P0; uint t0 = (uint)d;
        d = (d >> 32) + r1 - P1; uint t1 = (uint)d;
        d = (d >> 32) + r2 - P2; uint t2 = (uint)d;
        d = (d >> 32) + r3 - P3; uint t3 = (uint)d;
        d = (d >> 32) + r4 - P4; uint t4 = (uint)d;
        d = (d >> 32) + r5 - P5; uint t5 = (uint)d;
        d = (d >> 32) + r6 - P6; uint t6 = (uint)d;
        d = (d >> 32) + r7 - P7; uint t7 = (uint)d;
        uint borrow = (uint)((d >> 32) & 1L);
        uint useSub = (s >> 32) != 0 ? 1u : (1u - borrow);
        uint mask = 0u - useSub;
        uint invMask = ~mask;
        return new Fe
        {
            V0 = (t0 & mask) | (r0 & invMask),
            V1 = (t1 & mask) | (r1 & invMask),
            V2 = (t2 & mask) | (r2 & invMask),
            V3 = (t3 & mask) | (r3 & invMask),
            V4 = (t4 & mask) | (r4 & invMask),
            V5 = (t5 & mask) | (r5 & invMask),
            V6 = (t6 & mask) | (r6 & invMask),
            V7 = (t7 & mask) | (r7 & invMask)
        };
    }

    private static BigInteger Field(BigInteger value) => Mod(value, FieldPrime);
    private static BigInteger Parse(string hex) => BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
}
