using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ed25519;

/// <summary>
/// RFC 8032 Ed25519 digital signature implementation.
/// </summary>
/// <remarks>
/// <para>
/// Ed25519 is an elliptic curve digital signature algorithm using Curve25519.
/// It provides high security (128-bit security level), fast signing and verification,
/// and small key/signature sizes.
/// </para>
/// <para>
/// This is a pure managed implementation based on the TweetNaCl reference.
/// </para>
/// </remarks>
internal sealed class Ed25519Core
{
    private readonly SecurityPolicyOptions policy;
    private readonly Ed25519Impl impl;

    /// <summary>
    /// Initializes a Ed25519Core with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public Ed25519Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
        impl = new Ed25519Impl();
    }

    /// <summary>
    /// Size of Ed25519 signatures in bytes (64 bytes as per RFC 8032)
    /// </summary>
    public const int SIGNATURE_SIZE = 64;

    /// <summary>
    /// Size of Ed25519 public keys in bytes (32 bytes as per RFC 8032)
    /// </summary>
    public const int PUBLIC_KEY_SIZE = 32;

    /// <summary>
    /// Size of Ed25519 private keys (seeds) in bytes (32 bytes as per RFC 8032)
    /// </summary>
    public const int PRIVATE_KEY_SIZE = 32;

    /// <summary>
    /// Generates a new Ed25519 key pair
    /// </summary>
    /// <returns>A tuple containing the private key (seed) and public key</returns>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("ED25519");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(privateKey);

        var publicKey = DerivePublicKey(privateKey);
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derives the public key from a private key (seed)
    /// </summary>
    /// <param name="privateKey">The private key seed (32 bytes)</param>
    /// <returns>The corresponding public key (32 bytes)</returns>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        ValidatePrivateKey(privateKey);
        return impl.DerivePublicKey(privateKey.ToArray());
    }

    /// <summary>
    /// Signs a message using the private key
    /// </summary>
    /// <param name="message">The message to sign</param>
    /// <param name="privateKey">The private key seed (32 bytes)</param>
    /// <returns>The signature (64 bytes)</returns>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        policy.ValidateSignature("ED25519");
        ValidatePrivateKey(privateKey);
        return impl.Sign(message.ToArray(), privateKey.ToArray());
    }

    /// <summary>
    /// Verifies a signature against a message using the public key
    /// </summary>
    /// <param name="message">The message that was signed</param>
    /// <param name="signature">The signature to verify (64 bytes)</param>
    /// <param name="publicKey">The public key (32 bytes)</param>
    /// <returns>True if the signature is valid, false otherwise</returns>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        policy.ValidateSignature("ED25519");
        if (publicKey.Length != PUBLIC_KEY_SIZE)
        {
            throw new ArgumentException("Public key must be 32 bytes", nameof(publicKey));
        }
        if (signature.Length != SIGNATURE_SIZE)
        {
            throw new ArgumentException("Signature must be 64 bytes", nameof(signature));
        }

        return impl.Verify(message.ToArray(), signature.ToArray(), publicKey.ToArray());
    }

    private void ValidatePrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != PRIVATE_KEY_SIZE)
        {
            throw new ArgumentException("Private key must be 32 bytes", nameof(privateKey));
        }
    }
}

/// <summary>
/// Ed25519 implementation based on TweetNaCl reference implementation.
/// Uses 64-bit limb representation for field elements.
/// </summary>
internal sealed partial class Ed25519Impl
{
    // Static readonly constants for Ed25519 curve (avoid allocation on every call)
    private static readonly long[] GfDConst =
    [
        0x78a3, 0x1359, 0x4dca, 0x75eb,
        0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7,
        0xfe73, 0x2b6f, 0x6cee, 0x5203
    ];

    private static readonly long[] GfD2Const =
    [
        0xf159, 0x26b2, 0x9b94, 0xebd6,
        0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e,
        0xfce7, 0x56df, 0xd9dc, 0x2406
    ];

    private static readonly long[] GfXConst =
    [
        0xd51a, 0x8f25, 0x2d60, 0xc956,
        0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
        0x53fe, 0xcd6e, 0x36d3, 0x2169
    ];

    private static readonly long[] GfYConst =
    [
        0x6658, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666
    ];

    private static readonly long[] GfIConst =
    [
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee,
        0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
        0xdf0b, 0x4fc1, 0x2480, 0x2b83
    ];

    // The group order L (as bytes)
    private static readonly byte[] L =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    /// <summary>
    /// Derives a public key from the given seed using Ed25519 curve operations.
    /// </summary>
    /// <param name="seed">The 32-byte seed to derive the public key from.</param>
    /// <returns>The 32-byte public key.</returns>
    public byte[] DerivePublicKey(byte[] seed)
    {
        var h = Sha512(seed);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;

        var p = new long[4][];
        for (var i = 0; i < 4; i++)
        {
            p[i] = new long[16];
        }

        Scalarbase(p, h);
        var pk = new byte[32];
        Pack(pk, p);

        ClearArray(h);
        return pk;
    }

    /// <summary>
    /// Signs a message using the Ed25519 signature algorithm.
    /// </summary>
    /// <param name="m">The message to sign.</param>
    /// <param name="sk">The 32-byte secret key (seed).</param>
    /// <returns>The 64-byte signature.</returns>
    public byte[] Sign(byte[] m, byte[] sk)
    {
        var h = Sha512(sk);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;

        // Derive public key
        var p = new long[4][];
        for (var i = 0; i < 4; i++)
        {
            p[i] = new long[16];
        }
        Scalarbase(p, h);
        var pk = new byte[32];
        Pack(pk, p);

        // r = H(h[32..64] || m)
        var mlen = m.Length;
        var sm = new byte[64 + mlen];

        Array.Copy(m, 0, sm, 64, mlen);
        Array.Copy(h, 32, sm, 32, 32);

        var r = Sha512(sm.AsSpan(32, 32 + mlen).ToArray());
        Reduce(r);

        // R = rB
        Scalarbase(p, r);
        Pack(sm, p);

        // k = H(R || A || m)
        Array.Copy(pk, 0, sm, 32, 32);
        var hram = Sha512(sm);
        Reduce(hram);

        // S = r + k*a
        var x = new long[64];
        for (var i = 0; i < 32; i++)
        {
            x[i] = r[i];
        }

        for (var i = 0; i < 32; i++)
        {
            for (var j = 0; j < 32; j++)
            {
                x[i + j] += (long)hram[i] * h[j];
            }
        }

        ModL(sm, 32, x);

        var sig = new byte[64];
        Array.Copy(sm, 0, sig, 0, 64);

        ClearArray(h);
        ClearLongArray(x);
        ClearArray(r);

        return sig;
    }

    /// <summary>
    /// Verifies an Ed25519 signature with strict RFC 8032 canonical checks
    /// and small-order rejection for both the public key and R point.
    /// </summary>
    /// <param name="m">The original message.</param>
    /// <param name="sm">The 64-byte signature to verify.</param>
    /// <param name="pk">The 32-byte public key.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    public bool Verify(byte[] m, byte[] sm, byte[] pk)
    {
        if (pk.Length != 32 || sm.Length != 64)
        {
            return false;
        }

        // Enforce canonical y < p encodings for both A and R, and canonical 0 <= S < L.
        var rSpan = sm.AsSpan(0, 32);
        var sSpan = sm.AsSpan(32, 32);
        if (!XEdCanonical(pk, signBit: true) || !XEdCanonical(rSpan, signBit: true) || !IsScalarLessThanL(sSpan))
        {
            return false;
        }

        var t = new byte[32];
        var xBytes = new byte[32];
        byte[] rBytes = [];
        byte[] sBytes = [];
        byte[] fullm = [];
        byte[] h = [];
        long[][] p = [];
        long[][] q = [];
        long[][] rPoint = [];

        try
        {
            p = NewXEdPoint();
            q = NewXEdPoint();
            rPoint = NewXEdPoint();
            rBytes = rSpan.ToArray();

            if (!Unpackneg(q, pk) || !Unpackneg(rPoint, rBytes))
            {
                return false;
            }

            // Reject non-canonical sign-bit=1 encodings of points with x == 0.
            Pack25519(xBytes, q[0]);
            if ((pk[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            Pack25519(xBytes, rPoint[0]);
            if ((rBytes[31] & 128) != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            // Reject small-order public keys A (q holds -A, same order) and R points (8*P == O).
            if (IsSmallOrder(q) || IsSmallOrder(rPoint))
            {
                return false;
            }

            // Reconstruct message for hashing
            var mlen = m.Length;
            fullm = new byte[64 + mlen];
            Array.Copy(sm, 0, fullm, 0, 32);  // R
            Array.Copy(pk, 0, fullm, 32, 32); // A
            Array.Copy(m, 0, fullm, 64, mlen);

            h = Sha512(fullm);
            Reduce(h);

            sBytes = sSpan.ToArray();
            Scalarmult(p, q, h);
            Scalarbase(q, sBytes);
            Add(p, q);
            Pack(t, p);

            return SecureMemoryOperations.ConstantTimeEquals(rSpan, t);
        }
        finally
        {
            ClearArray(t);
            ClearArray(xBytes);
            ClearArray(rBytes);
            ClearArray(sBytes);
            ClearArray(fullm);
            ClearArray(h);
            ClearXEdPoint(p);
            ClearXEdPoint(q);
            ClearXEdPoint(rPoint);
        }
    }

    private static bool IsScalarLessThanL(ReadOnlySpan<byte> s)
    {
        for (var i = 31; i >= 0; i--)
        {
            if (s[i] < L[i])
            {
                return true;
            }
            if (s[i] > L[i])
            {
                return false;
            }
        }
        return false;
    }

    private static bool IsAllZero32(ReadOnlySpan<byte> bytes)
    {
        var acc = 0;
        for (var i = 0; i < 32; i++)
        {
            acc |= bytes[i];
        }
        return acc == 0;
    }

    private bool IsSmallOrder(long[][] point)
    {
        long[][] doubled = [];
        try
        {
            doubled = NewXEdPoint();
            for (var i = 0; i < 4; i++)
            {
                Set25519(doubled[i], point[i]);
            }

            // Compute 8*P; if it equals the neutral element (0, 1) (x == 0 && y == z), P has small order.
            Add(doubled, doubled);
            Add(doubled, doubled);
            Add(doubled, doubled);

            return Neq25519(doubled[0], Gf0()) && Neq25519(doubled[1], doubled[2]);
        }
        finally
        {
            ClearXEdPoint(doubled);
        }
    }

    private void Set25519(long[] r, long[] a)
    {
        for (var i = 0; i < 16; i++)
        {
            r[i] = a[i];
        }
    }

    private void Car25519(long[] o)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            var c = o[i] >> 16;
            o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + (i == 15 ? 37 * (c - 1) : 0);
            o[i] -= c << 16;
        }
    }

    private void Sel25519(long[] p, long[] q, int b)
    {
        long c = ~(b - 1);
        for (var i = 0; i < 16; i++)
        {
            var t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private void Pack25519(byte[] o, long[] n)
    {
        long[] m = [];
        long[] t = [];
        try
        {
            m = new long[16];
            t = new long[16];

            for (var i = 0; i < 16; i++)
            {
                t[i] = n[i];
            }

            Car25519(t);
            Car25519(t);
            Car25519(t);

            for (var j = 0; j < 2; j++)
            {
                m[0] = t[0] - 0xFFED;
                for (var i = 1; i < 15; i++)
                {
                    m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
                    m[i - 1] &= 0xFFFF;
                }
                m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
                var b = (int)((m[15] >> 16) & 1);
                m[14] &= 0xFFFF;
                Sel25519(t, m, 1 - b);
            }

            for (var i = 0; i < 16; i++)
            {
                o[2 * i] = (byte)(t[i] & 0xFF);
                o[2 * i + 1] = (byte)(t[i] >> 8);
            }

        }
        finally
        {
            ClearLongArray(m);
            ClearLongArray(t);
        }
    }

    private void Unpack25519(long[] o, byte[] n)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = (n[2 * i] & 0xFF) + ((long)(n[2 * i + 1] & 0xFF) << 8);
        }
        o[15] &= 0x7FFF;
    }

    private void A(long[] o, long[] a, long[] b)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = a[i] + b[i];
        }
    }

    private void Z(long[] o, long[] a, long[] b)
    {
        for (var i = 0; i < 16; i++)
        {
            o[i] = a[i] - b[i];
        }
    }

    private void M(long[] o, long[] a, long[] b)
    {
        long[] t = [];
        try
        {
            t = new long[31];

            for (var i = 0; i < 31; i++)
            {
                t[i] = 0;
            }

            for (var i = 0; i < 16; i++)
            {
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += a[i] * b[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            for (var i = 0; i < 16; i++)
            {
                o[i] = t[i];
            }

            Car25519(o);
            Car25519(o);

        }
        finally
        {
            ClearLongArray(t);
        }
    }

    private void S(long[] o, long[] a)
    {
        M(o, a, a);
    }

    private void Inv25519(long[] o, long[] i)
    {
        long[] c = [];
        try
        {
            c = new long[16];
            for (var a = 0; a < 16; a++)
            {
                c[a] = i[a];
            }

            for (var a = 253; a >= 0; a--)
            {
                S(c, c);
                if (a is not 2 and not 4)
                {
                    M(c, c, i);
                }
            }

            for (var a = 0; a < 16; a++)
            {
                o[a] = c[a];
            }

        }
        finally
        {
            ClearLongArray(c);
        }
    }

    private void Pow2523(long[] o, long[] i)
    {
        long[] c = [];
        try
        {
            c = new long[16];
            for (var a = 0; a < 16; a++)
            {
                c[a] = i[a];
            }

            for (var a = 250; a >= 0; a--)
            {
                S(c, c);
                if (a != 1)
                {
                    M(c, c, i);
                }
            }

            for (var a = 0; a < 16; a++)
            {
                o[a] = c[a];
            }

        }
        finally
        {
            ClearLongArray(c);
        }
    }

    private void Pack(byte[] r, long[][] p)
    {
        long[] tx = [];
        long[] ty = [];
        long[] zi = [];
        try
        {
            tx = new long[16];
            ty = new long[16];
            zi = new long[16];

            Inv25519(zi, p[2]);
            M(tx, p[0], zi);
            M(ty, p[1], zi);

            Pack25519(r, ty);
            r[31] ^= (byte)(Par25519(tx) << 7);

        }
        finally
        {
            ClearLongArray(tx);
            ClearLongArray(ty);
            ClearLongArray(zi);
        }
    }

    private int Par25519(long[] a)
    {
        byte[] d = [];
        try
        {
            d = new byte[32];
            Pack25519(d, a);
            return d[0] & 1;

        }
        finally
        {
            ClearArray(d);
        }
    }

    private bool Unpackneg(long[][] r, byte[] p)
    {
        long[] t = [];
        long[] chk = [];
        long[] num = [];
        long[] den = [];
        long[] den2 = [];
        long[] den4 = [];
        long[] den6 = [];
        try
        {
            t = new long[16];
            chk = new long[16];
            num = new long[16];
            den = new long[16];
            den2 = new long[16];
            den4 = new long[16];
            den6 = new long[16];

            Set25519(r[2], Gf1());
            Unpack25519(r[1], p);
            S(num, r[1]);
            M(den, num, GfD());
            Z(num, num, r[2]);
            A(den, r[2], den);

            S(den2, den);
            S(den4, den2);
            M(den6, den4, den2);
            M(t, den6, num);
            M(t, t, den);

            Pow2523(t, t);
            M(t, t, num);
            M(t, t, den);
            M(t, t, den);
            M(r[0], t, den);

            S(chk, r[0]);
            M(chk, chk, den);
            if (!Neq25519(chk, num))
            {
                M(r[0], r[0], GfI());
            }

            S(chk, r[0]);
            M(chk, chk, den);
            if (!Neq25519(chk, num))
            {
                return false;
            }

            if (Par25519(r[0]) == (p[31] >> 7))
            {
                Z(r[0], Gf0(), r[0]);
            }

            M(r[3], r[0], r[1]);
            return true;

        }
        finally
        {
            ClearLongArray(t);
            ClearLongArray(chk);
            ClearLongArray(num);
            ClearLongArray(den);
            ClearLongArray(den2);
            ClearLongArray(den4);
            ClearLongArray(den6);
        }
    }

    private bool Neq25519(long[] a, long[] b)
    {
        byte[] c = [];
        byte[] d = [];
        try
        {
            c = new byte[32];
            d = new byte[32];
            Pack25519(c, a);
            Pack25519(d, b);
            return CryptoVerify32(c, d);

        }
        finally
        {
            ClearArray(c);
            ClearArray(d);
        }
    }

    private void Add(long[][] p, long[][] q)
    {
        long[] a = [];
        long[] b = [];
        long[] c = [];
        long[] d = [];
        long[] e = [];
        long[] f = [];
        long[] g = [];
        long[] h = [];
        long[] t = [];
        try
        {
            a = new long[16];
            b = new long[16];
            c = new long[16];
            d = new long[16];
            e = new long[16];
            f = new long[16];
            g = new long[16];
            h = new long[16];
            t = new long[16];

            Z(a, p[1], p[0]);
            Z(t, q[1], q[0]);
            M(a, a, t);
            A(b, p[0], p[1]);
            A(t, q[0], q[1]);
            M(b, b, t);
            M(c, p[3], q[3]);
            M(c, c, GfD2());
            M(d, p[2], q[2]);
            A(d, d, d);
            Z(e, b, a);
            Z(f, d, c);
            A(g, d, c);
            A(h, b, a);

            M(p[0], e, f);
            M(p[1], h, g);
            M(p[2], g, f);
            M(p[3], e, h);

        }
        finally
        {
            ClearLongArray(a);
            ClearLongArray(b);
            ClearLongArray(c);
            ClearLongArray(d);
            ClearLongArray(e);
            ClearLongArray(f);
            ClearLongArray(g);
            ClearLongArray(h);
            ClearLongArray(t);
        }
    }

    private void Cswap(long[][] p, long[][] q, int b)
    {
        for (var i = 0; i < 4; i++)
        {
            Sel25519(p[i], q[i], b);
        }
    }

    private void Scalarbase(long[][] p, byte[] s)
    {
        long[][] q = [];
        try
        {
            q = new long[4][];
            for (var i = 0; i < 4; i++)
            {
                q[i] = new long[16];
            }

            Set25519(q[0], GfX());
            Set25519(q[1], GfY());
            Set25519(q[2], Gf1());
            M(q[3], GfX(), GfY());

            Scalarmult(p, q, s);

        }
        finally
        {
            ClearXEdPoint(q);
        }
    }

    private void Scalarmult(long[][] p, long[][] q, byte[] s)
    {
        Set25519(p[0], Gf0());
        Set25519(p[1], Gf1());
        Set25519(p[2], Gf1());
        Set25519(p[3], Gf0());

        for (var i = 255; i >= 0; i--)
        {
            var b = (s[i / 8] >> (i & 7)) & 1;
            Cswap(p, q, b);
            Add(q, p);
            Add(p, p);
            Cswap(p, q, b);
        }
    }

    private void ModL(byte[] r, int roff, long[] x)
    {
        for (var i = 63; i >= 32; i--)
        {
            long carry = 0;
            for (var j = i - 32; j < i - 12; j++)
            {
                x[j] += carry - 16 * x[i] * L[j - (i - 32)];
                carry = (x[j] + 128) >> 8;
                x[j] -= carry << 8;
            }
            x[i - 12] += carry;
            x[i] = 0;
        }

        long carry2 = 0;
        for (var j = 0; j < 32; j++)
        {
            x[j] += carry2 - (x[31] >> 4) * L[j];
            carry2 = x[j] >> 8;
            x[j] &= 255;
        }

        for (var j = 0; j < 32; j++)
        {
            x[j] -= carry2 * L[j];
        }

        for (var i = 0; i < 32; i++)
        {
            x[i + 1] += x[i] >> 8;
            r[roff + i] = (byte)(x[i] & 255);
        }
    }

    private void Reduce(byte[] r)
    {
        long[] x = [];
        try
        {
            x = new long[64];
            for (var i = 0; i < 64; i++)
            {
                x[i] = r[i];
            }
            for (var i = 0; i < 64; i++)
            {
                r[i] = 0;
            }
            ModL(r, 0, x);

        }
        finally
        {
            ClearLongArray(x);
        }
    }

    private long[] Gf0()
    {
        return new long[16];
    }

    private long[] Gf1()
    {
        var gf = new long[16];
        gf[0] = 1;
        return gf;
    }

    private long[] GfD()
    {
        return (long[])GfDConst.Clone();
    }

    private long[] GfD2()
    {
        return (long[])GfD2Const.Clone();
    }

    private long[] GfX()
    {
        return (long[])GfXConst.Clone();
    }

    private long[] GfY()
    {
        return (long[])GfYConst.Clone();
    }

    private long[] GfI()
    {
        return (long[])GfIConst.Clone();
    }

    /// <summary>
    /// Performs constant-time comparison of two 32-byte arrays.
    /// Uses SecureMemoryOperations.ConstantTimeEquals for timing attack resistance.
    /// </summary>
    private bool CryptoVerify32(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        return SecureMemoryOperations.ConstantTimeEquals(x[..32], y[..32]);
    }

    private byte[] Sha512(byte[] m)
    {
#if NETSTANDARD
        using var sha = SHA512.Create();
        return sha.ComputeHash(m);
#else
        return SHA512.HashData(m);
#endif
    }

    private void ClearArray(byte[] a)
    {
        SecureMemoryOperations.SecureClear(a.AsSpan());
    }

    private void ClearLongArray(long[] a)
    {
        SecureMemoryOperations.SecureClear(a.AsSpan());
    }
}
