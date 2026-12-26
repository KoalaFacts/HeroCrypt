#if NET10_0_OR_GREATER
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hybrid;

/// <summary>
/// Strict PEM and DER decoding helpers for post-quantum cryptographic keys.
/// </summary>
internal static class PqcPemHelper
{
    /// <summary>
    /// Expected PEM label for SubjectPublicKeyInfo public keys.
    /// </summary>
    public const string PublicKeyLabel = "PUBLIC KEY";

    /// <summary>
    /// Expected PEM label for PKCS#8 private keys.
    /// </summary>
    public const string PrivateKeyLabel = "PRIVATE KEY";

    /// <summary>
    /// Validates that <paramref name="pem"/> contains exactly one PEM block with the exact
    /// <paramref name="expectedLabel"/> and decodes its DER payload.
    /// </summary>
    /// <param name="pem">The PEM-encoded text to validate and decode.</param>
    /// <param name="expectedLabel">The exact expected PEM label (for example, <c>PUBLIC KEY</c> or <c>PRIVATE KEY</c>).</param>
    /// <param name="paramName">The parameter name for argument exceptions.</param>
    /// <returns>The decoded DER bytes. Callers must clear this buffer when decoding private key material.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="pem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="pem"/> is empty, contains multiple blocks or surrounding text,
    /// has a mismatched PEM label, or contains invalid Base64 content.
    /// </exception>
    public static byte[] DecodePem(string pem, string expectedLabel, string paramName)
    {
        ArgumentNullException.ThrowIfNull(pem, paramName);

        var text = pem.AsSpan().Trim();
        if (text.IsEmpty)
        {
            throw new ArgumentException("PEM string cannot be empty or whitespace.", paramName);
        }

        if (!PemEncoding.TryFind(text, out var fields))
        {
            throw new ArgumentException(
                $"Invalid PEM format. Expected a single '{expectedLabel}' PEM block.",
                paramName);
        }

        if (fields.Location.GetOffsetAndLength(text.Length) != (0, text.Length))
        {
            throw new ArgumentException(
                $"Expected exactly one '{expectedLabel}' PEM block with no surrounding or trailing data.",
                paramName);
        }

        var actualLabel = text[fields.Label];
        if (!actualLabel.SequenceEqual(expectedLabel.AsSpan()))
        {
            throw new ArgumentException(
                $"Expected PEM label '{expectedLabel}', but found '{actualLabel}'.",
                paramName);
        }

        var raw = new byte[fields.DecodedDataLength];
        if (!Convert.TryFromBase64Chars(text[fields.Base64Data], raw, out var bytesWritten) || bytesWritten != raw.Length)
        {
            SecureMemoryOperations.SecureClear(raw);
            throw new ArgumentException("Invalid PEM base64 data.", paramName);
        }

        return raw;
    }

    /// <summary>
    /// Validates that <paramref name="der"/> is a single canonical DER ASN.1 SEQUENCE whose
    /// declared length matches <paramref name="der"/> exactly (rejecting truncated or trailing bytes).
    /// </summary>
    /// <param name="der">The DER-encoded SubjectPublicKeyInfo or PKCS#8 PrivateKeyInfo bytes.</param>
    /// <exception cref="CryptographicException">
    /// Thrown when <paramref name="der"/> is not a canonical DER SEQUENCE or has trailing/truncated bytes.
    /// </exception>
    public static void ValidateExactDerSequence(ReadOnlySpan<byte> der)
    {
        if (der.Length < 2 || der[0] != 0x30)
        {
            throw new CryptographicException("Invalid DER-encoded key: expected ASN.1 SEQUENCE.");
        }

        var lengthByte = der[1];
        int headerLength;
        int contentLength;

        if ((lengthByte & 0x80) == 0)
        {
            headerLength = 2;
            contentLength = lengthByte;
        }
        else
        {
            var lengthOfLength = lengthByte & 0x7F;
            if (lengthOfLength == 0 || lengthOfLength > 4 || der.Length < 2 + lengthOfLength)
            {
                throw new CryptographicException("Invalid DER-encoded key: malformed ASN.1 length.");
            }

            if (der[2] == 0)
            {
                throw new CryptographicException("Invalid DER-encoded key: non-canonical ASN.1 length.");
            }

            long parsed = 0;
            for (var i = 0; i < lengthOfLength; i++)
            {
                parsed = (parsed << 8) | der[2 + i];
            }

            if (parsed < 128 || parsed > int.MaxValue)
            {
                throw new CryptographicException("Invalid DER-encoded key: non-canonical ASN.1 length.");
            }

            headerLength = 2 + lengthOfLength;
            contentLength = (int)parsed;
        }

        if ((long)headerLength + contentLength != der.Length)
        {
            throw new CryptographicException("Invalid DER-encoded key: trailing or truncated bytes detected.");
        }
    }
}
#endif
