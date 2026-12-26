#if NET10_0_OR_GREATER
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hybrid;

/// <summary>
/// Strict PEM decoding helper for post-quantum cryptographic keys.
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
                $"Expected PEM label '{expectedLabel}', but found '{actualLabel.ToString()}'.",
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
}
#endif
