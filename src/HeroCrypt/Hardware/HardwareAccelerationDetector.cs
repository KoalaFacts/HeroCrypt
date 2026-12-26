#if NET5_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using ArmSha256 = System.Runtime.Intrinsics.Arm.Sha256;
#endif
using System.Runtime.InteropServices;

namespace HeroCrypt.Hardware;

/// <summary>
/// Detects available hardware acceleration capabilities
/// </summary>
internal static class HardwareAccelerationDetector
{
    /// <summary>
    /// Checks if Intel AES-NI is available
    /// </summary>
#if NET5_0_OR_GREATER
    public static bool IsAesNiAvailable => Aes.IsSupported;
#else
    public static bool IsAesNiAvailable => false; // Not detectable in .NET Standard
#endif

    /// <summary>
    /// Checks if AVX2 instructions are available
    /// </summary>
#if NET5_0_OR_GREATER
    public static bool IsAvx2Available => Avx2.IsSupported;
#else
    public static bool IsAvx2Available => false; // Not detectable in .NET Standard
#endif

    /// <summary>
    /// Checks if AVX-512 instructions are available
    /// </summary>
#if NET8_0_OR_GREATER
    public static bool IsAvx512Available => Avx512F.IsSupported;
#else
    public static bool IsAvx512Available => false; // Not detectable prior to .NET 8
#endif

    /// <summary>
    /// Checks if Intel RDRAND/RDSEED is available
    /// </summary>
#if NET5_0_OR_GREATER
    public static bool IsRdrandAvailable => CheckRdrandSupport();
#else
    public static bool IsRdrandAvailable => false; // Not detectable in .NET Standard
#endif

    /// <summary>
    /// Checks if Intel SHA extensions are available
    /// </summary>
#if NET5_0_OR_GREATER
    public static bool IsShaExtensionsAvailable => CheckShaExtensionsSupport();
#else
    public static bool IsShaExtensionsAvailable => false; // Not detectable in .NET Standard
#endif

    /// <summary>
    /// Checks if ARM crypto extensions are available
    /// </summary>
    public static bool IsArmCryptoAvailable => CheckArmCryptoSupport();

    /// <summary>
    /// Gets a summary of available hardware capabilities
    /// </summary>
    /// <returns>Hardware capabilities summary</returns>
    public static HardwareCapabilities GetCapabilities()
    {
        return new HardwareCapabilities
        {
            AesNiSupported = IsAesNiAvailable,
            Avx2Supported = IsAvx2Available,
            Avx512Supported = IsAvx512Available,
            RdrandSupported = IsRdrandAvailable,
            ShaExtensionsSupported = IsShaExtensionsAvailable,
            ArmCryptoSupported = IsArmCryptoAvailable,
            ProcessorArchitecture = RuntimeInformation.ProcessArchitecture,
            OperatingSystem = RuntimeInformation.OSDescription,
            ProcessorCount = Environment.ProcessorCount
        };
    }

    private static bool CheckArmCryptoSupport()
    {
#if NET5_0_OR_GREATER
        return ArmAes.IsSupported && ArmSha256.IsSupported;
#else
        return false; // Not detectable in .NET Standard
#endif
    }

#if NET5_0_OR_GREATER
    private static bool CheckRdrandSupport()
    {
        if (!X86Base.IsSupported)
        {
            return false;
        }

        // CPUID leaf 1, ECX bit 30 indicates RDRAND support.
        (_, _, int ecx, _) = X86Base.CpuId(1, 0);
        return (ecx & (1 << 30)) != 0;
    }

    private static bool CheckShaExtensionsSupport()
    {
        if (!X86Base.IsSupported)
        {
            return false;
        }

        // Verify leaf 7 is supported before querying structured extended feature flags.
        (int maxLeaf, _, _, _) = X86Base.CpuId(0, 0);
        if (maxLeaf < 7)
        {
            return false;
        }

        // CPUID leaf 7, subleaf 0, EBX bit 29 indicates Intel SHA extensions support.
        (_, int ebx, _, _) = X86Base.CpuId(7, 0);
        return (ebx & (1 << 29)) != 0;
    }
#endif
}

/// <summary>
/// Hardware capabilities information
/// </summary>
public class HardwareCapabilities
{

    /// <summary>
    /// Whether Intel AES-NI is supported
    /// </summary>
    public bool AesNiSupported { get; set; }

    /// <summary>
    /// Whether AVX2 instructions are supported
    /// </summary>
    public bool Avx2Supported { get; set; }

    /// <summary>
    /// Whether AVX-512 instructions are supported
    /// </summary>
    public bool Avx512Supported { get; set; }

    /// <summary>
    /// Whether Intel RDRAND/RDSEED is supported
    /// </summary>
    public bool RdrandSupported { get; set; }

    /// <summary>
    /// Whether Intel SHA extensions are supported
    /// </summary>
    public bool ShaExtensionsSupported { get; set; }

    /// <summary>
    /// Whether ARM crypto extensions are supported
    /// </summary>
    public bool ArmCryptoSupported { get; set; }

    /// <summary>
    /// Processor architecture
    /// </summary>
    public Architecture ProcessorArchitecture { get; set; }

    /// <summary>
    /// Operating system description
    /// </summary>
    public string OperatingSystem { get; set; } = string.Empty;

    /// <summary>
    /// Number of processor cores
    /// </summary>
    public int ProcessorCount { get; set; }

    /// <summary>
    /// Gets a human-readable summary
    /// </summary>
    /// <returns>Capabilities summary</returns>
    public override string ToString()
    {
        var capabilities = new List<string>();

        if (AesNiSupported)
        {
            capabilities.Add("AES-NI");
        }

        if (Avx2Supported)
        {
            capabilities.Add("AVX2");
        }

        if (Avx512Supported)
        {
            capabilities.Add("AVX-512");
        }

        if (RdrandSupported)
        {
            capabilities.Add("RDRAND");
        }

        if (ShaExtensionsSupported)
        {
            capabilities.Add("SHA");
        }

        if (ArmCryptoSupported)
        {
            capabilities.Add("ARM Crypto");
        }

        var capabilityString = capabilities.Count > 0 ? string.Join(", ", capabilities) : "None";

        return $"Architecture: {ProcessorArchitecture}, " +
               $"Cores: {ProcessorCount}, " +
               $"Hardware Acceleration: {capabilityString}";
    }
}
