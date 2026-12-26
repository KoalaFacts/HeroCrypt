namespace HeroCrypt.Security;

#if !NET10_0_OR_GREATER
/// <summary>
/// Zero-allocation disposable wrapper around <see cref="Monitor"/> that mirrors .NET 10 lock scopes.
/// </summary>
internal readonly struct LockReleaser : IDisposable
{
    private readonly object target;

    /// <summary>
    /// Acquires the monitor lock on <paramref name="target"/>.
    /// </summary>
    /// <param name="target">The lock object to enter.</param>
    public LockReleaser(object target)
    {
        this.target = target ?? throw new ArgumentNullException(nameof(target));
        Monitor.Enter(this.target);
    }

    /// <summary>
    /// Releases the monitor lock acquired during construction.
    /// </summary>
    public void Dispose()
    {
        if (target is not null)
        {
            Monitor.Exit(target);
        }
    }
}
#endif
