using System;

// ReSharper disable once CheckNamespace
namespace Theodicean.SharpAdb.TestShared;

/// <summary>
/// State of the System.Net.Security.UseNetworkFramework switch, which makes client-side
/// SslStream on macOS use Network.framework (TLS 1.3 support).
/// </summary>
internal static class NetworkFrameworkSwitch
{
    /// <summary>
    /// <see langword="true"/> when the switch is on. Reads it the same way the .NET runtime does:
    /// the AppContext switch wins, then the environment variable ("1" or "true").
    /// </summary>
    public static bool IsEnabled
    {
        get
        {
            if (AppContext.TryGetSwitch("System.Net.Security.UseNetworkFramework", out var enabled))
                return enabled;

            var env = Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK");
            return env == "1" || string.Equals(env, "true", StringComparison.OrdinalIgnoreCase);
        }
    }
}
