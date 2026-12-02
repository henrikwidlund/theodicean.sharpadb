using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

using Theodicean.SharpAdb.Auth;
using Theodicean.SharpAdb.Protocol;
using Theodicean.SharpAdb.TestShared;
using Theodicean.SharpAdb.Transport;

namespace Theodicean.SharpAdb.Tests;

public class StlsUpgradeTests
{
    /// <remarks>
    /// Skipped on macOS when System.Net.Security.UseNetworkFramework is on: the handshake between
    /// the Network.framework client and this in-process SslStream server does not finish. The same
    /// client works with a TLS 1.2 or TLS 1.3 OpenSSL server, so the cause is on the server side.
    /// </remarks>
    [Test]
    public async Task ConnectNegotiatesStlsAndContinuesEncrypted()
    {
        if (OperatingSystem.IsMacOS() && NetworkFrameworkSwitch.IsEnabled)
            Skip.Test("Handshake with the in-process SslStream server does not finish on macOS when UseNetworkFramework is on. See this test's remarks.");

        // Real-loopback TCP because SslStream needs a bidirectional stream that supports proper
        // half-close + flushing semantics. The in-memory pair used by other tests doesn't.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var serverSocket = await listener.AcceptSocketAsync();
            await using var rawStream = new NetworkStream(serverSocket, ownsSocket: true);
            var deviceTransport = new StreamAdbTransport(rawStream, ownsStream: false);

            // Expect CNXN.
            using (var pkt = await deviceTransport.ReadPacketAsync())
                await Assert.That(pkt.Header.Command).IsEqualTo(AdbCommand.Cnxn);

            // Send STLS.
            await deviceTransport.WritePacketAsync(new AdbHeader(AdbCommand.Stls, 1, 0, 0, 0), ReadOnlyMemory<byte>.Empty);

            // Expect STLS reply.
            using (var pkt = await deviceTransport.ReadPacketAsync())
                await Assert.That(pkt.Header.Command).IsEqualTo(AdbCommand.Stls);

            // Server-side TLS handshake.
            using var serverKey = AdbAuthKey.Generate("device@host");
            using var serverCert = serverKey.CreateSelfSignedCertificate("CN=adbd");

            var ssl = new SslStream(rawStream, leaveInnerStreamOpen: false);

            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCert,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls13 | System.Security.Authentication.SslProtocols.Tls12
            });

            await using var encryptedTransport = new StreamAdbTransport(ssl, ownsStream: true);

            // Send CNXN inside TLS.
            var banner = "device::ro.product.name=tlsdev\0"u8.ToArray();
            await encryptedTransport.WritePacketAsync(
                new AdbHeader(AdbCommand.Cnxn, AdbProtocolConstants.Version, AdbProtocolConstants.MaxPayload, (uint)banner.Length, 0),
                banner);

            // Hold open until client closes.
            try
            {
                await encryptedTransport.ReadPacketAsync();
            }
            catch
            {
                // Ignore
            }
        });

        using var clientKey = AdbAuthKey.Generate("client@host");
        var conn = await AdbConnection.ConnectTcpAsync("127.0.0.1", port, [clientKey]);
        await Assert.That(conn.DeviceInfo.Product).IsEqualTo("tlsdev");
        await conn.DisposeAsync();

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Test]
    public async Task UpgradeToTlsRejectsPendingBytesAfterStls()
    {
        // Regression: STLS must be the last ADB frame before TLS ClientHello. A misbehaving peer
        // that queues extra bytes after STLS would otherwise have those bytes fed into SslStream
        // as bogus TLS records, surfacing as opaque handshake failures. UpgradeToTlsAsync must
        // fast-fail with InvalidDataException *before* starting the TLS handshake.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var serverDone = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            // Single try/catch over the entire body so cancellation observed by ANY awaited
            // operation (accept/read/write/flush/delay) resolves the task normally instead of
            // transitioning it to the Canceled state and re-throwing through WaitAsync below.
            try
            {
                using var serverSocket = await listener.AcceptSocketAsync(serverDone.Token);
                // Disable Nagle so the single combined write below isn't held back waiting for
                // an ACK on Linux — Nagle can otherwise delay the garbage past the client's
                // DataAvailable check and flake the test.
                serverSocket.NoDelay = true;
                await using var rawStream = new NetworkStream(serverSocket, ownsSocket: true);
                await using var deviceTransport = new StreamAdbTransport(rawStream, ownsStream: false);

                using (var pkt = await deviceTransport.ReadPacketAsync(serverDone.Token))
                    await Assert.That(pkt.Header.Command).IsEqualTo(AdbCommand.Cnxn);

                // STLS frame + 4 KiB of garbage in a single WriteAsync so both land in one TCP
                // segment. With two separate writes the kernel may deliver the STLS header
                // before the garbage, leaving Socket.Available falsely reporting 0 when the
                // client checks it. One contiguous buffer guarantees the garbage is already
                // pending the moment the client finishes reading the STLS header.
                var combined = new byte[AdbProtocolConstants.HeaderSize + 4096];
                new AdbHeader(AdbCommand.Stls, 1, 0, 0, 0).WriteTo(combined);
                await rawStream.WriteAsync(combined, serverDone.Token);
                await rawStream.FlushAsync(serverDone.Token);

                // Hold the connection open until the test signals completion so we don't race
                // the client's read of Socket.Available against the server closing.
                await Task.Delay(Timeout.Infinite, serverDone.Token);
            }
            catch (OperationCanceledException)
            {
                // Expected: test body completed and signaled serverDone.
            }
        }, CancellationToken.None);

        using var clientKey = AdbAuthKey.Generate("client@host");
        try
        {
            await Assert.That(async () => await AdbConnection.ConnectTcpAsync("127.0.0.1", port, [clientKey], cancellationToken: CancellationToken.None))
                .ThrowsExactly<InvalidDataException>();
        }
        finally
        {
            await serverDone.CancelAsync();
            // No token passed to WaitAsync — serverDone is already canceled, so any token here
            // would make WaitAsync immediately throw before the server task has settled. We
            // just want the 5s wall-clock timeout fallback.
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task UpgradeToTlsFailureClosesInnerStreamOnlyWhenOwned(bool ownsStream)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        // Server reads the ClientHello, then closes, so the client handshake fails.
        var serverTask = Task.Run(async () =>
        {
            using var serverSocket = await listener.AcceptSocketAsync(timeout.Token);
            var buffer = new byte[4096];
            await serverSocket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
        }, CancellationToken.None);

        using var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await clientSocket.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using var rawStream = new NetworkStream(clientSocket, ownsSocket: false);
        await using var transport = new StreamAdbTransport(rawStream, ownsStream);

        using var clientKey = AdbAuthKey.Generate("client@host");
        using var clientCert = clientKey.CreateSelfSignedCertificate();

        var ex = await Assert.That(async () => await transport.UpgradeToTlsAsync(clientCert, timeout.Token)).Throws<Exception>();
        await Assert.That(ex is IOException or System.Security.Authentication.AuthenticationException).IsTrue();
        await Assert.That(transport.IsTls).IsFalse();
        // The true case shows that the failed SslStream was disposed. The false case only checks
        // that the inner stream stays open, because the failed SslStream cannot be reached.
        await Assert.That(rawStream.CanRead).IsEqualTo(!ownsStream);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
    }

    /// <remarks>
    /// Skipped on macOS when UseNetworkFramework is on, for the same reason as
    /// <see cref="ConnectNegotiatesStlsAndContinuesEncrypted"/>.
    /// </remarks>
    [Test]
    public async Task DisposeAfterTlsUpgradeClosesTlsButNotUnownedInnerStream()
    {
        if (OperatingSystem.IsMacOS() && NetworkFrameworkSwitch.IsEnabled)
            Skip.Test("Handshake with the in-process SslStream server does not finish on macOS when UseNetworkFramework is on. See this test's remarks.");

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var serverKey = AdbAuthKey.Generate("device@host");
        using var serverCert = serverKey.CreateSelfSignedCertificate("CN=adbd");

        var serverTask = Task.Run(async () =>
        {
            using var serverSocket = await listener.AcceptSocketAsync(timeout.Token);
            await using var ssl = new SslStream(new NetworkStream(serverSocket, ownsSocket: false), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCert,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls13 | System.Security.Authentication.SslProtocols.Tls12
            }, timeout.Token);
        }, CancellationToken.None);

        using var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await clientSocket.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using var rawStream = new NetworkStream(clientSocket, ownsSocket: false);
        await using var transport = new StreamAdbTransport(rawStream, ownsStream: false);

        using var clientKey = AdbAuthKey.Generate("client@host");
        using var clientCert = clientKey.CreateSelfSignedCertificate();
        await transport.UpgradeToTlsAsync(clientCert, timeout.Token);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(transport.IsTls).IsTrue();
        var ssl = (SslStream)transport.CurrentStream;

        await transport.DisposeAsync();

        await Assert.That(async () => await ssl.ReadAsync(new byte[1])).ThrowsExactly<ObjectDisposedException>();
        await Assert.That(rawStream.CanRead).IsTrue();
    }

    [Test]
    public async Task GeneratedCertificateContainsPublicKey()
    {
        using var key = AdbAuthKey.Generate();
        using var cert = key.CreateSelfSignedCertificate("CN=test");
        await Assert.That(cert.HasPrivateKey).IsTrue();
        await Assert.That(cert.GetRSAPublicKey()).IsNotNull();
        await Assert.That(cert.GetRSAPublicKey()!.KeySize).IsEqualTo(AdbAuthKey.KeySizeBits);
    }
}
