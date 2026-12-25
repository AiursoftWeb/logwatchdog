using System.Net;
using System.Text;
using Aiursoft.AlertCenter.SDK;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Newtonsoft.Json;

namespace Aiursoft.LogWatchDog.Tests;

[TestClass]
public sealed class ProgramAndScannerTests
{
    private TestEnvironment _env = null!;

    [TestInitialize]
    public void Initialize()
    {
        _env = new TestEnvironment();
        _env.Set("SERVER_NAME", "test-server");
        _env.Set("MONITORED_HOSTS", "*");
        _env.Set("CLICKHOUSE_CONNECTION_STRING", "Host=127.0.0.1;Port=1;Protocol=http");
        _env.Set("ALERTCENTER_URL", "https://alerts.example/");
        _env.Set("ALERTCENTER_API_KEY", $"{Guid.NewGuid()}.secret");
        _env.Set("DATA_DIRECTORY", _env.DirectoryPath);
        _env.Set("HTTP_ABUSE_ENABLED", null);
        _env.Set("HTTP_ABUSE_EXCLUDED_SOURCE_CIDRS", null);
        _env.Set("QUIET_LOG_TOLERANCE_MINUTES", null);
        _env.Set("GRAFANA_TRAFFIC_DASHBOARD_URL", null);
        File.Delete(Program.HealthFile);
        File.Delete(AbuseScanner.HealthFile);
    }

    [TestCleanup]
    public void Cleanup()
    {
        File.Delete(Program.HealthFile);
        File.Delete(AbuseScanner.HealthFile);
        _env.Dispose();
    }

    [TestMethod]
    [DataRow("bad server")]
    [DataRow("bad/server")]
    public void InvalidServerNameIsRejected(string serverName)
    {
        _env.Set("SERVER_NAME", serverName);
        Assert.ThrowsExactly<InvalidOperationException>(Settings.Load);
    }

    [TestMethod]
    public void OverlongServerNameAndMissingRequiredVarAreRejected()
    {
        _env.Set("SERVER_NAME", new string('a', 101));
        Assert.ThrowsExactly<InvalidOperationException>(Settings.Load);

        _env.Set("SERVER_NAME", null);
        Assert.ThrowsExactly<InvalidOperationException>(Settings.Load);
    }

    [TestMethod]
    [DataRow("ftp://alerts.example")]
    [DataRow("https://user:pass@alerts.example")]
    [DataRow("https://alerts.example?a=1")]
    [DataRow("https://alerts.example#frag")]
    public void InvalidAlertCenterUrlIsRejected(string url)
    {
        _env.Set("ALERTCENTER_URL", url);
        Assert.ThrowsExactly<InvalidOperationException>(Settings.Load);
    }

    [TestMethod]
    [DataRow("false")]
    [DataRow("true")]
    public async Task MainBuildsHostAndAcquiresProcessLease(string abuseEnabled)
    {
        _env.Set("HTTP_ABUSE_ENABLED", abuseEnabled);
        var settings = Settings.Load();
        using var heldLease = new StateStore(settings).Acquire();

        // Holding the exclusive lease makes Main build the full DI host (including Abuse services when enabled)
        // and fail fast on Acquire() without blocking in host.RunAsync().
        await Assert.ThrowsExactlyAsync<IOException>(() => Program.Main([]));
    }

    [TestMethod]
    public async Task ScannerHandlesFreshQuietStaleAndFailedScans()
    {
        await using var ch = await FakeClickHouseServer.StartAsync(_ => FakeClickHouseResult.Error(500, "uninitialized"));

        var settings = new Settings("test-server", ["*"], ch.ConnectionString, "https://alerts.example",
            $"{Guid.NewGuid()}.secret", _env.DirectoryPath);
        var store = new StateStore(settings);
        var history = new History(settings);
        using var alertHandler = new EmptyAlertApi();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(settings);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(store);
        services.AddSingleton(history);
        services.AddScoped<RequestLog>();
        services.AddScoped<Reporter>();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new HandlerFactory(alertHandler));
        await using var provider = services.BuildServiceProvider();

        foreach (var testMode in new[] { 0, 1, 2, 3 })
        {
            var currentMode = testMode;
            ch.SetHandler(sql =>
            {
                if (currentMode == 3) return FakeClickHouseResult.Error(500, "boom");
                var now = DateTimeOffset.UtcNow;
                var minute = now.ToUnixTimeSeconds() / 60;
                var cutoff = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);
                if (sql.Contains("max(ts)", StringComparison.Ordinal))
                {
                    var ts = currentMode switch
                    {
                        0 => cutoff.AddSeconds(10),
                        1 => cutoff.AddMinutes(-2),
                        _ => cutoff.AddMinutes(-30)
                    };
                    return FakeClickHouseResult.ScalarInt64(ts.ToUnixTimeSeconds());
                }

                return new FakeClickHouseResult([("h", "String"), ("s", "Int64"), ("r", "UInt64"), ("e", "UInt64")], []);
            });
            File.Delete(Program.HealthFile);
            store.For("a.example").Failure.Step(1, true, 3);
            var scanner = new Scanner(provider.GetRequiredService<IServiceScopeFactory>(), store, history, settings,
                NullLogger<Scanner>.Instance);
            var queriesBefore = ch.Queries.Count;
            using var cts = new CancellationTokenSource();
            await scanner.StartAsync(cts.Token);
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (ch.Queries.Count == queriesBefore && DateTime.UtcNow < deadline)
            {
                await Task.Delay(20);
            }

            await Task.Delay(100);
            await cts.CancelAsync();
            await scanner.StopAsync(CancellationToken.None);

            if (testMode is 0 or 1)
            {
                Assert.IsTrue(File.Exists(Program.HealthFile), $"Expected health file for mode {testMode}");
            }
            else
            {
                Assert.IsFalse(File.Exists(Program.HealthFile), $"Expected no health file for mode {testMode}");
            }
        }
    }

    [TestMethod]
    public async Task AbuseScannerHandlesFreshQuietStaleAndFailedScans()
    {
        var fixedNow = new DateTimeOffset(2026, 12, 10, 12, 1, 5, TimeSpan.Zero);
        var clock = new FixedClock(fixedNow);
        var minute = fixedNow.ToUnixTimeSeconds() / 60;
        var cutoff = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);

        await using var ch = await FakeClickHouseServer.StartAsync(_ => FakeClickHouseResult.Error(500, "uninitialized"));

        var settings = new Settings("test-server", ["*"], ch.ConnectionString, "https://alerts.example",
            $"{Guid.NewGuid()}.secret", _env.DirectoryPath)
        {
            AbuseEnabled = true
        };
        var store = new AbuseStore(settings);
        using var alertHandler = new EmptyAlertApi();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(settings);
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton(store);
        services.AddScoped<RequestLog>();
        services.AddScoped<IAbuseLog>(sp => sp.GetRequiredService<RequestLog>());
        services.AddScoped<AbuseReporter>();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new HandlerFactory(alertHandler));
        await using var provider = services.BuildServiceProvider();

        foreach (var testMode in new[] { 0, 1, 2, 3 })
        {
            var currentMode = testMode;
            ch.SetHandler(sql =>
            {
                if (currentMode == 3) return FakeClickHouseResult.Error(500, "boom");
                if (sql.Contains("max(ts)", StringComparison.Ordinal))
                {
                    var ts = currentMode switch
                    {
                        0 => cutoff.AddSeconds(10),
                        1 => cutoff.AddMinutes(-2),
                        _ => cutoff.AddMinutes(-30)
                    };
                    return FakeClickHouseResult.ScalarInt64(ts.ToUnixTimeSeconds());
                }

                return new FakeClickHouseResult(
                    [("s", "Int64"), ("p", "String"), ("r", "UInt64"), ("b", "UInt64"), ("a", "Int32"), ("e", "UInt64"), ("gr", "UInt64"), ("gb", "UInt64")],
                    []);
            });
            File.Delete(AbuseScanner.HealthFile);
            var scanner = new AbuseScanner(provider.GetRequiredService<IServiceScopeFactory>(), store, settings, clock,
                NullLogger<AbuseScanner>.Instance);
            var queriesBefore = ch.Queries.Count;
            using var cts = new CancellationTokenSource();
            await scanner.StartAsync(cts.Token);
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (ch.Queries.Count == queriesBefore && DateTime.UtcNow < deadline)
            {
                await Task.Delay(20);
            }

            await Task.Delay(100);
            await cts.CancelAsync();
            await scanner.StopAsync(CancellationToken.None);

            if (testMode is 0 or 1)
            {
                Assert.IsTrue(File.Exists(AbuseScanner.HealthFile), $"Expected abuse health file for mode {testMode}");
            }
            else
            {
                Assert.IsFalse(File.Exists(AbuseScanner.HealthFile), $"Expected no abuse health file for mode {testMode}");
            }
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class HandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class EmptyAlertApi : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = 0, Items = Array.Empty<object>() };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json")
            });
        }
    }
}
