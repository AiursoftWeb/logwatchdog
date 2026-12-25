using System.Net;
using System.Text;
using Aiursoft.AlertCenter.SDK;
using Aiursoft.AlertCenter.SDK.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Aiursoft.LogWatchDog.Tests;

[TestClass]
public sealed class AbuseMonitorTests
{
    private static Settings CreateSettings(string dataDir, string? key = null, string? grafanaUrl = null) =>
        new("Proart", ["*"], "", "https://alerts.example", key ?? $"{Guid.NewGuid()}.secret", dataDir)
        {
            AbuseEnabled = true,
            GrafanaTrafficDashboardUrl = grafanaUrl
        };

    [TestMethod]
    public void AbuseStoreValidatesKeyScopeLegacyOutboxAndQueuedReport()
    {
        using var env = new TestEnvironment();
        var badKeySettings = CreateSettings(env.DirectoryPath, key: "not-a-guid.secret");
        Assert.ThrowsExactly<InvalidDataException>(() => _ = new AbuseStore(badKeySettings).Scope);

        var settings = CreateSettings(env.DirectoryPath);
        var store = new AbuseStore(settings);
        var scope = store.Scope;

        // Scope mismatch on disk throws.
        File.WriteAllText(Path.Combine(env.DirectoryPath, "abuse.json"),
            System.Text.Json.JsonSerializer.Serialize(new AbuseState { Scope = "wrong-scope" }));
        Assert.ThrowsExactly<InvalidDataException>(() => _ = new AbuseStore(settings).State);

        // Legacy outbox payload migration upgrades subjects and sources[].prefix to /24.
        var legacyReport = new CreateIncidentRequest
        {
            ReportId = Guid.NewGuid(),
            Level = "sev3",
            Title = "legacy",
            Content = "content",
            Metadata = new JObject
            {
                ["source"] = settings.AbuseSource,
                ["server"] = settings.Server,
                ["scope"] = scope,
                ["evidence"] = new JObject
                {
                    ["subjects"] = new JArray("185.177.72.10"),
                    ["sources"] = new JArray(new JObject { ["prefix"] = "185.177.72.10" })
                }
            }
        };
        var legacyState = new AbuseState
        {
            Scope = scope,
            Outbox =
            [
                new AbuseDelivery { Payload = JsonConvert.SerializeObject(legacyReport), Subjects = ["185.177.72.10"] },
                new AbuseDelivery { Payload = "", Subjects = ["185.177.72.11"] }
            ]
        };
        File.WriteAllText(Path.Combine(env.DirectoryPath, "abuse.json"),
            System.Text.Json.JsonSerializer.Serialize(legacyState));

        var migratedStore = new AbuseStore(settings);
        var migrated = migratedStore.State;
        CollectionAssert.Contains(migrated.Outbox[0].Subjects.ToArray(), "185.177.72.0/24");
        var migratedReq = migratedStore.Report(migrated.Outbox[0]);
        Assert.AreEqual("185.177.72.0/24", migratedReq.Metadata!["evidence"]!["subjects"]![0]!.Value<string>());
        Assert.AreEqual("185.177.72.0/24", migratedReq.Metadata["evidence"]!["sources"]![0]!["prefix"]!.Value<string>());

        // Invalid queued reports throw InvalidDataException.
        Assert.ThrowsExactly<InvalidDataException>(() => migratedStore.Report(new AbuseDelivery { Payload = "null", Subjects = ["185.177.72.0/24"] }));
        Assert.ThrowsExactly<InvalidDataException>(() => migratedStore.Report(new AbuseDelivery
        {
            Payload = JsonConvert.SerializeObject(new CreateIncidentRequest { ReportId = Guid.Empty, Content = "x" }),
            Subjects = ["185.177.72.0/24"]
        }));
    }

    [TestMethod]
    public void AbusePolicyObservationValidateMatched60AndErrorImpactWork()
    {
        var through = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var obs = new AbuseObservation(through, through.AddSeconds(10), new Dictionary<string, AbuseSample>());
        obs.Validate(through.AddMinutes(1));

        // Future through, stale (>3m), latest < through, latest >= through+1m all throw.
        Assert.ThrowsExactly<InvalidDataException>(() => obs.Validate(through.AddSeconds(-1)));
        Assert.ThrowsExactly<InvalidDataException>(() => obs.Validate(through.AddMinutes(4)));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            new AbuseObservation(through, through.AddSeconds(-1), new Dictionary<string, AbuseSample>()).Validate(through.AddSeconds(5)));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            new AbuseObservation(through, through.AddMinutes(1), new Dictionary<string, AbuseSample>()).Validate(through.AddMinutes(2)));

        // AbusePaths.Matched60
        var s60Path = new AbusePath("ollama.aiursoft.com", "/img.webp", 307, 24_900_000,
            DistinctIps: 20, Get200Minutes: 60, ActiveSlots: 300, Get200Requests: 307,
            Get200Bytes: 24_900_000, MaxGet200Bytes: 81_100,
            RecentGet200Minutes: 3, RecentGet200Requests: 15, RecentGet200Bytes: 1_216_500, RecentBytes: 1_216_500);
        var paths = new AbusePaths(307, 24_900_000, 1, [s60Path]);
        Assert.AreEqual(1, paths.Matched60("240e:978:a0b:40d::/64").Count);

        // AbuseImpact 5xx error share branch
        var errorImpact = new AbuseImpact("app.example.com", SourceRequests: 500, SourceErrors: 120, AllErrors: 150,
            OtherRequests: 0, OtherP95: 0, BaselineRequests: 0, BaselineP95: 0, SourceShare: 0.1,
            LatestSourceRequests: 10, LatestSourceErrors: 5);
        Assert.IsTrue(errorImpact.Confirmed);

        // BuildInvestigateUrl edge cases: all keys present, trailing &, >2048 fallback.
        var from = through.AddMinutes(-30);
        var fullUrl = "https://g.example/d?from=1&to=2&timezone=utc&var-Network=Internet";
        Assert.AreEqual(fullUrl, AbuseReporter.BuildInvestigateUrl(fullUrl, from, through, []));

        var trailingAmp = "https://g.example/d?orgId=1&";
        var built = AbuseReporter.BuildInvestigateUrl(trailingAmp, from, through, [])!;
        Assert.IsFalse(built.Contains("&&", StringComparison.Ordinal));

        var longUrl = "https://g.example/d/" + new string('x', 2020);
        Assert.AreEqual(longUrl, AbuseReporter.BuildInvestigateUrl(longUrl, from, through, []));
    }

    [TestMethod]
    public async Task ReporterHandlesSlow60Loop30MultipleSourcesTruncationAndPeriodicMetadataRefresh()
    {
        using var env = new TestEnvironment();
        var settings = CreateSettings(env.DirectoryPath);
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 10, 12, 1, 5, TimeSpan.Zero));
        var store = new AbuseStore(settings);
        var db = new ConfigurableAbuseLog();
        using var api = new ConfigurableAlertApi(clock);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new HandlerFactory(api));
        await using var provider = services.BuildServiceProvider();
        var reporter = new AbuseReporter(provider.GetRequiredService<AlertCenterApiClient>(), settings, store, db, clock,
            NullLogger<AbuseReporter>.Instance);

        var baseMinute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        const string subLoop = "112.85.68.0/24";
        const string subS60 = "240e:978:a0b:40d::/64";
        const string subFlood = "185.177.72.0/24";

        for (var step = 0; step < 3; step++)
        {
            var scanMinute = baseMinute + step;
            var through = DateTimeOffset.FromUnixTimeSeconds((scanMinute - 1) * 60);
            clock.AdvanceTo(through.AddMinutes(1).AddSeconds(5));

            // Loop30 source (single IP, 30m) with many sites & long paths to exercise >5 sites and truncation.
            var loopRows = Enumerable.Range(1, 30)
                .Select(j => new AbuseMinute(through.AddMinutes(-j).ToUnixTimeSeconds(), 400, 1_800_000, 6, 0, 30, 320_000))
                .ToArray();
            var loopPaths = Enumerable.Range(1, 7).Select(k => new AbusePath(
                $"site{k}.example.com", $"/{new string('p', 95)}/{k}?q=1",
                Requests: k == 1 ? 12_000UL : 10UL, Bytes: k == 1 ? 54_000_000UL : 1000UL,
                DistinctIps: 1, Get200Minutes: 30, ActiveSlots: 180,
                Get200Requests: k == 1 ? 900UL : 1UL, Get200Bytes: k == 1 ? 9_600_000UL : 100UL,
                MaxGet200Bytes: 10_000, RecentGet200Minutes: 3, RecentGet200Requests: 90,
                RecentGet200Bytes: 960_000, RecentBytes: 5_400_000)).ToArray();
            db.Paths30[subLoop] = new AbusePaths(12_000, 54_000_000, 7, loopPaths);

            // S60 source (IPv6, 60m)
            var s60Rows = Enumerable.Range(1, 60)
                .Select(j => new AbuseMinute(through.AddMinutes(-j).ToUnixTimeSeconds(), 6, 420_000, 5, 0, 6, 420_000))
                .ToArray();
            db.Paths60[subS60] = new AbusePaths(360, 25_200_000, 1,
            [
                new AbusePath("ollama.aiursoft.com", "/images/template.webp",
                    Requests: 360, Bytes: 25_200_000, DistinctIps: 20, Get200Minutes: 60, ActiveSlots: 300,
                    Get200Requests: 360, Get200Bytes: 25_200_000, MaxGet200Bytes: 70_000,
                    RecentGet200Minutes: 3, RecentGet200Requests: 18, RecentGet200Bytes: 1_260_000, RecentBytes: 1_260_000)
            ]);

            // Fast flood source (5m)
            var floodRows = Enumerable.Range(1, 5)
                .Select(j => new AbuseMinute(through.AddMinutes(-j).ToUnixTimeSeconds(), 2_500, 100_000, 6, 0, 2_500, 100_000))
                .ToArray();

            var obs = new AbuseObservation(through, through.AddSeconds(10), new Dictionary<string, AbuseSample>
            {
                [subLoop] = new(subLoop, through, loopRows),
                [subS60] = new(subS60, through, s60Rows),
                [subFlood] = new(subFlood, through, floodRows)
            });

            // On step 2 (when 3rd consecutive check triggers S60 & Loop30), also confirm 5xx impact to upgrade existing incident.
            if (step == 2)
            {
                db.Impacts =
                [
                    new AbuseImpact("site1.example.com", 500, 120, 150, 30, 3_000, 40, 400, 0.8, 20, 10)
                ];
            }

            await reporter.Scan(obs, scanMinute, CancellationToken.None);
        }

        Assert.AreEqual(1, api.Created.Count);
        Assert.IsTrue(api.MetadataPatches >= 1);
        Assert.AreEqual("sev2", api.ActiveIncident!.Level);

        // Advance 6 minutes without recovery -> triggers periodic metadata patch (minute - LastMetadata >= 5).
        var laterMinute = baseMinute + 8;
        var laterThrough = DateTimeOffset.FromUnixTimeSeconds((laterMinute - 1) * 60);
        clock.AdvanceTo(laterThrough.AddMinutes(1).AddSeconds(5));
        var activeRow = new[] { new AbuseMinute(laterThrough.AddMinutes(-1).ToUnixTimeSeconds(), 100, 300_000, 1, 0) };
        var laterObs = new AbuseObservation(laterThrough, laterThrough.AddSeconds(5),
            new Dictionary<string, AbuseSample> { [subFlood] = new(subFlood, laterThrough, activeRow) });
        var patchesBefore = api.MetadataPatches;
        await reporter.Scan(laterObs, laterMinute, CancellationToken.None);
        Assert.AreEqual(patchesBefore + 1, api.MetadataPatches);
    }

    [TestMethod]
    public async Task ReporterHandlesQueryFailuresOutboxSuppressionAndApiValidationErrors()
    {
        using var env = new TestEnvironment();
        var settings = CreateSettings(env.DirectoryPath);
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 10, 12, 1, 5, TimeSpan.Zero));
        var store = new AbuseStore(settings);
        var db = new ConfigurableAbuseLog { ThrowOnPaths = true, ThrowOnImpacts = true };
        using var api = new ConfigurableAlertApi(clock);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new HandlerFactory(api));
        await using var provider = services.BuildServiceProvider();
        var reporter = new AbuseReporter(provider.GetRequiredService<AlertCenterApiClient>(), settings, store, db, clock,
            NullLogger<AbuseReporter>.Instance);

        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;

        // Path and impact query failures still allow Fast detection to queue, then throw at the end.
        const string flooder = "185.177.72.0/24";
        for (var i = 0; i < 2; i++)
        {
            var m = minute + i;
            var t = DateTimeOffset.FromUnixTimeSeconds((m - 1) * 60);
            clock.AdvanceTo(t.AddMinutes(1).AddSeconds(5));
            var rows = Enumerable.Range(1, 5)
                .Select(j => new AbuseMinute(t.AddMinutes(-j).ToUnixTimeSeconds(), 2_500, 100_000, 6, 0))
                .ToArray();
            var obs = new AbuseObservation(t, t.AddSeconds(10), new Dictionary<string, AbuseSample> { [flooder] = new(flooder, t, rows) });
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => reporter.Scan(obs, m, CancellationToken.None));
        }

        Assert.AreEqual(1, api.Created.Count);

        // Now test partial suppression in outbox + all-suppressed removal.
        db.ThrowOnPaths = false;
        db.ThrowOnImpacts = false;
        api.ActiveIncident!.Status = "mitigated";
        var nextM = minute + 2;
        var nextT = DateTimeOffset.FromUnixTimeSeconds((nextM - 1) * 60);
        clock.AdvanceTo(nextT.AddMinutes(1).AddSeconds(5));

        // Add two outbox items: one all-suppressed (flooder), one partially suppressed (flooder + other).
        var scope = store.Scope;
        var allSuppressedReq = new CreateIncidentRequest
        {
            ReportId = Guid.NewGuid(), Level = "sev3", Title = "t1", Content = "c1",
            Metadata = new JObject
            {
                ["source"] = settings.AbuseSource, ["server"] = settings.Server, ["scope"] = scope,
                ["evidence"] = new JObject
                {
                    ["subjects"] = new JArray(flooder),
                    ["sources"] = new JArray(new JObject { ["prefix"] = flooder }),
                    ["impact"] = new JArray()
                }
            }
        };
        var partialReq = new CreateIncidentRequest
        {
            ReportId = Guid.NewGuid(), Level = "sev2", Title = "t2", Content = "c2", OccurredAtUtc = nextT.AddMinutes(-5),
            Metadata = new JObject
            {
                ["source"] = settings.AbuseSource, ["server"] = settings.Server, ["scope"] = scope,
                ["evidence"] = new JObject
                {
                    ["subjects"] = new JArray(flooder, "112.85.67.0/24"),
                    ["sources"] = new JArray(new JObject { ["prefix"] = flooder }, new JObject { ["prefix"] = "112.85.67.0/24" }),
                    ["impact"] = new JArray(new JObject { ["Host"] = "a.example" })
                }
            }
        };
        store.State.Outbox.Add(new AbuseDelivery { Payload = JsonConvert.SerializeObject(allSuppressedReq), Subjects = [flooder] });
        store.State.Outbox.Add(new AbuseDelivery { Payload = JsonConvert.SerializeObject(partialReq), Subjects = [flooder, "112.85.67.0/24"] });

        // Keep flooder non-recovered so it stays in Suppressed after Closed(incident).
        var activeFloodRow = new[] { new AbuseMinute(nextT.AddMinutes(-1).ToUnixTimeSeconds(), 100, 300_000, 1, 0) };
        await reporter.Scan(new AbuseObservation(nextT, nextT.AddSeconds(5),
            new Dictionary<string, AbuseSample> { [flooder] = new(flooder, nextT, activeFloodRow) }), nextM, CancellationToken.None);

        // Partial item was stripped of flooder and downgraded to sev3 before creation; all-suppressed item was dropped.
        Assert.AreEqual(2, api.Created.Count);
        Assert.AreEqual("sev3", api.Created[1].Level);
        Assert.AreEqual(0, store.State.Outbox.Count);

        // Multiple active incidents throws InvalidDataException.
        var inc1 = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow(),
            Metadata = new JObject
            {
                ["source"] = settings.AbuseSource, ["server"] = settings.Server, ["scope"] = scope,
                ["evidence"] = new JObject { ["subjects"] = new JArray("112.85.67.0/24") }
            }
        };
        var inc2 = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow(),
            Metadata = inc1.Metadata
        };
        api.OverrideQuery = _ => (2, [inc1, inc2]);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new AbuseObservation(nextT, nextT.AddSeconds(5), new Dictionary<string, AbuseSample>()), nextM + 1, CancellationToken.None));

        // Incomplete pagination throws InvalidDataException.
        api.OverrideQuery = _ => (200, []);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new AbuseObservation(nextT, nextT.AddSeconds(5), new Dictionary<string, AbuseSample>()), nextM + 1, CancellationToken.None));

        // Adopt identity mismatch & invalid subjects.
        api.OverrideQuery = null;
        store.State.Incident = null;
        api.ActiveIncident = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow(),
            Metadata = new JObject { ["source"] = "wrong", ["server"] = settings.Server, ["scope"] = scope }
        };
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new AbuseObservation(nextT, nextT.AddSeconds(5), new Dictionary<string, AbuseSample>()), nextM + 1, CancellationToken.None));

        api.ActiveIncident.Metadata = new JObject
        {
            ["source"] = settings.AbuseSource, ["server"] = settings.Server, ["scope"] = scope,
            ["evidence"] = new JObject { ["subjects"] = new JArray("10.0.0.0/24") }
        };
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new AbuseObservation(nextT, nextT.AddSeconds(5), new Dictionary<string, AbuseSample>()), nextM + 1, CancellationToken.None));
    }

    private sealed class ManualClock(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset _now = initial;
        public override DateTimeOffset GetUtcNow() => _now;
        public void AdvanceTo(DateTimeOffset value) => _now = value;
    }

    private sealed class ConfigurableAbuseLog : IAbuseLog
    {
        public Dictionary<string, AbusePaths> Paths30 { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, AbusePaths> Paths60 { get; } = new(StringComparer.Ordinal);
        public IReadOnlyList<AbuseImpact> Impacts { get; set; } = [];
        public bool ThrowOnPaths { get; set; }
        public bool ThrowOnImpacts { get; set; }

        public Task<IReadOnlyDictionary<string, AbusePaths>> AbusePaths(DateTimeOffset through, int minutes,
            IReadOnlyCollection<string> prefixes, CancellationToken ct)
        {
            if (ThrowOnPaths) throw new HttpRequestException("simulated paths failure");
            var source = minutes == 30 ? Paths30 : Paths60;
            IReadOnlyDictionary<string, AbusePaths> result = prefixes
                .Where(source.ContainsKey)
                .ToDictionary(x => x, x => source[x], StringComparer.Ordinal);
            return Task.FromResult(result);
        }

        public Task<IReadOnlyList<AbuseImpact>> AbuseImpacts(DateTimeOffset through,
            IReadOnlyCollection<string> prefixes, CancellationToken ct)
        {
            if (ThrowOnImpacts) throw new HttpRequestException("simulated impact failure");
            return Task.FromResult(Impacts);
        }
    }

    private sealed class HandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class ConfigurableAlertApi(TimeProvider clock) : HttpMessageHandler
    {
        public List<CreateIncidentRequest> Created { get; } = [];
        public IncidentDetails? ActiveIncident { get; set; }
        public int MetadataPatches { get; private set; }
        public Func<int, (int TotalCount, IncidentDetails[] Items)>? OverrideQuery { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            object payload;

            if (request.Method == HttpMethod.Get && path == "/api/v1/incidents")
            {
                if (OverrideQuery != null)
                {
                    var (total, items) = OverrideQuery(1);
                    payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = total, Items = items };
                }
                else
                {
                    var items = ActiveIncident is { Status: not ("mitigated" or "resolved") }
                        ? new[] { ActiveIncident }
                        : Array.Empty<IncidentDetails>();
                    payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = items.Length, Items = items };
                }
            }
            else if (request.Method == HttpMethod.Get && path.StartsWith("/api/v1/incidents/", StringComparison.Ordinal))
            {
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", Incident = ActiveIncident };
            }
            else if (request.Method == HttpMethod.Post && path == "/api/v1/incidents")
            {
                var create = JsonConvert.DeserializeObject<CreateIncidentRequest>(await request.Content!.ReadAsStringAsync(cancellationToken))!;
                Created.Add(create);
                ActiveIncident = new IncidentDetails
                {
                    IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = create.Level,
                    Title = create.Title, ReceivedAtUtc = clock.GetUtcNow(), Metadata = create.Metadata ?? new JObject()
                };
                payload = new { Code = 0, Message = "Created", ProtocolVersion = "10.13.0", ActiveIncident.IncidentId };
            }
            else if (path.EndsWith("/severity", StringComparison.Ordinal))
            {
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                ActiveIncident!.Level = body.Value<string>("level")!;
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0" };
            }
            else if (path.EndsWith("/metadata", StringComparison.Ordinal))
            {
                MetadataPatches++;
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                ActiveIncident!.Metadata[body.Value<string>("property")!] = body["value"];
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0" };
            }
            else if (path.EndsWith("/mitigate", StringComparison.Ordinal))
            {
                ActiveIncident!.Status = "mitigated";
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0" };
            }
            else
            {
                throw new InvalidOperationException($"Unexpected call: {request.Method} {path}");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json")
            };
        }
    }
}
