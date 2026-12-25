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
public sealed class ReporterTests
{
    private static (Reporter Reporter, FakeAlertApi Api, StateStore Store, ManualTimeProvider Clock) CreateReporter(
        string dataDir,
        string[]? hosts = null,
        DateTimeOffset? now = null)
    {
        var clock = new ManualTimeProvider(now ?? new DateTimeOffset(2026, 12, 10, 12, 0, 30, TimeSpan.Zero));
        var settings = new Settings("srv1", hosts ?? ["*"], "", "https://alerts.example", "test-key", dataDir);
        var store = new StateStore(settings);
        var apiHandler = new FakeAlertApi(clock);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new HandlerFactory(apiHandler));
        var provider = services.BuildServiceProvider();
        var reporter = new Reporter(provider.GetRequiredService<AlertCenterApiClient>(), settings, store,
            NullLogger<Reporter>.Instance, clock);
        return (reporter, apiHandler, store, clock);
    }

    [TestMethod]
    public async Task ScanRejectsStaleObservationAndIncompletePaginationAndMissingHost()
    {
        using var env = new TestEnvironment();
        var (reporter, api, _, clock) = CreateReporter(env.DirectoryPath);
        var history = new History(new Settings("srv1", ["*"], "", "https://alerts.example", "test-key", env.DirectoryPath));
        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;

        // Stale observation (> 3 min old).
        var staleCutoff = clock.GetUtcNow().AddMinutes(-4);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            reporter.Scan(new RecentLog(staleCutoff, []), history, minute, staleCutoff, CancellationToken.None));

        // Incomplete pagination (TotalCount > 0 but empty page).
        var cutoff = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);
        api.OverrideQuery = _ => (5, []);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            reporter.Scan(new RecentLog(cutoff, []), history, minute, cutoff, CancellationToken.None));

        // Missing host metadata on incident.
        api.OverrideQuery = _ => (1, [new IncidentDetails { IncidentId = Guid.NewGuid(), Metadata = new JObject() }]);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new RecentLog(cutoff, []), history, minute, cutoff, CancellationToken.None));
    }

    [TestMethod]
    public async Task ScanSupportsMultiPagePaginationExplicitHostsAndResetsOnError()
    {
        using var env = new TestEnvironment();
        var (reporter, api, store, clock) = CreateReporter(env.DirectoryPath, ["a.example", "b.example"]);
        var history = new History(new Settings("srv1", ["a.example", "b.example"], "", "https://alerts.example", "test-key", env.DirectoryPath));
        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        var cutoff = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);

        var incA = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-10),
            Metadata = new JObject
            {
                ["source"] = "http-error-bridge:v1:srv1",
                ["host"] = "a.example",
                ["policy"] = new JObject { ["Alpha"] = 0.01, ["ServerDisplay"] = "srv1" }
            }
        };
        var incB = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-10),
            Metadata = new JObject
            {
                ["source"] = "http-error-bridge:v1:srv1",
                ["host"] = "b.example",
                ["policy"] = new JObject { ["Alpha"] = 0.01, ["ServerDisplay"] = "srv1" }
            }
        };

        api.OverrideQuery = page => page == 1 ? (2, [incA]) : (2, [incB]);
        var count = await reporter.Scan(new RecentLog(cutoff, []), history, minute, cutoff, CancellationToken.None);
        Assert.AreEqual(2, count);
        Assert.AreEqual(2, api.QueryPages.Count);

        // Error during Reconcile resets host state and rethrows.
        incA.Metadata["policy"] = null;
        store.For("a.example").Failure.Step(minute, true, 3);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Scan(new RecentLog(cutoff, []), history, minute + 1, cutoff, CancellationToken.None));
        Assert.AreEqual(0, store.For("a.example").Failure.Count);
    }

    [TestMethod]
    public async Task ReconcileCreatesIncidentOnOrdinaryFailureAndBlackoutAndLearnsBetaAndEscalates()
    {
        using var env = new TestEnvironment();
        var (reporter, api, store, clock) = CreateReporter(env.DirectoryPath);
        var baseline = new Baseline(0.01, 0.05, 500, 14, clock.GetUtcNow().AddHours(-1));
        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        var through = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);

        // Ordinary failure requires 3 consecutive checks.
        var badSamples = Enumerable.Range(0, 15).Select(_ => new Counts(10, 1)).ToArray();
        for (var i = 0; i < 3; i++)
        {
            await reporter.Reconcile("ord.example", new Observation(through.AddMinutes(i), badSamples),
                baseline, null, minute + i, CancellationToken.None);
        }

        Assert.AreEqual(1, api.Created.Count);
        Assert.IsNull(store.Find("ord.example"));
        StringAssert.Contains(api.Created[0].Content!, "three consecutive checks");

        // Blackout creates immediately even without baseline (cold-start: Beta is null).
        var blackoutSamples = new Counts[15];
        blackoutSamples[12] = new Counts(5, 5);
        blackoutSamples[13] = new Counts(5, 5);
        blackoutSamples[14] = new Counts(5, 5);
        await reporter.Reconcile("black.example", new Observation(through, blackoutSamples),
            null, null, minute, CancellationToken.None);
        Assert.AreEqual(2, api.Created.Count);
        StringAssert.Contains(api.Created[1].Content!, "at or above 90% 5xx");

        var blackIncident = api.Incidents.Values.Last();
        Assert.IsNull(blackIncident.Metadata["policy"]!["Beta"]!.Value<double?>());

        // Subsequent scan with baseline patches Beta into frozen policy.
        var severeSamples = Enumerable.Range(0, 15).Select(_ => new Counts(100, 15)).ToArray();
        await reporter.Reconcile("black.example", new Observation(through.AddMinutes(1), severeSamples),
            baseline, blackIncident, minute + 1, CancellationToken.None);
        Assert.AreEqual(1, api.MetadataPatches);
        Assert.AreEqual(0.05, blackIncident.Metadata["policy"]!["Beta"]!.Value<double>(), 1e-9);

        // Advance clock by 36 minutes and feed 2 more consecutive severe checks -> escalates to sev2!
        clock.Advance(TimeSpan.FromMinutes(36));
        await reporter.Reconcile("black.example", new Observation(through.AddMinutes(2), severeSamples),
            baseline, blackIncident, minute + 2, CancellationToken.None);
        Assert.AreEqual(0, api.SeverityChanges);
        await reporter.Reconcile("black.example", new Observation(through.AddMinutes(3), severeSamples),
            baseline, blackIncident, minute + 3, CancellationToken.None);
        Assert.AreEqual(1, api.SeverityChanges);
        Assert.AreEqual("sev2", blackIncident.Level);
    }

    [TestMethod]
    public async Task ReconcileHandlesAlreadyClosedIncidentAndValidationErrors()
    {
        using var env = new TestEnvironment();
        var (reporter, api, store, clock) = CreateReporter(env.DirectoryPath);
        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        var through = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);
        var obs = new Observation(through, new Counts[15]);

        // Already mitigated incident resets host and returns.
        var closed = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "resolved", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-5),
            Metadata = new JObject { ["source"] = "http-error-bridge:v1:srv1", ["host"] = "a.example" }
        };
        store.For("a.example").Failure.Step(minute, true, 3);
        await reporter.Reconcile("a.example", obs, null, closed, minute, CancellationToken.None);
        Assert.AreEqual(0, store.For("a.example").Failure.Count);

        // Identity mismatch.
        var wrongSource = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-5),
            Metadata = new JObject { ["source"] = "other", ["host"] = "a.example" }
        };
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Reconcile("a.example", obs, null, wrongSource, minute, CancellationToken.None));

        // Invalid ReceivedAtUtc (default & future).
        var badTime = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = default,
            Metadata = new JObject { ["source"] = "http-error-bridge:v1:srv1", ["host"] = "a.example" }
        };
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Reconcile("a.example", obs, null, badTime, minute, CancellationToken.None));

        badTime.ReceivedAtUtc = clock.GetUtcNow().AddMinutes(5);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            reporter.Reconcile("a.example", obs, null, badTime, minute, CancellationToken.None));

        // Invalid IncidentPolicy thresholds.
        Assert.ThrowsExactly<InvalidDataException>(() => new IncidentPolicy { Alpha = 0.005 }.Validate());
        Assert.ThrowsExactly<InvalidDataException>(() => new IncidentPolicy { Alpha = double.NaN }.Validate());
        Assert.ThrowsExactly<InvalidDataException>(() => new IncidentPolicy { Alpha = 0.01, Beta = 0.01 }.Validate());
        Assert.ThrowsExactly<InvalidDataException>(() => new IncidentPolicy { Alpha = 0.01, Beta = double.PositiveInfinity }.Validate());

        // Cold-start patch where incident gets closed right after patch.
        var baseline = new Baseline(0.01, 0.05, 500, 14, clock.GetUtcNow());
        var coldInc = new IncidentDetails
        {
            IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-5),
            Metadata = new JObject
            {
                ["source"] = "http-error-bridge:v1:srv1",
                ["host"] = "cold.example",
                ["policy"] = new JObject { ["Alpha"] = 0.01, ["ServerDisplay"] = "srv1" }
            }
        };
        api.Incidents[coldInc.IncidentId] = coldInc;
        api.CloseOnMetadataPatch = true;
        await reporter.Reconcile("cold.example", obs, baseline, coldInc, minute, CancellationToken.None);
        Assert.AreEqual(1, api.MetadataPatches);
        Assert.AreEqual(0, store.For("cold.example").Healthy.Count);
    }

    private sealed class ManualTimeProvider(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset _now = initial;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class HandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class FakeAlertApi(TimeProvider clock) : HttpMessageHandler
    {
        public Dictionary<Guid, IncidentDetails> Incidents { get; } = new();
        public List<CreateIncidentRequest> Created { get; } = [];
        public List<int> QueryPages { get; } = [];
        public int MetadataPatches { get; private set; }
        public int SeverityChanges { get; private set; }
        public bool CloseOnMetadataPatch { get; set; }
        public Func<int, (int TotalCount, IncidentDetails[] Items)>? OverrideQuery { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            object payload;

            if (request.Method == HttpMethod.Get && path == "/api/v1/incidents")
            {
                var query = System.Web.HttpUtility.ParseQueryString(request.RequestUri.Query);
                var page = int.TryParse(query["page"], out var p) ? p : 1;
                QueryPages.Add(page);
                if (OverrideQuery != null)
                {
                    var (total, items) = OverrideQuery(page);
                    payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = total, Items = items };
                }
                else
                {
                    var items = Incidents.Values.Where(x => x.Status is not ("mitigated" or "resolved")).ToArray();
                    payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = items.Length, Items = items };
                }
            }
            else if (request.Method == HttpMethod.Get && path.StartsWith("/api/v1/incidents/", StringComparison.Ordinal))
            {
                var id = Guid.Parse(path["/api/v1/incidents/".Length..]);
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", Incident = Incidents[id] };
            }
            else if (request.Method == HttpMethod.Post && path == "/api/v1/incidents")
            {
                var create = JsonConvert.DeserializeObject<CreateIncidentRequest>(await request.Content!.ReadAsStringAsync(cancellationToken))!;
                Created.Add(create);
                var inc = new IncidentDetails
                {
                    IncidentId = Guid.NewGuid(), Version = Guid.NewGuid(), Status = "new", Level = create.Level,
                    Title = create.Title, ReceivedAtUtc = clock.GetUtcNow(), Metadata = create.Metadata ?? new JObject()
                };
                Incidents[inc.IncidentId] = inc;
                payload = new { Code = 0, Message = "Created", ProtocolVersion = "10.13.0", inc.IncidentId };
            }
            else if (path.EndsWith("/metadata", StringComparison.Ordinal))
            {
                MetadataPatches++;
                var id = Guid.Parse(path.Split('/')[4]);
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                Incidents[id].Metadata[body.Value<string>("property")!] = body["value"];
                Incidents[id].Version = Guid.NewGuid();
                if (CloseOnMetadataPatch) Incidents[id].Status = "mitigated";
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0" };
            }
            else if (path.EndsWith("/severity", StringComparison.Ordinal))
            {
                SeverityChanges++;
                var id = Guid.Parse(path.Split('/')[4]);
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                Incidents[id].Level = body.Value<string>("level")!;
                Incidents[id].Version = Guid.NewGuid();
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
