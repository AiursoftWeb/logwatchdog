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
public sealed class AbuseDetectionTests
{
    [TestMethod]
    public void SourceFilterAcceptsCanonicalSubnetsAndExcludesPrivateOrConfiguredNetworks()
    {
        using var env = new TestEnvironment();
        env.Set("SERVER_NAME", "proart");
        env.Set("MONITORED_HOSTS", "*");
        env.Set("CLICKHOUSE_CONNECTION_STRING", "Host=localhost");
        env.Set("ALERTCENTER_URL", "https://alerts.example/");
        env.Set("ALERTCENTER_API_KEY", $"{Guid.NewGuid()}.secret");
        env.Set("DATA_DIRECTORY", env.DirectoryPath);
        env.Set("HTTP_ABUSE_ENABLED", "true");
        env.Set("HTTP_ABUSE_EXCLUDED_SOURCE_CIDRS", "114.114.114.0/24, 2400:3200::/32");

        var settings = Settings.Load();

        Assert.IsTrue(AbuseSources.Included("112.85.67.0/24", settings));
        Assert.IsTrue(AbuseSources.Included("240e:978:a0b:40d::/64", settings));

        // Bare IPv4, non-canonical prefixes, wrong prefix lengths, private ranges, and configured exclusions are rejected.
        Assert.IsFalse(AbuseSources.Included("112.85.67.19", settings));
        Assert.IsFalse(AbuseSources.Included("112.85.67.0/16", settings));
        Assert.IsFalse(AbuseSources.Included("112.85.67.5/24", settings));
        Assert.IsFalse(AbuseSources.Included("240e:978:a0b:40d::1/128", settings));
        Assert.IsFalse(AbuseSources.Included("10.235.0.0/24", settings));
        Assert.IsFalse(AbuseSources.Included("192.168.50.0/24", settings));
        Assert.IsFalse(AbuseSources.Included("fe80::/64", settings));
        Assert.IsFalse(AbuseSources.Included("114.114.114.0/24", settings));
        Assert.IsFalse(AbuseSources.Included("2400:3200:abcd:1::/64", settings));

        // Legacy bare IPv4 subjects normalize cleanly to canonical /24 prefixes.
        Assert.AreEqual("185.177.72.0/24", AbuseSources.NormalizeLegacy("185.177.72.53"));
        Assert.AreEqual("240e:978:a0b:40d::/64", AbuseSources.NormalizeLegacy("240e:978:a0b:40d::/64"));
    }

    [TestMethod]
    [DataRow("149.28.157.30/32")]
    [DataRow("112.85.67.128/25")]
    [DataRow("240e:978:a0b:40d::/65")]
    [DataRow("not-a-cidr")]
    public void ExcludedSourceCidrsNarrowerThanMonitoredSubnetsAreRejected(string invalidCidr)
    {
        using var env = new TestEnvironment();
        env.Set("SERVER_NAME", "proart");
        env.Set("MONITORED_HOSTS", "*");
        env.Set("CLICKHOUSE_CONNECTION_STRING", "Host=localhost");
        env.Set("ALERTCENTER_URL", "https://alerts.example/");
        env.Set("ALERTCENTER_API_KEY", $"{Guid.NewGuid()}.secret");
        env.Set("DATA_DIRECTORY", env.DirectoryPath);
        env.Set("HTTP_ABUSE_EXCLUDED_SOURCE_CIDRS", invalidCidr);

        Assert.ThrowsExactly<InvalidOperationException>(Settings.Load);
    }

    [TestMethod]
    public void Iter4CatchesAllHistoricalSubnetVampireLoopAndBotnetPatterns()
    {
        // 1. Proart 112.85.67.0/24 multi-IP static-file vampire (15 IPs, 30m, 269 copies of 1.66 MB avatar = 446.4 MB).
        var proartV4 = new AbusePath(
            "drive-files.aiursoft.com", "/download/avatar/default-avatar.jpg",
            Requests: 269, Bytes: 446_400_000, DistinctIps: 15, Get200Minutes: 30, ActiveSlots: 165,
            Get200Requests: 269, Get200Bytes: 446_400_000, MaxGet200Bytes: 1_660_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 27, RecentGet200Bytes: 44_800_000, RecentBytes: 44_800_000);
        Assert.IsTrue(proartV4.MatchesSubnetVampire30(isIPv6: false));

        // 2. Proart #195547 (240e:978:a0b:40d::/64) rotating 147 disposable /128s for 153 GET-200 requests.
        // Naive Copies - DistinctIps would yield 6, whereas IPv6 single-site normalization yields ExcessCopies = 149.
        var rotatingV6S30 = new AbusePath(
            "drive.aiursoft.com", "/download/avatar/default-avatar.jpg",
            Requests: 153, Bytes: 168_300_000, DistinctIps: 147, Get200Minutes: 30, ActiveSlots: 149,
            Get200Requests: 153, Get200Bytes: 168_300_000, MaxGet200Bytes: 1_100_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 15, RecentGet200Bytes: 16_500_000, RecentBytes: 16_500_000);
        Assert.IsTrue(rotatingV6S30.MatchesSubnetVampire30(isIPv6: true));
        Assert.AreEqual(149.0, rotatingV6S30.ExcessCopies(isIPv6: true), 0.1);

        // 3. Proart #195547 low-and-slow S60 on 81 kB webp: 30m slice is 12.6 MB (< 15 MB S30 floor),
        // while 60m slice reaches 24.9 MB across 60/60m (~307 copies) and is caught by S60.
        var rotatingV6Webp30 = new AbusePath(
            "ollama.aiursoft.com", "/images/template_running_in_docker.webp",
            Requests: 155, Bytes: 12_600_000, DistinctIps: 149, Get200Minutes: 30, ActiveSlots: 152,
            Get200Requests: 155, Get200Bytes: 12_600_000, MaxGet200Bytes: 81_100,
            RecentGet200Minutes: 3, RecentGet200Requests: 15, RecentGet200Bytes: 1_216_500, RecentBytes: 1_216_500);
        var rotatingV6Webp60 = new AbusePath(
            "ollama.aiursoft.com", "/images/template_running_in_docker.webp",
            Requests: 307, Bytes: 24_900_000, DistinctIps: 287, Get200Minutes: 60, ActiveSlots: 300,
            Get200Requests: 307, Get200Bytes: 24_900_000, MaxGet200Bytes: 81_100,
            RecentGet200Minutes: 3, RecentGet200Requests: 15, RecentGet200Bytes: 1_216_500, RecentBytes: 1_216_500);
        Assert.IsFalse(rotatingV6Webp30.MatchesSubnetVampire30(isIPv6: true));
        Assert.IsTrue(rotatingV6Webp60.MatchesSlowSubnetVampire60(isIPv6: true));

        // 4. Global #785203..#970624 rate-limited thankyou.html loop (900 GET-200 = 9.5 MB + 11,100 GET-429 = 44.2 MB).
        var rateLimitedLoop = new AbusePath(
            "www.anduinos.com", "/thankyou.html",
            Requests: 12_000, Bytes: 53_700_000, DistinctIps: 1, Get200Minutes: 30, ActiveSlots: 180,
            Get200Requests: 900, Get200Bytes: 9_500_000, MaxGet200Bytes: 10_960,
            RecentGet200Minutes: 3, RecentGet200Requests: 90, RecentGet200Bytes: 950_000, RecentBytes: 5_370_000);
        Assert.IsTrue(rateLimitedLoop.MatchesSamePathLoop30(isIPv6: true));

        // 5. Large-pool 45-IP /24 botnet scraping 120 copies of 1.2 MB asset (EffVisitors capped at 25 -> ExcessCopies = 95).
        var largePoolV4 = new AbusePath(
            "download.anduinos.com", "/static/banner.png",
            Requests: 120, Bytes: 144_000_000, DistinctIps: 45, Get200Minutes: 30, ActiveSlots: 120,
            Get200Requests: 120, Get200Bytes: 144_000_000, MaxGet200Bytes: 1_200_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 12, RecentGet200Bytes: 14_400_000, RecentBytes: 14_400_000);
        Assert.IsTrue(largePoolV4.MatchesSubnetVampire30(isIPv6: false));
        Assert.AreEqual(95.0, largePoolV4.ExcessCopies(isIPv6: false), 0.1);

        // 6. Global #857178 Fast(5) /24 multi-IP flood (185.177.72.0/24, 12,000 reqs across 2 active minutes in 5m).
        var through = new DateTimeOffset(2026, 12, 7, 16, 0, 0, TimeSpan.Zero);
        var floodSample = new AbuseSample("185.177.72.0/24", through,
        [
            new AbuseMinute(through.AddMinutes(-2).ToUnixTimeSeconds(), 6_000, 3_000_000, 6, 0),
            new AbuseMinute(through.AddMinutes(-1).ToUnixTimeSeconds(), 6_000, 3_000_000, 6, 0)
        ]);
        Assert.IsTrue(floodSample.Fast);
    }

    [TestMethod]
    public void Iter4NeverMisjudgesArchiveHeavyDownloadersOrDailyOfficeWorkloads()
    {
        var through = new DateTimeOffset(2026, 12, 7, 16, 0, 0, TimeSpan.Zero);

        // 1. Aria2 8-thread HTTP 206 ISO download (1.8 GB in 30m, 1 initial GET-200 probe + 449 Range 206 chunks).
        var aria2 = new AbusePath(
            "download.anduinos.com", "/1.5/AnduinOS-1.5.0-amd64.iso",
            Requests: 450, Bytes: 1_800_000_000, DistinctIps: 1, Get200Minutes: 1, ActiveSlots: 180,
            Get200Requests: 1, Get200Bytes: 4_000_000, MaxGet200Bytes: 4_000_000,
            RecentGet200Minutes: 0, RecentGet200Requests: 0, RecentGet200Bytes: 0, RecentBytes: 180_000_000);
        AssertNotAbusive(aria2, isIPv6: false);

        // 2. University campus /24 where 25 students simultaneously download a 2.2 GB ISO via full GET 200 (55 GB in 30m).
        var campusIso = new AbusePath(
            "download.anduinos.com", "/1.5/AnduinOS-1.5.0-amd64.iso",
            Requests: 25, Bytes: 55_000_000_000, DistinctIps: 25, Get200Minutes: 25, ActiveSlots: 150,
            Get200Requests: 25, Get200Bytes: 55_000_000_000, MaxGet200Bytes: 2_200_000_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 3, RecentGet200Bytes: 6_600_000_000, RecentBytes: 6_600_000_000);
        Assert.AreEqual(0.0, campusIso.ExcessCopies(isIPv6: false), 0.01);
        AssertNotAbusive(campusIso, isIPv6: false);

        // 3. BitTorrent WebSeed 6-IP /24 HTTP 206 swarm (3.84 GB in 30m) & PeerTube 8-user 206 video streaming (720 MB in 30m).
        var webSeed = new AbusePath(
            "download.anduinos.com", "/1.5/AnduinOS-1.5.0-amd64.iso",
            Requests: 240, Bytes: 3_840_000_000, DistinctIps: 6, Get200Minutes: 0, ActiveSlots: 160,
            Get200Requests: 0, Get200Bytes: 0, MaxGet200Bytes: 0,
            RecentGet200Minutes: 0, RecentGet200Requests: 0, RecentGet200Bytes: 0, RecentBytes: 384_000_000);
        AssertNotAbusive(webSeed, isIPv6: false);

        // 4. Gitea Smart HTTP POST /git-upload-pack CI clones (1.2 GB in 30m, 0 GET-200).
        var giteaPost = new AbusePath(
            "git.aiursoft.com", "/anduin/AnduinOS.git/git-upload-pack",
            Requests: 90, Bytes: 1_200_000_000, DistinctIps: 2, Get200Minutes: 0, ActiveSlots: 120,
            Get200Requests: 0, Get200Bytes: 0, MaxGet200Bytes: 0,
            RecentGet200Minutes: 0, RecentGet200Requests: 0, RecentGet200Bytes: 0, RecentBytes: 120_000_000);
        AssertNotAbusive(giteaPost, isIPv6: false);

        // 5. Real Proart daily office coding session: 1 NAT IPv4 polling GET happier.aiursoft.com/v2/sessions (244 MB / 30m).
        var officeHappierV4 = new AbusePath(
            "happier.aiursoft.com", "/v2/sessions",
            Requests: 47, Bytes: 244_000_000, DistinctIps: 1, Get200Minutes: 24, ActiveSlots: 46,
            Get200Requests: 47, Get200Bytes: 244_000_000, MaxGet200Bytes: 5_210_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 6, RecentGet200Bytes: 31_200_000, RecentBytes: 31_200_000);
        AssertNotAbusive(officeHappierV4, isIPv6: false);

        // 6. Office IPv6 /64 Wi-Fi with 3 SLAAC developer laptops polling GET happier.aiursoft.com/v2/sessions (270.4 MB / 30m).
        var officeHappierV6 = new AbusePath(
            "happier.aiursoft.com", "/v2/sessions",
            Requests: 52, Bytes: 270_400_000, DistinctIps: 3, Get200Minutes: 26, ActiveSlots: 52,
            Get200Requests: 52, Get200Bytes: 270_400_000, MaxGet200Bytes: 5_200_000,
            RecentGet200Minutes: 3, RecentGet200Requests: 6, RecentGet200Bytes: 31_200_000, RecentBytes: 31_200_000);
        AssertNotAbusive(officeHappierV6, isIPv6: true);

        // 7. Nextcloud Desktop sync burst (3,688 requests in 5 minutes with 0 5xx errors) never triggers Fast(5).
        var nextcloudMinutes = Enumerable.Range(1, 5)
            .Select(j => new AbuseMinute(through.AddMinutes(-j).ToUnixTimeSeconds(), 738, 56_000, 6, 0, 200, 40_000))
            .ToArray();
        var nextcloudSample = new AbuseSample("183.208.195.0/24", through, nextcloudMinutes);
        Assert.IsFalse(nextcloudSample.Fast);
        Assert.IsFalse(nextcloudSample.Candidate30);
    }

    [TestMethod]
    public async Task ReporterConfirmsThreeConsecutiveMinutesEscalatesOnImpactAndMitigatesWithoutReflapping()
    {
        using var env = new TestEnvironment();
        var appId = Guid.NewGuid();
        var settings = new Settings("Proart", ["*"], "", "https://alerts.example", $"{appId}.secret", env.DirectoryPath)
        {
            AbuseEnabled = true
        };
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 7, 12, 1, 5, TimeSpan.Zero));
        var store = new AbuseStore(settings);
        var fakeDb = new FakeAbuseLog();
        using var apiHandler = new FakeAbuseAlertApi(clock);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new SingleHandlerClientFactory(apiHandler));
        await using var provider = services.BuildServiceProvider();
        var api = provider.GetRequiredService<AlertCenterApiClient>();
        var reporter = new AbuseReporter(api, settings, store, fakeDb, clock, NullLogger<AbuseReporter>.Instance);

        const string subnet = "112.85.67.0/24";
        var baseMinute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;

        // Scans 0, 1, 2: active 18.6 MB / 30m (620 kB/min < old 750 kB/min!) S30 vampire on default-avatar.jpg.
        // Incident must only be created on the 3rd consecutive scan, and must NOT prematurely mitigate on scan 3!
        for (var step = 0; step < 4; step++)
        {
            var scanMinute = baseMinute + step;
            var through = DateTimeOffset.FromUnixTimeSeconds((scanMinute - 1) * 60);
            clock.AdvanceTo(through.AddMinutes(1).AddSeconds(5));

            var rows = Enumerable.Range(1, 30)
                .Select(j => new AbuseMinute(through.AddMinutes(-j).ToUnixTimeSeconds(), 3, 620_000, 3, 0, 3, 620_000))
                .ToArray();
            fakeDb.Paths30[subnet] = new AbusePaths(90, 18_600_000, 1,
            [
                new AbusePath("drive-files.aiursoft.com", "/download/avatar/default-avatar.jpg",
                    Requests: 90, Bytes: 18_600_000, DistinctIps: 12, Get200Minutes: 30, ActiveSlots: 90,
                    Get200Requests: 90, Get200Bytes: 18_600_000, MaxGet200Bytes: 206_666,
                    RecentGet200Minutes: 3, RecentGet200Requests: 9, RecentGet200Bytes: 1_860_000, RecentBytes: 1_860_000)
            ]);

            if (step == 3)
            {
                // Confirmed latency degradation upgrades active sev3 incident to sev2.
                fakeDb.Impacts =
                [
                    new AbuseImpact("drive-files.aiursoft.com", SourceRequests: 15, SourceErrors: 0, AllErrors: 0,
                        OtherRequests: 30, OtherP95: 3_600, BaselineRequests: 40, BaselineP95: 400,
                        SourceShare: 0.85, LatestSourceRequests: 6, LatestSourceErrors: 0)
                ];
            }

            var obs = new AbuseObservation(through, through.AddSeconds(20),
                new Dictionary<string, AbuseSample> { [subnet] = new(subnet, through, rows) });
            await reporter.Scan(obs, scanMinute, CancellationToken.None);

            Assert.AreEqual(step >= 2 ? 1 : 0, apiHandler.Created.Count);
            Assert.AreEqual(0, apiHandler.Mitigations);
        }

        Assert.AreEqual("sev2", apiHandler.ActiveIncident!.Level);
        StringAssert.Contains(apiHandler.Created[0].Title, "112.85.67.0/24");
        StringAssert.Contains(apiHandler.Created[0].Content!, "drive-files.aiursoft.com/download/avatar/default-avatar.jpg");
        StringAssert.Contains(apiHandler.Created[0].Content!, "from 12 IPs");

        // Now traffic is blocked at the ingress (0 packets for the next 13 minutes), while older minutes in the 60m history remain!
        // Minute 10 of quiet logs must auto-mitigate, and minutes 11..13 must NOT re-open a new incident from stale 60m history!
        fakeDb.Impacts = [];
        var attackStoppedThrough = DateTimeOffset.FromUnixTimeSeconds((baseMinute + 2) * 60);
        for (var quietStep = 1; quietStep <= 13; quietStep++)
        {
            var scanMinute = baseMinute + 3 + quietStep;
            var through = DateTimeOffset.FromUnixTimeSeconds((scanMinute - 1) * 60);
            clock.AdvanceTo(through.AddMinutes(1).AddSeconds(5));

            // Keep 45 historical attack minutes before attackStoppedThrough in the 60m window, and 0 traffic afterward.
            var historicalRows = Enumerable.Range(1, 45)
                .Select(j => new AbuseMinute(attackStoppedThrough.AddMinutes(-j).ToUnixTimeSeconds(), 3, 620_000, 3, 0, 3, 620_000))
                .Where(m => m.Start >= through.AddMinutes(-60).ToUnixTimeSeconds() && m.Start < through.ToUnixTimeSeconds())
                .ToArray();

            var obs = new AbuseObservation(through, through.AddSeconds(15),
                new Dictionary<string, AbuseSample> { [subnet] = new(subnet, through, historicalRows) });
            fakeDb.Paths30.Clear();
            fakeDb.Paths60.Clear();

            await reporter.Scan(obs, scanMinute, CancellationToken.None);

            Assert.AreEqual(quietStep >= 10 ? 1 : 0, apiHandler.Mitigations);
            Assert.AreEqual(1, apiHandler.Created.Count, "Stale 60m history after mitigation must never re-open a new incident.");
        }
    }

    [TestMethod]
    public async Task LegacyBareIpv4StateAndActiveIncidentsMigrateSeamlesslyToSubnet24()
    {
        using var env = new TestEnvironment();
        var appId = Guid.NewGuid();
        var settings = new Settings("Global", ["*"], "", "https://alerts.example", $"{appId}.secret", env.DirectoryPath)
        {
            AbuseEnabled = true
        };
        var probeStore = new AbuseStore(settings);
        var scope = probeStore.Scope;
        var legacyIncidentId = Guid.NewGuid();

        // Write a pre-upgrade abuse.json containing bare /32 IPv4 strings in Subjects and Suppressed.
        var legacyJson = System.Text.Json.JsonSerializer.Serialize(new AbuseState
        {
            Scope = scope,
            Incident = legacyIncidentId,
            Level = "sev3",
            Subjects = ["185.177.72.53"],
            Suppressed = ["45.115.26.27"]
        });
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "abuse.json"), legacyJson);

        var reloadedStore = new AbuseStore(settings);
        CollectionAssert.AreEquivalent(new[] { "185.177.72.0/24" }, reloadedStore.State.Subjects.ToArray());
        CollectionAssert.AreEquivalent(new[] { "45.115.26.0/24" }, reloadedStore.State.Suppressed.ToArray());

        // Also verify adopting and mitigating a pre-upgrade active AlertCenter incident whose evidence.subjects has bare IPv4.
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 7, 15, 1, 5, TimeSpan.Zero));
        using var apiHandler = new FakeAbuseAlertApi(clock);
        apiHandler.ActiveIncident = new IncidentDetails
        {
            IncidentId = legacyIncidentId,
            Version = Guid.NewGuid(),
            Status = "new",
            Level = "sev3",
            ReceivedAtUtc = clock.GetUtcNow().AddMinutes(-20),
            Metadata = new JObject
            {
                ["source"] = settings.AbuseSource,
                ["server"] = settings.Server,
                ["scope"] = scope,
                ["evidence"] = new JObject { ["subjects"] = new JArray("185.177.72.53") }
            }
        };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new SingleHandlerClientFactory(apiHandler));
        await using var provider = services.BuildServiceProvider();
        var reporter = new AbuseReporter(provider.GetRequiredService<AlertCenterApiClient>(), settings,
            reloadedStore, new FakeAbuseLog(), clock, NullLogger<AbuseReporter>.Instance);

        var minute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        var through = DateTimeOffset.FromUnixTimeSeconds((minute - 1) * 60);
        await reporter.Scan(new AbuseObservation(through, through.AddSeconds(10), new Dictionary<string, AbuseSample>()),
            minute, CancellationToken.None);

        Assert.AreEqual(1, apiHandler.Mitigations);
        Assert.AreEqual(0, reloadedStore.State.Subjects.Count);
        Assert.AreEqual(0, reloadedStore.State.Suppressed.Count);
    }

    [TestMethod]
    public void BuildInvestigateUrlTargetsGrafanaTrafficDashboardWithUtcWindowAndInternetNetwork()
    {
        var from = new DateTimeOffset(2026, 12, 13, 18, 0, 0, TimeSpan.Zero);
        var to = new DateTimeOffset(2026, 12, 13, 18, 30, 0, TimeSpan.Zero);

        // Configured Grafana dashboard URL gets exact UTC epoch window and Network=Internet, even when no target sites were collected.
        var grafanaUrl = AbuseReporter.BuildInvestigateUrl(
            "https://grafana-proart.aiursoft.com/d/fet9bprvewlq9f/traffic-v2",
            from, to, []);
        Assert.AreEqual(
            $"https://grafana-proart.aiursoft.com/d/fet9bprvewlq9f/traffic-v2?from={from.ToUnixTimeMilliseconds()}&to={to.ToUnixTimeMilliseconds()}&timezone=utc&var-Network=Internet",
            grafanaUrl);

        // Preserves existing query parameters without duplicating overridden keys.
        var withQuery = AbuseReporter.BuildInvestigateUrl(
            "https://grafana.aiursoft.com/d/abc/traffic-v2?orgId=1&var-Network=Global",
            from, to, ["ollama.aiursoft.com"]);
        Assert.AreEqual(
            $"https://grafana.aiursoft.com/d/abc/traffic-v2?orgId=1&var-Network=Global&from={from.ToUnixTimeMilliseconds()}&to={to.ToUnixTimeMilliseconds()}&timezone=utc",
            withQuery);

        // Unset Grafana URL falls back to primary victim site or null.
        Assert.AreEqual("https://ollama.aiursoft.com", AbuseReporter.BuildInvestigateUrl(null, from, to, ["ollama.aiursoft.com"]));
        Assert.IsNull(AbuseReporter.BuildInvestigateUrl(null, from, to, []));
    }

    [TestMethod]
    public async Task ReporterEmitsGrafanaInvestigateUrlReferenceUrlAndDmsGuidanceForFloodWithoutTargetSites()
    {
        using var env = new TestEnvironment();
        var appId = Guid.NewGuid();
        var settings = new Settings("global", ["*"], "", "https://alerts.example", $"{appId}.secret", env.DirectoryPath)
        {
            AbuseEnabled = true,
            GrafanaTrafficDashboardUrl = "https://grafana.aiursoft.com/d/traffic-v2/traffic-v2"
        };
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 13, 18, 10, 5, TimeSpan.Zero));
        var store = new AbuseStore(settings);
        var fakeDb = new FakeAbuseLog();
        using var apiHandler = new FakeAbuseAlertApi(clock);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAlertCenterSdk(settings.AlertCenterUrl, settings.AlertCenterKey);
        services.AddSingleton<IHttpClientFactory>(new SingleHandlerClientFactory(apiHandler));
        await using var provider = services.BuildServiceProvider();
        var api = provider.GetRequiredService<AlertCenterApiClient>();
        var reporter = new AbuseReporter(api, settings, store, fakeDb, clock, NullLogger<AbuseReporter>.Instance);

        const string flooder = "185.177.72.0/24";
        var baseMinute = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
        DateTimeOffset lastThrough = default;

        // 3 consecutive scans of a 5-minute request flood with no collected target sites.
        for (var step = 0; step < 2; step++)
        {
            var scanMinute = baseMinute + step;
            lastThrough = DateTimeOffset.FromUnixTimeSeconds((scanMinute - 1) * 60);
            clock.AdvanceTo(lastThrough.AddMinutes(1).AddSeconds(5));

            var rows = Enumerable.Range(1, 5)
                .Select(j => new AbuseMinute(lastThrough.AddMinutes(-j).ToUnixTimeSeconds(), 2_500, 125_000, 1, 0, 2_500, 125_000))
                .ToArray();
            var obs = new AbuseObservation(lastThrough, lastThrough.AddSeconds(10),
                new Dictionary<string, AbuseSample> { [flooder] = new(flooder, lastThrough, rows) });
            await reporter.Scan(obs, scanMinute, CancellationToken.None);
        }

        Assert.AreEqual(1, apiHandler.Created.Count);
        var created = apiHandler.Created[0];
        var expectedFrom = lastThrough.AddMinutes(-5).ToUnixTimeMilliseconds();
        var expectedTo = lastThrough.ToUnixTimeMilliseconds();
        Assert.AreEqual(
            $"https://grafana.aiursoft.com/d/traffic-v2/traffic-v2?from={expectedFrom}&to={expectedTo}&timezone=utc&var-Network=Internet",
            created.InvestigateUrl);
        Assert.AreEqual(
            "https://worknote.aiursoft.com/AlertRunbooks/CaddyHttpAndTrafficAnomalies.html",
            created.ReferenceUrl);
        StringAssert.Contains(created.Content!, "dms machine clean-traffic ban");
        StringAssert.Contains(created.Content!, "https://gitlab.aiursoft.com/anduin/ShameList-HackersIPs");
        StringAssert.Contains(created.Content!, "dms machine clean-traffic refresh");
    }

    private static void AssertNotAbusive(AbusePath path, bool isIPv6)
    {
        Assert.IsFalse(path.MatchesSubnetVampire30(isIPv6));
        Assert.IsFalse(path.MatchesSlowSubnetVampire60(isIPv6));
        Assert.IsFalse(path.MatchesSamePathLoop30(isIPv6));
    }

    private sealed class ManualClock(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset _now = initial;
        public override DateTimeOffset GetUtcNow() => _now;
        public void AdvanceTo(DateTimeOffset value) => _now = value;
    }

    private sealed class FakeAbuseLog : IAbuseLog
    {
        public Dictionary<string, AbusePaths> Paths30 { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, AbusePaths> Paths60 { get; } = new(StringComparer.Ordinal);
        public IReadOnlyList<AbuseImpact> Impacts { get; set; } = [];

        public Task<IReadOnlyDictionary<string, AbusePaths>> AbusePaths(DateTimeOffset through, int minutes,
            IReadOnlyCollection<string> prefixes, CancellationToken ct)
        {
            var source = minutes == 30 ? Paths30 : Paths60;
            IReadOnlyDictionary<string, AbusePaths> result = prefixes
                .Where(source.ContainsKey)
                .ToDictionary(x => x, x => source[x], StringComparer.Ordinal);
            return Task.FromResult(result);
        }

        public Task<IReadOnlyList<AbuseImpact>> AbuseImpacts(DateTimeOffset through,
            IReadOnlyCollection<string> prefixes, CancellationToken ct) =>
            Task.FromResult(Impacts);
    }

    private sealed class SingleHandlerClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class FakeAbuseAlertApi(TimeProvider clock) : HttpMessageHandler
    {
        public List<CreateIncidentRequest> Created { get; } = [];
        public IncidentDetails? ActiveIncident { get; set; }
        public int Mitigations { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            object payload;

            if (request.Method == HttpMethod.Get && path == "/api/v1/incidents")
            {
                var items = ActiveIncident is { Status: not ("mitigated" or "resolved") }
                    ? new[] { ActiveIncident }
                    : Array.Empty<IncidentDetails>();
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", TotalCount = items.Length, Items = items };
            }
            else if (request.Method == HttpMethod.Get && path.StartsWith("/api/v1/incidents/", StringComparison.Ordinal))
            {
                payload = new { Code = 0, Message = "OK", ProtocolVersion = "10.13.0", Incident = ActiveIncident };
            }
            else if (request.Method == HttpMethod.Post && path == "/api/v1/incidents")
            {
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                var create = JsonConvert.DeserializeObject<CreateIncidentRequest>(body)!;
                Created.Add(create);
                ActiveIncident = new IncidentDetails
                {
                    IncidentId = Guid.NewGuid(),
                    Version = Guid.NewGuid(),
                    Status = "new",
                    Level = create.Level,
                    Title = create.Title,
                    ReceivedAtUtc = clock.GetUtcNow(),
                    Metadata = create.Metadata ?? new JObject()
                };
                payload = new { Code = 0, Message = "Created", ProtocolVersion = "10.13.0", ActiveIncident.IncidentId };
            }
            else if (path.EndsWith("/severity", StringComparison.Ordinal))
            {
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                ActiveIncident!.Level = body.Value<string>("level")!;
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "Severity updated", ProtocolVersion = "10.13.0" };
            }
            else if (path.EndsWith("/metadata", StringComparison.Ordinal))
            {
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                ActiveIncident!.Metadata[body.Value<string>("property")!] = body["value"];
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "Metadata updated", ProtocolVersion = "10.13.0" };
            }
            else if (path.EndsWith("/mitigate", StringComparison.Ordinal))
            {
                Mitigations++;
                ActiveIncident!.Status = "mitigated";
                ActiveIncident.Version = Guid.NewGuid();
                payload = new { Code = 0, Message = "Mitigated", ProtocolVersion = "10.13.0" };
            }
            else
            {
                throw new InvalidOperationException($"Unexpected HTTP call: {request.Method} {path}");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json")
            };
        }
    }
}
