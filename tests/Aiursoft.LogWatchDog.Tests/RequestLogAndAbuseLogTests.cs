namespace Aiursoft.LogWatchDog.Tests;

[TestClass]
public sealed class RequestLogAndAbuseLogTests
{
    private static Settings CreateSettings(string connectionString, string dataDir, string[]? hosts = null) =>
        new("test-srv", hosts ?? ["*"], connectionString, "https://alerts.example", $"{Guid.NewGuid()}.secret", dataDir);

    [TestMethod]
    public async Task SaveChangesAsyncIsNotSupported()
    {
        using var env = new TestEnvironment();
        var log = new RequestLog(CreateSettings("Host=127.0.0.1;Port=1;Protocol=http", env.DirectoryPath));
        await Assert.ThrowsExactlyAsync<NotSupportedException>(() => log.SaveChangesAsync());
    }

    [TestMethod]
    public async Task ReadFiltersNonDnsHostsAndRejectsInvalidBuckets()
    {
        using var env = new TestEnvironment();
        var from = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
        var through = from.AddMinutes(15);
        (string, string)[] cols = [("h", "String"), ("s", "Int64"), ("r", "UInt64"), ("e", "UInt64")];

        await using var ch = await FakeClickHouseServer.StartAsync(_ => new FakeClickHouseResult(
            cols,
            [
                ["app.example.com", from.ToUnixTimeSeconds(), 100UL, 2UL],
                ["127.0.0.1", from.ToUnixTimeSeconds(), 50UL, 0UL]
            ]));

        var log = new RequestLog(CreateSettings(ch.ConnectionString, env.DirectoryPath));
        var rows = await log.Read(from, through, 60, CancellationToken.None);
        Assert.AreEqual(1, rows.Count);
        Assert.AreEqual("app.example.com", rows[0].Host);
        Assert.AreEqual(new Counts(100, 2), rows[0].Counts);

        ch.SetHandler(_ => new FakeClickHouseResult(cols, [["app.example.com", from.ToUnixTimeSeconds(), 10UL, 11UL]]));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => log.Read(from, through, 60, CancellationToken.None));
        ch.SetHandler(_ => new FakeClickHouseResult(cols, [["app.example.com", from.AddMinutes(-1).ToUnixTimeSeconds(), 10UL, 1UL]]));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => log.Read(from, through, 60, CancellationToken.None));
        ch.SetHandler(_ => new FakeClickHouseResult(cols, [["app.example.com", through.ToUnixTimeSeconds(), 10UL, 1UL]]));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => log.Read(from, through, 60, CancellationToken.None));
    }

    [TestMethod]
    public async Task RecentReturnsEmptyWhenStaleAndBucketsWhenFresh()
    {
        using var env = new TestEnvironment();
        var cutoff = new DateTimeOffset(2026, 12, 10, 10, 15, 0, TimeSpan.Zero);

        await using var ch = await FakeClickHouseServer.StartAsync(_ =>
            FakeClickHouseResult.ScalarInt64(cutoff.AddMinutes(-2).ToUnixTimeSeconds()));

        var log = new RequestLog(CreateSettings(ch.ConnectionString, env.DirectoryPath, ["api.example.com"]));
        var stale = await log.Recent(cutoff, CancellationToken.None);
        Assert.AreEqual(cutoff.AddMinutes(-2), stale.Latest);
        Assert.AreEqual(0, stale.Buckets.Count);

        ch.SetHandler(sql => sql.Contains("max(ts)", StringComparison.Ordinal)
            ? FakeClickHouseResult.ScalarInt64(cutoff.AddSeconds(15).ToUnixTimeSeconds())
            : new FakeClickHouseResult(
                [("h", "String"), ("s", "Int64"), ("r", "UInt64"), ("e", "UInt64")],
                [["api.example.com", cutoff.AddMinutes(-1).ToUnixTimeSeconds(), 40UL, 1UL]]));
        var recent = await log.Recent(cutoff, CancellationToken.None);
        Assert.AreEqual(cutoff.AddSeconds(15), recent.Latest);
        Assert.AreEqual(1, recent.Buckets.Count);
        Assert.AreEqual("api.example.com", recent.Buckets[0].Host);
    }

    [TestMethod]
    public async Task AbuseRecentHandlesStaleFreshFilteringAndInvalidBuckets()
    {
        using var env = new TestEnvironment();
        var through = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        (string, string)[] cols = [("s", "Int64"), ("p", "String"), ("r", "UInt64"), ("b", "UInt64"), ("a", "Int32"), ("e", "UInt64"), ("gr", "UInt64"), ("gb", "UInt64")];

        await using var ch = await FakeClickHouseServer.StartAsync(_ =>
            FakeClickHouseResult.ScalarInt64(through.AddMinutes(-1).ToUnixTimeSeconds()));

        var log = new RequestLog(CreateSettings(ch.ConnectionString, env.DirectoryPath));
        var stale = await log.AbuseRecent(through, CancellationToken.None);
        Assert.AreEqual(0, stale.Samples.Count);
        Assert.AreEqual(through.AddMinutes(-1), stale.Latest);

        ch.SetHandler(sql => sql.Contains("max(ts)", StringComparison.Ordinal)
            ? FakeClickHouseResult.ScalarInt64(through.AddSeconds(10).ToUnixTimeSeconds())
            : new FakeClickHouseResult(cols,
            [
                [through.AddMinutes(-1).ToUnixTimeSeconds(), "112.85.67.0/24", 10UL, 2000UL, 3, 1UL, 8UL, 1500UL],
                [through.AddMinutes(-1).ToUnixTimeSeconds(), "10.0.0.0/24", 10UL, 2000UL, 3, 0UL, 8UL, 1500UL]
            ]));
        var fresh = await log.AbuseRecent(through, CancellationToken.None);
        Assert.AreEqual(1, fresh.Samples.Count);
        Assert.IsTrue(fresh.Samples.ContainsKey("112.85.67.0/24"));
        Assert.IsFalse(fresh.Samples.ContainsKey("10.0.0.0/24"));

        ch.SetHandler(sql => sql.Contains("max(ts)", StringComparison.Ordinal)
            ? FakeClickHouseResult.ScalarInt64(through.AddSeconds(10).ToUnixTimeSeconds())
            : new FakeClickHouseResult(cols,
                [[through.AddMinutes(-1).ToUnixTimeSeconds(), "112.85.67.0/24", 10UL, 2000UL, 7, 0UL, 8UL, 1500UL]]));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => log.AbuseRecent(through, CancellationToken.None));
    }

    [TestMethod]
    public async Task AbusePathsHandlesEmptyValidAndInvalidEvidence()
    {
        using var env = new TestEnvironment();
        var through = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        (string, string)[] cols =
        [
            ("prefix", "String"), ("hostname", "String"), ("path", "String"),
            ("requests", "UInt64"), ("bytes", "UInt64"), ("distinct_ips", "Int32"),
            ("get200_mins", "Int32"), ("active_slots", "Int32"), ("get200_requests", "UInt64"),
            ("get200_bytes", "UInt64"), ("max_get200_bytes", "UInt64"), ("recent_get200_mins", "Int32"),
            ("recent_get200_requests", "UInt64"), ("recent_get200_bytes", "UInt64"), ("recent_bytes", "UInt64"),
            ("total_requests", "UInt64"), ("total_bytes", "UInt64"), ("distinct_paths", "Int32")
        ];

        await using var ch = await FakeClickHouseServer.StartAsync(_ => new FakeClickHouseResult(
            cols,
            [["112.85.67.0/24", "app.example.com", "/a", 100UL, 1000UL, 5, 25, 60, 80UL, 800UL, 100UL, 3, 10UL, 200UL, 250UL, 120UL, 1500UL, 2]]));

        var log = new RequestLog(CreateSettings(ch.ConnectionString, env.DirectoryPath));
        var empty = await log.AbusePaths(through, 30, [], CancellationToken.None);
        Assert.AreEqual(0, empty.Count);

        var result = await log.AbusePaths(through, 30, ["112.85.67.0/24"], CancellationToken.None);
        Assert.AreEqual(1, result.Count);
        Assert.AreEqual(120UL, result["112.85.67.0/24"].Requests);
        Assert.AreEqual(1, result["112.85.67.0/24"].Top.Count);
        Assert.AreEqual("/a", result["112.85.67.0/24"].Top[0].Path);

        ch.SetHandler(_ => new FakeClickHouseResult(
            cols,
            [["112.85.67.0/24", "app.example.com", "/a", 100UL, 1000UL, 1, 31, 10, 10UL, 500UL, 100UL, 2, 2UL, 200UL, 200UL, 100UL, 1000UL, 1]]));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            log.AbusePaths(through, 30, ["112.85.67.0/24"], CancellationToken.None));
    }

    [TestMethod]
    public async Task AbuseImpactsHandlesEmptyAndFiltersNonDnsHosts()
    {
        using var env = new TestEnvironment();
        var through = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

        await using var ch = await FakeClickHouseServer.StartAsync(_ => new FakeClickHouseResult(
            [
                ("h", "String"), ("sr", "UInt64"), ("se", "UInt64"), ("ae", "UInt64"),
                ("or", "UInt64"), ("op", "Float64"), ("br", "UInt64"), ("bp", "Float64"),
                ("ss", "Float64"), ("lsr", "UInt64"), ("lse", "UInt64")
            ],
            [
                ["app.example.com", 200UL, 120UL, 150UL, 30UL, 2500.0, 40UL, 300.0, 0.75, 20UL, 10UL],
                ["192.168.1.1", 50UL, 10UL, 10UL, 10UL, 100.0, 10UL, 100.0, 0.5, 5UL, 1UL]
            ]));

        var log = new RequestLog(CreateSettings(ch.ConnectionString, env.DirectoryPath));
        var empty = await log.AbuseImpacts(through, [], CancellationToken.None);
        Assert.AreEqual(0, empty.Count);

        var impacts = await log.AbuseImpacts(through, ["112.85.67.0/24"], CancellationToken.None);
        Assert.AreEqual(1, impacts.Count);
        Assert.AreEqual("app.example.com", impacts[0].Host);
        Assert.IsTrue(impacts[0].Confirmed);
    }
}
