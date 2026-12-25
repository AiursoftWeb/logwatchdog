using System.Text.Json;

namespace Aiursoft.LogWatchDog.Tests;

[TestClass]
public sealed class HistoryAndPolicyTests
{
    private static Settings CreateSettings(string connectionString, string dataDir, string[]? hosts = null) =>
        new("test-srv", hosts ?? ["*"], connectionString, "https://alerts.example", $"{Guid.NewGuid()}.secret", dataDir);

    [TestMethod]
    public void CountsBaselineObservationAndSequenceEdgeCasesWork()
    {
        var empty = new Counts(0, 0);
        Assert.IsNull(empty.Rate);
        var sum = new Counts(100, 5) + new Counts(50, 5);
        Assert.AreEqual(150UL, sum.Requests);
        Assert.AreEqual(10UL, sum.Errors);
        Assert.AreEqual(10.0 / 150.0, sum.Rate!.Value, 1e-9);

        var lowBaseline = new Baseline(0.002, 0.01, 100, 7, DateTimeOffset.UtcNow);
        Assert.AreEqual(0.01, lowBaseline.Sev3);
        Assert.AreEqual(0.05, lowBaseline.Sev2);

        var highBaseline = new Baseline(0.03, 0.08, 100, 7, DateTimeOffset.UtcNow);
        Assert.AreEqual(0.03, highBaseline.Sev3);
        Assert.AreEqual(0.08, highBaseline.Sev2);

        var through = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var ordinarySamples = Enumerable.Range(0, 15).Select(_ => new Counts(10, 1)).ToArray();
        var ordinaryObs = new Observation(through, ordinarySamples);
        Assert.IsTrue(ordinaryObs.Ordinary(lowBaseline));
        Assert.IsFalse(ordinaryObs.Ordinary(null));
        Assert.IsFalse(ordinaryObs.Severe(null));
        Assert.IsFalse(ordinaryObs.Severe(0.05));

        var severeSamples = Enumerable.Range(0, 15).Select(_ => new Counts(100, 15)).ToArray();
        var severeObs = new Observation(through, severeSamples);
        Assert.IsTrue(severeObs.Severe(0.05));
        Assert.IsFalse(severeObs.Severe(0.20));

        var blackoutSamples = new Counts[15];
        blackoutSamples[12] = new Counts(2, 2);
        blackoutSamples[13] = new Counts(2, 2);
        blackoutSamples[14] = new Counts(2, 2);
        Assert.IsTrue(new Observation(through, blackoutSamples).Blackout);

        var seq = new Sequence();
        Assert.IsFalse(seq.Step(10, true, 2));
        Assert.IsFalse(seq.Step(10, true, 2));
        Assert.IsTrue(seq.Step(11, true, 2));
        Assert.IsTrue(seq.Step(11, true, 2));
        Assert.IsFalse(seq.Step(11, false, 2));
        Assert.IsFalse(seq.Step(12, false, 2));
        Assert.AreEqual(0, seq.Count);
    }

    [TestMethod]
    public void StateStoreBreakSequencesForgetRetainAndSaveFailureWork()
    {
        using var env = new TestEnvironment();
        var settings = CreateSettings("Host=127.0.0.1;Port=1;Protocol=http", env.DirectoryPath);
        var store = new StateStore(settings);

        store.For("a.example").Failure.Step(1, true, 3);
        store.For("b.example").Failure.Step(1, true, 3);
        store.Retain(["a.example"]);
        Assert.AreEqual(1, store.For("a.example").Failure.Count);
        Assert.AreEqual(0, store.For("b.example").Failure.Count);

        store.BreakSequences();
        Assert.AreEqual(0, store.For("a.example").Failure.Count);

        var id = store.Prepare("a.example");
        Assert.AreEqual(id, store.Find("a.example"));
        CollectionAssert.Contains(store.PendingHosts.ToArray(), "a.example");

        store.Forget("nonexistent.example");
        Assert.AreEqual(id, store.Find("a.example"));

        store.Forget("a.example");
        Assert.IsNull(store.Find("a.example"));

        // Make pending.json.tmp a directory to trigger Save() catch path.
        Directory.CreateDirectory(Path.Combine(env.DirectoryPath, "pending.json.tmp"));
        Assert.Throws<Exception>(() => store.Prepare("c.example"));
        Directory.Delete(Path.Combine(env.DirectoryPath, "pending.json.tmp"));

        // Corrupt pending.json with "null" to hit null deserialization guard.
        File.WriteAllText(Path.Combine(env.DirectoryPath, "pending.json"), "null");
        Assert.ThrowsExactly<InvalidDataException>(() => new StateStore(settings).Find("a.example"));
    }

    [TestMethod]
    public void HistoryCalculateRequiresSevenDaysAndComputesPercentiles()
    {
        var day = new DateTimeOffset(2026, 12, 15, 0, 0, 0, TimeSpan.Zero);
        var endSlot = day.ToUnixTimeSeconds() / 300;

        // 6 days -> null
        var sixDays = new Dictionary<long, Counts>();
        for (var d = 1; d <= 6; d++)
        {
            var slot = endSlot - d * 288 + 10;
            sixDays[slot] = new Counts(100, 1);
        }

        Assert.IsNull(History.Calculate(sixDays, day));

        // 7 days with varying error rates -> valid Baseline
        var sevenDays = new Dictionary<long, Counts>();
        for (var d = 1; d <= 7; d++)
        {
            var slot = endSlot - d * 288 + 10;
            sevenDays[slot] = new Counts(100, (ulong)d);
        }

        // Also include an empty bucket (Requests=0) to cover null rate skip.
        sevenDays[endSlot - 288 + 50] = new Counts(0, 0);

        var baseline = History.Calculate(sevenDays, day);
        Assert.IsNotNull(baseline);
        Assert.AreEqual(7, baseline.Days);
        Assert.IsTrue(baseline.Samples >= 7);
        Assert.IsTrue(baseline.P95 > 0);
        Assert.IsTrue(baseline.P99 >= baseline.P95);
        Assert.AreEqual(day, baseline.AsOf);
    }

    [TestMethod]
    public async Task HistoryRefreshLoadsCachesResetsPrunesAndValidates()
    {
        using var env = new TestEnvironment();
        var day = new DateTimeOffset(2026, 12, 15, 12, 30, 0, TimeSpan.Zero);
        var midnight = new DateTimeOffset(day.UtcDateTime.Date, TimeSpan.Zero);
        var rowsToReturn = new List<object[]>();
        for (var d = 1; d <= 8; d++)
        {
            var ts = midnight.AddDays(-d).AddHours(1).ToUnixTimeSeconds();
            rowsToReturn.Add(["app.example.com", ts, 100UL, 2UL]);
        }

        await using var ch = await FakeClickHouseServer.StartAsync(_ =>
            new FakeClickHouseResult(
                [("h", "String"), ("s", "Int64"), ("r", "UInt64"), ("e", "UInt64")],
                rowsToReturn));

        var settings = CreateSettings(ch.ConnectionString, env.DirectoryPath, ["app.example.com"]);
        var db = new RequestLog(settings);
        var history = new History(settings);

        // First refresh queries ClickHouse and writes history.json.
        await history.Refresh(db, day, CancellationToken.None);
        Assert.AreEqual(1, ch.Queries.Count);
        Assert.IsNotNull(history.For("app.example.com"));
        Assert.AreEqual(8, history.For("app.example.com")!.Days);

        // Second refresh on same UTC day hits in-memory _baselineThrough short-circuit.
        await history.Refresh(db, day.AddHours(2), CancellationToken.None);
        Assert.AreEqual(1, ch.Queries.Count);

        // New History instance reloads from disk without re-querying ClickHouse since Through == through.
        var reloaded = new History(settings);
        await reloaded.Refresh(db, day, CancellationToken.None);
        Assert.AreEqual(1, ch.Queries.Count);
        Assert.IsNotNull(reloaded.For("app.example.com"));

        // Different scope resets cache and re-queries.
        var otherSettings = CreateSettings(ch.ConnectionString, env.DirectoryPath, ["other.example.com"]);
        var otherHistory = new History(otherSettings);
        await otherHistory.Refresh(new RequestLog(otherSettings), day, CancellationToken.None);
        Assert.AreEqual(2, ch.Queries.Count);

        // Prune old slots and remove empty host when advancing a day.
        var nextDay = day.AddDays(1);
        rowsToReturn.Clear();
        rowsToReturn.Add(["app.example.com", midnight.AddHours(1).ToUnixTimeSeconds(), 100UL, 1UL]);
        var oldData = new History.HistoryData
        {
            Scope = "app.example.com",
            Through = midnight.ToUnixTimeSeconds(),
            Hosts = new Dictionary<string, Dictionary<long, Counts>>(StringComparer.Ordinal)
            {
                ["stale.example.com"] = new() { [1] = new Counts(10, 0) }
            }
        };
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "history.json"), JsonSerializer.Serialize(oldData));
        var pruneHistory = new History(settings);
        await pruneHistory.Refresh(db, nextDay, CancellationToken.None);
        Assert.IsNull(pruneHistory.For("stale.example.com"));

        // Invalid boundary (Through not multiple of 86400).
        oldData.Through = midnight.ToUnixTimeSeconds() + 60;
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "history.json"), JsonSerializer.Serialize(oldData));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => new History(settings).Refresh(db, day, CancellationToken.None));

        // Cache ahead of clock.
        oldData.Through = midnight.AddDays(2).ToUnixTimeSeconds();
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "history.json"), JsonSerializer.Serialize(oldData));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => new History(settings).Refresh(db, day, CancellationToken.None));

        // Invalid counts (Errors > Requests).
        oldData.Through = midnight.ToUnixTimeSeconds();
        oldData.Hosts["app.example.com"] = new Dictionary<long, Counts> { [midnight.ToUnixTimeSeconds() / 300 - 1] = new(5, 10) };
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "history.json"), JsonSerializer.Serialize(oldData));
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => new History(settings).Refresh(db, day, CancellationToken.None));

        // Null json cache.
        await File.WriteAllTextAsync(Path.Combine(env.DirectoryPath, "history.json"), "null");
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => new History(settings).Refresh(db, day, CancellationToken.None));
    }
}
