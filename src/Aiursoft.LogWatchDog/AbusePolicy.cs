using System.Net;
using System.Net.Sockets;

namespace Aiursoft.LogWatchDog;

internal interface IAbuseLog
{
    Task<IReadOnlyDictionary<string, AbusePaths>> AbusePaths(DateTimeOffset through, int minutes,
        IReadOnlyCollection<string> prefixes, CancellationToken ct);

    Task<IReadOnlyList<AbuseImpact>> AbuseImpacts(DateTimeOffset through,
        IReadOnlyCollection<string> prefixes, CancellationToken ct);
}

internal sealed record AbuseMinute(
    long Start,
    ulong Requests,
    ulong Bytes,
    int ActiveSlots,
    ulong Errors,
    ulong Get200Requests = 0,
    ulong Get200Bytes = 0);

internal sealed record AbusePath(
    string Host,
    string Path,
    ulong Requests,
    ulong Bytes,
    int DistinctIps = 0,
    int Get200Minutes = 0,
    int ActiveSlots = 0,
    ulong Get200Requests = 0,
    ulong Get200Bytes = 0,
    ulong MaxGet200Bytes = 0,
    int RecentGet200Minutes = 0,
    ulong RecentGet200Requests = 0,
    ulong RecentGet200Bytes = 0,
    ulong RecentBytes = 0)
{
    internal double Copies => MaxGet200Bytes > 0 ? (double)Get200Bytes / MaxGet200Bytes : 0;

    // IPv4 /24 spans distinct broadband subscribers (1-2 IPs per office NAT; cap campus/corporate concurrency at 25).
    // IPv6 /64 is a single subscriber site (1-4 SLAAC devices in an office, vs 8-150+ disposable /128s for rotating bots).
    internal int EffectiveVisitors(bool isIPv6) => Math.Min(DistinctIps, isIPv6 ? 4 : 25);

    internal double ExcessCopies(bool isIPv6) => Copies - EffectiveVisitors(isIPv6);

    internal bool MultiSource(bool isIPv6) => DistinctIps >= (isIPv6 ? 8 : 4);

    internal bool MatchesSubnetVampire30(bool isIPv6) =>
        MultiSource(isIPv6) &&
        Get200Minutes >= 20 &&
        ActiveSlots >= 50 &&
        Get200Bytes >= 15_000_000 &&
        Get200Requests >= 50 &&
        Copies >= 45 &&
        ExcessCopies(isIPv6) >= 30 &&
        RecentGet200Minutes >= 2 &&
        RecentGet200Bytes >= 900_000;

    internal bool MatchesSlowSubnetVampire60(bool isIPv6) =>
        MultiSource(isIPv6) &&
        Get200Minutes >= 36 &&
        ActiveSlots >= 90 &&
        Get200Bytes >= 18_000_000 &&
        Get200Requests >= 80 &&
        Copies >= 70 &&
        ExcessCopies(isIPv6) >= 50 &&
        RecentGet200Minutes >= 2 &&
        RecentGet200Bytes >= 600_000;

    internal bool MatchesSamePathLoop30(bool isIPv6) =>
        Get200Minutes >= 25 &&
        ActiveSlots >= 135 &&
        RecentGet200Minutes >= 2 &&
        (Get200Bytes >= 36_000_000 && Get200Requests >= 240 && ExcessCopies(isIPv6) >= 175 && RecentGet200Bytes >= 2_000_000 ||
         Get200Requests >= 600 && ExcessCopies(isIPv6) >= 500 && Bytes >= 25_000_000 &&
         (RecentGet200Bytes >= 2_000_000 || RecentGet200Requests >= 45 && RecentBytes >= 1_500_000));
}

internal sealed record AbusePaths(ulong Requests, ulong Bytes, int Distinct, IReadOnlyList<AbusePath> Top)
{
    internal IReadOnlyList<AbusePath> Matched30(string prefix)
    {
        var v6 = prefix.Contains(':');
        return Top.Where(x => x.MatchesSubnetVampire30(v6) || x.MatchesSamePathLoop30(v6)).ToArray();
    }

    internal IReadOnlyList<AbusePath> Matched60(string prefix)
    {
        var v6 = prefix.Contains(':');
        return Top.Where(x => x.MatchesSlowSubnetVampire60(v6)).ToArray();
    }

    internal bool HasSubnetVampire30(string prefix)
    {
        var v6 = prefix.Contains(':');
        return Top.Any(x => x.MatchesSubnetVampire30(v6));
    }
}

internal sealed record AbuseWindow(
    int Minutes,
    ulong Requests,
    ulong Bytes,
    double Mean,
    int ActiveSlots,
    ulong Errors,
    ulong LatestRequests,
    int Get200Minutes,
    ulong Get200Requests,
    ulong Get200Bytes,
    int RecentGet200Minutes,
    ulong RecentGet200Requests,
    ulong RecentGet200Bytes,
    ulong RecentBytes);

internal sealed record AbuseSample(string Prefix, DateTimeOffset Through, IReadOnlyList<AbuseMinute> Rows)
{
    internal AbuseWindow Window(int length)
    {
        var byMinute = Rows.ToDictionary(x => x.Start);
        var values = Enumerable.Range(0, length).Select(j => byMinute.GetValueOrDefault(
            Through.ToUnixTimeSeconds() - (length - j) * 60) ?? new AbuseMinute(0, 0, 0, 0, 0)).ToArray();
        var recent = values.TakeLast(Math.Min(3, length)).ToArray();
        var bytes = values.Aggregate(0UL, (a, x) => checked(a + x.Bytes));
        return new AbuseWindow(
            length,
            values.Aggregate(0UL, (a, x) => checked(a + x.Requests)),
            bytes,
            bytes / (length * 60.0),
            values.Sum(x => x.ActiveSlots),
            values.Aggregate(0UL, (a, x) => checked(a + x.Errors)),
            values.TakeLast(Math.Min(2, length)).Aggregate(0UL, (a, x) => checked(a + x.Requests)),
            values.Count(x => x.Get200Requests > 0),
            values.Aggregate(0UL, (a, x) => checked(a + x.Get200Requests)),
            values.Aggregate(0UL, (a, x) => checked(a + x.Get200Bytes)),
            recent.Count(x => x.Get200Requests > 0),
            recent.Aggregate(0UL, (a, x) => checked(a + x.Get200Requests)),
            recent.Aggregate(0UL, (a, x) => checked(a + x.Get200Bytes)),
            recent.Aggregate(0UL, (a, x) => checked(a + x.Bytes)));
    }

    // Monotone subnet-level lower bounds: any subnet with at least one S30 or L30 path is guaranteed to pass Candidate30.
    internal bool Candidate30
    {
        get
        {
            var w = Window(30);
            var s30 = w.Get200Minutes >= 20 && w.ActiveSlots >= 50 && w.Get200Bytes >= 15_000_000 &&
                      w.Get200Requests >= 50 && w.RecentGet200Minutes >= 2 && w.RecentGet200Bytes >= 900_000;
            var l30 = w.Get200Minutes >= 25 && w.ActiveSlots >= 135 && w.RecentGet200Minutes >= 2 &&
                      (w.Get200Bytes >= 36_000_000 && w.Get200Requests >= 240 && w.RecentGet200Bytes >= 2_000_000 ||
                       w.Get200Requests >= 600 && w.Bytes >= 25_000_000 &&
                       (w.RecentGet200Bytes >= 2_000_000 || w.RecentGet200Requests >= 45 && w.RecentBytes >= 1_500_000));
            return s30 || l30;
        }
    }

    // Monotone subnet-level lower bound for S60.
    internal bool Candidate60
    {
        get
        {
            var w = Window(60);
            return w.Get200Minutes >= 36 && w.ActiveSlots >= 90 && w.Get200Bytes >= 18_000_000 &&
                   w.Get200Requests >= 80 && w.RecentGet200Minutes >= 2 && w.RecentGet200Bytes >= 600_000;
        }
    }

    internal bool Fast
    {
        get
        {
            var w = Window(5);
            return w.Requests >= 3_000 && (w.Requests >= 10_000 || w.Errors >= 100) && w.LatestRequests >= 300 &&
                Rows.Count(x => x.Start >= Through.AddMinutes(-5).ToUnixTimeSeconds() && x.Requests >= 300) >= 2;
        }
    }

    // Strict hysteresis below the lowest S60 trigger floor (600 kB per 3 min = 200 kB/min = 3.3 kB/s).
    internal bool Recovered => Enumerable.Range(1, 10).All(j =>
    {
        var row = Rows.SingleOrDefault(x => x.Start == Through.ToUnixTimeSeconds() - j * 60);
        return row == null || row.Bytes < 200_000 && row.Requests < 60;
    });
}

internal sealed record AbuseObservation(DateTimeOffset Through, DateTimeOffset Latest, IReadOnlyDictionary<string, AbuseSample> Samples)
{
    internal AbuseSample For(string prefix) => Samples.GetValueOrDefault(prefix) ?? new AbuseSample(prefix, Through, []);
    internal void Validate(DateTimeOffset now)
    {
        if (now < Through || now - Through > TimeSpan.FromMinutes(3) || Latest < Through || Latest >= Through.AddMinutes(1))
            throw new InvalidDataException("Abuse observation is stale or incomplete.");
    }
}

internal static class AbuseSources
{
    private static readonly IPNetwork[] Private = new[]
    {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/3", "::/96", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"
    }.Select(IPNetwork.Parse).ToArray();

    // Upgrades pre-existing bare IPv4 subjects in persisted state or active AlertCenter incidents to canonical /24 prefixes.
    internal static string NormalizeLegacy(string prefix)
    {
        if (!prefix.Contains('/') && IPAddress.TryParse(prefix, out var ip) &&
            ip.AddressFamily == AddressFamily.InterNetwork && prefix == ip.ToString())
        {
            var octets = ip.GetAddressBytes();
            return $"{new IPAddress([octets[0], octets[1], octets[2], 0])}/24";
        }
        return prefix;
    }

    internal static bool Included(string prefix, Settings settings)
    {
        if (!IPNetwork.TryParse(prefix, out var network) || prefix != network.ToString()) return false;
        var expectedLength = network.BaseAddress.AddressFamily switch
        {
            AddressFamily.InterNetwork => 24,
            AddressFamily.InterNetworkV6 => 64,
            _ => -1
        };
        return network.PrefixLength == expectedLength &&
            !Private.Concat(settings.AbuseExcludedSources).Any(x => x.Contains(network.BaseAddress));
    }
}

internal sealed record AbuseImpact(string Host, ulong SourceRequests, ulong SourceErrors, ulong AllErrors,
    ulong OtherRequests, double OtherP95, ulong BaselineRequests, double BaselineP95, double SourceShare, ulong LatestSourceRequests, ulong LatestSourceErrors)
{
    internal bool Confirmed => LatestSourceRequests > 0 && (LatestSourceErrors > 0 && SourceErrors >= 100 && AllErrors > 0 && (double)SourceErrors / AllErrors >= 0.50 &&
        SourceRequests > 0 && (double)SourceErrors / SourceRequests >= 0.05 ||
        SourceShare >= 0.60 && OtherRequests >= 20 && BaselineRequests >= 20 && BaselineP95 > 0 &&
        OtherP95 >= 2_000 && OtherP95 >= BaselineP95 * 3);
}
