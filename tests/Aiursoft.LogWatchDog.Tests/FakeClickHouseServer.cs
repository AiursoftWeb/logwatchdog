using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Aiursoft.LogWatchDog.Tests;

internal sealed class FakeClickHouseServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    internal int Port { get; }
    internal string ConnectionString => $"Host=127.0.0.1;Port={Port};Protocol=http;Compression=false";
    internal List<string> Queries { get; }

    private FakeClickHouseServer(WebApplication app, int port, List<string> queries, HandlerHolder holder)
    {
        _app = app;
        Port = port;
        Queries = queries;
        _holder = holder;
    }

    internal static async Task<FakeClickHouseServer> StartAsync(Func<string, FakeClickHouseResult> handler)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        var queries = new List<string>();
        var holder = new HandlerHolder(handler);
        app.Map("/{**path}", async context =>
        {
            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            var sql = await reader.ReadToEndAsync(context.RequestAborted);
            if (string.IsNullOrEmpty(sql) && context.Request.Query.TryGetValue("query", out var queryValue))
            {
                sql = queryValue.ToString();
            }

            if (sql.Contains("version()", StringComparison.OrdinalIgnoreCase))
            {
                context.Response.Headers["X-ClickHouse-Timezone"] = "UTC";
                context.Response.ContentType = "text/tab-separated-values; charset=utf-8";
                var body = sql.Contains("timezone()", StringComparison.OrdinalIgnoreCase)
                    ? "24.8.1.1\tUTC\n"
                    : "24.8.1.1\n";
                await context.Response.WriteAsync(body, context.RequestAborted);
                return;
            }

            queries.Add(sql);
            var result = holder.Current(sql);
            context.Response.StatusCode = result.StatusCode;
            if (result.ErrorText != null)
            {
                context.Response.ContentType = "text/plain; charset=utf-8";
                await context.Response.WriteAsync(result.ErrorText, context.RequestAborted);
                return;
            }

            context.Response.Headers["X-ClickHouse-Format"] = "RowBinaryWithNamesAndTypes";
            context.Response.Headers["X-ClickHouse-Timezone"] = "UTC";
            context.Response.ContentType = "application/octet-stream";
            var payload = EncodeRowBinaryWithNamesAndTypes(result.Columns, result.Rows);
            await context.Response.Body.WriteAsync(payload, context.RequestAborted);
        });

        await app.StartAsync();
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
        var uri = new Uri(addresses.First());
        return new FakeClickHouseServer(app, uri.Port, queries, holder);
    }

    private readonly HandlerHolder _holder;

    internal void SetHandler(Func<string, FakeClickHouseResult> handler) => _holder.Current = handler;

    private sealed class HandlerHolder(Func<string, FakeClickHouseResult> current)
    {
        public Func<string, FakeClickHouseResult> Current { get; set; } = current;
    }

    private static byte[] EncodeRowBinaryWithNamesAndTypes(
        IReadOnlyList<(string Name, string Type)> columns,
        IReadOnlyList<object[]> rows)
    {
        using var ms = new MemoryStream();
        WriteVarUInt(ms, (ulong)columns.Count);
        foreach (var (name, _) in columns)
        {
            WriteString(ms, name);
        }

        foreach (var (_, type) in columns)
        {
            WriteString(ms, type);
        }

        Span<byte> buf = stackalloc byte[8];
        foreach (var row in rows)
        {
            for (var i = 0; i < columns.Count; i++)
            {
                switch (columns[i].Type)
                {
                    case "String":
                        WriteString(ms, (string)row[i]);
                        break;
                    case "Int64":
                        BinaryPrimitives.WriteInt64LittleEndian(buf, Convert.ToInt64(row[i], CultureInfo.InvariantCulture));
                        ms.Write(buf[..8]);
                        break;
                    case "UInt64":
                        BinaryPrimitives.WriteUInt64LittleEndian(buf, Convert.ToUInt64(row[i], CultureInfo.InvariantCulture));
                        ms.Write(buf[..8]);
                        break;
                    case "Int32":
                        BinaryPrimitives.WriteInt32LittleEndian(buf, Convert.ToInt32(row[i], CultureInfo.InvariantCulture));
                        ms.Write(buf[..4]);
                        break;
                    case "UInt32":
                        BinaryPrimitives.WriteUInt32LittleEndian(buf, Convert.ToUInt32(row[i], CultureInfo.InvariantCulture));
                        ms.Write(buf[..4]);
                        break;
                    case "Float64":
                        BinaryPrimitives.WriteDoubleLittleEndian(buf, Convert.ToDouble(row[i], CultureInfo.InvariantCulture));
                        ms.Write(buf[..8]);
                        break;
                    default:
                        throw new NotSupportedException($"Unsupported ClickHouse column type: {columns[i].Type}");
                }
            }
        }

        return ms.ToArray();
    }

    private static void WriteVarUInt(Stream stream, ulong value)
    {
        do
        {
            var b = (byte)(value & 0x7F);
            value >>= 7;
            if (value != 0)
            {
                b |= 0x80;
            }

            stream.WriteByte(b);
        } while (value != 0);
    }

    private static void WriteString(Stream stream, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        WriteVarUInt(stream, (ulong)bytes.Length);
        stream.Write(bytes);
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

internal sealed record FakeClickHouseResult(
    IReadOnlyList<(string Name, string Type)> Columns,
    IReadOnlyList<object[]> Rows,
    int StatusCode = 200,
    string? ErrorText = null)
{
    internal static FakeClickHouseResult ScalarInt64(long value) =>
        new([("v", "Int64")], [[value]]);

    internal static FakeClickHouseResult Error(int statusCode, string message) =>
        new([], [], statusCode, message);
}
