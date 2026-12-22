using System.Net;
using System.Security.Cryptography;

namespace Mclauncher.Core.Minecraft;

public sealed record DownloadItem(string Url, string Dest, string? Sha1 = null, string? Sha256 = null, long Size = 0);

/// <summary>Paylaşılan HTTP istemcisi.</summary>
public static class Net
{
    public static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            MaxConnectionsPerServer = 16,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "MCLAUNCHER/1.0");
        return client;
    }

    public static async Task<string> GetStringAsync(string url, CancellationToken ct, int timeoutMs = 30000)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        using var res = await Http.GetAsync(url, HttpCompletionOption.ResponseContentRead, cts.Token).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
            throw new HttpRequestException($"Sunucu hata döndürdü: HTTP {(int)res.StatusCode} ({url})");
        return await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
    }

    public static async Task<string> FileHashHexAsync(string path, bool sha1, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        using HashAlgorithm h = sha1 ? SHA1.Create() : SHA256.Create();
        var buffer = new byte[81920];
        int n;
        while ((n = await fs.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            h.TransformBlock(buffer, 0, n, null, 0);
        h.TransformFinalBlock([], 0, 0);
        return Convert.ToHexString(h.Hash!).ToLowerInvariant();
    }
}

public static class Downloader
{
    private const int MaxConcurrency = 12;
    private const int MaxAttempts = 3;

    /// <summary>Verilen dosyaları (doğrulaması geçenleri atlayarak) paralel indirir.</summary>
    public static async Task DownloadFilesAsync(
        IReadOnlyList<DownloadItem> items,
        Action<DownloadProgress>? onProgress,
        CancellationToken ct)
    {
        if (items.Count == 0)
        {
            onProgress?.Invoke(new DownloadProgress(0, 0, 0, 0));
            return;
        }

        var valid = new bool[items.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, items.Count),
            new ParallelOptions { MaxDegreeOfParallelism = 12, CancellationToken = ct },
            async (i, token) => valid[i] = await IsValidAsync(items[i], token).ConfigureAwait(false)).ConfigureAwait(false);

        var missing = new List<DownloadItem>();
        long total = 0;
        long done = 0;
        int filesDone = 0;
        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            var knownSize = Math.Max(0, item.Size);
            total += knownSize;
            if (valid[i])
            {
                done += knownSize;
                filesDone++;
            }
            else
            {
                missing.Add(item);
            }
        }

        var filesTotal = items.Count;
        var sync = new object();
        var lastReport = 0L;

        void Report(bool force)
        {
            var cb = onProgress;
            if (cb is null) return;
            var now = Environment.TickCount64;
            DownloadProgress snapshot;
            lock (sync)
            {
                if (!force && now - lastReport < 120) return;
                lastReport = now;
                snapshot = new DownloadProgress(done, total, filesDone, filesTotal);
            }
            cb(snapshot);
        }

        Report(true);
        if (missing.Count == 0)
        {
            Report(true);
            return;
        }

        var next = -1;
        async Task WorkerAsync()
        {
            while (true)
            {
                var idx = Interlocked.Increment(ref next);
                if (idx >= missing.Count) return;
                var item = missing[idx];
                await DownloadOneAsync(item, ct).ConfigureAwait(false);
                long add;
                try
                {
                    add = new FileInfo(item.Dest).Length;
                }
                catch
                {
                    add = Math.Max(0, item.Size);
                }
                lock (sync)
                {
                    if (item.Size <= 0) total += add;
                    done += add;
                    filesDone++;
                }
                Report(false);
            }
        }

        var workerCount = Math.Min(MaxConcurrency, missing.Count);
        var workers = Enumerable.Range(0, workerCount).Select(_ => Task.Run(WorkerAsync, ct)).ToArray();
        await Task.WhenAll(workers).ConfigureAwait(false);
        Report(true);
    }

    private static async Task<bool> IsValidAsync(DownloadItem item, CancellationToken ct)
    {
        try
        {
            if (!File.Exists(item.Dest)) return false;
            var info = new FileInfo(item.Dest);
            if (item.Size > 0 && info.Length != item.Size) return false;
            if (!string.IsNullOrEmpty(item.Sha1))
                return string.Equals(await Net.FileHashHexAsync(item.Dest, true, ct).ConfigureAwait(false), item.Sha1, StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(item.Sha256))
                return string.Equals(await Net.FileHashHexAsync(item.Dest, false, ct).ConfigureAwait(false), item.Sha256, StringComparison.OrdinalIgnoreCase);
            return item.Size > 0 || info.Length > 0;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private static async Task DownloadOneAsync(DownloadItem item, CancellationToken ct)
    {
        Exception? last = null;
        var dir = Path.GetDirectoryName(item.Dest);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var part = item.Dest + ".part";

        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromMinutes(10));
                using var res = await Net.Http.GetAsync(item.Url, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
                if (!res.IsSuccessStatusCode)
                    throw new HttpRequestException($"HTTP {(int)res.StatusCode}");

                await using (var input = await res.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false))
                await using (var output = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
                {
                    await input.CopyToAsync(output, 81920, timeoutCts.Token).ConfigureAwait(false);
                }

                if (item.Size > 0)
                {
                    var len = new FileInfo(part).Length;
                    if (len != item.Size) throw new IOException($"Boyut uyuşmuyor (beklenen {item.Size}, gelen {len}).");
                }
                if (!string.IsNullOrEmpty(item.Sha1))
                {
                    var hash = await Net.FileHashHexAsync(part, true, ct).ConfigureAwait(false);
                    if (!string.Equals(hash, item.Sha1, StringComparison.OrdinalIgnoreCase)) throw new IOException("SHA-1 doğrulaması başarısız.");
                }
                if (!string.IsNullOrEmpty(item.Sha256))
                {
                    var hash = await Net.FileHashHexAsync(part, false, ct).ConfigureAwait(false);
                    if (!string.Equals(hash, item.Sha256, StringComparison.OrdinalIgnoreCase)) throw new IOException("SHA-256 doğrulaması başarısız.");
                }

                File.Move(part, item.Dest, overwrite: true);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                TryDelete(part);
                throw;
            }
            catch (Exception ex)
            {
                last = ex;
                TryDelete(part);
                if (attempt < MaxAttempts)
                {
                    try
                    {
                        await Task.Delay(350 * attempt, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                }
            }
        }

        throw new IOException($"Dosya indirilemedi: {item.Url} ({last?.Message ?? "bilinmeyen hata"})", last);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // yok say
        }
    }
}
