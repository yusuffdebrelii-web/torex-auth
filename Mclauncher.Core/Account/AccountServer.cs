using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Mclauncher.Core.Account;

public sealed class AccountServerOptions
{
    public string? DbPath { get; init; }
    public int Port { get; init; } = 8787;
    public string Host { get; init; } = "127.0.0.1";
    public string? AdminKey { get; init; }
    public Action<string>? Log { get; init; }
}

public sealed class AccountServerHandle : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly SqliteConnection _db;

    internal AccountServerHandle(WebApplication app, SqliteConnection db, string url)
    {
        _app = app;
        _db = db;
        Url = url;
    }

    public string Url { get; }

    public async ValueTask DisposeAsync()
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await _app.StopAsync(cts.Token);
        }
        catch
        {
            // yok say
        }
        try
        {
            await _app.DisposeAsync();
        }
        catch
        {
            // yok say
        }
        lock (_db)
        {
            _db.Dispose();
        }
    }
}

public static class AccountServer
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private static readonly Regex CodeRegex = new(@"^\d{6}$", RegexOptions.Compiled);

    public static async Task<AccountServerHandle> StartAsync(AccountServerOptions options)
    {
        var log = options.Log ?? (_ => { });
        var dbPath = string.IsNullOrWhiteSpace(options.DbPath) ? ":memory:" : options.DbPath;
        if (dbPath != ":memory:")
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(dbPath));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        }

        var connString = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = dbPath == ":memory:" ? SqliteOpenMode.Memory : SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
        }.ToString();

        var db = new SqliteConnection(connString);
        db.Open();
        Migrate(db);

        // Bootstrap: ADMIN_USERNAME varsa o kullanıcıyı admin yap
        var adminUsername = Environment.GetEnvironmentVariable("ADMIN_USERNAME");
        if (!string.IsNullOrWhiteSpace(adminUsername))
        {
            using var cmd = db.CreateCommand();
            cmd.CommandText = "UPDATE users SET is_admin = 1 WHERE username_lower = @u";
            cmd.Parameters.AddWithValue("@u", adminUsername.Trim().ToLowerInvariant());
            cmd.ExecuteNonQuery();
        }

        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [],
            EnvironmentName = "Production"
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://{options.Host}:{options.Port}");
        var app = builder.Build();

        var state = new ServerState(
            log,
            Environment.GetEnvironmentVariable("EMAILJS_SERVICE_ID"),
            Environment.GetEnvironmentVariable("EMAILJS_TEMPLATE_ID"),
            Environment.GetEnvironmentVariable("EMAILJS_PUBLIC_KEY"),
            Environment.GetEnvironmentVariable("EMAILJS_PRIVATE_KEY"));

        var adminKey = !string.IsNullOrWhiteSpace(options.AdminKey)
            ? options.AdminKey.Trim()
            : Environment.GetEnvironmentVariable("ADMIN_KEY")?.Trim();

        // CORS + IP başına istek sınırı
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
            ctx.Response.Headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Admin-Key";
            ctx.Response.Headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
            if (HttpMethods.IsOptions(ctx.Request.Method))
            {
                ctx.Response.StatusCode = 204;
                return;
            }
            if (ctx.Request.Path.StartsWithSegments("/api") && ctx.Request.Path != "/api/health")
            {
                if (!state.AllowRequest(ClientIp(ctx)))
                {
                    await Write(ctx, 429, new { ok = false, error = "Çok fazla istek gönderdin. Lütfen biraz bekle." }).ExecuteAsync(ctx);
                    return;
                }
            }
            await next();
        });

        app.MapGet("/api/health", () => Results.Json(new { ok = true, time = DateTimeOffset.UtcNow.ToString("o") }, JsonOpts));

        app.MapPost("/api/auth/register", async (HttpContext ctx) =>
        {
            var body = await ReadJson<RegisterInput>(ctx);
            if (body is null) return BadBody();

            var username = (body.Username ?? "").Trim();
            var email = (body.Email ?? "").Trim().ToLowerInvariant();
            var password = body.Password ?? "";

            if (!AccountCrypto.UsernameRegex().IsMatch(username))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı 3-16 karakter olmalı; sadece harf, rakam ve alt çizgi içerebilir." });
            if (email.Length > 254 || !AccountCrypto.EmailRegex().IsMatch(email))
                return Write(ctx, 400, new { ok = false, error = "Geçerli bir e-posta adresi gir." });
            if (password.Length < 6)
                return Write(ctx, 400, new { ok = false, error = "Şifre en az 6 karakter olmalı." });
            if (password.Length > 128)
                return Write(ctx, 400, new { ok = false, error = "Şifre en fazla 128 karakter olabilir." });

            (bool ok, string error, string? code) result;
            lock (db)
            {
                result = state.Register(db, username, email, password, ClientIp(ctx));
            }
            if (!result.ok) return Write(ctx, 409, new { ok = false, error = result.error });

            var sent = await state.SendCodeAsync(email, username, result.code!);
            if (!sent.ok) log($"[hesap-api] Doğrulama e-postası gönderilemedi: {sent.error}");
            if (state.DevMode) log($"[hesap-api] Geliştirme modu doğrulama kodu ({email}): {result.code}");
            else log($"[hesap-api] Doğrulama kodu gönderildi: {email}");

            return Write(ctx, 200, new
            {
                ok = true,
                requiresVerification = true,
                email,
                devCode = state.DevMode ? result.code : null
            });
        });

        app.MapPost("/api/auth/resend", async (HttpContext ctx) =>
        {
            var body = await ReadJson<ResendInput>(ctx);
            if (body is null) return BadBody();
            var email = (body.Email ?? "").Trim().ToLowerInvariant();
            if (email.Length == 0) return Write(ctx, 400, new { ok = false, error = "E-posta adresi gerekli." });

            (int status, string? error, string? code, string? username) result;
            lock (db)
            {
                result = state.Resend(db, email);
            }
            if (result.code is null) return Write(ctx, result.status, new { ok = false, error = result.error });

            var sent = await state.SendCodeAsync(email, result.username ?? "", result.code);
            if (!sent.ok) log($"[hesap-api] Doğrulama e-postası gönderilemedi: {sent.error}");
            if (state.DevMode) log($"[hesap-api] Yeni doğrulama kodu ({email}): {result.code}");

            return Write(ctx, 200, new { ok = true, email, devCode = state.DevMode ? result.code : null });
        });

        app.MapPost("/api/auth/verify", async (HttpContext ctx) =>
        {
            var body = await ReadJson<VerifyInput>(ctx);
            if (body is null) return BadBody();
            var email = (body.Email ?? "").Trim().ToLowerInvariant();
            var code = (body.Code ?? "").Trim();
            if (!CodeRegex.IsMatch(code)) return Write(ctx, 400, new { ok = false, error = "6 haneli doğrulama kodunu gir." });

            VerifyOutcome result;
            lock (db)
            {
                result = state.Verify(db, email, code, ClientIp(ctx));
            }
            if (!result.Ok || result.User is null || result.Token is null)
            {
                return Write(ctx, result.Status, new
                {
                    ok = false,
                    error = result.Error ?? "Kod doğrulanamadı.",
                    remainingAttempts = result.RemainingAttempts
                });
            }

            return Write(ctx, 200, new
            {
                ok = true,
                token = result.Token,
                user = PublicUser(result.User)
            });
        });

        app.MapPost("/api/auth/login", async (HttpContext ctx) =>
        {
            var body = await ReadJson<LoginInput>(ctx);
            if (body is null) return BadBody();
            var identifier = (body.Identifier ?? "").Trim();
            var password = body.Password ?? "";
            if (identifier.Length == 0 || password.Length == 0)
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adını/e-postanı ve şifreni gir." });

            LoginOutcome result;
            lock (db)
            {
                result = state.Login(db, identifier, password, ClientIp(ctx));
            }
            if (result.Logs is not null)
            {
                foreach (var line in result.Logs) log($"[hesap-api] {line}");
            }

            if (!result.Ok || result.User is null || result.Token is null)
            {
                return Write(ctx, result.Status, new
                {
                    ok = false,
                    error = result.Error,
                    banned = result.Banned ? true : (bool?)null,
                    reason = result.Banned ? result.BanReason : null,
                    bannedUntil = result.Banned ? result.BannedUntil : (long?)null,
                    permanent = result.Banned ? result.BannedUntil < 0 : (bool?)null,
                    username = result.Banned ? result.User?.Username : null,
                    needsVerification = result.NeedsVerification ? true : (bool?)null,
                    email = result.NeedsVerification ? result.User?.Email : null,
                    remainingAttempts = result.RemainingAttempts,
                    retryAfterSec = result.RetryAfterSec
                });
            }

            return Write(ctx, 200, new
            {
                ok = true,
                token = result.Token,
                user = PublicUser(result.User)
            });
        });

        app.MapPost("/api/auth/logout", async (HttpContext ctx) =>
        {
            var token = BearerToken(ctx);
            if (!string.IsNullOrEmpty(token))
            {
                lock (db)
                {
                    state.Logout(db, token);
                }
            }
            await Task.CompletedTask;
            return Write(ctx, 200, new { ok = true });
        });

        app.MapGet("/api/auth/me", async (HttpContext ctx) =>
        {
            var token = BearerToken(ctx);
            if (string.IsNullOrEmpty(token))
                return Write(ctx, 401, new { ok = false, error = "Oturum belirteci gerekli." });
            TokenCheck check;
            lock (db)
            {
                check = state.CheckToken(db, token);
            }
            if (check.Status == 200 && check.User is not null)
                return Write(ctx, 200, new { ok = true, user = PublicUser(check.User) });
            if (check.Status == 403)
            {
                return Write(ctx, 403, new
                {
                    ok = false,
                    banned = true,
                    error = check.Error ?? "Banlandınız.",
                    reason = check.BanReason,
                    bannedUntil = check.BannedUntil,
                    permanent = check.BannedUntil < 0
                });
            }
            await Task.CompletedTask;
            return Write(ctx, 401, new { ok = false, error = check.Error ?? "Oturum geçersiz veya süresi dolmuş." });
        });

        // ---------- Yönetim (Admin) ----------
        app.MapGet("/api/admin/users", (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var qText = (ctx.Request.Query["q"].FirstOrDefault() ?? "").Trim();
            List<object> list;
            lock (db)
            {
                list = state.ListUsers(db, qText);
            }
            return Write(ctx, 200, new { ok = true, users = list });
        });

        app.MapPost("/api/admin/ban", async (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var body = await ReadJson<AdminBanInput>(ctx);
            if (body is null || string.IsNullOrWhiteSpace(body.Identifier))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı veya e-posta gerekli." });

            bool found;
            string? username;
            long bannedUntil;
            lock (db)
            {
                (found, username, bannedUntil) = state.BanUser(db, body.Identifier.Trim(), body.Reason, body.DurationMinutes);
            }
            if (!found) return Write(ctx, 404, new { ok = false, error = "Kullanıcı bulunamadı." });
            log($"[admin] Banlandı: {username} (süre: {(bannedUntil < 0 ? "kalııtı" : $"{body.DurationMinutes} dk")}, sebep: {body.Reason ?? "-"})");
            return Write(ctx, 200, new { ok = true, username, bannedUntil });
        });

        app.MapPost("/api/admin/unban", async (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var body = await ReadJson<AdminUnbanInput>(ctx);
            if (body is null || string.IsNullOrWhiteSpace(body.Identifier))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı veya e-posta gerekli." });

            bool found;
            string? username;
            lock (db)
            {
                (found, username) = state.UnbanUser(db, body.Identifier.Trim());
            }
            if (!found) return Write(ctx, 404, new { ok = false, error = "Kullanıcı bulunamadı." });
            log($"[admin] Ban kaldırıldı: {username}");
            return Write(ctx, 200, new { ok = true, username });
        });

        app.MapPost("/api/admin/delete-user", async (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var body = await ReadJson<AdminDeleteUserInput>(ctx);
            if (body is null || string.IsNullOrWhiteSpace(body.Identifier))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı veya e-posta gerekli." });

            bool found;
            string? username;
            lock (db)
            {
                (found, username) = state.DeleteUser(db, body.Identifier.Trim());
            }
            if (!found) return Write(ctx, 404, new { ok = false, error = "Kullanıcı bulunamadı." });
            log($"[admin] Hesap kaldırıldı: {username}");
            return Write(ctx, 200, new { ok = true, username });
        });

        app.MapPost("/api/admin/make-admin", async (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var body = await ReadJson<AdminBanInput>(ctx);
            if (body is null || string.IsNullOrWhiteSpace(body.Identifier))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı veya e-posta gerekli." });
            lock (db)
            {
                long? userId = null;
                using (var q = db.CreateCommand())
                {
                    q.CommandText = "SELECT id FROM users WHERE username_lower LIKE @id OR email LIKE @id LIMIT 1";
                    q.Parameters.AddWithValue("@id", "%" + body.Identifier.Trim().ToLowerInvariant() + "%");
                    using var r = q.ExecuteReader();
                    if (r.Read()) userId = r.GetInt64(0);
                }
                if (userId is null) return Write(ctx, 404, new { ok = false, error = "Kullanıcı bulunamadı." });
                using var cmd = db.CreateCommand();
                cmd.CommandText = "UPDATE users SET is_admin = 1 WHERE id = @uid";
                cmd.Parameters.AddWithValue("@uid", userId.Value);
                cmd.ExecuteNonQuery();
            }
            return Write(ctx, 200, new { ok = true });
        });

        app.MapPost("/api/admin/rename-user", async (HttpContext ctx) =>
        {
            if (!IsAdminAuthorized(ctx, adminKey, db, state, out var err)) return err!;
            var body = await ReadJson<AdminRenameInput>(ctx);
            if (body is null || string.IsNullOrWhiteSpace(body.Identifier) || string.IsNullOrWhiteSpace(body.NewUsername))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı ve yeni ad gerekli." });
            var newUsername = body.NewUsername.Trim();
            if (!AccountCrypto.UsernameRegex().IsMatch(newUsername))
                return Write(ctx, 400, new { ok = false, error = "Kullanıcı adı 3-16 karakter olmalı; sadece harf, rakam ve alt çizgi." });
            lock (db)
            {
                long? userId = null;
                using (var q = db.CreateCommand())
                {
                    q.CommandText = "SELECT id FROM users WHERE username_lower LIKE @id OR email LIKE @id LIMIT 1";
                    q.Parameters.AddWithValue("@id", "%" + body.Identifier.Trim().ToLowerInvariant() + "%");
                    using var r = q.ExecuteReader();
                    if (r.Read()) userId = r.GetInt64(0);
                }
                if (userId is null) return Write(ctx, 404, new { ok = false, error = "Kullanıcı bulunamadı." });
                // uniqueness check
                using (var q = db.CreateCommand())
                {
                    q.CommandText = "SELECT 1 FROM users WHERE username_lower = @nu AND id <> @uid LIMIT 1";
                    q.Parameters.AddWithValue("@nu", newUsername.ToLowerInvariant());
                    q.Parameters.AddWithValue("@uid", userId.Value);
                    using var r = q.ExecuteReader();
                    if (r.Read()) return Write(ctx, 409, new { ok = false, error = "Bu kullanıcı adı zaten kullanılıyor." });
                }
                using (var cmd = db.CreateCommand())
                {
                    cmd.CommandText = "UPDATE users SET username = @nu, username_lower = @nul WHERE id = @uid";
                    cmd.Parameters.AddWithValue("@nu", newUsername);
                    cmd.Parameters.AddWithValue("@nul", newUsername.ToLowerInvariant());
                    cmd.Parameters.AddWithValue("@uid", userId.Value);
                    cmd.ExecuteNonQuery();
                }
            }
            return Write(ctx, 200, new { ok = true });
        });

        app.MapGet("/admin", () => Results.Content(AdminHtml, "text/html; charset=utf-8"));

        app.MapGet("/api/banned", (HttpContext ctx) =>
        {
            List<object> list;
            lock (db)
            {
                list = state.ListBannedUsers(db);
            }
            return Write(ctx, 200, new { ok = true, users = list });
        });

        app.MapFallback(async (HttpContext ctx) =>
        {
            await Write(ctx, 404, new { ok = false, error = "Bulunamadı." }).ExecuteAsync(ctx);
        });

        try
        {
            await app.StartAsync();
        }
        catch
        {
            db.Dispose();
            await app.DisposeAsync();
            throw;
        }

        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses.FirstOrDefault()
                      ?? $"http://{options.Host}:{options.Port}";
        log($"[hesap-api] Dinleniyor: {address} (veritabanı: {dbPath})");
        return new AccountServerHandle(app, db, address.TrimEnd('/'));
    }

    // ---------- HTTP yardımcıları ----------

    private static object PublicUser(AccountUser user) =>
        new { username = user.Username, email = user.Email, uuid = user.Uuid, createdAt = user.CreatedAt, isAdmin = user.IsAdmin };

    private static string ClientIp(HttpContext ctx)
    {
        var fwd = ctx.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(fwd))
        {
            var first = fwd.Split(',')[0].Trim();
            if (first.Length > 0) return first;
        }
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "bilinmiyor";
    }

    private static string? BearerToken(HttpContext ctx)
    {
        var header = ctx.Request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(header)) return null;
        const string prefix = "Bearer ";
        return header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? header[prefix.Length..].Trim() : null;
    }

    private static async Task<T?> ReadJson<T>(HttpContext ctx) where T : class
    {
        try
        {
            return await JsonSerializer.DeserializeAsync<T>(ctx.Request.Body, JsonOpts);
        }
        catch
        {
            return null;
        }
    }

    private static IResult BadBody() =>
        Results.Json(new { ok = false, error = "Geçersiz istek gövdesi." }, JsonOpts, statusCode: 400);

    private static IResult Write(HttpContext ctx, int status, object payload) =>
        Results.Json(payload, JsonOpts, statusCode: status);

    private static bool IsAdminAuthorized(HttpContext ctx, string? adminKey, SqliteConnection db, ServerState state, out IResult? error)
    {
        // 1) Launcher hesabıyla giriş (Bearer token) — admin kullanıcılar için
        var token = BearerToken(ctx);
        if (!string.IsNullOrEmpty(token))
        {
            TokenCheck check;
            lock (db)
            {
                check = state.CheckToken(db, token);
            }
            if (check.Status == 200 && check.User is { IsAdmin: true })
            {
                error = null;
                return true;
            }
        }
        // 2) Eski ADMIN_KEY (bootstrap / geriye uyumluluk)
        if (!string.IsNullOrWhiteSpace(adminKey))
        {
            var provided = ctx.Request.Headers["X-Admin-Key"].FirstOrDefault()?.Trim() ?? "";
            var a = Encoding.UTF8.GetBytes(provided);
            var b = Encoding.UTF8.GetBytes(adminKey);
            if (a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b))
            {
                error = null;
                return true;
            }
        }
        error = Write(ctx, 401, new { ok = false, error = "Yetkisiz admin isteği." });
        return false;
    }

    private sealed record RegisterInput(string? Username, string? Email, string? Password);
    private sealed record ResendInput(string? Email);
    private sealed record VerifyInput(string? Email, string? Code);
    private sealed record LoginInput(string? Identifier, string? Password);
    private sealed record AdminBanInput(string Identifier, string? Reason, int? DurationMinutes);
    private sealed record AdminUnbanInput(string Identifier);
    private sealed record AdminDeleteUserInput(string Identifier);
    private sealed record AdminRenameInput(string Identifier, string NewUsername);

    private const string AdminHtml = """
        <!doctype html>
        <html lang="tr">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>TorexAuth Admin</title>
          <link rel="preconnect" href="https://fonts.googleapis.com">
          <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
          <link href="https://fonts.googleapis.com/css2?family=Press+Start+2P&display=swap" rel="stylesheet">
          <style>
            :root {
              --bg:#0b0814; --panel:#171126; --panel2:#201834; --panel3:#2b2146;
              --border:#453668; --border-soft:#2e244a; --text:#fbf5ea; --muted:#b3a8c7;
              --accent:#ff9a62; --accent-soft:#ffd6b8; --accent-strong:#fb7b43; --accent-ink:#2b1204;
              --success:#4ade80; --danger:#f87171; --warn:#fbbf24;
            }
            * { box-sizing:border-box; }
            html,body { margin:0; }
            body {
              background:var(--bg); color:var(--text);
              font-family:system-ui,-apple-system,Segoe UI,sans-serif; font-size:14px; line-height:1.5;
              min-height:100vh;
              background-image:
                linear-gradient(180deg,#55100b1c 0%,#880b0814 55%,#dd0b0814 100%),
                repeating-linear-gradient(0deg,rgba(42,36,74,0.16) 0 1px,transparent 1px 8px),
                repeating-linear-gradient(90deg,rgba(42,36,74,0.16) 0 1px,transparent 1px 8px);
            }
            .wrap { max-width:1180px; margin:0 auto; padding:24px 20px 40px; }
            .brand { display:flex; align-items:center; gap:12px; margin-bottom:6px; }
            .mark { width:44px; height:44px; background:linear-gradient(180deg,#ffc08a,#ff9457 50%,#f9733e); border:2px solid #2b1204; box-shadow:3px 3px 0 #000; display:grid; place-items:center; }
            .mark span { font-family:'Press Start 2P'; font-size:18px; color:#2b1204; }
            .brand-text { display:flex; flex-direction:column; line-height:1; }
            .brand-text .name { font-family:'Press Start 2P'; font-size:16px; color:var(--text); text-shadow:3px 3px 0 #000; }
            .brand-text .sub { font-family:'Press Start 2P'; font-size:9px; color:var(--accent); margin-top:6px; }
            h1 { font-family:'Press Start 2P'; font-size:14px; margin:18px 0 6px; color:var(--text); }
            .sub { color:var(--muted); font-size:13px; margin-bottom:20px; }
            .card {
              background:linear-gradient(180deg,#f21c1530,#f2151027 45%,#f2110d20);
              border:2px solid var(--border); border-radius:4px; padding:18px; margin-bottom:16px;
              box-shadow:0 6px 0 rgba(0,0,0,0.45);
            }
            .card h2 { font-family:'Press Start 2P'; font-size:11px; margin:0 0 10px; color:var(--accent-soft); }
            .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
            label { display:block; font-size:11px; color:var(--muted); margin:0 0 4px; font-weight:600; text-transform:uppercase; letter-spacing:0.6px; }
            input {
              background:#0e0a1b; border:2px solid var(--border); color:var(--text);
              padding:9px 12px; border-radius:3px; font-size:13px; outline:none; font-family:inherit;
            }
            input:focus { border-color:var(--accent); box-shadow:0 0 0 2px rgba(255,154,98,0.18); }
            button { border:0; border-radius:3px; padding:9px 14px; font-weight:700; font-size:11px; cursor:pointer; font-family:'Press Start 2P'; letter-spacing:0.5px; transition:transform .08s; }
            button:active { transform:translateY(2px); }
            .btn-p { background:linear-gradient(180deg,#ffc08a,#ff9457 50%,#f9733e); color:#2b1204; box-shadow:0 3px 0 #7a3310; }
            .btn-g { background:#241d38; color:var(--text); border:2px solid var(--border); box-shadow:0 3px 0 #0a0712; }
            .btn-d { background:#3a1720; color:#fca5a5; border:2px solid #7f1d1d; box-shadow:0 3px 0 #1a0a0f; }
            .btn-ok { background:#143322; color:#86efac; border:2px solid #166534; box-shadow:0 3px 0 #06200f; }
            .act { display:flex; gap:6px; flex-wrap:wrap; }
            table { width:100%; border-collapse:collapse; margin-top:12px; font-size:13px; }
            th, td { text-align:left; padding:10px 8px; border-bottom:1px solid #261f3a; vertical-align:top; }
            th { color:var(--muted); font-size:10px; text-transform:uppercase; font-family:'Press Start 2P'; letter-spacing:0.4px; }
            .pill { display:inline-block; padding:3px 8px; border-radius:2px; font-size:10px; font-weight:700; font-family:'Press Start 2P'; }
            .p-ok { background:#143322; color:var(--success); border:1px solid #166534; }
            .p-bad { background:#3a1720; color:var(--danger); border:1px solid #7f1d1d; }
            .p-mut { background:#241d38; color:var(--muted); border:1px solid var(--border); }
            .msg { margin-top:10px; font-size:12px; color:var(--accent); min-height:18px; }
            .tabs { display:grid; grid-template-columns:repeat(3,1fr); gap:0; background:#120e20; border:2px solid var(--border-soft); border-radius:3px; padding:4px; margin:0 0 18px; }
            .tab { background:transparent; color:var(--muted); padding:8px 6px; font-size:9px; border-radius:2px; box-shadow:none; }
            .tab.is-on { background:linear-gradient(180deg,#ffc08a,#ff9457 50%,#f9733e); color:#2b1204; box-shadow:0 3px 0 #7a3310; }
            .panel { display:none; }
            .panel.is-on { display:block; }
            .field { margin-bottom:12px; }
            .auth-wrap { max-width:520px; margin:24px auto 0; }
            .footer-note { color:var(--muted); font-size:11px; margin-top:14px; text-align:center; }
            .hidden { display:none !important; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <div class="brand">
              <div class="mark"><span>T</span></div>
              <div class="brand-text">
                <span class="name">TOREX</span>
                <span class="sub">AUTH · YÖNETİM</span>
              </div>
            </div>
            <div id="authCard" class="card auth-wrap">
              <h1 style="margin-top:0">YÖNETİM PANELİ</h1>
              <div class="sub">Torex hesabınla giriş yap veya yeni hesap oluştur. Admin yetkisi için hesabın admin olarak işaretlenmelidir.</div>

              <div class="tabs" role="tablist">
                <button class="tab is-on" type="button" data-tab="login" onclick="switchTab('login')">GİRİŞ YAP</button>
                <button class="tab" type="button" data-tab="register" onclick="switchTab('register')">KAYIT OL</button>
                <button class="tab" type="button" data-tab="verify" onclick="switchTab('verify')">DOĞRULA</button>
              </div>

              <div id="panel-login" class="panel is-on">
                <div class="field">
                  <label for="user">Kullanıcı Adı veya E-posta</label>
                  <input id="user" type="text" placeholder="ör. torexroot" style="width:100%" />
                </div>
                <div class="field">
                  <label for="pass">Şifre</label>
                  <input id="pass" type="password" placeholder="••••••••" style="width:100%" />
                </div>
                <div class="row">
                  <button class="btn-p" onclick="login()">GİRİŞ YAP</button>
                </div>
              </div>

              <div id="panel-register" class="panel">
                <div class="field">
                  <label for="regUser">Minecraft Kullanıcı Adı</label>
                  <input id="regUser" type="text" placeholder="3–16 karakter" style="width:100%" />
                </div>
                <div class="field">
                  <label for="regEmail">E-posta</label>
                  <input id="regEmail" type="email" placeholder="ad@ornek.com" style="width:100%" />
                </div>
                <div class="field">
                  <label for="regPass">Şifre</label>
                  <input id="regPass" type="password" placeholder="••••••••" style="width:100%" />
                </div>
                <div class="row">
                  <button class="btn-p" onclick="register()">HESAP OLUŞTUR</button>
                </div>
              </div>

              <div id="panel-verify" class="panel">
                <div class="field">
                  <label for="verifyEmail">E-posta</label>
                  <input id="verifyEmail" type="email" placeholder="ad@ornek.com" style="width:100%" />
                </div>
                <div class="field">
                  <label for="verifyCode">6 Haneli Doğrulama Kodu</label>
                  <input id="verifyCode" type="text" placeholder="000000" style="width:100%" />
                </div>
                <div class="row">
                  <button class="btn-p" onclick="verify()">KODU DOĞRULA</button>
                  <button class="btn-g" onclick="resend()">TEKRAR GÖNDER</button>
                </div>
              </div>

              <div class="row" style="margin-top:16px">
                <input id="key" type="password" placeholder="ADMIN_KEY (bootstrap)" style="flex:1;min-width:200px" />
                <button class="btn-g" onclick="connectKey()">ANAHTARLA BAĞLAN</button>
                <button class="btn-g" onclick="logout()">ÇIKIŞ</button>
              </div>
              <div id="msg" class="msg"></div>
              <div class="footer-note">Bootstrap: ADMIN_KEY ile bağlanıp kullanıcıyı admin yapabilirsiniz.</div>
            </div>

            <div id="dashboard" class="hidden">
              <div class="card">
                <h2>KULLANICILAR</h2>
                <div class="row" style="margin-bottom:10px">
                  <input id="q" type="text" placeholder="Kullanıcı adı veya e-posta ara..." style="flex:1;min-width:200px" oninput="loadUsers()" />
                </div>
                <table>
                  <thead>
                    <tr><th>Kullanıcı</th><th>E-posta</th><th>Durum</th><th>Ban Bilgisi</th><th>İşlem</th></tr>
                  </thead>
                  <tbody id="rows"><tr><td colspan="5" style="color:var(--muted)">Bağlanmak için giriş yapın.</td></tr></tbody>
                </table>
              </div>

              <div class="card">
                <h2>BANLI KULLANICILAR</h2>
                <div class="sub" style="margin-bottom:10px;">Açıklama, süre ve bitiş zamanı ile birlikte.</div>
                <table>
                  <thead>
                    <tr><th>Kullanıcı</th><th>E-posta</th><th>Sebep</th><th>Bitiş</th><th>Kalan</th><th>İşlem</th></tr>
                  </thead>
                  <tbody id="bannedRows"><tr><td colspan="6" style="color:var(--muted)">Bağlanmak için giriş yapın.</td></tr></tbody>
                </table>
              </div>
            </div>
          </div>
          <script>
            const userEl = document.getElementById('user');
            const passEl = document.getElementById('pass');
            const keyEl = document.getElementById('key');
            const qEl = document.getElementById('q');
            const rowsEl = document.getElementById('rows');
            const bannedRowsEl = document.getElementById('bannedRows');
            const msgEl = document.getElementById('msg');
            const authCard = document.getElementById('authCard');
            const dashboard = document.getElementById('dashboard');
            keyEl.value = sessionStorage.getItem('torex_admin_key') || '';
            const token = sessionStorage.getItem('torex_admin_token') || '';
            if (token || keyEl.value) { showDashboard(); loadUsers(); }

            function setMsg(t) { msgEl.textContent = t || ''; }
            function switchTab(name) {
              document.querySelectorAll('.tab').forEach(b => b.classList.toggle('is-on', b.dataset.tab === name));
              document.querySelectorAll('.panel').forEach(p => p.classList.toggle('is-on', p.id === 'panel-' + name));
            }
            function hdrs() {
              const t = sessionStorage.getItem('torex_admin_token');
              if (t) return { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + t };
              return { 'Content-Type': 'application/json', 'X-Admin-Key': (keyEl.value || '').trim() };
            }
            function showDashboard() { authCard.classList.add('hidden'); dashboard.classList.remove('hidden'); }
            function showAuth() { dashboard.classList.add('hidden'); authCard.classList.remove('hidden'); }
            async function login() {
              const u = (userEl.value || '').trim();
              const p = passEl.value || '';
              if (!u || !p) { setMsg('Kullanıcı adı ve şifre gerekli.'); return; }
              try {
                const res = await fetch('/api/auth/login', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ identifier: u, password: p }) });
                const data = await res.json();
                if (!res.ok || !data.ok || !data.token) { setMsg(data.error || 'Giriş başarısız.'); return; }
                sessionStorage.setItem('torex_admin_token', data.token);
                setMsg('Giriş başarılı. Yükleniyor...');
                showDashboard();
                loadUsers();
              } catch (e) { setMsg('Bağlantı hatası: ' + e.message); }
            }
            async function register() {
              const u = (document.getElementById('regUser').value || '').trim();
              const e = (document.getElementById('regEmail').value || '').trim();
              const p = document.getElementById('regPass').value || '';
              if (!u || !e || !p) { setMsg('Tüm alanlar gerekli.'); return; }
              try {
                const res = await fetch('/api/auth/register', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ username: u, email: e, password: p }) });
                const data = await res.json();
                if (!res.ok || !data.ok) { setMsg(data.error || 'Kayıt başarısız.'); return; }
                setMsg('Kayıt başarılı. Doğrulama sekmesine geçin.' + (data.devCode ? ' Kod: ' + data.devCode : ''));
                document.getElementById('verifyEmail').value = e;
                switchTab('verify');
              } catch (err) { setMsg('Bağlantı hatası: ' + err.message); }
            }
            async function verify() {
              const e = (document.getElementById('verifyEmail').value || '').trim();
              const c = (document.getElementById('verifyCode').value || '').trim();
              if (!e || !c) { setMsg('E-posta ve kod gerekli.'); return; }
              try {
                const res = await fetch('/api/auth/verify', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ email: e, code: c }) });
                const data = await res.json();
                if (!res.ok || !data.ok || !data.token) { setMsg(data.error || 'Doğrulama başarısız.'); return; }
                sessionStorage.setItem('torex_admin_token', data.token);
                setMsg('Doğrulandı. Yükleniyor...');
                showDashboard();
                loadUsers();
              } catch (err) { setMsg('Bağlantı hatası: ' + err.message); }
            }
            async function resend() {
              const e = (document.getElementById('verifyEmail').value || '').trim();
              if (!e) { setMsg('E-posta gerekli.'); return; }
              try {
                const res = await fetch('/api/auth/resend', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ email: e }) });
                const data = await res.json();
                setMsg(data.ok ? 'Kod tekrar gönderildi.' + (data.devCode ? ' Kod: ' + data.devCode : '') : (data.error || 'Gönderilemedi'));
              } catch (err) { setMsg('Bağlantı hatası: ' + err.message); }
            }
            function connectKey() { sessionStorage.setItem('torex_admin_key', (keyEl.value||'').trim()); showDashboard(); loadUsers(); }
            function logout() { sessionStorage.removeItem('torex_admin_token'); sessionStorage.removeItem('torex_admin_key'); showAuth(); setMsg('Çıkış yapıldı.'); }

            async function loadUsers() {
              const t = sessionStorage.getItem('torex_admin_token');
              const k = (keyEl.value || '').trim();
              if (!t && !k) return;
              try {
                const res = await fetch('/api/admin/users?q=' + encodeURIComponent(qEl.value.trim()), { headers: hdrs() });
                const data = await res.json();
                if (!res.ok || !data.ok) { setMsg(data.error || 'Hata'); if (res.status === 401 || res.status === 403) showAuth(); return; }
                setMsg(data.users.length + ' kullanıcı listelendi.');
                if (data.users.length === 0) {
                  rowsEl.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">Kayıt bulunamadı.</td></tr>';
                  return;
                }
                const now = Date.now();
                rowsEl.innerHTML = data.users.map(u => {
                  const banned = u.bannedUntil < 0 || u.bannedUntil > now;
                  const banText = u.bannedUntil < 0 ? 'Kalıcı' : (u.bannedUntil > now ? Math.ceil((u.bannedUntil - now)/60000) + ' dk kaldı' : '-');
                  const status = banned
                    ? '<span class="pill p-bad">Banlı</span>'
                    : (u.verified ? '<span class="pill p-ok">Doğrulandı</span>' : '<span class="pill p-mut">Bekliyor</span>');
                  const banBtn = banned
                    ? `<button class="btn-ok" onclick="unbanUser('${esc(u.username)}')">Banı Kaldır</button>`
                    : `<button class="btn-d" onclick="banUser('${esc(u.username)}')">Banla</button>`;
                  const renameBtn = `<button class="btn-g" onclick="renameUser('${esc(u.username)}')">Ad Değiştir</button>`;
                  const delBtn = `<button class="btn-g" onclick="deleteUser('${esc(u.username)}')">Hesap Kaldır</button>`;
                  return `<tr>
                    <td><b>${esc(u.username)}</b></td>
                    <td>${esc(u.email)}</td>
                    <td>${status}</td>
                    <td>${esc(banText)}${u.banReason ? ' · ' + esc(u.banReason) : ''}</td>
                    <td><div class="act">${banBtn}${renameBtn}${delBtn}</div></td>
                  </tr>`;
                }).join('');

                const bannedUsers = data.users.filter(u => u.bannedUntil < 0 || u.bannedUntil > now);
                if (bannedUsers.length === 0) {
                  bannedRowsEl.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">Banlı kullanıcı yok.</td></tr>';
                } else {
                  bannedRowsEl.innerHTML = bannedUsers.map(u => {
                    const expiry = u.bannedUntil < 0 ? 'Kalıcı' : new Date(u.bannedUntil).toLocaleString('tr-TR');
   
                    const remaining = u.bannedUntil < 0 ? 'Kalıcı' : (u.bannedUntil > now ? Math.ceil((u.bannedUntil - now)/60000) + ' dk kaldı' : 'Süresi doldu');
                    return `<tr>
                      <td><b>${esc(u.username)}</b></td>
                      <td>${esc(u.email)}</td>
                      <td>${u.banReason ? esc(u.banReason) : '-'}</td>
                      <td>${esc(expiry)}</td>
                      <td>${esc(remaining)}</td>
                      <td><button class="btn-ok" onclick="unbanUser('${esc(u.username)}')">Banı Kaldır</button></td>
                    </tr>`;
                  }).join('');
                }
              } catch (e) { setMsg('Bağlantı hatası: ' + e.message); }
            }

            async function banUser(username) {
              const reason = prompt(username + ' için ban sebebi (boş bırakılabilir):', '');
              if (reason === null) return;
              const durStr = prompt('Süre (dakika) — Kalıcı için 0 veya boş bırak:', '0');
              if (durStr === null) return;
              const dur = parseInt(durStr, 10);
              const res = await fetch('/api/admin/ban', {
                method: 'POST', headers: hdrs(),
                body: JSON.stringify({ identifier: username, reason, durationMinutes: isNaN(dur) || dur <= 0 ? null : dur })
              });
              const data = await res.json();
              setMsg(data.ok ? (username + ' banlandı.') : (data.error || 'Banlanamadı'));
              loadUsers();
            }

            async function unbanUser(username) {
              const res = await fetch('/api/admin/unban', {
                method: 'POST', headers: hdrs(),
                body: JSON.stringify({ identifier: username })
              });
              const data = await res.json();
              setMsg(data.ok ? (username + ' banı kaldırıldı.') : (data.error || 'İşlem başarısız'));
              loadUsers();
            }

            async function renameUser(username) {
              const newName = prompt(username + ' için yeni kullanıcı adı:', username);
              if (newName === null) return;
              const trimmed = newName.trim();
              if (!trimmed || trimmed === username) return;
              const res = await fetch('/api/admin/rename-user', {
                method: 'POST', headers: hdrs(),
                body: JSON.stringify({ identifier: username, newUsername: trimmed })
              });
              const data = await res.json();
              setMsg(data.ok ? (username + ' → ' + trimmed + ' olarak değiştirildi.') : (data.error || 'İsim değiştirilemedi'));
              loadUsers();
            }

            async function deleteUser(username) {
              if (!confirm(username + ' hesabı kalıcı olarak kaldırılsın mı?')) return;
              const res = await fetch('/api/admin/delete-user', {
                method: 'POST', headers: hdrs(),
                body: JSON.stringify({ identifier: username })
              });
              const data = await res.json();
              setMsg(data.ok ? (username + ' hesabı kaldırıldı.') : (data.error || 'Hesap kaldırılamadı'));
              loadUsers();
            }

            function esc(s) {
              return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            }
          </script>
        </body>
        </html>
        """;
    private static void Migrate(SqliteConnection db)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                username_lower TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                uuid TEXT NOT NULL,
                email_verified INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER,
                banned_until INTEGER NOT NULL DEFAULT 0,
                ban_reason TEXT,
                created_at INTEGER NOT NULL,
                last_login_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS verification_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_codes_email ON verification_codes(email, used);
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                ip TEXT,
                revoked_reason TEXT,
                revoked_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                ip TEXT,
                success INTEGER NOT NULL,
                reason TEXT,
                created_at INTEGER NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
        EnsureColumn(db, "users", "banned_until", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(db, "users", "ban_reason", "TEXT");
        EnsureColumn(db, "users", "is_admin", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(db, "sessions", "revoked_reason", "TEXT");
        EnsureColumn(db, "sessions", "revoked_at", "INTEGER");
    }

    private static void EnsureColumn(SqliteConnection db, string table, string column, string def)
    {
        using var q = db.CreateCommand();
        q.CommandText = $"PRAGMA table_info({table})";
        using var r = q.ExecuteReader();
        while (r.Read())
        {
            if (string.Equals(r.GetString(1), column, StringComparison.OrdinalIgnoreCase)) return;
        }
        r.Close();
        using var alter = db.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {def}";
        alter.ExecuteNonQuery();
    }

    // ---------- İş mantığı ----------

    private sealed record VerifyOutcome(int Status, bool Ok, AccountUser? User, string? Token, string? Error, int? RemainingAttempts = null);

    private sealed record TokenCheck(int Status, AccountUser? User, string? BanReason, bool Banned, long BannedUntil, string? Error);

    private sealed record LoginOutcome(
        int Status,
        bool Ok,
        AccountUser? User,
        string? Token,
        string? Error,
        bool NeedsVerification = false,
        int? RemainingAttempts = null,
        int? RetryAfterSec = null,
        List<string>? Logs = null,
        bool Banned = false,
        string? BanReason = null,
        long BannedUntil = 0);

    private sealed class ServerState
    {
        private const int RateLimit = 300;
        private const long RateWindowMs = 5 * 60 * 1000;

        private readonly Action<string> _log;
        private readonly string? _emailJsServiceId;
        private readonly string? _emailJsTemplateId;
        private readonly string? _emailJsPublicKey;
        private readonly string? _emailJsPrivateKey;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
        private readonly ConcurrentDictionary<string, Queue<long>> _rate = new();

        public ServerState(
            Action<string> log,
            string? emailJsServiceId = null,
            string? emailJsTemplateId = null,
            string? emailJsPublicKey = null,
            string? emailJsPrivateKey = null)
        {
            _log = log;
            _emailJsServiceId = string.IsNullOrWhiteSpace(emailJsServiceId)
                ? Environment.GetEnvironmentVariable("EMAILJS_SERVICE_ID")?.Trim()
                : emailJsServiceId.Trim();
            _emailJsTemplateId = string.IsNullOrWhiteSpace(emailJsTemplateId)
                ? Environment.GetEnvironmentVariable("EMAILJS_TEMPLATE_ID")?.Trim()
                : emailJsTemplateId.Trim();
            _emailJsPublicKey = string.IsNullOrWhiteSpace(emailJsPublicKey)
                ? Environment.GetEnvironmentVariable("EMAILJS_PUBLIC_KEY")?.Trim()
                : emailJsPublicKey.Trim();
            _emailJsPrivateKey = string.IsNullOrWhiteSpace(emailJsPrivateKey)
                ? Environment.GetEnvironmentVariable("EMAILJS_PRIVATE_KEY")?.Trim()
                : emailJsPrivateKey.Trim();
        }

        public bool DevMode =>
            string.IsNullOrWhiteSpace(_emailJsServiceId) ||
            string.IsNullOrWhiteSpace(_emailJsTemplateId) ||
            string.IsNullOrWhiteSpace(_emailJsPublicKey);

        public bool AllowRequest(string ip)
        {
            var now = AccountCrypto.Now();
            var queue = _rate.GetOrAdd(ip, _ => new Queue<long>());
            lock (queue)
            {
                while (queue.Count > 0 && now - queue.Peek() > RateWindowMs) queue.Dequeue();
                if (queue.Count >= RateLimit) return false;
                queue.Enqueue(now);
                return true;
            }
        }

        public (bool ok, string error, string? code) Register(SqliteConnection db, string username, string email, string password, string ip)
        {
            using (var nameCheck = db.CreateCommand())
            {
                nameCheck.CommandText = "SELECT 1 FROM users WHERE username_lower = @u LIMIT 1";
                nameCheck.Parameters.AddWithValue("@u", username.ToLowerInvariant());
                if (nameCheck.ExecuteScalar() is not null)
                    return (false, "Bu kullanıcı adı zaten alınmış.", null);
            }
            using (var mailCheck = db.CreateCommand())
            {
                mailCheck.CommandText = "SELECT 1 FROM users WHERE email = @e LIMIT 1";
                mailCheck.Parameters.AddWithValue("@e", email);
                if (mailCheck.ExecuteScalar() is not null)
                    return (false, "Bu e-posta adresi zaten kayıtlı.", null);
            }

            var (hash, salt) = AccountCrypto.HashPassword(password);
            var now = AccountCrypto.Now();
            var uuid = AccountCrypto.OfflineUuid(username);
            using (var ins = db.CreateCommand())
            {
                ins.CommandText = "INSERT INTO users (username, username_lower, email, password_hash, password_salt, uuid, email_verified, failed_attempts, created_at) VALUES (@un, @ul, @em, @ph, @ps, @uuid, 0, 0, @ca)";
                ins.Parameters.AddWithValue("@un", username);
                ins.Parameters.AddWithValue("@ul", username.ToLowerInvariant());
                ins.Parameters.AddWithValue("@em", email);
                ins.Parameters.AddWithValue("@ph", hash);
                ins.Parameters.AddWithValue("@ps", salt);
                ins.Parameters.AddWithValue("@uuid", uuid);
                ins.Parameters.AddWithValue("@ca", now);
                ins.ExecuteNonQuery();
            }

            var code = CreateCode(db, email, now);
            _log($"[hesap-api] Yeni kayıt: {username} <{email}> (IP: {ip})");
            return (true, "", code);
        }

        private static string CreateCode(SqliteConnection db, string email, long now)
        {
            using (var del = db.CreateCommand())
            {
                del.CommandText = "UPDATE verification_codes SET used = 1 WHERE email = @e AND used = 0";
                del.Parameters.AddWithValue("@e", email);
                del.ExecuteNonQuery();
            }

            var code = AccountCrypto.NewCode();
            using (var ins = db.CreateCommand())
            {
                ins.CommandText = "INSERT INTO verification_codes (email, code_hash, expires_at, attempts, used, created_at) VALUES (@e, @h, @exp, 0, 0, @ca)";
                ins.Parameters.AddWithValue("@e", email);
                ins.Parameters.AddWithValue("@h", AccountCrypto.Sha256Hex(code));
                ins.Parameters.AddWithValue("@exp", now + AccountCrypto.CodeTtlMs);
                ins.Parameters.AddWithValue("@ca", now);
                ins.ExecuteNonQuery();
            }
            return code;
        }

        public (int status, string? error, string? code, string? username) Resend(SqliteConnection db, string email)
        {
            string? username;
            bool verified;
            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT username, email_verified FROM users WHERE email = @e LIMIT 1";
                q.Parameters.AddWithValue("@e", email);
                using var r = q.ExecuteReader();
                if (!r.Read()) return (404, "Bu e-posta ile kayıtlı hesap bulunamadı.", null, null);
                username = r.GetString(0);
                verified = r.GetInt64(1) != 0;
            }
            if (verified) return (400, "Bu e-posta adresi zaten doğrulanmış. Giriş yapabilirsin.", null, null);
            var code = CreateCode(db, email, AccountCrypto.Now());
            return (200, null, code, username);
        }

        public VerifyOutcome Verify(SqliteConnection db, string email, string code, string ip)
        {
            var now = AccountCrypto.Now();
            long codeId;
            string codeHash;
            int attempts;
            long expiresAt;
            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT id, code_hash, attempts, expires_at FROM verification_codes WHERE email = @e AND used = 0 ORDER BY id DESC LIMIT 1";
                q.Parameters.AddWithValue("@e", email);
                using var r = q.ExecuteReader();
                if (!r.Read())
                    return new VerifyOutcome(400, false, null, null, "Doğrulama kodu bulunamadı. Yeni bir kod isteyebilirsin.");
                codeId = r.GetInt64(0);
                codeHash = r.GetString(1);
                attempts = r.GetInt32(2);
                expiresAt = r.GetInt64(3);
            }

            if (expiresAt < now)
                return new VerifyOutcome(400, false, null, null, "Doğrulama kodunun süresi dolmuş. Yeni bir kod isteyebilirsin.");

            if (!string.Equals(codeHash, AccountCrypto.Sha256Hex(code), StringComparison.Ordinal))
            {
                var next = attempts + 1;
                using (var upd = db.CreateCommand())
                {
                    upd.CommandText = next >= AccountCrypto.CodeMaxAttempts
                        ? "UPDATE verification_codes SET attempts = @a, used = 1 WHERE id = @id"
                        : "UPDATE verification_codes SET attempts = @a WHERE id = @id";
                    upd.Parameters.AddWithValue("@a", next);
                    upd.Parameters.AddWithValue("@id", codeId);
                    upd.ExecuteNonQuery();
                }
                if (next >= AccountCrypto.CodeMaxAttempts)
                    return new VerifyOutcome(400, false, null, null, "Çok fazla yanlış deneme. Yeni bir kod isteyebilirsin.");
                var remaining = AccountCrypto.CodeMaxAttempts - next;
                return new VerifyOutcome(400, false, null, null, $"Kod yanlış. Kalan deneme hakkın: {remaining}", remaining);
            }

            var user = FindUserByEmail(db, email);
            if (user is null)
                return new VerifyOutcome(404, false, null, null, "Bu e-posta ile kayıtlı hesap bulunamadı.");

            using (var upd = db.CreateCommand())
            {
                upd.CommandText = "UPDATE verification_codes SET used = 1, attempts = attempts + 1 WHERE id = @id; UPDATE users SET email_verified = 1, failed_attempts = 0, locked_until = NULL, last_login_at = @now WHERE email = @e;";
                upd.Parameters.AddWithValue("@id", codeId);
                upd.Parameters.AddWithValue("@now", now);
                upd.Parameters.AddWithValue("@e", email);
                upd.ExecuteNonQuery();
            }

            var token = CreateSession(db, user, ip, now);
            _log($"[hesap-api] Hesap doğrulandı: {user.Username} (IP: {ip})");
            return new VerifyOutcome(200, true, user, token, null);
        }

        public LoginOutcome Login(SqliteConnection db, string identifier, string password, string ip)
        {
            var now = AccountCrypto.Now();
            var logs = new List<string>();
            long userId;
            string username;
            string email;
            string hash;
            string salt;
            string uuid;
            long createdAt;
            bool verified;
            int failed;
            long? lockedUntil;
            long bannedUntil;
            string? banReason;
            bool isAdmin = false;

            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT id, username, email, password_hash, password_salt, email_verified, failed_attempts, locked_until, uuid, created_at, banned_until, ban_reason, is_admin FROM users WHERE username_lower = @id OR email = @id LIMIT 1";
                q.Parameters.AddWithValue("@id", identifier.ToLowerInvariant());
                using var r = q.ExecuteReader();
                if (!r.Read())
                {
                    LogLogin(db, null, identifier, ip, false, "kullanici-yok", now);
                    return new LoginOutcome(401, false, null, null, "Kullanıcı adı/e-posta veya şifre hatalı.", Logs: logs);
                }
                userId = r.GetInt64(0);
                username = r.GetString(1);
                email = r.GetString(2);
                hash = r.GetString(3);
                salt = r.GetString(4);
                verified = r.GetInt64(5) != 0;
                failed = r.GetInt32(6);
                lockedUntil = r.IsDBNull(7) ? null : r.GetInt64(7);
                uuid = r.GetString(8);
                createdAt = r.GetInt64(9);
                bannedUntil = r.IsDBNull(10) ? 0 : r.GetInt64(10);
                banReason = r.IsDBNull(11) ? null : r.GetString(11);
                isAdmin = !r.IsDBNull(12) && r.GetInt64(12) != 0;
            }

            var user = new AccountUser(username, email, uuid, createdAt, isAdmin);

            if (bannedUntil < 0 || bannedUntil > now)
            {
                LogLogin(db, userId, username, ip, false, "banli", now);
                var msg = BuildBanMessage(bannedUntil, now, banReason);
                return new LoginOutcome(403, false, user, null, msg, Logs: logs,
                    Banned: true, BanReason: string.IsNullOrWhiteSpace(banReason) ? null : banReason.Trim(), BannedUntil: bannedUntil);
            }

            if (lockedUntil is > 0 && lockedUntil > now)
            {
                var sec = (int)Math.Ceiling((lockedUntil.Value - now) / 1000.0);
                LogLogin(db, userId, username, ip, false, "kilitli", now);
                return new LoginOutcome(423, false, null, null,
                    $"Çok fazla hatalı deneme. Hesap {Math.Max(1, (int)Math.Ceiling(sec / 60.0))} dakika kilitli.",
                    RetryAfterSec: sec, Logs: logs);
            }

            if (!AccountCrypto.VerifyPassword(password, hash, salt))
            {
                var next = failed + 1;
                if (next >= AccountCrypto.MaxFailedLogins)
                {
                    using (var upd = db.CreateCommand())
                    {
                        upd.CommandText = "UPDATE users SET failed_attempts = 0, locked_until = @lu WHERE id = @id";
                        upd.Parameters.AddWithValue("@lu", now + AccountCrypto.LockMs);
                        upd.Parameters.AddWithValue("@id", userId);
                        upd.ExecuteNonQuery();
                    }
                    LogLogin(db, userId, username, ip, false, "kilitlendi", now);
                    logs.Add($"Hesap kilitlendi (5 hatalı deneme): {username} (IP: {ip})");
                    return new LoginOutcome(423, false, user, null,
                        "Art arda 5 hatalı giriş yapıldı. Hesap 15 dakika kilitlendi.",
                        RetryAfterSec: 900, Logs: logs);
                }
                using (var upd = db.CreateCommand())
                {
                    upd.CommandText = "UPDATE users SET failed_attempts = @a, locked_until = NULL WHERE id = @id";
                    upd.Parameters.AddWithValue("@a", next);
                    upd.Parameters.AddWithValue("@id", userId);
                    upd.ExecuteNonQuery();
                }
                LogLogin(db, userId, username, ip, false, "hatali-sifre", now);
                return new LoginOutcome(401, false, null, null,
                    $"Kullanıcı adı/e-posta veya şifre hatalı. Kalan deneme hakkın: {AccountCrypto.MaxFailedLogins - next}",
                    RemainingAttempts: AccountCrypto.MaxFailedLogins - next, Logs: logs);
            }

            if (!verified)
            {
                LogLogin(db, userId, username, ip, false, "dogrulanmamis", now);
                return new LoginOutcome(403, false, user, null,
                    "E-posta adresin doğrulanmamış. Doğrulama kodunu gir.",
                    NeedsVerification: true, Logs: logs);
            }

            var token = CreateSession(db, user, ip, now);
            using (var upd = db.CreateCommand())
            {
                upd.CommandText = "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = @now WHERE id = @id";
                upd.Parameters.AddWithValue("@now", now);
                upd.Parameters.AddWithValue("@id", userId);
                upd.ExecuteNonQuery();
            }
            LogLogin(db, userId, username, ip, true, null, now);
            logs.Add($"Giriş başarılı: {username} (IP: {ip})");
            return new LoginOutcome(200, true, user, token, null, Logs: logs);
        }

        private static AccountUser? FindUserByEmail(SqliteConnection db, string email)
        {
            using var q = db.CreateCommand();
            q.CommandText = "SELECT username, email, uuid, created_at, is_admin FROM users WHERE email = @e LIMIT 1";
            q.Parameters.AddWithValue("@e", email);
            using var r = q.ExecuteReader();
            return r.Read() ? new AccountUser(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), !r.IsDBNull(4) && r.GetInt64(4) != 0) : null;
        }

        private string CreateSession(SqliteConnection db, AccountUser user, string ip, long now)
        {
            var token = AccountCrypto.NewToken();
            using var ins = db.CreateCommand();
            ins.CommandText = """
                INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip)
                SELECT @h, id, @ca, @ea, @ip FROM users WHERE username_lower = @ul LIMIT 1
                """;
            ins.Parameters.AddWithValue("@h", AccountCrypto.Sha256Hex(token));
            ins.Parameters.AddWithValue("@ca", now);
            ins.Parameters.AddWithValue("@ea", now + AccountCrypto.SessionTtlMs);
            ins.Parameters.AddWithValue("@ip", ip);
            ins.Parameters.AddWithValue("@ul", user.Username.ToLowerInvariant());
            ins.ExecuteNonQuery();
            return token;
        }

        private static string BuildBanMessage(long bannedUntil, long now, string? banReason)
        {
            var reasonText = string.IsNullOrWhiteSpace(banReason) ? "" : $" Sebep: {banReason.Trim()}";
            return bannedUntil < 0
                ? $"Banlandınız. Bu hesap kalıcı olarak yasaklandı.{reasonText}"
                : $"Banlandınız. Bu hesap geçici olarak yasaklandı ({Math.Max(1, (int)Math.Ceiling((bannedUntil - now) / 60000.0))} dk kaldı).{reasonText}";
        }

        public TokenCheck CheckToken(SqliteConnection db, string token)
        {
            var now = AccountCrypto.Now();
            using (var q = db.CreateCommand())
            {
                q.CommandText = """
                    SELECT u.username, u.email, u.uuid, u.created_at, s.expires_at, u.banned_until, u.ban_reason, s.revoked_reason, u.is_admin
                    FROM sessions s JOIN users u ON u.id = s.user_id
                    WHERE s.token_hash = @h LIMIT 1
                    """;
                q.Parameters.AddWithValue("@h", AccountCrypto.Sha256Hex(token));
                using var r = q.ExecuteReader();
                if (!r.Read())
                    return new TokenCheck(401, null, null, false, 0, "Oturum geçersiz veya süresi dolmuş.");

                var expiresAt = r.GetInt64(4);
                var bannedUntil = r.IsDBNull(5) ? 0 : r.GetInt64(5);
                var banReason = r.IsDBNull(6) ? null : r.GetString(6);
                var revokedReason = r.IsDBNull(7) ? null : r.GetString(7);
                var isBanned = bannedUntil < 0 || bannedUntil > now;

                if (isBanned)
                {
                    return new TokenCheck(403, null, string.IsNullOrWhiteSpace(banReason) ? null : banReason.Trim(), true, bannedUntil,
                        BuildBanMessage(bannedUntil, now, banReason));
                }
                if (!string.IsNullOrEmpty(revokedReason))
                    return new TokenCheck(401, null, null, false, 0, "Oturum sona erdi. Lütfen yeniden giriş yap.");
                if (expiresAt < now)
                    return new TokenCheck(401, null, null, false, 0, "Oturumun süresi dolmuş.");

                var isAdmin = !r.IsDBNull(8) && r.GetInt64(8) != 0;
                return new TokenCheck(200, new AccountUser(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), isAdmin), null, false, 0, null);
            }
        }

        public List<object> ListUsers(SqliteConnection db, string query)
        {
            var result = new List<object>();
            using var q = db.CreateCommand();
            if (string.IsNullOrWhiteSpace(query))
            {
                q.CommandText = "SELECT username, email, uuid, email_verified, banned_until, ban_reason, created_at, last_login_at FROM users ORDER BY id DESC LIMIT 100";
            }
            else
            {
                q.CommandText = "SELECT username, email, uuid, email_verified, banned_until, ban_reason, created_at, last_login_at FROM users WHERE username_lower LIKE @q OR email LIKE @q ORDER BY id DESC LIMIT 100";
                q.Parameters.AddWithValue("@q", $"%{query.ToLowerInvariant()}%");
            }
            using var r = q.ExecuteReader();
            while (r.Read())
            {
                result.Add(new
                {
                    username = r.GetString(0),
                    email = r.GetString(1),
                    uuid = r.GetString(2),
                    verified = r.GetInt64(3) != 0,
                    bannedUntil = r.IsDBNull(4) ? 0 : r.GetInt64(4),
                    banReason = r.IsDBNull(5) ? null : r.GetString(5),
                    createdAt = r.GetInt64(6),
                    lastLoginAt = r.IsDBNull(7) ? (long?)null : r.GetInt64(7)
                });
            }
            return result;
        }

        public List<object> ListBannedUsers(SqliteConnection db)
        {
            var result = new List<object>();
            using var q = db.CreateCommand();
            q.CommandText = "SELECT username, ban_reason, banned_until FROM users ORDER BY id DESC LIMIT 200";
            using var r = q.ExecuteReader();
            while (r.Read())
            {
                var bu = r.IsDBNull(2) ? 0L : r.GetInt64(2);
                if (bu == 0) continue;
                result.Add(new
                {
                    username = r.GetString(0),
                    banReason = r.IsDBNull(1) ? null : r.GetString(1),
                    bannedUntil = bu
                });
            }
            return result;
        }

        public (bool Found, string? Username, long BannedUntil) BanUser(SqliteConnection db, string identifier, string? reason, int? durationMinutes)
        {
            long userId;
            string username;
            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT id, username FROM users WHERE username_lower = @id OR email = @id LIMIT 1";
                q.Parameters.AddWithValue("@id", identifier.ToLowerInvariant());
                using var r = q.ExecuteReader();
                if (!r.Read()) return (false, null, 0);
                userId = r.GetInt64(0);
                username = r.GetString(1);
            }

            var bannedUntil = durationMinutes is > 0
                ? AccountCrypto.Now() + durationMinutes.Value * 60_000L
                : -1L;
            var cleanReason = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();

            using (var upd = db.CreateCommand())
            {
                upd.CommandText = "UPDATE users SET banned_until = @bu, ban_reason = @br WHERE id = @id; UPDATE sessions SET revoked_reason = 'banned', revoked_at = @now WHERE user_id = @id;";
                upd.Parameters.AddWithValue("@bu", bannedUntil);
                upd.Parameters.AddWithValue("@br", (object?)cleanReason ?? DBNull.Value);
                upd.Parameters.AddWithValue("@now", AccountCrypto.Now());
                upd.Parameters.AddWithValue("@id", userId);
                upd.ExecuteNonQuery();
            }
            return (true, username, bannedUntil);
        }

        public (bool Found, string? Username) UnbanUser(SqliteConnection db, string identifier)
        {
            long userId;
            string username;
            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT id, username FROM users WHERE username_lower = @id OR email = @id LIMIT 1";
                q.Parameters.AddWithValue("@id", identifier.ToLowerInvariant());
                using var r = q.ExecuteReader();
                if (!r.Read()) return (false, null);
                userId = r.GetInt64(0);
                username = r.GetString(1);
            }

            using (var upd = db.CreateCommand())
            {
                upd.CommandText = "UPDATE users SET banned_until = 0, ban_reason = NULL WHERE id = @id";
                upd.Parameters.AddWithValue("@id", userId);
                upd.ExecuteNonQuery();
            }
            return (true, username);
        }

        public (bool Found, string? Username) DeleteUser(SqliteConnection db, string identifier)
        {
            long userId;
            string username;
            string email;
            using (var q = db.CreateCommand())
            {
                q.CommandText = "SELECT id, username, email FROM users WHERE username_lower = @id OR email = @id LIMIT 1";
                q.Parameters.AddWithValue("@id", identifier.ToLowerInvariant());
                using var r = q.ExecuteReader();
                if (!r.Read()) return (false, null);
                userId = r.GetInt64(0);
                username = r.GetString(1);
                email = r.GetString(2);
            }

            using var tx = db.BeginTransaction();
            using (var cmd = db.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    DELETE FROM sessions WHERE user_id = @uid;
                    DELETE FROM login_logs WHERE user_id = @uid;
                    DELETE FROM verification_codes WHERE email = @em;
                    DELETE FROM users WHERE id = @uid;
                    """;
                cmd.Parameters.AddWithValue("@uid", userId);
                cmd.Parameters.AddWithValue("@em", email);
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
            return (true, username);
        }

        public void Logout(SqliteConnection db, string token)
        {
            using var del = db.CreateCommand();
            del.CommandText = "DELETE FROM sessions WHERE token_hash = @h";
            del.Parameters.AddWithValue("@h", AccountCrypto.Sha256Hex(token));
            del.ExecuteNonQuery();
        }

        private static void LogLogin(SqliteConnection db, long? userId, string? username, string ip, bool success, string? reason, long now)
        {
            using var ins = db.CreateCommand();
            ins.CommandText = "INSERT INTO login_logs (user_id, username, ip, success, reason, created_at) VALUES (@uid, @un, @ip, @s, @r, @ca)";
            ins.Parameters.AddWithValue("@uid", (object?)userId ?? DBNull.Value);
            ins.Parameters.AddWithValue("@un", (object?)username ?? DBNull.Value);
            ins.Parameters.AddWithValue("@ip", ip);
            ins.Parameters.AddWithValue("@s", success ? 1 : 0);
            ins.Parameters.AddWithValue("@r", (object?)reason ?? DBNull.Value);
            ins.Parameters.AddWithValue("@ca", now);
            ins.ExecuteNonQuery();
        }

        public async Task<(bool ok, string? error)> SendCodeAsync(string email, string username, string code)
        {
            if (DevMode) return (true, null);

            try
            {
                var payload = new Dictionary<string, object?>
                {
                    ["service_id"] = _emailJsServiceId,
                    ["template_id"] = _emailJsTemplateId,
                    ["user_id"] = _emailJsPublicKey,
                    ["template_params"] = new Dictionary<string, object?>
                    {
                        ["to_email"] = email,
                        ["username"] = username,
                        ["code"] = code
                    }
                };

                if (!string.IsNullOrWhiteSpace(_emailJsPrivateKey))
                {
                    payload["accessToken"] = _emailJsPrivateKey;
                }

                using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                using var res = await _http.PostAsync("https://api.emailjs.com/api/v1.0/email/send", content);
                if (!res.IsSuccessStatusCode)
                {
                    var body = await res.Content.ReadAsStringAsync();
                    return (false, $"HTTP {(int)res.StatusCode}: {body}");
                }
                return (true, null);
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
        }
    }
}
