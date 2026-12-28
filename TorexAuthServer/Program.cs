using Mclauncher.Core.Account;

var host = Environment.GetEnvironmentVariable("HOST") ?? "0.0.0.0";
var port = int.TryParse(Environment.GetEnvironmentVariable("PORT"), out var p) && p > 0 ? p : 8797;
var dbPath = Environment.GetEnvironmentVariable("DB_PATH")
             ?? Path.Combine(AppContext.BaseDirectory, "data", "accounts.db");
var adminKey = Environment.GetEnvironmentVariable("ADMIN_KEY");

if (string.IsNullOrWhiteSpace(adminKey))
{
    Console.WriteLine("[uyarı] ADMIN_KEY tanımlı değil — /api/admin/* uç noktaları kapalı olacak.");
}
if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("RESEND_API_KEY")))
{
    Console.WriteLine("[uyarı] RESEND_API_KEY tanımlı değil — doğrulama kodları geliştirme modunda yanıt içinde dönecek.");
}

await using var server = await AccountServer.StartAsync(new AccountServerOptions
{
    Host = host,
    Port = port,
    DbPath = dbPath,
    DatabaseUrl = Environment.GetEnvironmentVariable("DATABASE_URL"),
    AdminKey = adminKey,
    Log = Console.WriteLine
});

Console.WriteLine($"TorexAuthServer çalışıyor: {server.Url}");
Console.WriteLine("Durdurmak için Ctrl+C'ye basın.");

var quit = new ManualResetEventSlim(false);
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    quit.Set();
};
quit.Wait();
