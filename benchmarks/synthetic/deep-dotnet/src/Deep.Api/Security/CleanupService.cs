using Deep.Core;

namespace Deep.Api.Security;

public class CleanupService : BackgroundService
{
    private readonly AdminService _admin;
    public CleanupService(AdminService admin) { _admin = admin; }
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.CompletedTask;
}
