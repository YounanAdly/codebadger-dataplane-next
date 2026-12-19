using Microsoft.AspNetCore.Mvc;
using Deep.Core;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/secure")]
[Authorize]
public class SecureController : ControllerBase
{
    private readonly SecureService _secure;
    private readonly AppDbContext _db;
    public SecureController(SecureService secure, AppDbContext db) { _secure = secure; _db = db; }

    [HttpGet("preview")]
    public async Task<IActionResult> Preview([FromQuery] string endpointId)
    {
        var body = await _secure.FetchAllowedAsync(endpointId);
        return Ok(body);
    }

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string fileId)
    {
        return Ok(_secure.ReadAllowed(fileId));
    }

    [HttpPost("run")]
    public IActionResult Run([FromQuery] string filter)
    {
        _secure.RunSafe(filter);
        return Ok();
    }

    [HttpPost("import")]
    public IActionResult Import([FromBody] string payload)
    {
        return Ok(_secure.ParseSafe(payload));
    }

    [HttpGet("orders")]
    public async Task<IActionResult> Orders([FromQuery] int customerId)
    {
        var current = User.FindFirstValue("customerId");
        if (customerId.ToString() != current) return Forbid();
        var orders = await _db.Orders.Where(o => o.CustomerId == current).ToListAsync();
        return Ok(orders);
    }

    [HttpGet("sql")]
    public async Task<IActionResult> Sql([FromQuery] string customerId)
    {
        var current = User.FindFirstValue("customerId");
        if (customerId != current) return Forbid();
        return Ok(await _secure.SafeQueryAsync(customerId));
    }
}
