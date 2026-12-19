using Microsoft.AspNetCore.Mvc;
using Deep.Core;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/integrations")]
[Authorize]
public class IntegrationsController : ControllerBase
{
    private readonly IntegrationService _integrations;
    public IntegrationsController(IntegrationService integrations) { _integrations = integrations; }

    [HttpGet("preview")]
    public async Task<IActionResult> Preview([FromQuery] string url)
    {
        var body = await _integrations.FetchAsync(url);
        return Ok(body);
    }

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string name)
    {
        return Ok(_integrations.ReadFile(name));
    }

    [HttpPost("import")]
    public IActionResult Import([FromBody] string payload)
    {
        return Ok(_integrations.ParsePayload(payload));
    }
}
