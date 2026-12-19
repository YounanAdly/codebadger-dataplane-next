using Microsoft.AspNetCore.Mvc;
using Deep.Core;

namespace Deep.Api.Controllers;

[ApiController]
[Route("api/diagnostics")]
[Authorize]
public class DiagnosticsController : ControllerBase
{
    private readonly DiagnosticsService _diagnostics;
    public DiagnosticsController(DiagnosticsService diagnostics) { _diagnostics = diagnostics; }

    [HttpPost("run")]
    public IActionResult Run([FromQuery] string filter)
    {
        _diagnostics.RunCommand(filter);
        return Ok();
    }

    [HttpGet("redirect")]
    public IActionResult Next([FromQuery] string returnUrl) => Redirect(returnUrl);
}
