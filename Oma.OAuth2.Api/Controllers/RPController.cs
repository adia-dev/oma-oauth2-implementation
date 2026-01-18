using Microsoft.AspNetCore.Mvc;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/api/v1")]
public sealed class RPController(ILogger<RPController> logger) : ControllerBase
{

    private readonly ILogger<RPController> _logger = logger;

    [HttpGet("callback")]
    public IActionResult Callback([FromQuery(Name = "code")] string? code = null,
                                  [FromQuery(Name = "nonce")] string? nonce = null,
                                  [FromQuery(Name = "state")] string? state = null)
    {
        return Ok(new
        {
            code,
            nonce,
            state,
            error = HttpContext.Request.Query["error"].FirstOrDefault(),
            error_description = HttpContext.Request.Query["error_description"].FirstOrDefault()
        });
    }

}