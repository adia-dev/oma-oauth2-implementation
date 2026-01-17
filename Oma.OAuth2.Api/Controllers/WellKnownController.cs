using System.Net;

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

using Oma.OAuth2.Api.DTO;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/.well-known")]
[Produces("application/json")]
public class WellKnownController(IOptions<AuthorizationServerMetadata> options) : ControllerBase
{
    [HttpGet("openid-configuration")]
    [ProducesResponseType(typeof(AuthorizationServerMetadata), (int)HttpStatusCode.OK)]
    public IActionResult GetAuthorizationServerMetadataController()
    {
        return Ok(options.Value);
    }

    [HttpGet("jwks.json")]
    [ProducesResponseType(typeof(AuthorizationServerMetadata), (int)HttpStatusCode.OK)]
    public IActionResult GetJwks()
    {
        return Ok(new { keys = (object[])[] });
    }
}