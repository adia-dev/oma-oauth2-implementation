using Microsoft.AspNetCore.Mvc;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/userinfo")]
public class UserInfoController : ControllerBase
{
    [HttpGet]
    public IActionResult GetUserInfo()
    {
        var authorization = HttpContext.Request.Headers.Authorization;
        return Ok(new { authorization });
    }
}