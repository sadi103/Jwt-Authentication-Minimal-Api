using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace JwtAuthenticationMinimalApi.Controllers;

[Authorize]
[ApiController]
public class HelloController : ControllerBase
{
    [HttpGet("weather")]
    public ActionResult<string> SayHello()
    {
        return Ok("Hello there");
    }
}
