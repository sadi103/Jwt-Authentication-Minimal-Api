using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();

builder.Services
    .AddAuthentication("Bearer")
    .AddJwtBearer(options =>
    {
        var key = Convert.FromBase64String(builder.Configuration["Authentication:SecretForKey"]);
        options.TokenValidationParameters = new()
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(key),
            ValidIssuer = builder.Configuration["Authentication:Issuer"],
            ValidAudience = builder.Configuration["Authentication:Audience"]
        };
    });

builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<JwtTokenGenerator>();

var app = builder.Build();

// Configure the HTTP request pipeline.

app.UseHttpsRedirection();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/login",
    ([FromServices] JwtTokenGenerator jwtGenerator, UserCredentials userCredentials) =>
{
    var token = jwtGenerator.GenerateToken(userCredentials);
    return token is null ? Results.Unauthorized() : Results.Ok(token);
});

app.MapPost("/validate-token",
    ([FromServices] JwtTokenGenerator jwtGenerator, HttpContext http) =>
{
    var authHeader = http.Request.Headers.Authorization.ToString();

    var token = authHeader.StartsWith("Bearer ")
        ? authHeader.Substring("Bearer ".Length) : null;

    var isValid = jwtGenerator.ValidateToken(token);

    if (!isValid)
    {
        return Results.Unauthorized();
    }

    return Results.Ok(new { Message = "Token is valid." });
});

// Implement weather controller here
app.UseEndpoints(endpoints =>
{
    endpoints.MapControllers();
});

app.Run();



public class JwtTokenGenerator
{
    private readonly UserRepository _userRepo;
    private readonly IConfiguration _configuration;

    public JwtTokenGenerator(UserRepository UserRepo, IConfiguration configuration)
    {
        _userRepo = UserRepo ??
            throw new ArgumentNullException(nameof(UserRepo));
        _configuration = configuration ??
            throw new ArgumentNullException(nameof(configuration));
    }

    public string? GenerateToken(UserCredentials credentials)
    {
        var user = _userRepo.ValidateUser(credentials.UserName, credentials.Password);

        if (user is null)
        {
            return null;
        }

        var securityKey = new SymmetricSecurityKey(
            Convert.FromBase64String(_configuration["Authentication:SecretForKey"]));
        var signingCredentials = new SigningCredentials(
            securityKey, SecurityAlgorithms.HmacSha256);

        var claimsForToken = new List<Claim>()
        {
            new Claim("sub", user.Id.ToString()),
            new Claim("username", user.UserName),
            new Claim("full_name", user.FullName)
        };

        var jwtSecurityToken = new JwtSecurityToken(
            _configuration["Authentication:Issuer"],
            _configuration["Authentication:Audience"],
            claimsForToken,
            DateTime.UtcNow,
            DateTime.UtcNow.AddHours(1),
            signingCredentials);

        var tokenToReturn = new JwtSecurityTokenHandler().WriteToken(jwtSecurityToken);

        return tokenToReturn;
    }

    public bool ValidateToken(string token)
    {
        var key = Convert.FromBase64String(_configuration["Authentication:SecretForKey"]);

        var tokenValidationParameters = new TokenValidationParameters()
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(key),
            ValidIssuer = _configuration["Authentication:Issuer"],
            ValidAudience = _configuration["Authentication:Audience"]
        };

        try
        {
            new JwtSecurityTokenHandler()
                .ValidateToken(token, tokenValidationParameters, out SecurityToken validatedToken);

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}

public class User
{
    public int Id { get; set; }
    public string FullName { get; set; }
    public string UserName { get; set; }
    public string Password { get; set; }

    public User(int id, string fullName, string userName, string password)
    {
        Id = id;
        FullName = fullName;
        UserName = userName;
        Password = password;
    }
}

public class UserRepository
{
    private readonly List<User> _users = new()
    {
        new User(1, "I. Sadi", "sadi", "fjeoj"),
        new User(2, "A. Hamdan", "ahamdan", "foareng")
    };

    public User? ValidateUser(string userName, string password)
    {
        return _users.SingleOrDefault(u => u.UserName == userName && u.Password == password);
    }
}

public class UserCredentials
{
    public string UserName { get; set; }
    public string Password { get; set; }
}
