using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Keys;
using Oma.OAuth2.Api.Models;
using Oma.OAuth2.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.Configure<AuthorizationServerMetadata>(builder.Configuration.GetSection("AuthorizationServerMetadata"));
builder.Services.Configure<OIDCClient>(builder.Configuration.GetSection("Client"));
builder.Services.AddControllers();

builder.Services.AddSingleton<IRsaKeyStore, RsaKeyStore>();
builder.Services.AddSingleton<IAuthCodeStore, InMemoryAuthCodeStore>();
builder.Services.AddSingleton<IAccessTokenStore, InMemoryAccessTokenStore>();
builder.Services.AddHostedService<AuthCodeCleanupService>();
builder.Services.AddHostedService<AccessTokenCleanupService>();
builder.Services.AddHttpContextAccessor();

builder.Services
.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(static (options) =>
    {
        options.RequireHttpsMetadata = false;
        options.Events = new JwtBearerEvents
        {
            OnAuthenticationFailed = static ctx =>
            {
                ctx.HttpContext.RequestServices
                   .GetRequiredService<ILoggerFactory>()
                   .CreateLogger("JwtBearer")
                   .LogError(ctx.Exception, "JWT auth failed");
                return Task.CompletedTask;
            }
        };
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new()
        {
            ValidateIssuer = true,
            ValidIssuer = "http://192.168.1.53:8181",
            ValidateLifetime = true,
            ValidateAudience = true,
            ValidAudience = "lab-api",
            ValidateIssuerSigningKey = true,
            IssuerSigningKeyResolver = (token, st, kid, p) =>
            {
                using var http = new HttpClient();
                var json = http.GetStringAsync("http://192.168.1.53:8181/.well-known/jwks.json")
                               .GetAwaiter().GetResult();

                var jwks = new JsonWebKeySet(json);
                return jwks.Keys;
            },
            NameClaimType = "sub",
        };

    });

// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseExceptionHandler((error) =>
{
    error.Run(async context =>
    {
        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status500InternalServerError,
            Title = "Unexpected Error",
            Type = "https://httpstatuses.com/500"
        };
        context.Response.ContentType = "application/problem+json";
        context.Response.StatusCode = problem.Status!.Value;

        await context.Response.WriteAsJsonAsync(problem);
    });
});

app.UseHttpsRedirection();

app.UseAuthentication();

app.UseAuthorization();

app.MapControllers();

app.Run();