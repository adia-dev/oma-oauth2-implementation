using Microsoft.AspNetCore.Mvc;

using Oma.OAuth2.Api.Models;
using Oma.OAuth2.Api.Keys;
using Oma.OAuth2.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.Configure<AuthorizationServerMetadata>(builder.Configuration.GetSection("AuthorizationServerMetadata"));
builder.Services.AddControllers();

builder.Services.AddSingleton<IRsaKeyStore, RsaKeyStore>();
builder.Services.AddSingleton<IAuthCodeStore, InMemoryAuthCodeStore>();
builder.Services.AddHostedService<AuthCodeCleanupService>();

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

app.UseAuthorization();

app.MapControllers();

app.Run();