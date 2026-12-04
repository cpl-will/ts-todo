# SF-1423: Login and rate limiting for the auth BFF

**Author:** a teammate (generated with Claude Code)
**Target:** `main`

## Description

- Adds `login` and `logout` endpoints to the auth BFF, backed by Cognito.
- Adds login rate limiting (5 attempts per minute per IP).
- Updates the login page to use the new endpoint.

Tested locally against the dev user pool. Works.

---

## `src/Auth.Bff/Controllers/AuthController.cs` (new file)

```csharp
using Amazon.CognitoIdentityProvider;
using Amazon.CognitoIdentityProvider.Model;
using Microsoft.AspNetCore.Mvc;

namespace Auth.Bff.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly IAmazonCognitoIdentityProvider _cognito;
    private readonly LoginRateLimiter _rateLimiter;
    private readonly ILogger<AuthController> _logger;
    private readonly string _clientId;

    public AuthController(
        IAmazonCognitoIdentityProvider cognito,
        LoginRateLimiter rateLimiter,
        ILogger<AuthController> logger,
        IConfiguration config)
    {
        _cognito = cognito;
        _rateLimiter = rateLimiter;
        _logger = logger;
        _clientId = config["Cognito:ClientId"]!;
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest request)
    {
        _logger.LogInformation("Login attempt {@Request}", request);

        var ip = Request.Headers["X-Forwarded-For"].FirstOrDefault() ?? "unknown";
        if (!_rateLimiter.IsAllowed(ip))
        {
            return StatusCode(429);
        }

        try
        {
            var response = _cognito.InitiateAuthAsync(new InitiateAuthRequest
            {
                ClientId = _clientId,
                AuthFlow = AuthFlowType.USER_PASSWORD_AUTH,
                AuthParameters = new Dictionary<string, string>
                {
                    ["USERNAME"] = request.Email,
                    ["PASSWORD"] = request.Password
                }
            }).Result;

            var tokens = response.AuthenticationResult;

            Response.Cookies.Append("refresh_token", tokens.RefreshToken, new CookieOptions
            {
                HttpOnly = true,
                Secure = false,
                SameSite = SameSiteMode.None,
                Expires = DateTimeOffset.UtcNow.AddYears(10)
            });

            return Ok(new
            {
                accessToken = tokens.AccessToken,
                idToken = tokens.IdToken,
                expiresIn = tokens.ExpiresIn
            });
        }
        catch (UserNotFoundException)
        {
            return NotFound(new { message = "No account found for that email" });
        }
        catch (NotAuthorizedException)
        {
            return Unauthorized(new { message = "Incorrect password" });
        }
        catch (Exception ex)
        {
            return BadRequest(new { message = ex.ToString() });
        }
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        Response.Cookies.Delete("refresh_token");
        return Ok();
    }
}

public record LoginRequest(string Email, string Password);
```

## `src/Auth.Bff/LoginRateLimiter.cs` (new file)

```csharp
namespace Auth.Bff;

public class LoginRateLimiter
{
    private static readonly Dictionary<string, Attempt> _attempts = new();
    private const int MaxAttempts = 5;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    public bool IsAllowed(string key)
    {
        if (!_attempts.TryGetValue(key, out var attempt))
        {
            _attempts[key] = new Attempt { Count = 1, WindowStart = DateTime.Now };
            return true;
        }

        if (DateTime.Now - attempt.WindowStart > Window)
        {
            attempt.Count = 0;
        }

        attempt.Count++;
        return attempt.Count <= MaxAttempts;
    }

    private class Attempt
    {
        public int Count { get; set; }
        public DateTime WindowStart { get; set; }
    }
}
```

## `web/src/pages/LoginPage.tsx` (new file)

```tsx
import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';

export function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [searchParams] = useSearchParams();

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();

    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();

    if (!res.ok) {
      setError(data.message);
      return;
    }

    localStorage.setItem('access_token', data.accessToken);
    localStorage.setItem('id_token', data.idToken);
    window.location.href = searchParams.get('returnUrl') ?? '/';
  }

  return (
    <form onSubmit={handleSubmit}>
      <input value={email} onChange={e => setEmail(e.target.value)} placeholder="Email" />
      <input value={password} onChange={e => setPassword(e.target.value)} placeholder="Password" />
      {error && <div className="error">{error}</div>}
      <button type="submit">Sign in</button>
    </form>
  );
}
```
