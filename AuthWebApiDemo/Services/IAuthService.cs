using AuthWebApiDemo.Entities;
using AuthWebApiDemo.Models;

namespace AuthWebApiDemo.Services
{
    public interface IAuthService
    {
        Task<TokenResponseDto?> LoginAsync(UserDto request);
        Task<TokenResponseDto?> RefreshTokenAsync(RefreshTokenRequestDto request);
        Task<User?> RegisterAsync(UserDto request);
    }
}