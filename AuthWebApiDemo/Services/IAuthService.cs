using AuthWebApiDemo.Entities;
using AuthWebApiDemo.Models;

namespace AuthWebApiDemo.Services
{
    public interface IAuthService
    {
        Task<string?> LoginAsync(UserDto request);
        Task<User?> RegisterAsync(UserDto request);
    }
}