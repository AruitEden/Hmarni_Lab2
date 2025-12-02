using Lab2.Areas.Identity.Data;
using Lab2.Data;
using Microsoft.AspNetCore.Identity;

namespace Lab2.Areas.Identity.PasswordHistory
{
    public class PasswordHistoryValidator : IPasswordValidator<Lab2User>
    {
        private readonly Lab2DbContext _context;
        private readonly IPasswordHasher<Lab2User> _passwordHasher;

        // Кількість паролів в історії, які потрібно пам'ятати
        private const int MaxHistoryCount = 5;

        public PasswordHistoryValidator(Lab2DbContext context, IPasswordHasher<Lab2User> passwordHasher)
        {
            _context = context;
            _passwordHasher = passwordHasher;
        }

        public async Task<IdentityResult> ValidateAsync(UserManager<Lab2User> manager, Lab2User user, string newPassword)
        {
            // 1. Отримуємо поточний хеш (його теж не можна повторно використати)
            var currentHash = user.PasswordHash;

            // 2. Отримуємо старі хеші з нашої нової таблиці
            var oldHashes = _context.PasswordHistories
                .Where(h => h.UserId == user.Id)
                .OrderByDescending(h => h.CreatedDate)
                .Take(MaxHistoryCount)
                .Select(h => h.PasswordHash)
                .ToList(); // Завантажуємо в пам'ять

            // Додаємо поточний хеш до списку для перевірки
            oldHashes.Add(currentHash);

            // 3. Перевіряємо новий пароль по всіх хешах
            foreach (var oldHash in oldHashes)
            {
                if (string.IsNullOrEmpty(oldHash)) continue;

                var verificationResult = _passwordHasher.VerifyHashedPassword(user, oldHash, newPassword);
                if (verificationResult == PasswordVerificationResult.Success)
                {
                    // Знайдено збіг! Пароль невалідний.
                    return IdentityResult.Failed(new IdentityError
                    {
                        Code = "PasswordReuse",
                        Description = "Ви не можете повторно використовувати один із ваших останніх паролів."
                    });
                }
            }

            // 4. Збігів не знайдено
            return IdentityResult.Success;
        }
    }
}
