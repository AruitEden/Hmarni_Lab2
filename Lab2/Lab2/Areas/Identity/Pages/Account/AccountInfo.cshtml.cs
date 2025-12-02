using Lab2.Areas.Identity.Data;
using Lab2.Areas.Identity.ValidationRules;
using Lab2.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace Lab2.Areas.Identity.Pages.Account
{
    public class AccountInfoModel : PageModel
    {
        private readonly UserManager <Lab2User> _userManager; 
        private readonly SignInManager<Lab2User> _signInManager;
        private readonly Lab2DbContext _context;
        private readonly IPasswordHasher<Lab2User> _passwordHasher;
        private const int MaxHistoryCount = 10;

        public AccountInfoModel(
            UserManager<Lab2User> userManager,
            SignInManager<Lab2User> signInManager,
            Lab2DbContext context,
            IPasswordHasher<Lab2User> passwordHasher)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _context = context;
            _passwordHasher = passwordHasher;
        }

        [TempData]
        public string ProfileStatusMessage { get; set; }

        [TempData]
        public string PasswordStatusMessage { get; set; }

        public string DisplayName { get; set; }


        [BindProperty]
        public ProfileInputModel ProfileInput { get; set; }

        public class ProfileInputModel
        {
            [Required(ErrorMessage = "Ім'я користувача є обов'язковим")]
            [Display(Name = "Ім'я користувача")]
            public string UserName { get; set; }

            [Required]
            [EmailAddress]
            public string Email { get; set; }
        }

        [BindProperty]
        public PasswordInputModel PasswordInput { get; set; }

        public class PasswordInputModel : IValidatableObject
        {
            [Required(ErrorMessage = "Поточний пароль є обов'язковим")]
            [DataType(DataType.Password)]
            [Display(Name = "Поточний пароль")]
            public string OldPassword { get; set; }

            [Required(ErrorMessage = "Новий пароль є обов'язковим")]
            [StringLength(100, ErrorMessage = "Пароль повинен мати мінімум {2} символів та максимум {1} ", MinimumLength = PasswordRules.RequiredLength)]
            [DataType(DataType.Password)]
            [Display(Name = "Новий пароль")]
            public string NewPassword { get; set; }

            [DataType(DataType.Password)]
            [Display(Name = "Підтвердіть новий пароль")]
            [Compare("NewPassword", ErrorMessage = "Новий пароль та підтвердження не співпадають.")]
            public string ConfirmPassword { get; set; }

            public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
            {
                var password = NewPassword as string;

                if (PasswordRules.RequireDigit && !Regex.IsMatch(password, PasswordRules.DigitPattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну цифру.",
                        new[] { nameof(NewPassword) }
                    );
                }

                if (PasswordRules.RequireUppercase && !Regex.IsMatch(password, PasswordRules.UppercasePattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну велику літеру.",
                        new[] { nameof(NewPassword) }
                    );
                }

                if (PasswordRules.RequireLowercase && !Regex.IsMatch(password, PasswordRules.LowercasePattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну малу літеру.",
                        new[] { nameof(NewPassword) }
                    );
                }

                if (PasswordRules.RequireNonAlphanumeric && !Regex.IsMatch(password, PasswordRules.SymbolPattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б один спеціальний символ.",
                        new[] { nameof(NewPassword) }
                    );
                }
            }
        }

        public async Task<IActionResult> OnGetAsync()
        {
            var user = await _userManager.GetUserAsync(User);
            if (user == null)
            {
                return NotFound($"Не вдалося завантажити користувача.");
            }

            DisplayName = user.Name;

            ProfileInput = new ProfileInputModel
            {
                UserName = user.Name,
                Email = user.Email
            };

            PasswordInput = new PasswordInputModel();

            return Page();
        }

        public async Task<IActionResult> OnPostProfileAsync()
        {
            ModelState.Clear();
            if (!TryValidateModel(ProfileInput, nameof(ProfileInput)))
            {
                await OnGetAsync();
                return Page();
            }

            var user = await _userManager.GetUserAsync(User);
            if (user == null) return NotFound("Користувача не знайдено.");


            if (ProfileInput.Email != user.Email)
            {

                var existingUser = await _userManager.FindByEmailAsync(ProfileInput.Email);
                if (existingUser != null)
                {
                    ProfileStatusMessage = "Error: Цей Email вже використовується іншим акаунтом.";
                    return RedirectToPage();
                }


                var setEmailResult = await _userManager.SetEmailAsync(user, ProfileInput.Email);
                if (!setEmailResult.Succeeded)
                {
                    ProfileStatusMessage = "Error: Помилка при зміні Email.";
                    return RedirectToPage();
                }
            }

            if (ProfileInput.UserName != user.Name)
            {
                user.Name = ProfileInput.UserName;

                var updateResult = await _userManager.UpdateAsync(user);

                if (!updateResult.Succeeded)
                {
                    ProfileStatusMessage = "Error: Помилка при зміні імені.";
                    return RedirectToPage();
                }
            }

            await _signInManager.RefreshSignInAsync(user);
            ProfileStatusMessage = "Ваш профіль успішно оновлено";
            return RedirectToPage();
        }

        public async Task<IActionResult> OnPostPasswordAsync()
        {
            ModelState.Clear();

            if (!TryValidateModel(PasswordInput, nameof(PasswordInput)))
            {
                PasswordStatusMessage = "Error: Не всі умови для нового пароля виконані. Перевірте список.";
                return RedirectToPage();
            }

            var user = await _userManager.GetUserAsync(User);
            if (user == null) return NotFound("Користувача не знайдено.");

            var checkOldPasswordResult = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, PasswordInput.OldPassword);
            if (checkOldPasswordResult == PasswordVerificationResult.Failed)
            {
                PasswordStatusMessage = "Error: Введено невірний старий пароль.";
                return RedirectToPage();
            }

            var oldHashes = _context.PasswordHistories
                .Where(h => h.UserId == user.Id)
                .OrderByDescending(h => h.CreatedDate)
                .Take(MaxHistoryCount)
                .Select(h => h.PasswordHash)
                .ToList();

            oldHashes.Add(user.PasswordHash);

            foreach (var oldHash in oldHashes.Where(h => !string.IsNullOrEmpty(h)))
            {
                var verificationResult = _passwordHasher.VerifyHashedPassword(user, oldHash, PasswordInput.NewPassword);
                if (verificationResult == PasswordVerificationResult.Success)
                {
                    PasswordStatusMessage = "Error: Ви не можете повторно використовувати один із ваших останніх паролів.";
                    return RedirectToPage();
                }
            }

            var hashToSaveInHistory = user.PasswordHash;

            var changePasswordResult = await _userManager.ChangePasswordAsync(user, PasswordInput.OldPassword, PasswordInput.NewPassword);

            if (!changePasswordResult.Succeeded)
            {
                var errorDescription = changePasswordResult.Errors.FirstOrDefault()?.Description ?? "Невідома помилка.";

                PasswordStatusMessage = $"Error: {errorDescription}";
                return RedirectToPage();
            }

            var historyEntry = new Data.PasswordHistory
            {
                UserId = user.Id,
                PasswordHash = hashToSaveInHistory, 
                CreatedDate = DateTime.UtcNow
            };
            _context.PasswordHistories.Add(historyEntry);

            var oldEntries = _context.PasswordHistories
                .Where(h => h.UserId == user.Id)
                .OrderByDescending(h => h.CreatedDate)
                .Skip(MaxHistoryCount)
                .ToList();

            if (oldEntries.Any())
            {
                _context.PasswordHistories.RemoveRange(oldEntries);
            }

            await _context.SaveChangesAsync();

            await _signInManager.RefreshSignInAsync(user);
            PasswordStatusMessage = "Ваш пароль було успішно змінено.";
            return RedirectToPage();
        }
    }
}