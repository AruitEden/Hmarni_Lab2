// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
#nullable disable

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Lab2.Areas.Identity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Lab2.Areas.Identity.ValidationRules;
using System.Text.RegularExpressions;

namespace Lab2.Areas.Identity.Pages.Account
{
    public class RegisterModel : PageModel
    {
        private readonly SignInManager<Lab2User> _signInManager;
        private readonly UserManager<Lab2User> _userManager;
        private readonly IUserStore<Lab2User> _userStore;
        private readonly IUserEmailStore<Lab2User> _emailStore;
        private readonly ILogger<RegisterModel> _logger;
        private readonly IEmailSender _emailSender;

        public RegisterModel(
            UserManager<Lab2User> userManager,
            IUserStore<Lab2User> userStore,
            SignInManager<Lab2User> signInManager,
            ILogger<RegisterModel> logger,
            IEmailSender emailSender)
        {
            _userManager = userManager;
            _userStore = userStore;
            _emailStore = GetEmailStore();
            _signInManager = signInManager;
            _logger = logger;
            _emailSender = emailSender;
        }

        /// <summary>
        ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
        ///     directly from your code. This API may change or be removed in future releases.
        /// </summary>
        [BindProperty]
        public InputModel Input { get; set; }

        /// <summary>
        ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
        ///     directly from your code. This API may change or be removed in future releases.
        /// </summary>
        public string ReturnUrl { get; set; }

        [TempData]
        public string StatusMessage { get; set; }

        /// <summary>
        ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
        ///     directly from your code. This API may change or be removed in future releases.
        /// </summary>
        public IList<AuthenticationScheme> ExternalLogins { get; set; }

        /// <summary>
        ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
        ///     directly from your code. This API may change or be removed in future releases.
        /// </summary>
        public class InputModel : IValidatableObject
        {

            [Required]
            [DataType(DataType.Text)]
            [Display(Name = "Name")]
            public string Name { get; set; }

            /// <summary>
            ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
            ///     directly from your code. This API may change or be removed in future releases.
            /// </summary>
            [Required(ErrorMessage = "Пошта є обов'язковою для заповнення")]
            [EmailAddress]
            [Display(Name = "Email")]
            public string Email { get; set; }

            /// <summary>
            ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
            ///     directly from your code. This API may change or be removed in future releases.
            /// </summary>
            [Required (ErrorMessage = "Пароль є обов'язковим для заповнення")]
            [StringLength(100, ErrorMessage = "Пароль повинен мати мінімум {2} символів та максимум {1} ", MinimumLength = PasswordRules.RequiredLength)]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            public string Password { get; set; }

            /// <summary>
            ///     This API supports the ASP.NET Core Identity default UI infrastructure and is not intended to be used
            ///     directly from your code. This API may change or be removed in future releases.
            /// </summary>
            [DataType(DataType.Password)]
            [Display(Name = "Confirm password")]
            [Compare("Password", ErrorMessage = "Пароль та підтвердження паролю повинні співпадати ")]
            public string ConfirmPassword { get; set; }

            public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
            {
                var password = Password as string;

                if (PasswordRules.RequireDigit && !Regex.IsMatch(password, PasswordRules.DigitPattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну цифру.",
                        new[] { nameof(Password) }
                    );
                }

                if (PasswordRules.RequireUppercase && !Regex.IsMatch(password, PasswordRules.UppercasePattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну велику літеру.",
                        new[] { nameof(Password) }
                    );
                }
                
                if (PasswordRules.RequireLowercase && !Regex.IsMatch(password, PasswordRules.LowercasePattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б одну малу літеру.",
                        new[] { nameof(Password) }
                    );
                }
             
                if (PasswordRules.RequireNonAlphanumeric && !Regex.IsMatch(password, PasswordRules.SymbolPattern))
                {
                    yield return new ValidationResult(
                        "Пароль повинен містити хоча б один спеціальний символ.",
                        new[] { nameof(Password) }
                    );
                }
            }
        }


        public async Task OnGetAsync(string returnUrl = null)
        {
            ReturnUrl = returnUrl;
            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();
        }

        public async Task<IActionResult> OnPostAsync(string returnUrl = null)
        {
            returnUrl ??= Url.Content("~/");
            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();
            if (ModelState.IsValid)
            {
                var user = CreateUser();

                user.Name = Input.Name;

                await _userStore.SetUserNameAsync(user, Input.Email, CancellationToken.None);
                await _emailStore.SetEmailAsync(user, Input.Email, CancellationToken.None);
                var result = await _userManager.CreateAsync(user, Input.Password);

                if (result.Succeeded)
                {
                    _logger.LogInformation("User created a new account with password.");

                    var userId = await _userManager.GetUserIdAsync(user);
                    var code = await _userManager.GenerateEmailConfirmationTokenAsync(user);
                    code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));
                    var callbackUrl = Url.Page(
                        "/Account/ConfirmEmail",
                        pageHandler: null,
                        values: new { area = "Identity", userId = userId, code = code, returnUrl = returnUrl },
                        protocol: Request.Scheme);

                    await _emailSender.SendEmailAsync(Input.Email, "Confirm your email",
                        $"Please confirm your account by <a href='{HtmlEncoder.Default.Encode(callbackUrl)}'>clicking here</a>.");

                    if (_userManager.Options.SignIn.RequireConfirmedAccount)
                    {
                        return RedirectToPage("RegisterConfirmation", new { email = Input.Email, returnUrl = returnUrl });
                    }
                    else
                    {
                        await _signInManager.SignInAsync(user, isPersistent: false);
                        return LocalRedirect(returnUrl);
                    }
                }
                else
                {
                    var errorList = result.Errors.Select(e => e.Description);

                    StatusMessage = "Error: Реєстрація невдачна. " + string.Join(" ", errorList);

                    return RedirectToPage("Register", new { returnUrl = returnUrl });
                }
            }

            else
            {
                // Збираємо всі помилки валідації в один рядок
                var modelStateErrors = ModelState.Values
                    .SelectMany(v => v.Errors)
                    .Select(e => e.ErrorMessage)
                    .Where(m => !string.IsNullOrEmpty(m));

                if (modelStateErrors.Any())
                {
                    StatusMessage = "Error: Реєстрація невдачна. Перевірте поля: " + string.Join(" ", modelStateErrors);
                }

                return Page();
            }
        }

        private Lab2User CreateUser()
        {
            try
            {
                return Activator.CreateInstance<Lab2User>();
            }
            catch
            {
                throw new InvalidOperationException($"Can't create an instance of '{nameof(Lab2User)}'. " +
                    $"Ensure that '{nameof(Lab2User)}' is not an abstract class and has a parameterless constructor, or alternatively " +
                    $"override the register page in /Areas/Identity/Pages/Account/Register.cshtml");
            }
        }

        private IUserEmailStore<Lab2User> GetEmailStore()
        {
            if (!_userManager.SupportsUserEmail)
            {
                throw new NotSupportedException("The default UI requires a user store with email support.");
            }
            return (IUserEmailStore<Lab2User>)_userStore;
        }
    }
}
