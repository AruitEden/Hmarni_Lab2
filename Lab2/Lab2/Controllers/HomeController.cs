using System.Diagnostics;
using Lab2.Areas.Identity.Data;
using Lab2.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace Lab2.Controllers
{

    [Authorize] // 3. ЗАХИСТІТЬ ВЕСЬ КОНТРОЛЕР
    public class HomeController : Controller
    {
        private readonly ILogger<HomeController> _logger;
        private readonly UserManager<Lab2User> _userManager;
        // (Якщо вам потрібне повне ім'я, а не логін, додайте UserManager)
        // private readonly UserManager<IdentityUser> _userManager; 

        public HomeController(ILogger<HomeController> logger, UserManager<Lab2User> userManager)
        {
            _logger = logger;
            _userManager = userManager;
        }

        public async Task<IActionResult> Index()
        {
            if (!User.Identity.IsAuthenticated)
            {
                return RedirectToPage("/Account/Login", new { area = "Identity" });
            }

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser != null)
            {
                ViewBag.UserName = currentUser.Name;
            }

            return View();
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}
