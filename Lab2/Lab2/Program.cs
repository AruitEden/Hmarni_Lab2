using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Lab2.Data;
using Lab2.Areas.Identity.Data;
using Lab2.Areas.Identity.ValidationRules;
namespace Lab2
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);
            var connectionString = builder.Configuration.GetConnectionString("Lab2DbContextConnection") ?? throw new InvalidOperationException("Connection string 'Lab2DbContextConnection' not found.");;

            builder.Services.AddDbContext<Lab2DbContext>(options => options.UseSqlServer(connectionString));

            builder.Services.AddDefaultIdentity<Lab2User>(options => 
            {
                options.Password.RequiredLength = PasswordRules.RequiredLength;
                options.Password.RequireDigit = PasswordRules.RequireDigit;
                options.Password.RequireUppercase = PasswordRules.RequireUppercase;
                options.Password.RequireLowercase = PasswordRules.RequireLowercase;
                options.Password.RequireNonAlphanumeric = PasswordRules.RequireNonAlphanumeric;
                options.Lockout.MaxFailedAccessAttempts = PasswordRules.MaxFailedAccessAttempts;
                options.Lockout.DefaultLockoutTimeSpan = PasswordRules.DefaultLockoutTimeSpan;
                options.Lockout.AllowedForNewUsers = PasswordRules.AllowedForNewUsers;
                options.User.RequireUniqueEmail = PasswordRules.RequireUniqueEmail;
                options.SignIn.RequireConfirmedEmail = PasswordRules.RequireConfirmedEmail;
            }).AddEntityFrameworkStores<Lab2DbContext>();

            // Add services to the container.
            builder.Services.AddControllersWithViews();

            builder.Services.AddDistributedMemoryCache();
            builder.Services.AddSession(options =>
            {
                options.Cookie.IsEssential = true;
                options.IdleTimeout = TimeSpan.FromMinutes(30);
            });

            builder.Services.AddRazorPages(options =>
            {
                options.Conventions.AddPageRoute("/Account/Login", "");
            });

            var app = builder.Build();

            // Configure the HTTP request pipeline.
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Home/Error");
                // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
                app.UseHsts();
            }

            app.UseHttpsRedirection();
            app.UseRouting();

            app.UseSession();
            app.UseAuthorization();

            app.MapStaticAssets();
            app.MapControllerRoute(
                name: "default",
                pattern: "{controller=Home}/{action=Index}/{id?}")
                .WithStaticAssets();

            app.MapRazorPages();
            app.Run();
        }
    }
}
