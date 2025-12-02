namespace Lab2.Areas.Identity.ValidationRules
{
    public class PasswordRules
    {
        public const int RequiredLength = 8;
        public const bool RequireDigit = true;
        public const bool RequireUppercase = true;
        public const bool RequireLowercase = true;
        public const bool RequireNonAlphanumeric = true;
        public const bool AllowedForNewUsers = true;
        public const int MaxFailedAccessAttempts = 5;
        public static readonly TimeSpan DefaultLockoutTimeSpan = new TimeSpan(0, 2, 0);
        public const bool RequireUniqueEmail = true;
        public const bool RequireConfirmedEmail = false;


        public const string DigitPattern = "(?=.*\\d)";
        public const string UppercasePattern = "(?=.*[A-Z])";
        public const string LowercasePattern = "(?=.*[a-z])";
        public const string SymbolPattern = "(?=.*\\W)";
    }
}
