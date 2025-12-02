using System.ComponentModel.DataAnnotations;

namespace Lab2.Areas.Identity.Data
{
    public class PasswordHistory
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public string UserId { get; set; }
        
        public Lab2User User { get; set; }

        [Required]
        public string PasswordHash { get; set; }

        public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    }
}
