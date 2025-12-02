using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;

namespace Lab2.Areas.Identity.Data;

// Add profile data for application users by adding properties to the Lab2User class
public class Lab2User : IdentityUser
{
    [PersonalData]
    public string Name { get; set; }
}

