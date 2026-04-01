using Microsoft.EntityFrameworkCore;
using QualiOne_V2.Domain.Entities;
using QualiOne_V2.Domain.Entities.Security;


namespace QualiOne_V2.Infrastructure.Data
{
    public class QualiOneV2DbContext : DbContext
    {
        public QualiOneV2DbContext(DbContextOptions<QualiOneV2DbContext> options)
            : base(options)
        {
        }

        



        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            
        }



    }
}
