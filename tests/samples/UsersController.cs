using System;
using System.Diagnostics;
using System.Data.SqlClient;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

namespace Demo.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UsersController : ControllerBase
    {
        private const string ConnStr = "Server=db;User Id=sa;Password=P@ssw0rd123!;";

        [HttpGet("{id}")]
        public IActionResult Get(string id)
        {
            using var conn = new SqlConnection(ConnStr);
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = '" + id + "'", conn);
            return Ok(cmd.ExecuteScalar());
        }

        [HttpPost("run")]
        public IActionResult Run([FromBody] string tool)
        {
            var psi = new ProcessStartInfo("cmd.exe", "/c " + tool);
            psi.UseShellExecute = false;
            Process.Start(psi);
            return Ok();
        }

        [HttpPost("restore")]
        public IActionResult Restore()
        {
            var bf = new BinaryFormatter();
            var obj = bf.Deserialize(Request.Body);
            return Ok(obj.ToString());
        }

        [HttpGet("file")]
        public IActionResult File(string name)
        {
            return Content(System.IO.File.ReadAllText(Path.Combine("/srv/files", name)));
        }
    }
}
