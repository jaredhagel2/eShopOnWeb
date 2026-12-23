using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace Microsoft.eShopWeb.Web.Demo;

// Deliberately flawed code for a scanner trial. Never merge.
[Route("demo")]
public class PlantedFlawsController : Controller
{
    // Fake value, planted to see which scanner reports hard-coded passwords
    private const string ConnectionString = "Server=demo.invalid;Database=demo;User Id=demo;Password=NotARealPassword123!";

    // SQL injection
    [HttpGet("items")]
    public IActionResult FindItems(string name)
    {
        using var connection = new SqlConnection(ConnectionString);
        connection.Open();
        using var command = new SqlCommand("SELECT Id FROM Catalog WHERE Name = '" + name + "'", connection);
        return Ok(command.ExecuteScalar());
    }

    // Path traversal
    [HttpGet("report")]
    public IActionResult ReadReport(string fileName)
    {
        return Ok(System.IO.File.ReadAllText(Path.Combine("reports", fileName)));
    }

    // Cross-site scripting
    [HttpGet("greet")]
    public IActionResult Greet(string name)
    {
        return Content("<h1>Hello " + name + "</h1>", "text/html");
    }

    // Weak password hash
    [HttpGet("hash")]
    public IActionResult HashPassword(string password)
    {
        return Ok(Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(password))));
    }

    // Unclosed file
    [HttpGet("first-line")]
    public IActionResult FirstLine()
    {
        var reader = new StreamReader("reports/summary.txt");
        return Ok(reader.ReadLine());
    }

    // Null dereference
    [HttpGet("match")]
    public IActionResult Match()
    {
        var match = new[] { "first" }.FirstOrDefault(item => item == "second");
        return Ok(match.Length);
    }
}
