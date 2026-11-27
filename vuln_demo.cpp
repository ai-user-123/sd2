// vuln_demo.cpp
// ----------------------------------------------------------------------------
// INTENTIONALLY VULNERABLE demo server built on cpp-httplib, for educational
// use ONLY against your own local instance with the accompanying SAST/DAST
// toolkit. Every bug here is deliberate and labeled. Do not deploy this.
// ----------------------------------------------------------------------------
#include "httplib.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

// VULN: hardcoded secret (SAST-006)
static const char *DB_PASSWORD = "password = \"Sup3rSecretDbPass!\"";

// VULN: unsafe buffer copy, no bounds check (SAST-001 / CWE-120)
void unsafe_echo(const std::string &input, char *out /* assumed 128 bytes */) {
    char buf[64];
    strcpy(buf, input.c_str());   // overflow if input.size() > 63
    strcpy(out, buf);
}

// VULN: command built from user input passed to system() (SAST-004 / CWE-78)
void run_ping(const std::string &host) {
    std::string cmd = "ping -c 1 " + host;
    system(cmd.c_str());
}

// VULN: naive "database" lookup via string concatenation + fake SQL error
// surface, to emulate error-based SQL injection signatures for the DAST
// error-based check without requiring a real SQL engine.
std::string fake_sql_lookup(const std::string &userId) {
    std::string query = "SELECT * FROM users WHERE id = '" + userId + "'";
    if (userId.find('\'') != std::string::npos) {
        // Simulated DB driver error message, same shape a real MySQL/Postgres
        // client would leak if verbose errors aren't disabled.
        return "Error: you have an error in your sql syntax near '" + userId + "'";
    }
    return "User record for id=" + userId;
}

// VULN: path traversal -- no canonicalization / allow-list check (SAST-009 / CWE-22)
std::string read_file_unsafe(const std::string &relativePath) {
    std::string base = "./public_files/";
    std::ifstream f(base + relativePath);
    if (!f) return "File not found";
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

int main() {
    httplib::Server svr;

    // Root: a form with NO csrf token (DAST-CSRF-001) and a Server header
    // we set to disclose a specific fake version (DAST-INFO-001).
    svr.Get("/", [](const httplib::Request &, httplib::Response &res) {
        res.set_header("Server", "VulnDemo/0.1.0 (cpp-httplib)");
        res.set_content(
            "<html><body>"
            "<h1>Vuln Demo</h1>"
            "<form action='/search' method='get'>"
            "<input name='q'><button>Search</button></form>"
            "<ul>"
            "<li><a href='/user?id=1'>View user</a></li>"
            "<li><a href='/download?file=readme.txt'>Download file</a></li>"
            "<li><a href='/redirect?url=/'>Go somewhere</a></li>"
            "<li><a href='/ping?host=127.0.0.1'>Ping host</a></li>"
            "</ul>"
            "</body></html>", "text/html");
    });

    // Reflected XSS: echoes 'q' back unescaped (DAST-XSS-001 / CWE-79)
    svr.Get("/search", [](const httplib::Request &req, httplib::Response &res) {
        std::string q = req.has_param("q") ? req.get_param_value("q") : "";
        std::string body = "<html><body>Results for: " + q + "</body></html>";
        res.set_content(body, "text/html");
    });

    // Error-based + boolean-blind SQLi surface on 'id' (DAST-SQLI-001/002)
    svr.Get("/user", [](const httplib::Request &req, httplib::Response &res) {
        std::string id = req.has_param("id") ? req.get_param_value("id") : "1";
        res.set_content(fake_sql_lookup(id), "text/plain");
    });

    // Path traversal on 'file' (DAST-TRAV-001)
    svr.Get("/download", [](const httplib::Request &req, httplib::Response &res) {
        std::string file = req.has_param("file") ? req.get_param_value("file") : "readme.txt";
        res.set_content(read_file_unsafe(file), "text/plain");
    });

    // Open redirect on 'url' (DAST-REDIR-001 / CWE-601)
    svr.Get("/redirect", [](const httplib::Request &req, httplib::Response &res) {
        std::string url = req.has_param("url") ? req.get_param_value("url") : "/";
        res.set_redirect(url.c_str());
    });

    // Unsafe command exec, reachable via HTTP (SAST-004 live-fire demo surface)
    svr.Get("/ping", [](const httplib::Request &req, httplib::Response &res) {
        std::string host = req.has_param("host") ? req.get_param_value("host") : "127.0.0.1";
        run_ping(host);  // NOTE: dangerous if host contains shell metacharacters
        res.set_content("ping issued", "text/plain");
    });

    printf("Vuln demo listening on http://127.0.0.1:1234\n");
    svr.listen("127.0.0.1", 1234);
    return 0;
}
