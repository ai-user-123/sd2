"""
targets.py
-----------
Curated list of 20 real, open-source C++ web application frameworks / servers
you can clone, build, and run LOCALLY as test targets for the SAST/DAST
toolkit in this project.

IMPORTANT:
- These are mostly *frameworks* (you build a small demo app with them) or
  servers with bundled example/demo apps. That is intentional: it gives you
  a legal, reproducible target you fully control, instead of scanning
  someone else's live production deployment (which would be unauthorized
  and out of scope for this toolkit).
- "port" is only a suggested default for local testing; change it to match
  how you actually run each demo.
- Verify the repo URL / stars / activity yourself before use -- open source
  projects move, get archived, or get renamed.
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class Target:
    name: str
    repo_url: str
    category: str          # e.g. "framework", "web server", "CMS"
    language: str          # primary language mix
    default_port: int
    notes: str = ""
    build_hint: str = ""
    tags: List[str] = field(default_factory=list)


TARGETS: List[Target] = [
    Target("Drogon", "https://github.com/drogonframework/drogon",
           "framework", "C++14/17/20", 8080,
           "High-performance non-blocking HTTP framework, ORM + WebSocket support.",
           "cmake + make, run example under examples/"),
    Target("Oat++ (oatpp)", "https://github.com/oatpp/oatpp",
           "framework", "C++11, zero-dependency", 8000,
           "Lightweight framework; use oatpp-starter or oatpp/examples repo for a demo app.",
           "cmake + make, run one of the official oatpp-examples"),
    Target("Crow", "https://github.com/CrowCpp/Crow",
           "framework", "C++14/17/20, header-only", 18080,
           "Flask-inspired micro web framework.",
           "header-only; compile examples/example.cpp"),
    Target("Pistache", "https://github.com/pistacheio/pistache",
           "framework", "C++17", 9080,
           "REST toolkit; use the hello_server example.",
           "cmake + make, run examples/hello_server"),
    Target("POCO C++ Libraries (HTTPServer sample)", "https://github.com/pocoproject/poco",
           "framework", "C++", 9980,
           "Use samples/HTTPTimeServer or samples/HTTPFormServer under Net/samples.",
           "cmake, build Net component samples"),
    Target("Wt (Witty)", "https://github.com/emweb/wt",
           "framework", "C++", 9090,
           "Full web GUI toolkit; ships several example apps (hello, widgetgallery).",
           "cmake + make, run examples/hello"),
    Target("TreeFrog Framework", "https://github.com/treefrogframework/treefrog-framework",
           "framework", "C++/Qt", 8800,
           "Full-stack MVC framework with generator for scaffolded demo apps.",
           "qmake/cmake, 'treefrog new' to scaffold a demo app"),
    Target("CppCMS", "https://github.com/art-of-code-ltd/cppcms",
           "CMS/framework", "C++", 8081,
           "Rapid web app framework with its own CMS layer; use bundled examples.",
           "cmake, run examples/hello_world"),
    Target("Cutelyst", "https://github.com/cutelyst/cutelyst",
           "framework", "C++/Qt", 3000,
           "Catalyst-inspired framework on Qt; use the helloworld example app.",
           "cmake + make, run examples app"),
    Target("Mongoose", "https://github.com/cesanta/mongoose",
           "web server (embeddable)", "C", 8000,
           "Extremely small embeddable HTTP/MQTT/Websocket library; C examples compile cleanly as C++.",
           "make -C examples/simplest-web-server"),
    Target("CivetWeb", "https://github.com/civetweb/civetweb",
           "web server (embeddable)", "C/C++", 8080,
           "Fork of Mongoose; ships a standalone server binary + C++ examples.",
           "cmake + make, run civetweb binary with test htdocs"),
    Target("uWebSockets (uWS)", "https://github.com/uNetworking/uWebSockets",
           "framework", "C++17", 9001,
           "Very fast WebSocket/HTTP library; use examples/HelloWorld.cpp.",
           "make examples"),
    Target("libonion", "https://github.com/davidmoreno/onion",
           "web server library", "C", 8080,
           "Lightweight C library for web servers; several bundled example apps.",
           "cmake + make, run one of examples/"),
    Target("ULib (stefanocasazza/ULib)", "https://github.com/stefanocasazza/ULib",
           "framework", "C++", 8787,
           "App development framework incl. userver for fast HTTP serving.",
           "configure && make, run userver demo"),
    Target("ffead-cpp", "https://github.com/sumeetchhetri/ffead-cpp",
           "framework", "C++", 8080,
           "Enterprise-style web/application framework with example web apps bundled.",
           "cmake + make, run bundled example web app"),
    Target("Simple-Web-Server (eidheim)", "https://github.com/eidheim/Simple-Web-Server",
           "framework (header-only)", "C++14/17", 8080,
           "Header-only HTTP/HTTPS library; compile one of the http_examples.",
           "cmake + make, run http_examples"),
    Target("Tufao", "https://github.com/vinipsmaker/tufao",
           "framework", "C++/Qt", 8080,
           "Async FastCGI-capable web microframework; ships example apps.",
           "qmake/cmake, run examples/helloworld"),
    Target("Silicon / Lithium (matt-42)", "https://github.com/matt-42/lithium",
           "framework", "C++14/17", 8000,
           "Middleware-oriented HTTP framework with DB backends; use the http_backend examples.",
           "cmake + make, run examples"),
    Target("cpp-httplib (yhirose)", "https://github.com/yhirose/cpp-httplib",
           "framework (header-only)", "C++11+", 1234,
           "Single-header HTTP/HTTPS library; compile one of the example servers.",
           "g++ example/server.cc -o server -lpthread -lssl -lcrypto"),
    Target("Paozhu", "https://github.com/hggq/paozhu",
           "framework", "C++20", 8080,
           "Full-stack framework (HTTP/1, HTTP/2, WebSocket, ORM) with a demo CRUD app bundled.",
           "cmake + make, run bundled demo app"),
]


def print_table() -> None:
    print(f"{'#':<3} {'Name':<32} {'Category':<22} {'Port':<6} Repo")
    print("-" * 110)
    for i, t in enumerate(TARGETS, 1):
        print(f"{i:<3} {t.name:<32} {t.category:<22} {t.default_port:<6} {t.repo_url}")


if __name__ == "__main__":
    print_table()
