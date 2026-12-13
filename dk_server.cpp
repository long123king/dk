// dk_server.cpp
// Core of the dk embedded HTTP server: instance lifecycle, socket loop, and
// HTTP/JSON response construction.  Route handlers live in the
// dk_server_routes_*.cpp modules; shared helpers live in dk_server_util.cpp.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <WinSock2.h>
#include <WS2tcpip.h>
#include <Unknwn.h>
#include <oaidl.h>
#include <winnt.h>

#include "dk_server.h"
#include "dk_server_internal.h"

#include "CmdExt.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "Ws2_32.lib")

// Prevent Windows min/max macros from conflicting with std::min / std::max
#undef min
#undef max

using namespace dk_detail;

CDkEmbeddedServer* CDkEmbeddedServer::Instance()
{
    static CDkEmbeddedServer s_instance;
    return &s_instance;
}

CDkEmbeddedServer::~CDkEmbeddedServer()
{
    Stop();
}

bool CDkEmbeddedServer::Start(const std::string& host, uint16_t port, std::string& error_message)
{
    {
        std::lock_guard<std::mutex> guard(m_mutex);
        if (m_running)
        {
            error_message = "server is already running";
            return false;
        }
    }

    WSADATA wsa_data;
    int wsa_result = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (wsa_result != 0)
    {
        error_message = "WSAStartup failed with code " + std::to_string(wsa_result);
        return false;
    }

    SOCKET listen_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_socket == INVALID_SOCKET)
    {
        error_message = "socket() failed";
        WSACleanup();
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    std::string resolved_host = host.empty() ? "127.0.0.1" : host;
    if (resolved_host == "localhost")
        resolved_host = "127.0.0.1";

    int pton_result = inet_pton(AF_INET, resolved_host.c_str(), &addr.sin_addr);
    if (pton_result != 1)
    {
        closesocket(listen_socket);
        WSACleanup();
        error_message = "Invalid IPv4 host: " + resolved_host;
        return false;
    }

    int reuse_addr = 1;
    setsockopt(listen_socket, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse_addr), sizeof(reuse_addr));

    int bind_result = bind(listen_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (bind_result == SOCKET_ERROR)
    {
        error_message = "bind() failed";
        closesocket(listen_socket);
        WSACleanup();
        return false;
    }

    int listen_result = listen(listen_socket, SOMAXCONN);
    if (listen_result == SOCKET_ERROR)
    {
        error_message = "listen() failed";
        closesocket(listen_socket);
        WSACleanup();
        return false;
    }

    {
        std::lock_guard<std::mutex> guard(m_mutex);
        m_bind_host = resolved_host;
        m_bind_port = port;
        m_listen_socket = static_cast<uintptr_t>(listen_socket);
        m_start_tick_ms = NowMs();
        m_running = true;
    }

    ServerLoop();

    {
        std::lock_guard<std::mutex> guard(m_mutex);
        if (m_listen_socket != static_cast<uintptr_t>(~0ULL))
        {
            SOCKET active_socket = static_cast<SOCKET>(m_listen_socket);
            closesocket(active_socket);
            m_listen_socket = static_cast<uintptr_t>(~0ULL);
        }
        m_running = false;
    }

    WSACleanup();

    if (m_preserved_client)
    {
        m_preserved_client->Release();
        m_preserved_client = nullptr;
    }

    return true;
}

void CDkEmbeddedServer::Stop()
{
    bool was_running = false;
    {
        std::lock_guard<std::mutex> guard(m_mutex);
        was_running = m_running;

        m_running = false;

        if (m_listen_socket != static_cast<uintptr_t>(~0ULL))
        {
            SOCKET listen_socket = static_cast<SOCKET>(m_listen_socket);
            closesocket(listen_socket);
            m_listen_socket = static_cast<uintptr_t>(~0ULL);
        }
    }

    if (was_running)
        WSACleanup();

    // Always release preserved client on Stop(), including failure paths where
    // Start() returned before entering serving loop.
    if (m_preserved_client)
    {
        m_preserved_client->Release();
        m_preserved_client = nullptr;
    }
}

void CDkEmbeddedServer::SetPreservedClient(IDebugClient* client)
{
    // The caller obtained this pointer via QueryInterface (already AddRef'd).
    // We take ownership here; Release() is called in Stop().
    if (m_preserved_client != nullptr && m_preserved_client != client)
    {
        m_preserved_client->Release();
    }
    m_preserved_client = client;
}

bool CDkEmbeddedServer::IsRunning() const
{
    return m_running.load();
}

std::string CDkEmbeddedServer::GetBindHost() const
{
    std::lock_guard<std::mutex> guard(m_mutex);
    return m_bind_host;
}

uint16_t CDkEmbeddedServer::GetBindPort() const
{
    std::lock_guard<std::mutex> guard(m_mutex);
    return m_bind_port;
}

uint64_t CDkEmbeddedServer::GetUptimeMs() const
{
    if (!m_running)
        return 0;

    uint64_t start = 0;
    {
        std::lock_guard<std::mutex> guard(m_mutex);
        start = m_start_tick_ms;
    }
    return start == 0 ? 0 : (NowMs() - start);
}

void CDkEmbeddedServer::ServerLoop()
{
    HRESULT coinit_hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool should_uninit = SUCCEEDED(coinit_hr);

    while (m_running)
    {
        SOCKET listen_socket = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> guard(m_mutex);
            if (m_listen_socket != static_cast<uintptr_t>(~0ULL))
                listen_socket = static_cast<SOCKET>(m_listen_socket);
        }

        if (listen_socket == INVALID_SOCKET)
            break;

        sockaddr_in client_addr{};
        int client_len = sizeof(client_addr);
        SOCKET client_socket = accept(listen_socket, reinterpret_cast<sockaddr*>(&client_addr), &client_len);

        if (client_socket == INVALID_SOCKET)
        {
            if (m_running)
                continue;
            break;
        }

        // Prevent a slow/silent client from blocking Stop() indefinitely.
        DWORD recv_timeout_ms = 5000;
        setsockopt(client_socket, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&recv_timeout_ms), sizeof(recv_timeout_ms));

        HandleClientSocket(static_cast<uintptr_t>(client_socket));
    }

    if (should_uninit)
        CoUninitialize();
}

void CDkEmbeddedServer::HandleClientSocket(uintptr_t client_socket_value)
{
    SOCKET client_socket = static_cast<SOCKET>(client_socket_value);

    std::string request;
    request.resize(16384);
    int received = recv(client_socket, request.data(), static_cast<int>(request.size()), 0);
    if (received <= 0)
    {
        closesocket(client_socket);
        return;
    }

    request.resize(static_cast<size_t>(received));

    DWORD send_timeout_ms = 5000;
    setsockopt(client_socket, SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&send_timeout_ms), sizeof(send_timeout_ms));

    try
    {
        auto parsed = ParseRequestLine(request);
        const std::string& method = parsed.method;
        const std::string& path = parsed.path;
        const std::string& query = parsed.query;
        const std::string& body = parsed.body;

        // Log request details with timestamp
        auto request_time = std::chrono::system_clock::now();
        auto time_t_c = std::chrono::system_clock::to_time_t(request_time);
        struct tm timeinfo;
        localtime_s(&timeinfo, &time_t_c);
        char timestamp_buf[32];
        strftime(timestamp_buf, sizeof(timestamp_buf), "%Y-%m-%d %H:%M:%S", &timeinfo);
        
        // Measure response generation time
        uint64_t start_ms = NowMs();
        std::string response = BuildHttpResponse(method, path, query, body);
        uint64_t duration_ms = NowMs() - start_ms;

        // Extract status code and Content-Length from response
        int status_code = 0;
        size_t content_length = 0;
        std::string content_type = "application/json";
        {
            size_t sp = response.find(' ');
            if (sp != std::string::npos && sp + 3 < response.size())
                status_code = std::stoi(response.substr(sp + 1, 3));
            
            // Extract Content-Length header
            size_t cl_pos = response.find("Content-Length: ");
            if (cl_pos != std::string::npos)
            {
                size_t cl_end = response.find("\r\n", cl_pos);
                if (cl_end != std::string::npos)
                {
                    try {
                        content_length = std::stoul(response.substr(cl_pos + 16, cl_end - (cl_pos + 16)));
                    } catch (...) { content_length = 0; }
                }
            }
            
            // Extract Content-Type header
            size_t ct_pos = response.find("Content-Type: ");
            if (ct_pos != std::string::npos)
            {
                size_t ct_end = response.find("\r\n", ct_pos);
                if (ct_end != std::string::npos)
                {
                    content_type = response.substr(ct_pos + 14, ct_end - (ct_pos + 14));
                }
            }
        }

        // Extract format short name from content-type
        std::string format_name = "JSON";
        if (content_type.find("svg") != std::string::npos) format_name = "SVG";
        else if (content_type.find("text/html") != std::string::npos) format_name = "HTML";
        else if (content_type.find("text/plain") != std::string::npos) format_name = "TXT";

        // Build neat log message with padding: [status] METHOD PATH | ==> +Xms FORMAT SIZE
        std::string path_and_query = path;
        if (!query.empty()) path_and_query += "?" + query;
        
        // Pad path to 40 chars for alignment
        while (path_and_query.length() < 40)
            path_and_query += " ";
        
        std::ostringstream log_msg;
        log_msg << "[dk_serve] [" << timestamp_buf << "] "
                << "[" << status_code << "] "
                << method << " " << path_and_query
                << "| ==> +" << duration_ms << "ms   "
                << std::left << std::setw(6) << format_name
                << content_length << "B";
        
        EXT_F_OUT("%s\n", log_msg.str().c_str());
        
        // Periodic status log every 60 seconds
        static uint64_t last_status_ms = NowMs();
        uint64_t now_ms = NowMs();
        if (now_ms - last_status_ms >= 60000)  // 60 seconds
        {
            last_status_ms = now_ms;
            EXT_F_OUT("[dk serve] [PERIODIC STATUS] Server running, last request: %s %s (status %d)\n",
                     method.c_str(), path.c_str(), status_code);
        }

        send(client_socket, response.c_str(), static_cast<int>(response.size()), 0);
    }
    catch (...)
    {
        std::string response = BuildJsonResponseError(500, "INTERNAL_ERROR", "Unhandled server exception");
        send(client_socket, response.c_str(), static_cast<int>(response.size()), 0);
    }

    closesocket(client_socket);
}

std::string CDkEmbeddedServer::BuildHttpResponse(const std::string& method, const std::string& path, const std::string& query, const std::string& body)
{
    if (method != "GET" && !(method == "POST" && path == "/api/command/execute"))
    {
        return BuildJsonResponseError(405, "METHOD_NOT_ALLOWED",
            "Only GET is supported (POST accepted for /api/command/execute)");
    }

    if (path == "/api/server/status")
        return BuildJsonResponseOk(HandleServerStatusRoute());

    if (path == "/api/server/stop")
        return BuildJsonResponseOk(HandleServerStopRoute());

    if (path == "/api/ttd/trace-info")
        return BuildJsonResponseOk(HandleTraceInfoRoute());

    if (path == "/api/ttd/modules")
        return BuildJsonResponseOk(HandleModulesRoute());

    if (path == "/api/ttd/threads")
        return BuildJsonResponseOk(HandleThreadsRoute());

    if (path == "/api/ttd/events/lifetime")
        return BuildJsonResponseOk(HandleLifetimeEventsRoute());

    if (path == "/api/registers")
        return BuildJsonResponseOk(HandleRegistersRoute(query));

    if (path == "/api/callstack")
        return BuildJsonResponseOk(HandleCallstackRoute(query));

    if (path == "/api/page")
        return BuildJsonResponseOk(HandlePageRoute(query));

    if (path == "/api/page/svg")
        return HandlePageSvgRoute(query);

    if (path == "/api/page/render")
        return BuildJsonResponseOk(HandlePageRenderRoute(query, 0));

    if (path == "/api/page/render/code")
        return BuildJsonResponseOk(HandlePageRenderRoute(query, 1));

    if (path == "/api/page/render/data")
        return BuildJsonResponseOk(HandlePageRenderRoute(query, 2));

    if (path == "/api/function-calls")
        return BuildJsonResponseOk(HandleFunctionCallsRoute(query));

    if (path == "/api/command/execute")
        return BuildJsonResponseOk(HandleCommandRoute(query, body));

    if (path == "/api/model")
        return BuildJsonResponseOk(HandleModelRoute(query));

    if (path == "/api/pe")
        return BuildJsonResponseOk(HandlePeRoute(query));

    if (path == "/api/strings")
        return BuildJsonResponseOk(HandleStringsRoute(query));

    if (path == "/api/memory/layout")
        return BuildJsonResponseOk(HandleMemoryLayoutRoute(query));

    if (path == "/api/environment")
        return BuildJsonResponseOk(HandleEnvironmentRoute(query));

    if (path == "/api/capabilities")
        return BuildJsonResponseOk(HandleCapabilitiesRoute());

    if (path == "/api/ttd/mem-access")
        return BuildJsonResponseOk(HandleTtdMemAccessRoute(query));

    if (path == "/")
    {
        json root = {
            {"schemaVersion", "1.0"},
            {"name", "dk embedded server"},
            {"phase", 2},
            {"routes", json::array({"/api/server/status", "/api/server/stop", "/api/ttd/trace-info", "/api/ttd/modules", "/api/ttd/threads", "/api/ttd/events/lifetime", "/api/registers", "/api/callstack", "/api/page", "/api/page/svg", "/api/page/render", "/api/page/render/code", "/api/page/render/data", "/api/function-calls", "/api/command/execute", "/api/model", "/api/pe", "/api/strings", "/api/memory/layout", "/api/environment", "/api/capabilities", "/api/ttd/mem-access"})}
        };
        return BuildJsonResponseOk(root.dump());
    }

    return BuildJsonResponseError(404, "NOT_FOUND", "Route not found");
}

std::string CDkEmbeddedServer::BuildJsonResponseOk(const std::string& body_json) const
{
    std::stringstream ss;
    ss << "HTTP/1.1 200 OK\r\n"
       << "Content-Type: application/json; charset=utf-8\r\n"
       << "Connection: close\r\n"
       << "Cache-Control: no-store\r\n"
       << "Content-Length: " << body_json.size() << "\r\n\r\n"
       << body_json;

    return ss.str();
}

std::string CDkEmbeddedServer::BuildJsonResponseError(int status_code, const std::string& code, const std::string& message) const
{
    json err = {
        {"schemaVersion", "1.0"},
        {"error", {
            {"code", code},
            {"message", message},
            {"status", status_code}
        }}
    };

    std::string body = err.dump();

    std::stringstream ss;
    ss << "HTTP/1.1 " << status_code << " ERROR\r\n"
       << "Content-Type: application/json; charset=utf-8\r\n"
       << "Connection: close\r\n"
       << "Cache-Control: no-store\r\n"
       << "Content-Length: " << body.size() << "\r\n\r\n"
       << body;

    return ss.str();
}
