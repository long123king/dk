// dk_server_routes_memory.cpp
// Split out of dk_server.cpp. Pure code move: no logic changes.

#include "dk_server.h"
#include "dk_server_internal.h"

#include "CmdExt.h"
#include "MemoryAnalyzer.h"
#include "memory.h"

#include <algorithm>
#include <chrono>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_set>
#include <vector>

// Prevent Windows min/max macros from conflicting with std::min / std::max
#undef min
#undef max

using namespace dk_detail;

std::string CDkEmbeddedServer::HandlePageRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available",  false},
        {"pageAddr",   ""},
        {"rsp",        ""},
        {"bytes",      ""},
        {"ptr2sym",    json::array()},
        {"ptr2local",  json::array()},
        {"ptr2heap",   json::array()},
        {"ptr2astr",   json::array()},
        {"ptr2ustr",   json::array()},
        {"ptr2call",   json::array()}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return root.dump();

    auto query_params = ParseQueryParams(query);

    uint64_t requested_thread_id = 0;
    bool has_requested_thread = false;
    auto it_thread = query_params.find("thread_id");
    if (it_thread == query_params.end())
        it_thread = query_params.find("threadId");
    if (it_thread != query_params.end())
        has_requested_thread = TryParseU64(it_thread->second, requested_thread_id);

    uint64_t requested_address = 0;
    bool has_requested_address = false;
    bool address_param_supplied = false;
    {
        auto it_address = query_params.find("address");
        if (it_address == query_params.end()) it_address = query_params.find("addr");
        if (it_address == query_params.end()) it_address = query_params.find("va");
        if (it_address == query_params.end()) it_address = query_params.find("page_base");
        if (it_address == query_params.end()) it_address = query_params.find("page");

        if (it_address != query_params.end())
        {
            address_param_supplied = true;
            has_requested_address = TryParseU64(TrimAsciiWhitespace(it_address->second), requested_address);
        }
    }

    bool should_restore_pos = false;
    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    (void)SeekToQueryPosition(is_ttd, proc, query_params, original_pos, should_restore_pos);

    // Select thread
    DK_MOBJ_PTR selected_thread;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);
            uint64_t tid = 0;
            try { tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id"); }
            catch (...) { continue; }

            if (!has_requested_thread || tid == requested_thread_id)
            {
                selected_thread = thread_obj;
                has_requested_thread = true;
                break;
            }
        }
    }
    if (selected_thread == nullptr)
        selected_thread = DK_MODEL_ACCESS->get_current_thread();

    auto FormatHexU64 = [](uint64_t v) -> std::string
    {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
        return ss.str();
    };

    auto TryReadObjU64 = [](DK_MOBJ_PTR& obj, uint64_t& out) -> bool
    {
        try { out = DK_MGET_VAL<uint64_t, VT_UI8>(obj); return true; } catch (...) {}
        try { out = DK_MGET_VAL<DWORD, VT_UI4>(obj); return true; } catch (...) {}
        try { out = static_cast<uint64_t>(DK_MGET_VAL<int64_t, VT_I8>(obj)); return true; } catch (...) {}
        return false;
    };

    // Extract RSP from thread registers
    uint64_t rsp_value = 0;
    bool has_rsp = false;
    if (selected_thread != nullptr)
    {
        auto regs_obj = DK_MGET_POBJ(selected_thread, "Registers");
        std::vector<DK_MOBJ_PTR> reg_roots;
        if (regs_obj != nullptr)
        {
            reg_roots.push_back(regs_obj);
            auto user_obj = DK_MGET_POBJ(regs_obj, "User");
            if (user_obj != nullptr) reg_roots.push_back(user_obj);
        }

        for (auto& reg_root : reg_roots)
        {
            for (const auto& name : std::vector<std::string>{"rsp", "Rsp", "RSP"})
            {
                try
                {
                    auto reg_obj = DK_MGET_POBJ(reg_root, name);
                    if (reg_obj != nullptr && TryReadObjU64(reg_obj, rsp_value))
                    {
                        has_rsp = (rsp_value != 0);
                        break;
                    }
                }
                catch (...) {}
            }
            if (has_rsp) break;
        }

        // Fallback: StackOffset from top frame attributes
        if (!has_rsp)
        {
            try
            {
                auto stack_obj = DK_MGET_POBJ(selected_thread, "Stack");
                if (stack_obj != nullptr)
                {
                    auto frames_obj = DK_MGET_POBJ(stack_obj, "Frames");
                    if (frames_obj != nullptr)
                    {
                        auto frames = DK_MODEL_ACCESS->iterate(frames_obj);
                        if (!frames.empty())
                        {
                            auto frame_attrs = DK_MGET_POBJ(std::get<1>(frames.front()), "Attributes");
                            if (frame_attrs != nullptr)
                            {
                                rsp_value = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "StackOffset");
                                has_rsp = (rsp_value != 0);
                            }
                        }
                    }
                }
            }
            catch (...) {}
        }
    }

    if (address_param_supplied && !has_requested_address)
    {
        root["error"] = "Invalid address query parameter";
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return root.dump();
    }

    uint64_t effective_address = 0;
    if (has_requested_address && requested_address != 0)
    {
        effective_address = requested_address;
    }
    else if (has_rsp && rsp_value != 0)
    {
        effective_address = rsp_value;
    }

    if (effective_address == 0)
    {
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return root.dump();
    }

    uint64_t page_base = effective_address & 0xFFFFFFFFFFFFF000ULL;

    // Read 4096 bytes of the stack page
    std::string page(0x1000, '\0');
    {
        ULONG bytes_read = 0;
        HRESULT hr = EXT_D_IDebugDataSpaces->ReadVirtual(page_base, (uint8_t*)page.data(), 0x1000, &bytes_read);
        if (hr != S_OK || bytes_read != 0x1000)
        {
            // Byte-by-byte fallback
            for (size_t i = 0; i < 0x1000; i++)
            {
                try
                {
                    ULONG br = 0;
                    EXT_D_IDebugDataSpaces->ReadVirtual(page_base + i, (uint8_t*)page.data() + i, 1, &br);
                }
                catch (...) {}
            }
        }
    }

    // Encode bytes as lowercase hex string (8192 chars for 4096 bytes)
    {
        std::stringstream hex_ss;
        hex_ss << std::hex << std::setfill('0');
        for (unsigned char b : page)
            hex_ss << std::setw(2) << static_cast<unsigned int>(b);
        root["bytes"] = hex_ss.str();
    }

    root["pageAddr"]  = FormatHexU64(page_base);
    root["rsp"]       = FormatHexU64(has_rsp ? rsp_value : effective_address);
    root["available"] = true;

    // Analyze the page with CMemoryAnalyzer (mirrors page_2_svg logic)
    try
    {
        CMemoryAnalyzer manalyzer(page, page_base, 0x1000, page_base, page_base + 0x1000);
        manalyzer.analyze();

        for (auto& kv : manalyzer.get_ptr2sym())
        {
            root["ptr2sym"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"symbol",     std::get<0>(kv.second)},
                {"targetAddr", FormatHexU64(std::get<1>(kv.second))}
            });
        }

        for (auto& kv : manalyzer.get_ptr2local())
        {
            root["ptr2local"].push_back({
                {"fromOffset", static_cast<uint64_t>(kv.first)},
                {"toOffset",   static_cast<uint64_t>(kv.second)}
            });
        }

        for (auto& kv : manalyzer.get_ptr2heap())
        {
            root["ptr2heap"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"targetAddr", FormatHexU64(std::get<0>(kv.second))},
                {"heapBase",   FormatHexU64(std::get<1>(kv.second))},
                {"heapSize",   static_cast<uint64_t>(std::get<2>(kv.second))}
            });
        }

        for (auto& kv : manalyzer.get_ptr2astr())
        {
            uint64_t off = (kv.first >= page_base) ? static_cast<uint64_t>(kv.first - page_base) : 0;
            root["ptr2astr"].push_back({{"offset", off}, {"text", kv.second}});
        }

        for (auto& kv : manalyzer.get_ptr2ustr())
        {
            uint64_t off = (kv.first >= page_base) ? static_cast<uint64_t>(kv.first - page_base) : 0;
            root["ptr2ustr"].push_back({{"offset", off}, {"text", kv.second}});
        }

        for (auto& kv : manalyzer.get_ptr2call())
        {
            size_t target = std::get<1>(kv.second);
            bool inPage = (target >= page_base && target < page_base + 0x1000);
            root["ptr2call"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"kind",       std::get<0>(kv.second)},
                {"targetAddr", FormatHexU64(target)},
                {"symbol",     std::get<2>(kv.second)},
                {"instrLen",   std::get<3>(kv.second)},
                {"inPage",     inPage}
            });
        }
    }
    catch (...) {}

    if (should_restore_pos)
    {
        try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
        catch (...) {}
    }

    return root.dump();
}

std::string CDkEmbeddedServer::HandlePageSvgRoute(const std::string& query)
{
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return BuildJsonResponseError(503, "NO_PROCESS", "No active process");

    auto query_params = ParseQueryParams(query);

    // Parse dark theme flag
    bool dark_theme = false;
    {
        auto it = query_params.find("dark");
        if (it != query_params.end())
            dark_theme = (it->second == "1" || ToLowerAscii(it->second) == "true");
    }

    // Parse thread_id
    uint64_t requested_thread_id = 0;
    bool has_requested_thread = false;
    {
        auto it_thread = query_params.find("thread_id");
        if (it_thread == query_params.end())
            it_thread = query_params.find("threadId");
        if (it_thread != query_params.end())
            has_requested_thread = TryParseU64(it_thread->second, requested_thread_id);
    }

    // Parse optional explicit page address.
    uint64_t requested_address = 0;
    bool has_requested_address = false;
    {
        auto it_addr = query_params.find("address");
        if (it_addr == query_params.end()) it_addr = query_params.find("addr");
        if (it_addr == query_params.end()) it_addr = query_params.find("va");
        if (it_addr == query_params.end()) it_addr = query_params.find("page_base");
        if (it_addr == query_params.end()) it_addr = query_params.find("page");
        if (it_addr != query_params.end())
            has_requested_address = TryParseU64(TrimAsciiWhitespace(it_addr->second), requested_address);

        if (it_addr != query_params.end() && !has_requested_address)
            return BuildJsonResponseError(400, "BAD_ADDRESS", "Query parameter 'address' is invalid");
    }

    bool should_restore_pos = false;
    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    (void)SeekToQueryPosition(is_ttd, proc, query_params, original_pos, should_restore_pos);

    // Select thread
    DK_MOBJ_PTR selected_thread;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);
            uint64_t tid = 0;
            try { tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id"); }
            catch (...) { continue; }

            if (!has_requested_thread || tid == requested_thread_id)
            {
                selected_thread = thread_obj;
                break;
            }
        }
    }
    if (selected_thread == nullptr)
        selected_thread = DK_MODEL_ACCESS->get_current_thread();

    auto TryReadObjU64 = [](DK_MOBJ_PTR& obj, uint64_t& out) -> bool
    {
        try { out = DK_MGET_VAL<uint64_t, VT_UI8>(obj); return true; } catch (...) {}
        try { out = DK_MGET_VAL<DWORD, VT_UI4>(obj); return true; } catch (...) {}
        try { out = static_cast<uint64_t>(DK_MGET_VAL<int64_t, VT_I8>(obj)); return true; } catch (...) {}
        return false;
    };

    // Extract RSP only when no explicit page address is provided.
    uint64_t rsp_value = 0;
    bool has_rsp = has_requested_address;
    if (!has_requested_address && selected_thread != nullptr)
    {
        auto regs_obj = DK_MGET_POBJ(selected_thread, "Registers");
        std::vector<DK_MOBJ_PTR> reg_roots;
        if (regs_obj != nullptr)
        {
            reg_roots.push_back(regs_obj);
            auto user_obj = DK_MGET_POBJ(regs_obj, "User");
            if (user_obj != nullptr) reg_roots.push_back(user_obj);
        }

        for (auto& reg_root : reg_roots)
        {
            for (const auto& name : std::vector<std::string>{"rsp", "Rsp", "RSP"})
            {
                try
                {
                    auto reg_obj = DK_MGET_POBJ(reg_root, name);
                    if (reg_obj != nullptr && TryReadObjU64(reg_obj, rsp_value))
                    {
                        has_rsp = (rsp_value != 0);
                        break;
                    }
                }
                catch (...) {}
            }
            if (has_rsp) break;
        }

        if (!has_rsp)
        {
            try
            {
                auto stack_obj = DK_MGET_POBJ(selected_thread, "Stack");
                if (stack_obj != nullptr)
                {
                    auto frames_obj = DK_MGET_POBJ(stack_obj, "Frames");
                    if (frames_obj != nullptr)
                    {
                        auto frames = DK_MODEL_ACCESS->iterate(frames_obj);
                        if (!frames.empty())
                        {
                            auto frame_attrs = DK_MGET_POBJ(std::get<1>(frames.front()), "Attributes");
                            if (frame_attrs != nullptr)
                            {
                                rsp_value = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "StackOffset");
                                has_rsp = (rsp_value != 0);
                            }
                        }
                    }
                }
            }
            catch (...) {}
        }
    }

    if (!has_rsp || (!has_requested_address && rsp_value == 0))
    {
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return BuildJsonResponseError(503, "NO_RSP", "Could not read RSP register");
    }

    uint64_t page_base = has_requested_address
        ? (requested_address & 0xFFFFFFFFFFFFF000ULL)
        : (rsp_value & 0xFFFFFFFFFFFFF000ULL);

    std::string svg;
    try
    {
        svg = page_to_svg_string(page_base, page_base, page_base + 0x1000, dark_theme);
    }
    catch (...)
    {
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return BuildJsonResponseError(500, "SVG_FAILED", "page_to_svg_string threw an exception");
    }

    if (should_restore_pos)
    {
        try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
        catch (...) {}
    }

    std::stringstream ss;
    ss << "HTTP/1.1 200 OK\r\n"
       << "Content-Type: image/svg+xml; charset=utf-8\r\n"
       << "Connection: close\r\n"
       << "Cache-Control: no-store\r\n"
       << "Content-Length: " << svg.size() << "\r\n\r\n"
       << svg;

    return ss.str();
}

std::string CDkEmbeddedServer::HandlePageRenderRoute(const std::string& query, int kind)
{
    // kind:
    //   0 = both annotations and disassembly (legacy /api/page/render)
    //   1 = code page  -> emit disassembly only, no annotations
    //   2 = data page  -> emit annotations only, no disassembly
    // The frontend already knows the page type (it inspects PE sections),
    // so the caller can pick the cheapest endpoint that fits.
    const bool want_annotations = (kind == 0 || kind == 2);
    const bool want_disasm      = (kind == 0 || kind == 1);

    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "2.0"},
        {"requestId", std::to_string(request_id)},
        {"available",  false},
        {"pageAddr",   ""},
        {"rsp",        ""},
        {"bytes",      ""},
        {"layout",     json::object()},
        {"colorScheme", json::object()},
        {"annotations", {
            {"ptr2sym",    json::array()},
            {"ptr2local",  json::array()},
            {"ptr2heap",   json::array()},
            {"ptr2astr",   json::array()},
            {"ptr2ustr",   json::array()},
            {"ptr2call",   json::array()}
        }}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return root.dump();

    auto query_params = ParseQueryParams(query);

    uint64_t requested_thread_id = 0;
    bool has_requested_thread = false;
    auto it_thread = query_params.find("thread_id");
    if (it_thread == query_params.end())
        it_thread = query_params.find("threadId");
    if (it_thread != query_params.end())
        has_requested_thread = TryParseU64(it_thread->second, requested_thread_id);

    uint64_t requested_address = 0;
    bool has_requested_address = false;
    bool address_param_supplied = false;
    {
        auto it_address = query_params.find("address");
        if (it_address == query_params.end()) it_address = query_params.find("addr");
        if (it_address == query_params.end()) it_address = query_params.find("va");
        if (it_address == query_params.end()) it_address = query_params.find("page_base");
        if (it_address == query_params.end()) it_address = query_params.find("page");

        if (it_address != query_params.end())
        {
            address_param_supplied = true;
            has_requested_address = TryParseU64(TrimAsciiWhitespace(it_address->second), requested_address);
        }
    }

    bool should_restore_pos = false;
    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    (void)SeekToQueryPosition(is_ttd, proc, query_params, original_pos, should_restore_pos);

    // Select thread
    DK_MOBJ_PTR selected_thread;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);
            uint64_t tid = 0;
            try { tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id"); }
            catch (...) { continue; }

            if (!has_requested_thread || tid == requested_thread_id)
            {
                selected_thread = thread_obj;
                has_requested_thread = true;
                break;
            }
        }
    }
    if (selected_thread == nullptr)
        selected_thread = DK_MODEL_ACCESS->get_current_thread();

    auto FormatHexU64 = [](uint64_t v) -> std::string
    {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
        return ss.str();
    };

    auto TryReadObjU64 = [](DK_MOBJ_PTR& obj, uint64_t& out) -> bool
    {
        try { out = DK_MGET_VAL<uint64_t, VT_UI8>(obj); return true; } catch (...) {}
        try { out = DK_MGET_VAL<DWORD, VT_UI4>(obj); return true; } catch (...) {}
        try { out = static_cast<uint64_t>(DK_MGET_VAL<int64_t, VT_I8>(obj)); return true; } catch (...) {}
        return false;
    };

    // Extract RSP from thread registers
    uint64_t rsp_value = 0;
    bool has_rsp = false;
    if (selected_thread != nullptr)
    {
        auto regs_obj = DK_MGET_POBJ(selected_thread, "Registers");
        std::vector<DK_MOBJ_PTR> reg_roots;
        if (regs_obj != nullptr)
        {
            reg_roots.push_back(regs_obj);
            auto user_obj = DK_MGET_POBJ(regs_obj, "User");
            if (user_obj != nullptr) reg_roots.push_back(user_obj);
        }

        for (auto& reg_root : reg_roots)
        {
            for (const auto& name : std::vector<std::string>{"rsp", "Rsp", "RSP"})
            {
                try
                {
                    auto reg_obj = DK_MGET_POBJ(reg_root, name);
                    if (reg_obj != nullptr && TryReadObjU64(reg_obj, rsp_value))
                    {
                        has_rsp = (rsp_value != 0);
                        break;
                    }
                }
                catch (...) {}
            }
            if (has_rsp) break;
        }

        // Fallback: StackOffset from top frame attributes
        if (!has_rsp)
        {
            try
            {
                auto stack_obj = DK_MGET_POBJ(selected_thread, "Stack");
                if (stack_obj != nullptr)
                {
                    auto frames_obj = DK_MGET_POBJ(stack_obj, "Frames");
                    if (frames_obj != nullptr)
                    {
                        auto frames = DK_MODEL_ACCESS->iterate(frames_obj);
                        if (!frames.empty())
                        {
                            auto frame_attrs = DK_MGET_POBJ(std::get<1>(frames.front()), "Attributes");
                            if (frame_attrs != nullptr)
                            {
                                rsp_value = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "StackOffset");
                                has_rsp = (rsp_value != 0);
                            }
                        }
                    }
                }
            }
            catch (...) {}
        }
    }

    if (address_param_supplied && !has_requested_address)
    {
        root["error"] = "Invalid address query parameter";
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return root.dump();
    }

    uint64_t effective_address = 0;
    if (has_requested_address && requested_address != 0)
    {
        effective_address = requested_address;
    }
    else if (has_rsp && rsp_value != 0)
    {
        effective_address = rsp_value;
    }

    if (effective_address == 0)
    {
        if (should_restore_pos)
        {
            try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
            catch (...) {}
        }
        return root.dump();
    }

    uint64_t page_base = effective_address & 0xFFFFFFFFFFFFF000ULL;

    // Read 4096 bytes of the page
    std::string page(0x1000, '\0');
    {
        ULONG bytes_read = 0;
        HRESULT hr = EXT_D_IDebugDataSpaces->ReadVirtual(page_base, (uint8_t*)page.data(), 0x1000, &bytes_read);
        if (hr != S_OK || bytes_read != 0x1000)
        {
            // Byte-by-byte fallback
            for (size_t i = 0; i < 0x1000; i++)
            {
                try
                {
                    ULONG br = 0;
                    EXT_D_IDebugDataSpaces->ReadVirtual(page_base + i, (uint8_t*)page.data() + i, 1, &br);
                }
                catch (...) {}
            }
        }
    }

    // Encode bytes as lowercase hex string
    {
        std::stringstream hex_ss;
        hex_ss << std::hex << std::setfill('0');
        for (unsigned char b : page)
            hex_ss << std::setw(2) << static_cast<unsigned int>(b);
        root["bytes"] = hex_ss.str();
    }

    root["pageAddr"]  = FormatHexU64(page_base);
    root["rsp"]       = FormatHexU64(has_rsp ? rsp_value : effective_address);
    root["available"] = true;

    // --- layout parameters (mirrors CoordinatesManager constants) ---
    root["layout"] = {
        {"gridWidth",    40},
        {"gridHeight",   30},
        {"addrWidth",   180},
        {"rows",        512},
        {"columns",       8},
        {"originX",     100},
        {"originY",     100}
    };

    // --- color scheme (mirrors Byte2FontStyle + visual_page styling) ---
    root["colorScheme"] = {
        {"dark", {
            {"zero",      "#2f7ea0"},
            {"alpha",     "#7a6f2a"},
            {"numeric",   "#2a7a42"},
            {"lowAscii",  "#3d48a0"},
            {"highAscii", "#7f3f7f"},
            {"other",     "#8a3f3f"},
            {"bg",        "#161b22"},
            {"gridStroke","#465161"},
            {"addrText",  "#dbe3eb"},
            {"hexText",   "#f0f6fc"},
            {"bitOn",     "#a2adba"},
            {"bitOff",    "#495666"},
            {"asciiText", "#b5bfca"},
            {"arrowColor","#ff938a"},
            {"arrowOpacity", 0.72},
            {"localColor","#8ff79a"},
            {"heapColor", "#79c0ff"},
            {"stringColor","#ffb4ad"},
            {"textColor", "#f0f6fc"},
            {"rectStroke","#ff938a"},
            {"rectFill",  "#ff938a"},
            {"rectFillOpacity", 0.3}
        }},
        {"light", {
            {"zero",      "#a0f0f0"},
            {"alpha",     "#f0f0a0"},
            {"numeric",   "#a0ffa0"},
            {"lowAscii",  "#a0a0f0"},
            {"highAscii", "#f0a0f0"},
            {"other",     "#f0a0a0"},
            {"bg",        "#f6f8fa"},
            {"gridStroke","black"},
            {"addrText",  "black"},
            {"hexText",   "black"},
            {"bitOn",     "#e0e0e0"},
            {"bitOff",   "#606060"},
            {"asciiText", "black"},
            {"arrowColor","red"},
            {"arrowOpacity", 0.4},
            {"localColor","green"},
            {"heapColor", "blue"},
            {"stringColor","red"},
            {"textColor", "black"},
            {"rectStroke","red"},
            {"rectFill",  "red"},
            {"rectFillOpacity", 0.2}
        }}
    };
 
    // Analyze the page with CMemoryAnalyzer (only for data pages; code pages get disasm instead)
    if (want_annotations)
    try
    {
        CMemoryAnalyzer manalyzer(page, page_base, 0x1000, page_base, page_base + 0x1000);
        manalyzer.analyze();

        for (auto& kv : manalyzer.get_ptr2sym())
        {
            root["annotations"]["ptr2sym"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"symbol",     std::get<0>(kv.second)},
                {"targetAddr", FormatHexU64(std::get<1>(kv.second))}
            });
        }

        for (auto& kv : manalyzer.get_ptr2local())
        {
            root["annotations"]["ptr2local"].push_back({
                {"fromOffset", static_cast<uint64_t>(kv.first)},
                {"toOffset",   static_cast<uint64_t>(kv.second)}
            });
        }

        for (auto& kv : manalyzer.get_ptr2heap())
        {
            root["annotations"]["ptr2heap"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"targetAddr", FormatHexU64(std::get<0>(kv.second))},
                {"heapBase",   FormatHexU64(std::get<1>(kv.second))},
                {"heapSize",   static_cast<uint64_t>(std::get<2>(kv.second))}
            });
        }

        for (auto& kv : manalyzer.get_ptr2astr())
        {
            uint64_t off = (kv.first >= page_base) ? static_cast<uint64_t>(kv.first - page_base) : 0;
            root["annotations"]["ptr2astr"].push_back({{"offset", off}, {"text", kv.second}});
        }

        for (auto& kv : manalyzer.get_ptr2ustr())
        {
            uint64_t off = (kv.first >= page_base) ? static_cast<uint64_t>(kv.first - page_base) : 0;
            root["annotations"]["ptr2ustr"].push_back({{"offset", off}, {"text", kv.second}});
        }

        for (auto& kv : manalyzer.get_ptr2call())
        {
            size_t target = std::get<1>(kv.second);
            bool inPage = (target >= page_base && target < page_base + 0x1000);
            root["annotations"]["ptr2call"].push_back({
                {"offset",     static_cast<uint64_t>(kv.first)},
                {"kind",       std::get<0>(kv.second)},
                {"targetAddr", FormatHexU64(target)},
                {"symbol",     std::get<2>(kv.second)},
                {"instrLen",   std::get<3>(kv.second)},
                {"inPage",     inPage}
            });
        }
    }
    catch (...) {}

    // Attempt disassembly — only meaningful for code pages
    if (want_disasm)
    try
    {
        json disasmArr = json::array();
        uint64_t offset = 0;
        const uint64_t PAGE_END = 0x1000;
        char buf[512];
        ULONG disasmSize = 0;
        ULONG64 endOffset = 0;

        while (offset < PAGE_END)
        {
            uint64_t addr = page_base + offset;
            HRESULT hr = EXT_D_IDebugControl->Disassemble(
                addr, 0, buf, sizeof(buf), &disasmSize, &endOffset);

            if (FAILED(hr) || disasmSize == 0 || endOffset <= addr)
                break;

            ULONG instrLen = (ULONG)(endOffset - addr);
            if (instrLen > 15) instrLen = 15;
            uint8_t instrBytes[16] = {};
            ULONG bytesRead = 0;
            EXT_D_IDebugDataSpaces->ReadVirtual(addr, instrBytes, instrLen, &bytesRead);

            std::string bytesStr;
            for (ULONG i = 0; i < bytesRead; i++)
            {
                char hb[4];
                snprintf(hb, sizeof(hb), "%02x", instrBytes[i]);
                if (i > 0) bytesStr += ' ';
                bytesStr += hb;
            }

            // Disassemble() truncates the text to fit the 512-byte buffer but
            // still returns the original (untruncated) length in disasmSize.
            // Clamp the copy length to the actual buffer size to avoid a
            // stack buffer over-read that escapes the surrounding try/catch
            // and surfaces as "Unhandled server exception" on the first page
            // of a module's .text section.
            size_t copy_len = (disasmSize > 0)
                ? std::min<size_t>(static_cast<size_t>(disasmSize) - 1, sizeof(buf) - 1)
                : 0;
            std::string instrText(buf, copy_len);

            disasmArr.push_back({
                {"offset", offset},
                {"bytes",  bytesStr},
                {"text",   instrText}
            });

            offset = endOffset - page_base;
        }

        if (!disasmArr.empty())
            root["disasm"] = disasmArr;
    }
    catch (...) {}

    if (should_restore_pos)
    {
        try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); }
        catch (...) {}
    }

    return root.dump();
}

// ---------------------------------------------------------------------------
// /api/memory/layout
// Returns a snapshot of the target process virtual address space organised
// into typed regions for the multi-level Memory Layout visualisation in the
// front-end.  For each category (modules, threads/stacks, heaps, deterministic
// areas) the route returns the VA range plus category-specific detail fields.
// ---------------------------------------------------------------------------
std::string CDkEmbeddedServer::HandleMemoryLayoutRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    auto FormatHex = [](uint64_t v) -> std::string {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
        return ss.str();
    };

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available", false},
        {"isUsermode", DK_MODEL_ACCESS->isUsermode()},
        {"isKernelmode", DK_MODEL_ACCESS->isKernelmode()},
        {"isTTD", is_ttd},
        // Deterministic VA landmarks for 64-bit Windows user-mode
        {"landmarks", json::array()},
        {"modules", json::array()},
        {"threads", json::array()},
        {"heaps", json::array()}
    };

    // -----------------------------------------------------------------------
    // Deterministic / well-known VA landmarks (user-mode 64-bit Windows)
    // -----------------------------------------------------------------------
    auto& landmarks = root["landmarks"];

    // Null / reserved
    landmarks.push_back({{"name","Null / Reserved"},  {"base","0x0000000000000000"}, {"end","0x0000000000010000"}, {"kind","reserved"}, {"color","#3a3a3a"}});
    // User-mode accessible range ends at ~8 TB on current Windows
    // (user-mode limit 0x00007FFFFFFFFFFF, though practical max is lower)
    landmarks.push_back({{"name","User Space"},        {"base","0x0000000000010000"}, {"end","0x00007FFFFFFFFFFF"}, {"kind","user"},     {"color","#1a2a1a"}});
    // Kernel-space starts (not accessible from user mode)
    landmarks.push_back({{"name","Kernel Space"},      {"base","0xFFFF000000000000"}, {"end","0xFFFFFFFFFFFFFFFF"}, {"kind","kernel"},   {"color","#2a1a2a"}});

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return root.dump();

    root["available"] = true;

    // -----------------------------------------------------------------------
    // Modules  (base, size, name, path)
    // -----------------------------------------------------------------------
    try
    {
        auto modules_obj = DK_MGET_POBJ(proc, "Modules");
        if (modules_obj != nullptr)
        {
            auto module_entries = DK_MODEL_ACCESS->iterate(modules_obj);
            for (auto& entry : module_entries)
            {
                auto mod = std::get<1>(entry);
                try
                {
                    auto info = DK_MGET_MODL(mod);   // (base, size, name)
                    uint64_t base = std::get<0>(info);
                    uint64_t size = std::get<1>(info);
                    std::string name = std::get<2>(info);
                    if (base == 0 && size == 0) continue;

                    // Attempt to read sections count via execute_cmd to keep
                    // things non-intrusive; fall back to empty sections array.
                    root["modules"].push_back({
                        {"name",    Basename(name)},
                        {"path",    name},
                        {"base",    FormatHex(base)},
                        {"end",     FormatHex(base + size)},
                        {"size",    size},
                        {"kind",    "module"}
                    });
                }
                catch (...) {}
            }
        }
    }
    catch (...) {}

    // -----------------------------------------------------------------------
    // Threads - stack base/limit via Environment.StackBase / StackLimit or
    // Stack.Attributes.StackBase / StackLimit (Model path depends on target).
    // -----------------------------------------------------------------------
    try
    {
        auto threads_obj = DK_MGET_POBJ(proc, "Threads");
        if (threads_obj != nullptr)
        {
            auto thread_entries = DK_MODEL_ACCESS->iterate(threads_obj);
            for (auto& entry : thread_entries)
            {
                auto thread_obj = std::get<1>(entry);
                if (thread_obj == nullptr) continue;

                uint64_t tid = 0;
                try { tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id"); }
                catch (...) {
                    try { tid = DK_MGET_PVAL<DWORD, VT_UI4>(thread_obj, "Id"); }
                    catch (...) {}
                }

                uint64_t stack_base  = 0;
                uint64_t stack_limit = 0;

                // --- Try Environment.StackBase / StackLimit (TTD model path) ---
                auto TryGetU64 = [](DK_MOBJ_PTR& parent, const char* key, uint64_t& out) -> bool {
                    try {
                        out = DK_MGET_PVAL<uint64_t, VT_UI8>(parent, key);
                        return out != 0;
                    } catch (...) {}
                    try {
                        out = static_cast<uint64_t>(DK_MGET_PVAL<DWORD, VT_UI4>(parent, key));
                        return out != 0;
                    } catch (...) {}
                    try {
                        auto child = DK_MGET_POBJ(parent, key);
                        if (child) {
                            try { out = DK_MGET_VAL<uint64_t, VT_UI8>(child); return out != 0; } catch (...) {}
                            try { out = static_cast<uint64_t>(DK_MGET_VAL<DWORD, VT_UI4>(child)); return out != 0; } catch (...) {}
                        }
                    } catch (...) {}
                    return false;
                };

                // Priority order:
                // 1. Environment.StackBase / .StackLimit
                // 2. Stack.Attributes.StackBase / .StackLimit
                // 3. Environment.TEB -> TEB.StackBase / .StackLimit (kernel path)
                bool found_stack = false;
                try {
                    auto env = DK_MGET_POBJ(thread_obj, "Environment");
                    if (env) {
                        found_stack = TryGetU64(env, "StackBase", stack_base) &&
                                      TryGetU64(env, "StackLimit", stack_limit);
                    }
                } catch (...) {}

                if (!found_stack) {
                    try {
                        auto stk = DK_MGET_POBJ(thread_obj, "Stack");
                        if (stk) {
                            auto attr = DK_MGET_POBJ(stk, "Attributes");
                            if (attr) {
                                found_stack = TryGetU64(attr, "StackBase", stack_base) &&
                                              TryGetU64(attr, "StackLimit", stack_limit);
                            }
                        }
                    } catch (...) {}
                }

                // Proc symbol for display
                std::string proc_symbol;
                try { proc_symbol = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(thread_obj, "ThreadProcSymbol")); } catch (...) {}
                if (proc_symbol.empty()) {
                    try { proc_symbol = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(thread_obj, "StartSymbol")); } catch (...) {}
                }

                // TEB address (try Environment.EnvironmentBlock as a proxy, or direct TEB key)
                uint64_t teb_addr = 0;
                try {
                    auto env = DK_MGET_POBJ(thread_obj, "Environment");
                    if (env) TryGetU64(env, "TEB", teb_addr);
                } catch (...) {}
                if (teb_addr == 0) {
                    try { TryGetU64(thread_obj, "Teb", teb_addr); } catch (...) {}
                }
                if (teb_addr == 0) {
                    try { TryGetU64(thread_obj, "TEB", teb_addr); } catch (...) {}
                }

                json t = {
                    {"threadId",    tid},
                    {"procSymbol",  proc_symbol},
                    {"kind",        "threadStack"},
                    {"tebAddress",  teb_addr != 0 ? FormatHex(teb_addr) : ""}
                };

                if (found_stack && stack_base != 0 && stack_limit != 0)
                {
                    // Windows convention: StackBase > StackLimit (stack grows down)
                    uint64_t lo = std::min(stack_base, stack_limit);
                    uint64_t hi = std::max(stack_base, stack_limit);
                    t["stackBase"]  = FormatHex(stack_base);
                    t["stackLimit"] = FormatHex(stack_limit);
                    t["base"]       = FormatHex(lo);
                    t["end"]        = FormatHex(hi);
                    t["size"]       = hi - lo;
                    t["hasRange"]   = true;
                }
                else
                {
                    t["stackBase"]  = "";
                    t["stackLimit"] = "";
                    t["base"]       = "";
                    t["end"]        = "";
                    t["size"]       = 0;
                    t["hasRange"]   = false;
                }

                root["threads"].push_back(t);
            }
        }
    }
    catch (...) {}

    // -----------------------------------------------------------------------
    // Heaps - use get_heap_memory() for TTD traces; also try model path
    // Process.Heaps[n].Address / CommittedSize for non-TTD.
    // -----------------------------------------------------------------------
    if (is_ttd)
    {
        try
        {
            // TTD heap events give allocation address + size
            auto heap_events = DK_MODEL_ACCESS->get_heap_memory();
            // Build per-heap-base summary
            std::map<uint64_t, std::pair<uint64_t, size_t>> heap_map; // base -> (max_end, alloc_count)
            for (auto& ev : heap_events)
            {
                if (ev.res_id == 0) continue;
                uint64_t base = ev.res_id;       // allocation base address
                uint64_t sz   = ev.size;
                auto& slot = heap_map[base];
                slot.second++;
                if (sz > 0)
                    slot.first = std::max(slot.first, base + sz);
            }
            for (auto& [base, info] : heap_map)
            {
                uint64_t end = info.first > base ? info.first : base + 0x1000;
                root["heaps"].push_back({
                    {"base",        FormatHex(base)},
                    {"end",         FormatHex(end)},
                    {"size",        end - base},
                    {"allocCount",  info.second},
                    {"kind",        "heap"},
                    {"source",      "ttd"}
                });
            }
        }
        catch (...) {}
    }
    else
    {
        try
        {
            // Non-TTD: query Process.Heaps model collection
            auto heaps_obj = DK_MGET_POBJ(proc, "Heaps");
            if (heaps_obj != nullptr)
            {
                auto heap_entries = DK_MODEL_ACCESS->iterate(heaps_obj);
                for (auto& entry : heap_entries)
                {
                    auto heap_obj = std::get<1>(entry);
                    if (heap_obj == nullptr) continue;

                    uint64_t addr = 0;
                    uint64_t committed = 0;
                    try { addr = DK_MGET_PVAL<uint64_t, VT_UI8>(heap_obj, "Address"); } catch (...) {}
                    try { committed = DK_MGET_PVAL<uint64_t, VT_UI8>(heap_obj, "CommittedSize"); } catch (...) {}
                    if (addr == 0) continue;

                    if (committed == 0) committed = 0x10000; // 64 KB default
                    root["heaps"].push_back({
                        {"base",        FormatHex(addr)},
                        {"end",         FormatHex(addr + committed)},
                        {"size",        committed},
                        {"allocCount",  0},
                        {"kind",        "heap"},
                        {"source",      "model"}
                    });
                }
            }
        }
        catch (...) {}
    }

    // -----------------------------------------------------------------------
    // Process-level addresses (PEB, image base from first/main module)
    // -----------------------------------------------------------------------
    try
    {
        uint64_t peb_addr = 0;
        try { peb_addr = DK_MGET_PVAL<uint64_t, VT_UI8>(proc, "Peb"); } catch (...) {}
        if (peb_addr == 0) {
            try { peb_addr = DK_MGET_PVAL<uint64_t, VT_UI8>(proc, "PEB"); } catch (...) {}
        }
        if (peb_addr == 0) {
            try {
                auto env = DK_MGET_POBJ(proc, "Environment");
                if (env) {
                    try { peb_addr = DK_MGET_PVAL<uint64_t, VT_UI8>(env, "PEB"); } catch (...) {}
                }
            } catch (...) {}
        }

        root["pebAddress"] = peb_addr != 0 ? FormatHex(peb_addr) : "";
    }
    catch (...) {
        root["pebAddress"] = "";
    }

    return root.dump();
}
