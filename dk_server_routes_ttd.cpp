// dk_server_routes_ttd.cpp
// Split out of dk_server.cpp. Pure code move: no logic changes.

#include "dk_server.h"
#include "dk_server_internal.h"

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

using namespace dk_detail;

std::string CDkEmbeddedServer::HandleTraceInfoRoute()
{
    uint64_t request_id = ++m_request_counter;

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {
            {"available", false},
            {"isTTD", DK_MODEL_ACCESS->isTTD()},
            {"dumpFile", DK_GET_DUMP_FILENAME()}
        }}
    };

    if (!DK_MODEL_ACCESS->isTTD())
        return root.dump();

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return root.dump();

    auto ttd = DK_MGET_POBJ(proc, "TTD");
    if (ttd == nullptr)
        return root.dump();

    auto lifetime = DK_MGET_POBJ(ttd, "Lifetime");
    if (lifetime == nullptr)
        return root.dump();

    auto min_pos = DK_MGET_POS(lifetime, "MinPosition");
    auto max_pos = DK_MGET_POS(lifetime, "MaxPosition");
    auto cur_pos = DK_GET_CURPOS();

    root["trace"]["available"] = true;
    root["trace"]["firstPos"] = {
        {"major", std::to_string(get<0>(min_pos))},
        {"minor", get<1>(min_pos)}
    };
    root["trace"]["lastPos"] = {
        {"major", std::to_string(get<0>(max_pos))},
        {"minor", get<1>(max_pos)}
    };
    root["trace"]["currentPos"] = {
        {"major", std::to_string(get<0>(cur_pos))},
        {"minor", get<1>(cur_pos)}
    };

    return root.dump();
}

std::string CDkEmbeddedServer::HandleModulesRoute()
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {
            {"isTTD", is_ttd}
        }},
        {"modules", json::array()}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
    {
        root["moduleCount"] = 0;
        return root.dump();
    }

    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    std::tuple<uint64_t, uint64_t> max_pos{ 0, 0 };
    bool should_restore_pos = false;
    DK_MOBJ_PTR ttd_obj;

    if (is_ttd)
    {
        try
        {
            ttd_obj = DK_MGET_POBJ(proc, "TTD");
            if (ttd_obj != nullptr)
            {
                auto lifetime = DK_MGET_POBJ(ttd_obj, "Lifetime");
                if (lifetime != nullptr)
                {
                    original_pos = DK_GET_CURPOS();
                    max_pos = DK_MGET_POS(lifetime, "MaxPosition");
                    DK_SEEK_TO(get<0>(max_pos), get<1>(max_pos));
                    should_restore_pos = true;
                }
            }
        }
        catch (...)
        {
            should_restore_pos = false;
        }
    }

    std::string process_name;
    try
    {
        process_name = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(proc, "Name"));
    }
    catch (...)
    {
        process_name.clear();
    }

    struct ModuleRouteEntry
    {
        uint64_t base_address{ 0 };
        uint64_t image_size{ 0 };
        std::string module_name;
        std::tuple<uint64_t, uint64_t> load_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> unload_pos{ 0, 0 };
    };

    std::vector<ModuleRouteEntry> modules;

    struct ModuleLifetimePair
    {
        std::tuple<uint64_t, uint64_t> load_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> unload_pos{ 0, 0 };
        bool has_load{ false };
        bool has_unload{ false };
    };
    std::map<std::string, std::vector<ModuleLifetimePair>> lifetimes_by_module;

    auto modules_obj = DK_MGET_POBJ(proc, "Modules");
    auto module_entries = DK_MODEL_ACCESS->iterate(modules_obj);
    modules.reserve(module_entries.size());

    for (auto& module_entry : module_entries)
    {
        auto module_obj = std::get<1>(module_entry);
        auto module_info = DK_MGET_MODL(module_obj);

        ModuleRouteEntry route_entry;
        route_entry.base_address = std::get<0>(module_info);
        route_entry.image_size = std::get<1>(module_info);
        route_entry.module_name = std::get<2>(module_info);

        // Initialize to zero; will be populated from TTD events only
        route_entry.load_pos = { 0, 0 };
        route_entry.unload_pos = { 0, 0 };

        modules.push_back(std::move(route_entry));
    }

    if (is_ttd && ttd_obj != nullptr)
    {
        auto events_obj = DK_MGET_POBJ(ttd_obj, "Events");
        if (events_obj != nullptr)
        {
            auto events = DK_MODEL_ACCESS->iterate(events_obj);
            for (auto& event_entry : events)
            {
                auto event_obj = std::get<1>(event_entry);

                std::string event_type;
                try
                {
                    event_type = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(event_obj, "Type"));
                }
                catch (...)
                {
                    event_type.clear();
                }

                std::string event_kind = ClassifyLifetimeEventType(event_type);
                if (event_kind != "moduleLoad" && event_kind != "moduleUnload")
                    continue;

                auto module_obj = DK_MGET_POBJ(event_obj, "Module");
                if (module_obj == nullptr)
                    continue;

                auto event_pos = DK_MGET_POS(event_obj, "Position");
                auto module_info = DK_MGET_MODL(module_obj);
                std::string module_id = BuildModuleId(std::get<0>(module_info), std::get<1>(module_info), std::get<2>(module_info));

                auto& pairs = lifetimes_by_module[module_id];
                if (event_kind == "moduleLoad")
                {
                    ModuleLifetimePair pair;
                    pair.load_pos = event_pos;
                    pair.has_load = true;
                    pairs.push_back(std::move(pair));
                }
                else
                {
                    bool assigned = false;
                    for (auto rit = pairs.rbegin(); rit != pairs.rend(); ++rit)
                    {
                        if (rit->has_load && !rit->has_unload)
                        {
                            rit->unload_pos = event_pos;
                            rit->has_unload = true;
                            assigned = true;
                            break;
                        }
                    }

                    if (!assigned)
                    {
                        ModuleLifetimePair pair;
                        pair.unload_pos = event_pos;
                        pair.has_unload = true;
                        pairs.push_back(std::move(pair));
                    }
                }
            }
        }
    }

    std::sort(modules.begin(), modules.end(),
              [](const ModuleRouteEntry& lhs, const ModuleRouteEntry& rhs)
              {
                  if (lhs.base_address != rhs.base_address)
                      return lhs.base_address < rhs.base_address;
                  return lhs.module_name < rhs.module_name;
              });

    std::string process_base = ToLowerAscii(Basename(process_name));
    int main_index = -1;
    for (size_t i = 0; i < modules.size(); ++i)
    {
        const auto& module_name = modules[i].module_name;
        if (ToLowerAscii(Basename(module_name)) == process_base)
        {
            main_index = static_cast<int>(i);
            break;
        }
    }

    if (main_index < 0 && !modules.empty())
        main_index = 0;

    for (size_t i = 0; i < modules.size(); ++i)
    {
        uint64_t base = modules[i].base_address;
        uint64_t size = modules[i].image_size;
        const std::string& module_name = modules[i].module_name;
        auto load_pos = modules[i].load_pos;
        auto unload_pos = modules[i].unload_pos;

        bool has_load_pos = (std::get<0>(load_pos) != 0 || std::get<1>(load_pos) != 0);
        bool has_unload_pos = (std::get<0>(unload_pos) != 0 || std::get<1>(unload_pos) != 0);
        std::string module_id = BuildModuleId(base, size, module_name);

        json lifetimes = json::array();
        auto lifetime_it = lifetimes_by_module.find(module_id);
        if (lifetime_it != lifetimes_by_module.end())
        {
            for (const auto& pair : lifetime_it->second)
            {
                lifetimes.push_back({
                    {"loadPosition", {
                        {"available", pair.has_load},
                        {"major", std::to_string(std::get<0>(pair.load_pos))},
                        {"minor", std::get<1>(pair.load_pos)}
                    }},
                    {"unloadPosition", {
                        {"available", pair.has_unload},
                        {"major", std::to_string(std::get<0>(pair.unload_pos))},
                        {"minor", std::get<1>(pair.unload_pos)}
                    }}
                });
            }

            if (!lifetime_it->second.empty())
            {
                const auto& first_pair = lifetime_it->second.front();
                const auto& last_pair = lifetime_it->second.back();
                if (first_pair.has_load)
                {
                    load_pos = first_pair.load_pos;
                    has_load_pos = true;
                }
                if (last_pair.has_unload)
                {
                    unload_pos = last_pair.unload_pos;
                    has_unload_pos = true;
                }
            }
        }
        else if (has_load_pos || has_unload_pos)
        {
            lifetimes.push_back({
                {"loadPosition", {
                    {"available", has_load_pos},
                    {"major", std::to_string(std::get<0>(load_pos))},
                    {"minor", std::get<1>(load_pos)}
                }},
                {"unloadPosition", {
                    {"available", has_unload_pos},
                    {"major", std::to_string(std::get<0>(unload_pos))},
                    {"minor", std::get<1>(unload_pos)}
                }}
            });
        }

        bool is_main = (static_cast<int>(i) == main_index);
        uint64_t lane_order_hint = is_main ? 0 : (static_cast<int>(i) < main_index ? i + 1 : i);

        root["modules"].push_back({
            {"moduleId", module_id},
            {"name", Basename(module_name)},
            {"path", module_name},
            {"baseAddress", base},
            {"imageSize", size},
            {"loadPosition", {
                {"available", has_load_pos},
                {"major", std::to_string(std::get<0>(load_pos))},
                {"minor", std::get<1>(load_pos)}
            }},
            {"unloadPosition", {
                {"available", has_unload_pos},
                {"major", std::to_string(std::get<0>(unload_pos))},
                {"minor", std::get<1>(unload_pos)}
            }},
            {"lifetimes", lifetimes},
            {"isMain", is_main},
            {"laneOrderHint", lane_order_hint}
        });
    }

    if (should_restore_pos)
    {
        try
        {
            DK_SEEK_TO(get<0>(original_pos), get<1>(original_pos));
        }
        catch (...)
        {
            // Best effort restore for non-intrusive serve-mode requests.
        }
    }

    root["moduleCount"] = modules.size();
    return root.dump();
}

std::string CDkEmbeddedServer::HandleThreadsRoute()
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {
            {"isTTD", is_ttd}
        }},
        {"threads", json::array()}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
    {
        root["threadCount"] = 0;
        return root.dump();
    }

    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    bool should_restore_pos = false;
    DK_MOBJ_PTR ttd_obj;

    if (is_ttd)
    {
        try
        {
            ttd_obj = DK_MGET_POBJ(proc, "TTD");
            if (ttd_obj != nullptr)
            {
                auto lifetime = DK_MGET_POBJ(ttd_obj, "Lifetime");
                if (lifetime != nullptr)
                {
                    original_pos = DK_GET_CURPOS();
                    auto max_pos = DK_MGET_POS(lifetime, "MaxPosition");
                    DK_SEEK_TO(std::get<0>(max_pos), std::get<1>(max_pos));
                    should_restore_pos = true;
                }
            }
        }
        catch (...)
        {
            should_restore_pos = false;
        }
    }

    struct ThreadLifetimePair
    {
        std::tuple<uint64_t, uint64_t> create_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> terminate_pos{ 0, 0 };
        bool has_create{ false };
        bool has_terminate{ false };
    };

    std::map<uint64_t, std::vector<ThreadLifetimePair>> lifetimes_by_thread;
    if (is_ttd && ttd_obj != nullptr)
    {
        auto events_obj = DK_MGET_POBJ(ttd_obj, "Events");
        if (events_obj != nullptr)
        {
            auto events = DK_MODEL_ACCESS->iterate(events_obj);
            for (auto& event_entry : events)
            {
                auto event_obj = std::get<1>(event_entry);

                std::string event_type;
                try
                {
                    event_type = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(event_obj, "Type"));
                }
                catch (...)
                {
                    event_type.clear();
                }

                std::string event_kind = ClassifyLifetimeEventType(event_type);
                if (event_kind != "threadCreate" && event_kind != "threadTerminate")
                    continue;

                auto event_thread = DK_MGET_POBJ(event_obj, "Thread");
                if (event_thread == nullptr)
                    continue;

                uint64_t thread_id = 0;
                try
                {
                    thread_id = DK_MGET_PVAL<uint64_t, VT_UI8>(event_thread, "Id");
                }
                catch (...)
                {
                    thread_id = 0;
                }

                std::tuple<uint64_t, uint64_t> event_pos{ 0, 0 };
                try
                {
                    event_pos = DK_MGET_POS(event_obj, "Position");
                }
                catch (...)
                {
                    event_pos = { 0, 0 };
                }

                auto& pairs = lifetimes_by_thread[thread_id];
                if (event_kind == "threadCreate")
                {
                    ThreadLifetimePair pair;
                    pair.create_pos = event_pos;
                    pair.has_create = true;
                    pairs.push_back(std::move(pair));
                }
                else
                {
                    bool assigned = false;
                    for (auto rit = pairs.rbegin(); rit != pairs.rend(); ++rit)
                    {
                        if (rit->has_create && !rit->has_terminate)
                        {
                            rit->terminate_pos = event_pos;
                            rit->has_terminate = true;
                            assigned = true;
                            break;
                        }
                    }

                    if (!assigned)
                    {
                        ThreadLifetimePair pair;
                        pair.terminate_pos = event_pos;
                        pair.has_terminate = true;
                        pairs.push_back(std::move(pair));
                    }
                }
            }
        }
    }

    auto TryReadU64 = [](DK_MOBJ_PTR& obj, const char* key, uint64_t& out_val) -> bool
    {
        try
        {
            out_val = DK_MGET_PVAL<uint64_t, VT_UI8>(obj, key);
            return true;
        }
        catch (...)
        {
        }

        try
        {
            out_val = DK_MGET_PVAL<DWORD, VT_UI4>(obj, key);
            return true;
        }
        catch (...)
        {
        }

        return false;
    };

    auto ResolveThreadProcAddress = [&](DK_MOBJ_PTR& thread_obj) -> uint64_t
    {
        uint64_t addr = 0;
        const char* keys[] = {
            "ThreadProc",
            "StartAddress",
            "Win32StartAddress",
            "UserStartAddress",
            "InitialIP",
            "InstructionOffset"
        };

        for (auto key : keys)
        {
            if (TryReadU64(thread_obj, key, addr))
                return addr;
        }

        auto thread_ttd = DK_MGET_POBJ(thread_obj, "TTD");
        if (thread_ttd != nullptr)
        {
            for (auto key : keys)
            {
                if (TryReadU64(thread_ttd, key, addr))
                    return addr;
            }
        }

        return 0;
    };

    auto TryReadString = [](DK_MOBJ_PTR& obj, const char* key, std::string& out_val) -> bool
    {
        try
        {
            out_val = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(obj, key));
            return !out_val.empty();
        }
        catch (...)
        {
        }

        return false;
    };

    auto ResolveThreadProcSymbol = [&](DK_MOBJ_PTR& thread_obj) -> std::string
    {
        std::string symbol;
        const char* keys[] = {
            "ThreadProcSymbol",
            "StartSymbol",
            "Win32StartSymbol",
            "UserStartSymbol"
        };

        for (auto key : keys)
        {
            if (TryReadString(thread_obj, key, symbol))
                return symbol;
        }

        auto thread_ttd = DK_MGET_POBJ(thread_obj, "TTD");
        if (thread_ttd != nullptr)
        {
            for (auto key : keys)
            {
                if (TryReadString(thread_ttd, key, symbol))
                    return symbol;
            }
        }

        return "";
    };

    auto BuildLifetimesJson = [](const std::vector<ThreadLifetimePair>& pairs) -> json
    {
        json lifetimes = json::array();
        for (const auto& pair : pairs)
        {
            lifetimes.push_back({
                {"createPosition", {
                    {"available", pair.has_create},
                    {"major", std::to_string(std::get<0>(pair.create_pos))},
                    {"minor", std::get<1>(pair.create_pos)}
                }},
                {"terminatePosition", {
                    {"available", pair.has_terminate},
                    {"major", std::to_string(std::get<0>(pair.terminate_pos))},
                    {"minor", std::get<1>(pair.terminate_pos)}
                }}
            });
        }
        return lifetimes;
    };

    std::set<uint64_t> emitted_thread_ids;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);

            uint64_t thread_id = 0;
            (void)TryReadU64(thread_obj, "Id", thread_id);
            emitted_thread_ids.insert(thread_id);

            uint64_t proc_addr = ResolveThreadProcAddress(thread_obj);
            std::string symbol_name = ResolveThreadProcSymbol(thread_obj);
            uint64_t symbol_offset = 0;
            bool has_symbol = !symbol_name.empty();

            auto pair_it = lifetimes_by_thread.find(thread_id);
            json lifetimes = pair_it != lifetimes_by_thread.end() ? BuildLifetimesJson(pair_it->second) : json::array();

            bool has_create_pos = false;
            bool has_terminate_pos = false;
            std::tuple<uint64_t, uint64_t> create_pos{ 0, 0 };
            std::tuple<uint64_t, uint64_t> terminate_pos{ 0, 0 };
            if (pair_it != lifetimes_by_thread.end() && !pair_it->second.empty())
            {
                const auto& first_pair = pair_it->second.front();
                const auto& last_pair = pair_it->second.back();
                has_create_pos = first_pair.has_create;
                has_terminate_pos = last_pair.has_terminate;
                create_pos = first_pair.create_pos;
                terminate_pos = last_pair.terminate_pos;
            }

            root["threads"].push_back({
                {"threadId", thread_id},
                {"procAddress", proc_addr},
                {"procSymbol", {
                    {"available", has_symbol},
                    {"name", symbol_name},
                    {"displacement", symbol_offset}
                }},
                {"createPosition", {
                    {"available", has_create_pos},
                    {"major", std::to_string(std::get<0>(create_pos))},
                    {"minor", std::get<1>(create_pos)}
                }},
                {"terminatePosition", {
                    {"available", has_terminate_pos},
                    {"major", std::to_string(std::get<0>(terminate_pos))},
                    {"minor", std::get<1>(terminate_pos)}
                }},
                {"lifetimes", lifetimes}
            });
        }
    }

    for (const auto& kv : lifetimes_by_thread)
    {
        if (emitted_thread_ids.find(kv.first) != emitted_thread_ids.end())
            continue;

        root["threads"].push_back({
            {"threadId", kv.first},
            {"procAddress", 0},
            {"procSymbol", {
                {"available", false},
                {"name", ""},
                {"displacement", 0}
            }},
            {"createPosition", {
                {"available", false},
                {"major", "0"},
                {"minor", 0}
            }},
            {"terminatePosition", {
                {"available", false},
                {"major", "0"},
                {"minor", 0}
            }},
            {"lifetimes", BuildLifetimesJson(kv.second)}
        });
    }

    if (should_restore_pos)
    {
        try
        {
            DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos));
        }
        catch (...)
        {
            // Best effort restore for non-intrusive serve-mode requests.
        }
    }

    root["threadCount"] = root["threads"].size();
    return root.dump();
}

std::string CDkEmbeddedServer::HandleLifetimeEventsRoute()
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {
            {"isTTD", is_ttd}
        }},
        {"moduleLifetimeEvents", json::array()},
        {"threadLifetimeEvents", json::array()},
        {"moduleLifetimes", json::array()},
        {"threadLifetimes", json::array()}
    };

    if (!is_ttd)
    {
        root["moduleLifetimeEventCount"] = 0;
        root["threadLifetimeEventCount"] = 0;
        return root.dump();
    }

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
    {
        root["moduleLifetimeEventCount"] = 0;
        root["threadLifetimeEventCount"] = 0;
        return root.dump();
    }

    auto ttd = DK_MGET_POBJ(proc, "TTD");
    if (ttd == nullptr)
    {
        root["moduleLifetimeEventCount"] = 0;
        root["threadLifetimeEventCount"] = 0;
        return root.dump();
    }

    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    bool should_restore_pos = false;
    try
    {
        auto lifetime = DK_MGET_POBJ(ttd, "Lifetime");
        if (lifetime != nullptr)
        {
            original_pos = DK_GET_CURPOS();
            auto max_pos = DK_MGET_POS(lifetime, "MaxPosition");
            DK_SEEK_TO(std::get<0>(max_pos), std::get<1>(max_pos));
            should_restore_pos = true;
        }
    }
    catch (...)
    {
        should_restore_pos = false;
    }

    struct ModuleLifetimeSummary
    {
        std::string module_id;
        std::string name;
        std::string path;
        uint64_t base_address{ 0 };
        uint64_t image_size{ 0 };
        std::tuple<uint64_t, uint64_t> first_event_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> last_event_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> load_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> unload_pos{ 0, 0 };
    };

    struct ThreadLifetimeSummary
    {
        uint64_t thread_id{ 0 };
        std::tuple<uint64_t, uint64_t> first_event_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> last_event_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> create_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> terminate_pos{ 0, 0 };
    };

    std::map<std::string, ModuleLifetimeSummary> module_lifetime_map;
    std::map<uint64_t, ThreadLifetimeSummary> thread_lifetime_map;

    auto events_obj = DK_MGET_POBJ(ttd, "Events");
    if (events_obj != nullptr)
    {
        auto events = DK_MODEL_ACCESS->iterate(events_obj);
        for (auto& event_entry : events)
        {
            auto event_obj = std::get<1>(event_entry);

            std::string event_type;
            try
            {
                event_type = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(event_obj, "Type"));
            }
            catch (...)
            {
                event_type.clear();
            }

            std::string event_kind = ClassifyLifetimeEventType(event_type);
            if (event_kind.empty())
                continue;

            std::tuple<uint64_t, uint64_t> event_pos{ 0, 0 };
            try
            {
                event_pos = DK_MGET_POS(event_obj, "Position");
            }
            catch (...)
            {
                event_pos = { 0, 0 };
            }

            if (event_kind == "moduleLoad" || event_kind == "moduleUnload")
            {
                auto module_obj = DK_MGET_POBJ(event_obj, "Module");
                if (module_obj != nullptr)
                {
                    auto module_info = DK_MGET_MODL(module_obj);
                    uint64_t base = std::get<0>(module_info);
                    uint64_t size = std::get<1>(module_info);
                    std::string module_path = std::get<2>(module_info);
                    std::string module_name = Basename(module_path);
                    std::string module_id = BuildModuleId(base, size, module_path);

                    root["moduleLifetimeEvents"].push_back({
                        {"eventType", event_type},
                        {"kind", event_kind},
                        {"position", PosToJson(event_pos)},
                        {"module", {
                            {"moduleId", module_id},
                            {"name", module_name},
                            {"path", module_path},
                            {"baseAddress", base},
                            {"imageSize", size}
                        }}
                    });

                    auto& summary = module_lifetime_map[module_id];
                    if (summary.module_id.empty())
                    {
                        summary.module_id = module_id;
                        summary.name = module_name;
                        summary.path = module_path;
                        summary.base_address = base;
                        summary.image_size = size;
                    }

                    if (IsZeroPos(summary.first_event_pos) || event_pos < summary.first_event_pos)
                        summary.first_event_pos = event_pos;
                    if (IsZeroPos(summary.last_event_pos) || summary.last_event_pos < event_pos)
                        summary.last_event_pos = event_pos;

                    if (event_kind == "moduleLoad" && (IsZeroPos(summary.load_pos) || event_pos < summary.load_pos))
                        summary.load_pos = event_pos;
                    if (event_kind == "moduleUnload" && (IsZeroPos(summary.unload_pos) || summary.unload_pos < event_pos))
                        summary.unload_pos = event_pos;
                }
            }
            else if (event_kind == "threadCreate" || event_kind == "threadTerminate")
            {
                auto thread_obj = DK_MGET_POBJ(event_obj, "Thread");
                if (thread_obj != nullptr)
                {
                    uint64_t thread_id = 0;
                    try
                    {
                        thread_id = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id");
                    }
                    catch (...)
                    {
                        thread_id = 0;
                    }

                    root["threadLifetimeEvents"].push_back({
                        {"eventType", event_type},
                        {"kind", event_kind},
                        {"position", PosToJson(event_pos)},
                        {"thread", {
                            {"id", thread_id}
                        }}
                    });

                    auto& summary = thread_lifetime_map[thread_id];
                    summary.thread_id = thread_id;

                    if (IsZeroPos(summary.first_event_pos) || event_pos < summary.first_event_pos)
                        summary.first_event_pos = event_pos;
                    if (IsZeroPos(summary.last_event_pos) || summary.last_event_pos < event_pos)
                        summary.last_event_pos = event_pos;

                    if (event_kind == "threadCreate" && (IsZeroPos(summary.create_pos) || event_pos < summary.create_pos))
                        summary.create_pos = event_pos;
                    if (event_kind == "threadTerminate" && (IsZeroPos(summary.terminate_pos) || summary.terminate_pos < event_pos))
                        summary.terminate_pos = event_pos;
                }
            }
        }
    }

    for (const auto& kv : module_lifetime_map)
    {
        const auto& summary = kv.second;
        root["moduleLifetimes"].push_back({
            {"moduleId", summary.module_id},
            {"name", summary.name},
            {"path", summary.path},
            {"baseAddress", summary.base_address},
            {"imageSize", summary.image_size},
            {"firstEventPosition", PosToJson(summary.first_event_pos)},
            {"lastEventPosition", PosToJson(summary.last_event_pos)},
            {"loadPosition", {
                {"available", !IsZeroPos(summary.load_pos)},
                {"major", std::to_string(std::get<0>(summary.load_pos))},
                {"minor", std::get<1>(summary.load_pos)}
            }},
            {"unloadPosition", {
                {"available", !IsZeroPos(summary.unload_pos)},
                {"major", std::to_string(std::get<0>(summary.unload_pos))},
                {"minor", std::get<1>(summary.unload_pos)}
            }}
        });
    }

    for (const auto& kv : thread_lifetime_map)
    {
        const auto& summary = kv.second;
        root["threadLifetimes"].push_back({
            {"threadId", summary.thread_id},
            {"firstEventPosition", PosToJson(summary.first_event_pos)},
            {"lastEventPosition", PosToJson(summary.last_event_pos)},
            {"createPosition", {
                {"available", !IsZeroPos(summary.create_pos)},
                {"major", std::to_string(std::get<0>(summary.create_pos))},
                {"minor", std::get<1>(summary.create_pos)}
            }},
            {"terminatePosition", {
                {"available", !IsZeroPos(summary.terminate_pos)},
                {"major", std::to_string(std::get<0>(summary.terminate_pos))},
                {"minor", std::get<1>(summary.terminate_pos)}
            }}
        });
    }

    if (should_restore_pos)
    {
        try
        {
            DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos));
        }
        catch (...)
        {
            // Best effort restore for non-intrusive serve-mode requests.
        }
    }

    root["moduleLifetimeEventCount"] = root["moduleLifetimeEvents"].size();
    root["threadLifetimeEventCount"] = root["threadLifetimeEvents"].size();

    return root.dump();
}
