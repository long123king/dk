// dk_server_routes_session.cpp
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

std::string CDkEmbeddedServer::HandleServerStatusRoute()
{
    uint64_t request_id = ++m_request_counter;
    std::string host = GetBindHost();
    uint16_t port = GetBindPort();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"server", {
            {"running", IsRunning()},
            {"host", host},
            {"port", port},
            {"uptimeMs", GetUptimeMs()}
        }}
    };

    return root.dump();
}

std::string CDkEmbeddedServer::HandleServerStopRoute()
{
    uint64_t request_id = ++m_request_counter;

    {
        std::lock_guard<std::mutex> guard(m_mutex);
        m_running = false;
    }

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"server", {
            {"running", false},
            {"stopping", true},
            {"message", "Stop requested. Server will exit and return control to WinDbg."}
        }}
    };

    return root.dump();
}

std::string CDkEmbeddedServer::HandleEnvironmentRoute(const std::string& query)
{
    (void)query;
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    auto FormatHex = [](uint64_t v) -> std::string {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
        return ss.str();
    };

    auto EmptyList = []() -> json {
        return json::array();
    };

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available", false},
        {"isTTD", is_ttd},
        {"process", {
            {"environmentBlockAddress", ""},
            {"pebAddress", ""},
            {"ldrAddress", ""},
            {"processParametersAddress", ""},
            {"imageBaseAddress", ""}
        }},
        {"threads", json::array()},
        {"ldrLists", {
            {"inLoadOrder", EmptyList()},
            {"inMemoryOrder", EmptyList()},
            {"inInitializationOrder", EmptyList()}
        }},
        {"pebFields", json::array()},
        {"ldrFields", json::array()},
        {"processParametersFields", json::array()},
        {"structures", json::array()},
        {"notes", json::array()}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
        return root.dump();

    root["available"] = true;

    auto TryParseAddressFromText = [](const std::string& text, uint64_t& out) -> bool {
        if (text.empty()) return false;

        // Fast path: whole string is parseable numeric text.
        if (TryParseU64(TrimAsciiWhitespace(text), out) && out != 0) {
            return true;
        }

        // Fallback: extract first 0x<hex> token from display text like "Address 0x7ff6abcd0000".
        const size_t n = text.size();
        for (size_t i = 0; i + 2 < n; ++i)
        {
            if (text[i] != '0' || (text[i + 1] != 'x' && text[i + 1] != 'X'))
                continue;

            size_t j = i + 2;
            while (j < n && std::isxdigit(static_cast<unsigned char>(text[j])) != 0)
                ++j;

            if (j == i + 2)
                continue;

            const std::string token = text.substr(i, j - i);
            if (TryParseU64(token, out) && out != 0)
                return true;
        }

        return false;
    };

    auto TryGetU64 = [&](DK_MOBJ_PTR& parent, const char* key, uint64_t& out) -> bool {
        auto TryParseAddressFromTextLocal = [&](const std::string& text) -> bool {
            return TryParseAddressFromText(text, out);
        };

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
            if (child != nullptr) {
                try { out = DK_MGET_VAL<uint64_t, VT_UI8>(child); return out != 0; } catch (...) {}
                try { out = static_cast<uint64_t>(DK_MGET_VAL<DWORD, VT_UI4>(child)); return out != 0; } catch (...) {}
            }
        } catch (...) {}
        try {
            const std::string text = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(parent, key));
            if (TryParseAddressFromTextLocal(text)) return true;
        } catch (...) {}
        try {
            auto child = DK_MGET_POBJ(parent, key);
            if (child != nullptr) {
                try {
                    const std::string text = BSTR2str(DK_MGET_VAL<BSTR, VT_BSTR>(child));
                    if (TryParseAddressFromTextLocal(text)) return true;
                } catch (...) {}
            }
        } catch (...) {}
        return false;
    };

    auto TryGetString = [](DK_MOBJ_PTR& parent, const char* key, std::string& out) -> bool {
        try {
            out = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(parent, key));
            return !out.empty();
        } catch (...) {}
        try {
            auto child = DK_MGET_POBJ(parent, key);
            if (child != nullptr) {
                try {
                    out = BSTR2str(DK_MGET_VAL<BSTR, VT_BSTR>(child));
                    return !out.empty();
                } catch (...) {}
            }
        } catch (...) {}
        return false;
    };

    auto TryGetObjU64 = [&](DK_MOBJ_PTR& obj, uint64_t& out) -> bool {
        if (obj == nullptr) return false;

        auto TryParseAddressFromTextLocal = [&](const std::string& text) -> bool {
            return TryParseAddressFromText(text, out);
        };

        try { out = DK_MGET_VAL<uint64_t, VT_UI8>(obj); return out != 0; } catch (...) {}
        try { out = static_cast<uint64_t>(DK_MGET_VAL<DWORD, VT_UI4>(obj)); return out != 0; } catch (...) {}
        try {
            const std::string text = BSTR2str(DK_MGET_VAL<BSTR, VT_BSTR>(obj));
            if (TryParseAddressFromTextLocal(text)) return true;
        } catch (...) {}

        // Some model objects expose location through metadata-like keys.
        const char* addr_keys[] = {
            "Address", "ObjectAddress", "TargetLocation", "Location", "Pointer", "Ptr", "Value"
        };
        for (const auto* key : addr_keys)
        {
            try {
                out = DK_MGET_PVAL<uint64_t, VT_UI8>(obj, key);
                if (out != 0) return true;
            } catch (...) {}
            try {
                const std::string text = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(obj, key));
                if (TryParseAddressFromTextLocal(text)) return true;
            } catch (...) {}
            try {
                auto child = DK_MGET_POBJ(obj, key);
                if (child != nullptr) {
                    try { out = DK_MGET_VAL<uint64_t, VT_UI8>(child); if (out != 0) return true; } catch (...) {}
                    try { out = static_cast<uint64_t>(DK_MGET_VAL<DWORD, VT_UI4>(child)); if (out != 0) return true; } catch (...) {}
                    try {
                        const std::string text = BSTR2str(DK_MGET_VAL<BSTR, VT_BSTR>(child));
                        if (TryParseAddressFromTextLocal(text)) return true;
                    } catch (...) {}
                }
            } catch (...) {}
        }

        return false;
    };

    auto VariantTypeName = [](VARTYPE vt) -> std::string {
        switch (vt)
        {
        case VT_EMPTY: return "VT_EMPTY";
        case VT_NULL: return "VT_NULL";
        case VT_I1: return "VT_I1";
        case VT_UI1: return "VT_UI1";
        case VT_I2: return "VT_I2";
        case VT_UI2: return "VT_UI2";
        case VT_I4: return "VT_I4";
        case VT_UI4: return "VT_UI4";
        case VT_I8: return "VT_I8";
        case VT_UI8: return "VT_UI8";
        case VT_INT: return "VT_INT";
        case VT_UINT: return "VT_UINT";
        case VT_BOOL: return "VT_BOOL";
        case VT_BSTR: return "VT_BSTR";
        case VT_UNKNOWN: return "VT_UNKNOWN";
        case VT_DISPATCH: return "VT_DISPATCH";
        default: {
            std::stringstream ss;
            ss << "VT_" << std::hex << vt;
            return ss.str();
        }
        }
    };

    auto VariantToDisplay = [&](const VARIANT& v) -> json {
        json result = {
            {"value", ""},
            {"valueType", ""}
        };
        result["valueType"] = VariantTypeName(v.vt);

        std::stringstream ss;
        switch (v.vt)
        {
        case VT_BSTR:
            result["value"] = BSTR2str(v.bstrVal);
            break;
        case VT_BOOL:
            result["value"] = (v.boolVal == VARIANT_TRUE) ? "true" : "false";
            break;
        case VT_UI1:
            ss << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned int>(v.bVal);
            result["value"] = ss.str();
            result["u64"] = static_cast<uint64_t>(v.bVal);
            break;
        case VT_UI2:
            ss << "0x" << std::hex << std::setw(4) << std::setfill('0') << v.uiVal;
            result["value"] = ss.str();
            result["u64"] = static_cast<uint64_t>(v.uiVal);
            break;
        case VT_UI4:
            ss << "0x" << std::hex << std::setw(8) << std::setfill('0') << v.ulVal;
            result["value"] = ss.str();
            result["u64"] = static_cast<uint64_t>(v.ulVal);
            break;
        case VT_UI8:
            ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v.ullVal;
            result["value"] = ss.str();
            result["u64"] = static_cast<uint64_t>(v.ullVal);
            break;
        case VT_I1:
            ss << static_cast<int>(v.cVal);
            result["value"] = ss.str();
            result["i64"] = static_cast<int64_t>(v.cVal);
            break;
        case VT_I2:
            ss << v.iVal;
            result["value"] = ss.str();
            result["i64"] = static_cast<int64_t>(v.iVal);
            break;
        case VT_I4:
        case VT_INT:
            ss << v.lVal;
            result["value"] = ss.str();
            result["i64"] = static_cast<int64_t>(v.lVal);
            break;
        case VT_I8:
            ss << v.llVal;
            result["value"] = ss.str();
            result["i64"] = static_cast<int64_t>(v.llVal);
            break;
        default:
            if (v.vt == VT_EMPTY) {
                result["value"] = "(empty)";
            } else if (v.vt == VT_NULL) {
                result["value"] = "(null)";
            } else {
                ss << "<" << std::string(result["valueType"]) << ">";
                result["value"] = ss.str();
            }
            break;
        }

        return result;
    };

    auto ExtractObjectFields = [&](DK_MOBJ_PTR& obj, json& out_fields, size_t max_fields = 768) {
        if (obj == nullptr) return;
        std::vector<std::tuple<std::string, std::string, DK_MOBJ_PTR>> kvs;
        try { kvs = DK_MODEL_ACCESS->enum_keyvalues(obj); } catch (...) {}
        size_t emitted = 0;
        for (auto& kv : kvs)
        {
            if (emitted >= max_fields) {
                out_fields.push_back({
                    {"name", "..."},
                    {"kind", "Synthetic"},
                    {"value", "(truncated)"},
                    {"valueType", "note"}
                });
                break;
            }

            const auto& key_name = std::get<0>(kv);
            const auto& key_kind = std::get<1>(kv);
            auto key_obj = std::get<2>(kv);

            json field = {
                {"name", key_name},
                {"kind", key_kind},
                {"value", ""},
                {"valueType", ""}
            };

            if (key_obj != nullptr && key_kind == "Intrinsic")
            {
                VARIANT v;
                VariantInit(&v);
                HRESULT hr = key_obj->GetIntrinsicValue(&v);
                if (SUCCEEDED(hr)) {
                    auto value_json = VariantToDisplay(v);
                    field["value"] = value_json["value"];
                    field["valueType"] = value_json["valueType"];
                    if (value_json.contains("u64")) field["u64"] = value_json["u64"];
                    if (value_json.contains("i64")) field["i64"] = value_json["i64"];
                }
                VariantClear(&v);
            }
            else
            {
                field["value"] = "(" + key_kind + ")";
                field["valueType"] = key_kind;
            }

            out_fields.push_back(field);
            emitted++;
        }
    };

    struct ModuleInfo
    {
        std::string name;
        std::string path;
        uint64_t base{ 0 };
        uint64_t size{ 0 };
    };

    std::vector<ModuleInfo> module_infos;
    std::map<uint64_t, ModuleInfo> modules_by_base;
    try
    {
        auto modules_obj = DK_MGET_POBJ(proc, "Modules");
        if (modules_obj != nullptr)
        {
            auto module_entries = DK_MODEL_ACCESS->iterate(modules_obj);
            for (auto& entry : module_entries)
            {
                auto mod = std::get<1>(entry);
                if (mod == nullptr) continue;
                try
                {
                    auto info = DK_MGET_MODL(mod);
                    ModuleInfo item;
                    item.base = std::get<0>(info);
                    item.size = std::get<1>(info);
                    item.path = std::get<2>(info);
                    item.name = Basename(item.path);
                    if (item.base == 0) continue;
                    module_infos.push_back(item);
                    modules_by_base[item.base] = item;
                }
                catch (...) {}
            }
        }
    }
    catch (...) {}

    auto DecorateListLinks = [](json& arr) {
        if (!arr.is_array()) return;
        for (size_t i = 0; i < arr.size(); ++i)
        {
            arr[i]["orderIndex"] = i;
            arr[i]["prevName"] = i > 0 ? arr[i - 1]["name"] : "";
            arr[i]["nextName"] = (i + 1) < arr.size() ? arr[i + 1]["name"] : "";
        }
    };

    auto MakeModuleJson = [&](const std::string& list_name, const std::string& source, size_t index, const ModuleInfo& mod) -> json {
        return json{
            {"listName", list_name},
            {"source", source},
            {"orderIndex", index},
            {"name", mod.name},
            {"path", mod.path},
            {"base", mod.base != 0 ? FormatHex(mod.base) : ""},
            {"end", (mod.base != 0 && mod.size != 0) ? FormatHex(mod.base + mod.size) : ""},
            {"size", mod.size}
        };
    };

    DK_MOBJ_PTR proc_env;
    DK_MOBJ_PTR peb_obj;
    DK_MOBJ_PTR ldr_obj;
    DK_MOBJ_PTR proc_params_obj;
    uint64_t peb_addr = 0;
    uint64_t ldr_addr = 0;
    uint64_t proc_params_addr = 0;
    uint64_t image_base = 0;

    try { proc_env = DK_MGET_POBJ(proc, "Environment"); } catch (...) {}
    if (proc_env != nullptr)
    {
        TryGetU64(proc_env, "EnvironmentBlock", peb_addr);
        if (peb_addr == 0) TryGetU64(proc_env, "PEB", peb_addr);
        if (peb_addr == 0) TryGetU64(proc_env, "Peb", peb_addr);
        if (peb_addr == 0) TryGetU64(proc_env, "EnvironmentBlockAddress", peb_addr);
        TryGetU64(proc_env, "ImageBaseAddress", image_base);
        try { peb_obj = DK_MGET_POBJ(proc_env, "EnvironmentBlock"); } catch (...) {}
        if (peb_obj == nullptr) {
            try { peb_obj = DK_MGET_POBJ(proc_env, "PEB"); } catch (...) {}
        }
        if (peb_obj == nullptr) {
            try { peb_obj = DK_MGET_POBJ(proc_env, "Peb"); } catch (...) {}
        }

        if (peb_addr == 0 && peb_obj != nullptr) {
            TryGetObjU64(peb_obj, peb_addr);
        }
    }

    if (peb_addr == 0) {
        try { TryGetU64(proc, "Peb", peb_addr); } catch (...) {}
    }
    if (peb_addr == 0) {
        try { TryGetU64(proc, "PEB", peb_addr); } catch (...) {}
    }
    if (peb_addr == 0) {
        try { TryGetU64(proc, "EnvironmentBlock", peb_addr); } catch (...) {}
    }
    if (peb_addr == 0 && peb_obj != nullptr) {
        TryGetObjU64(peb_obj, peb_addr);
    }
    if (image_base == 0 && !module_infos.empty()) {
        image_base = module_infos.front().base;
    }

    if (peb_obj != nullptr)
    {
        TryGetU64(peb_obj, "Ldr", ldr_addr);
        if (ldr_addr == 0) TryGetU64(peb_obj, "LoaderData", ldr_addr);
        TryGetU64(peb_obj, "ProcessParameters", proc_params_addr);

        try { ldr_obj = DK_MGET_POBJ(peb_obj, "Ldr"); } catch (...) {}
        if (ldr_obj == nullptr) {
            try { ldr_obj = DK_MGET_POBJ(peb_obj, "LoaderData"); } catch (...) {}
        }
        try { proc_params_obj = DK_MGET_POBJ(peb_obj, "ProcessParameters"); } catch (...) {}
    }

    root["process"]["environmentBlockAddress"] = peb_addr != 0 ? FormatHex(peb_addr) : "";
    root["process"]["pebAddress"] = peb_addr != 0 ? FormatHex(peb_addr) : "";
    root["process"]["ldrAddress"] = ldr_addr != 0 ? FormatHex(ldr_addr) : "";
    root["process"]["processParametersAddress"] = proc_params_addr != 0 ? FormatHex(proc_params_addr) : "";
    root["process"]["imageBaseAddress"] = image_base != 0 ? FormatHex(image_base) : "";

    if (peb_addr != 0) {
        root["structures"].push_back({{"type", "PEB"}, {"address", FormatHex(peb_addr)}, {"source", "process.environment.environmentblock"}});
    }
    if (ldr_addr != 0) {
        root["structures"].push_back({{"type", "LDR"}, {"address", FormatHex(ldr_addr)}, {"source", "peb.ldr"}});
    }
    if (proc_params_addr != 0) {
        root["structures"].push_back({{"type", "ProcessParameters"}, {"address", FormatHex(proc_params_addr)}, {"source", "peb.processparameters"}});
    }

    if (peb_obj != nullptr) {
        ExtractObjectFields(peb_obj, root["pebFields"]);
    }
    if (ldr_obj != nullptr) {
        ExtractObjectFields(ldr_obj, root["ldrFields"]);
    }
    if (proc_params_obj != nullptr) {
        ExtractObjectFields(proc_params_obj, root["processParametersFields"]);
    }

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
                uint64_t teb_addr = 0;
                uint64_t stack_base = 0;
                uint64_t stack_limit = 0;
                DK_MOBJ_PTR thread_env;
                DK_MOBJ_PTR teb_obj;

                try { tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id"); } catch (...) {
                    try { tid = DK_MGET_PVAL<DWORD, VT_UI4>(thread_obj, "Id"); } catch (...) {}
                }

                try { thread_env = DK_MGET_POBJ(thread_obj, "Environment"); } catch (...) {}
                if (thread_env != nullptr)
                {
                    TryGetU64(thread_env, "EnvironmentBlock", teb_addr);
                    if (teb_addr == 0) TryGetU64(thread_env, "TEB", teb_addr);
                    TryGetU64(thread_env, "StackBase", stack_base);
                    TryGetU64(thread_env, "StackLimit", stack_limit);
                    try { teb_obj = DK_MGET_POBJ(thread_env, "EnvironmentBlock"); } catch (...) {}
                }
                if (teb_addr == 0) {
                    TryGetU64(thread_obj, "Teb", teb_addr);
                }
                if (teb_addr == 0) {
                    TryGetU64(thread_obj, "TEB", teb_addr);
                }

                json thread_json = {
                    {"threadId", tid},
                    {"environmentBlockAddress", teb_addr != 0 ? FormatHex(teb_addr) : ""},
                    {"tebAddress", teb_addr != 0 ? FormatHex(teb_addr) : ""},
                    {"stackBase", stack_base != 0 ? FormatHex(stack_base) : ""},
                    {"stackLimit", stack_limit != 0 ? FormatHex(stack_limit) : ""},
                    {"environmentFields", json::array()},
                    {"tebFields", json::array()}
                };

                if (thread_env != nullptr) {
                    ExtractObjectFields(thread_env, thread_json["environmentFields"], 256);
                }
                if (teb_obj != nullptr) {
                    ExtractObjectFields(teb_obj, thread_json["tebFields"], 512);
                }

                root["threads"].push_back(thread_json);
                if (teb_addr != 0) {
                    root["structures"].push_back({{"type", "TEB"}, {"threadId", tid}, {"address", FormatHex(teb_addr)}, {"source", "thread.environment.environmentblock"}});
                }
            }
        }
    }
    catch (...) {}

    auto TryExtractLdrList = [&](DK_MOBJ_PTR& parent, const std::vector<std::string>& keys, const std::string& list_name, json& target) -> bool {
        for (const auto& key : keys)
        {
            DK_MOBJ_PTR list_obj;
            try { list_obj = DK_MGET_POBJ(parent, key); } catch (...) {}
            if (list_obj == nullptr) continue;

            auto entries = DK_MODEL_ACCESS->iterate(list_obj);
            if (entries.empty()) continue;

            for (size_t index = 0; index < entries.size(); ++index)
            {
                auto module_obj = std::get<1>(entries[index]);
                if (module_obj == nullptr) continue;

                ModuleInfo mod;
                TryGetU64(module_obj, "DllBase", mod.base);
                if (mod.base == 0) TryGetU64(module_obj, "BaseAddress", mod.base);
                if (mod.base == 0) TryGetU64(module_obj, "Base", mod.base);
                TryGetU64(module_obj, "SizeOfImage", mod.size);
                if (mod.size == 0) TryGetU64(module_obj, "Size", mod.size);
                TryGetString(module_obj, "BaseDllName", mod.name);
                if (mod.name.empty()) TryGetString(module_obj, "Name", mod.name);
                TryGetString(module_obj, "FullDllName", mod.path);
                if (mod.path.empty()) TryGetString(module_obj, "Path", mod.path);
                if (mod.name.empty() && mod.base != 0)
                {
                    auto found = modules_by_base.find(mod.base);
                    if (found != modules_by_base.end()) {
                        mod.name = found->second.name;
                        mod.path = found->second.path;
                        if (mod.size == 0) mod.size = found->second.size;
                    }
                }
                if (mod.name.empty() && mod.base == 0) continue;
                target.push_back(MakeModuleJson(list_name, "ldr", index, mod));
            }

            if (!target.empty()) {
                DecorateListLinks(target);
                return true;
            }
        }

        return false;
    };

    bool have_load_order = false;
    bool have_memory_order = false;
    bool have_init_order = false;
    if (ldr_obj != nullptr)
    {
        have_load_order = TryExtractLdrList(ldr_obj,
            {"InLoadOrderModuleList", "LoadOrder", "InLoadOrder"},
            "InLoadOrderModuleList",
            root["ldrLists"]["inLoadOrder"]);
        have_memory_order = TryExtractLdrList(ldr_obj,
            {"InMemoryOrderModuleList", "MemoryOrder", "InMemoryOrder"},
            "InMemoryOrderModuleList",
            root["ldrLists"]["inMemoryOrder"]);
        have_init_order = TryExtractLdrList(ldr_obj,
            {"InInitializationOrderModuleList", "InitializationOrder", "InInitializationOrder"},
            "InInitializationOrderModuleList",
            root["ldrLists"]["inInitializationOrder"]);
    }

    if (!have_load_order && !module_infos.empty())
    {
        for (size_t i = 0; i < module_infos.size(); ++i)
            root["ldrLists"]["inLoadOrder"].push_back(MakeModuleJson("InLoadOrderModuleList", "fallback-modules", i, module_infos[i]));
        DecorateListLinks(root["ldrLists"]["inLoadOrder"]);
        root["notes"].push_back("InLoadOrderModuleList fell back to Process.Modules enumeration.");
    }

    if (!have_memory_order && !module_infos.empty())
    {
        auto sorted = module_infos;
        std::sort(sorted.begin(), sorted.end(), [](const ModuleInfo& lhs, const ModuleInfo& rhs) {
            return lhs.base < rhs.base;
        });
        for (size_t i = 0; i < sorted.size(); ++i)
            root["ldrLists"]["inMemoryOrder"].push_back(MakeModuleJson("InMemoryOrderModuleList", "fallback-modules", i, sorted[i]));
        DecorateListLinks(root["ldrLists"]["inMemoryOrder"]);
        root["notes"].push_back("InMemoryOrderModuleList fell back to base-address ordering.");
    }

    if (!have_init_order && !module_infos.empty())
    {
        for (size_t i = 0; i < module_infos.size(); ++i)
            root["ldrLists"]["inInitializationOrder"].push_back(MakeModuleJson("InInitializationOrderModuleList", "fallback-modules", i, module_infos[i]));
        DecorateListLinks(root["ldrLists"]["inInitializationOrder"]);
        root["notes"].push_back("InInitializationOrderModuleList fell back to Process.Modules enumeration.");
    }

    return root.dump();
}

std::string CDkEmbeddedServer::HandleCapabilitiesRoute()
{
    json root;

    // Server metadata
    root["server"] = {
        {"schemaVersion", "1.0"},
        {"name", "dk embedded server"},
        {"phase", 2},
        {"uptimeMs", std::to_string(GetUptimeMs())},
        {"requestCount", std::to_string(m_request_counter.load())},
    };

    // Session information
    json session;
    session["isTTD"] = DK_MODEL_ACCESS->isTTD();
    session["isUsermode"] = DK_MODEL_ACCESS->isUsermode();
    session["isKernelmode"] = DK_MODEL_ACCESS->isKernelmode();
    session["isDump"] = DK_MODEL_ACCESS->isDump();
    session["isLive"] = DK_MODEL_ACCESS->isLive();
    session["isNT"] = DK_MODEL_ACCESS->isNT();

    // Architecture information.
    // sizeof(size_t) reflects the host debugger's pointer size:
    //   4 on 32-bit (x86) WinDbg, 8 on 64-bit (x64/ARM64) WinDbg.
    // This is the correct value for pointer-size-sensitive dispatch
    // in WinDbg extensions, which must match the debugger's bitness.
    ULONG ptr_size = static_cast<ULONG>(sizeof(size_t));
    session["pointerSize"] = static_cast<int>(ptr_size);
    session["is64Bit"] = (ptr_size == 8);

    root["session"] = session;

    // Available routes
    json routes = json::array();
    routes.push_back("/api/server/status");
    routes.push_back("/api/server/stop");
    routes.push_back("/api/ttd/trace-info");
    routes.push_back("/api/ttd/modules");
    routes.push_back("/api/ttd/threads");
    routes.push_back("/api/ttd/events/lifetime");
    routes.push_back("/api/registers");
    routes.push_back("/api/callstack");
    routes.push_back("/api/page");
    routes.push_back("/api/page/svg");
    routes.push_back("/api/function-calls");
    routes.push_back("/api/command/execute");
    routes.push_back("/api/model");
    routes.push_back("/api/pe");
    routes.push_back("/api/strings");
    routes.push_back("/api/memory/layout");
    routes.push_back("/api/environment");
    routes.push_back("/api/capabilities");
    root["routes"] = routes;

    return root.dump();
}
