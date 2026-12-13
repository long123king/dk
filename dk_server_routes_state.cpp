// dk_server_routes_state.cpp
// Split out of dk_server.cpp. Pure code move: no logic changes.

#include "dk_server.h"
#include "dk_server_internal.h"

#include "CmdExt.h"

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

std::string CDkEmbeddedServer::HandleRegistersRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {{"isTTD", is_ttd}}},
        {"registers", json::object()},
        {"available", false}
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

    bool should_restore_pos = false;
    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    (void)SeekToQueryPosition(is_ttd, proc, query_params, original_pos, should_restore_pos);

    DK_MOBJ_PTR selected_thread;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);
            uint64_t tid = 0;
            try
            {
                tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id");
            }
            catch (...)
            {
                continue;
            }

            if (!has_requested_thread || tid == requested_thread_id)
            {
                selected_thread = thread_obj;
                requested_thread_id = tid;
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

    auto TryReadRegister = [&](const std::vector<DK_MOBJ_PTR>& roots, const std::vector<std::string>& names, uint64_t& out_val) -> bool
    {
        for (auto& root_obj : roots)
        {
            if (root_obj == nullptr)
                continue;

            for (const auto& name : names)
            {
                try
                {
                    auto reg_obj = DK_MGET_POBJ(const_cast<DK_MOBJ_PTR&>(root_obj), name);
                    if (reg_obj != nullptr && TryReadObjU64(reg_obj, out_val))
                        return true;
                }
                catch (...)
                {
                }
            }
        }
        return false;
    };

    if (selected_thread != nullptr)
    {
        root["threadId"] = requested_thread_id;

        std::vector<DK_MOBJ_PTR> reg_roots;
        auto regs_obj = DK_MGET_POBJ(selected_thread, "Registers");
        if (regs_obj != nullptr)
        {
            reg_roots.push_back(regs_obj);
            auto user_obj = DK_MGET_POBJ(regs_obj, "User");
            if (user_obj != nullptr) reg_roots.push_back(user_obj);
            auto kernel_obj = DK_MGET_POBJ(regs_obj, "Kernel");
            if (kernel_obj != nullptr) reg_roots.push_back(kernel_obj);
        }

        std::map<std::string, std::vector<std::string>> reg_aliases = {
            {"rax", {"rax", "Rax", "RAX"}},
            {"rbx", {"rbx", "Rbx", "RBX"}},
            {"rcx", {"rcx", "Rcx", "RCX"}},
            {"rdx", {"rdx", "Rdx", "RDX"}},
            {"rsi", {"rsi", "Rsi", "RSI"}},
            {"rdi", {"rdi", "Rdi", "RDI"}},
            {"rbp", {"rbp", "Rbp", "RBP"}},
            {"rsp", {"rsp", "Rsp", "RSP"}},
            {"rip", {"rip", "Rip", "RIP", "pc", "Pc", "IP"}},
            {"r8", {"r8", "R8"}},
            {"r9", {"r9", "R9"}},
            {"r10", {"r10", "R10"}},
            {"r11", {"r11", "R11"}},
            {"r12", {"r12", "R12"}},
            {"r13", {"r13", "R13"}},
            {"r14", {"r14", "R14"}},
            {"r15", {"r15", "R15"}}
        };

        for (const auto& kv : reg_aliases)
        {
            uint64_t reg_value = 0;
            if (TryReadRegister(reg_roots, kv.second, reg_value))
                root["registers"][kv.first] = FormatHexU64(reg_value);
        }

        // Fallback RIP/RSP from top frame attributes when direct register access is unavailable.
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
                        try
                        {
                            if (!root["registers"].contains("rip"))
                            {
                                uint64_t rip = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "InstructionOffset");
                                root["registers"]["rip"] = FormatHexU64(rip);
                            }
                        }
                        catch (...) {}

                        try
                        {
                            if (!root["registers"].contains("rsp"))
                            {
                                uint64_t rsp = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "StackOffset");
                                root["registers"]["rsp"] = FormatHexU64(rsp);
                            }
                        }
                        catch (...) {}
                    }
                }
            }
        }

        root["available"] = !root["registers"].empty();
    }

    if (should_restore_pos)
    {
        try
        {
            DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos));
        }
        catch (...)
        {
        }
    }

    return root.dump();
}

std::string CDkEmbeddedServer::HandleCallstackRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;
    bool is_ttd = DK_MODEL_ACCESS->isTTD();

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"trace", {{"isTTD", is_ttd}}},
        {"frames", json::array()},
        {"available", false}
    };

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (proc == nullptr)
    {
        root["frameCount"] = 0;
        return root.dump();
    }

    auto query_params = ParseQueryParams(query);

    uint64_t requested_thread_id = 0;
    bool has_requested_thread = false;
    auto it_thread = query_params.find("thread_id");
    if (it_thread == query_params.end())
        it_thread = query_params.find("threadId");
    if (it_thread != query_params.end())
        has_requested_thread = TryParseU64(it_thread->second, requested_thread_id);

    bool should_restore_pos = false;
    std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
    (void)SeekToQueryPosition(is_ttd, proc, query_params, original_pos, should_restore_pos);

    DK_MOBJ_PTR selected_thread;
    auto threads_obj = DK_MGET_POBJ(proc, "Threads");
    if (threads_obj != nullptr)
    {
        auto threads = DK_MODEL_ACCESS->iterate(threads_obj);
        for (auto& thread_entry : threads)
        {
            auto thread_obj = std::get<1>(thread_entry);
            uint64_t tid = 0;
            try
            {
                tid = DK_MGET_PVAL<uint64_t, VT_UI8>(thread_obj, "Id");
            }
            catch (...)
            {
                continue;
            }

            if (!has_requested_thread || tid == requested_thread_id)
            {
                selected_thread = thread_obj;
                requested_thread_id = tid;
                has_requested_thread = true;
                break;
            }
        }
    }

    if (selected_thread == nullptr)
        selected_thread = DK_MODEL_ACCESS->get_current_thread();

    if (selected_thread != nullptr)
    {
        root["threadId"] = requested_thread_id;

        auto stack_obj = DK_MGET_POBJ(selected_thread, "Stack");
        auto frames_obj = stack_obj != nullptr ? DK_MGET_POBJ(stack_obj, "Frames") : DK_MOBJ_PTR{};
        if (frames_obj != nullptr)
        {
            auto frames = DK_MODEL_ACCESS->iterate(frames_obj);
            for (auto& frame_entry : frames)
            {
                auto frame_obj = std::get<1>(frame_entry);
                auto frame_attrs = DK_MGET_POBJ(frame_obj, "Attributes");
                if (frame_attrs == nullptr)
                    continue;

                uint64_t frame_number = 0;
                uint64_t insn_ptr = 0;
                uint64_t return_ptr = 0;
                uint64_t frame_ptr = 0;
                uint64_t stack_ptr = 0;

                try { frame_number = DK_MGET_PVAL<DWORD, VT_UI4>(frame_attrs, "FrameNumber"); } catch (...) {}
                try { insn_ptr = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "InstructionOffset"); } catch (...) {}
                try { return_ptr = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "ReturnOffset"); } catch (...) {}
                try { frame_ptr = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "FrameOffset"); } catch (...) {}
                try { stack_ptr = DK_MGET_PVAL<uint64_t, VT_UI8>(frame_attrs, "StackOffset"); } catch (...) {}

                auto sym = EXT_F_Addr2Sym(insn_ptr);
                root["frames"].push_back({
                    {"frameNumber", frame_number},
                    {"instructionOffset", insn_ptr},
                    {"returnOffset", return_ptr},
                    {"frameOffset", frame_ptr},
                    {"stackOffset", stack_ptr},
                    {"function", std::get<0>(sym)},
                    {"displacement", std::get<1>(sym)}
                });
            }
        }

        root["frameCount"] = root["frames"].size();
        root["available"] = root["frameCount"].get<size_t>() > 0;
    }
    else
    {
        root["frameCount"] = 0;
    }

    if (should_restore_pos)
    {
        try
        {
            DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos));
        }
        catch (...)
        {
        }
    }

    return root.dump();
}

std::string CDkEmbeddedServer::HandleCommandRoute(const std::string& query, const std::string& body)
{
    uint64_t request_id = ++m_request_counter;
    uint64_t start_time_ms = NowMs();

    auto params = ParseQueryParams(query);
    std::string command;

    // For POST requests, try to parse the JSON body for the command
    if (!body.empty())
    {
        try
        {
            auto body_json = json::parse(body);
            auto cmd_iter = body_json.find("command");
            if (cmd_iter != body_json.end() && cmd_iter->is_string())
                command = cmd_iter->get<std::string>();
        }
        catch (...)
        {
            // If JSON parsing fails, fall back to query params
        }
    }

    if (command.empty())
    {
        auto command_iter = params.find("command");
        if (command_iter != params.end())
            command = command_iter->second;
    }

    if (command.empty())
    {
        auto alias_iter = params.find("cmd");
        if (alias_iter != params.end())
            command = alias_iter->second;
    }

    // Parse optional timeoutMs (for documentation/client-side use;
    // the underlying execute_cmd is blocking and cannot be interrupted
    // from the same thread, so the server records the intent but the
    // actual timeout enforcement happens at the HTTP/MCP layer.)
    uint64_t timeout_ms = 0;
    {
        auto it = params.find("timeoutMs");
        if (it == params.end())
            it = params.find("timeout");
        if (it != params.end())
        {
            uint64_t parsed = 0;
            if (TryParseU64(it->second, parsed) && parsed > 0)
                timeout_ms = parsed;
        }
    }

    auto lines = command.empty()
        ? std::vector<std::string>{}
        : DK_MODEL_ACCESS->execute_cmd(command);
    auto sanitized_lines = SanitizeCommandOutputLines(lines);

    uint64_t elapsed_ms = NowMs() - start_time_ms;

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"command", {
            {"input", command},
            {"lineCount", sanitized_lines.size()},
            {"lines", sanitized_lines},
            {"output", JoinLines(sanitized_lines)}
        }},
        {"timing", {
            {"elapsedMs", elapsed_ms}
        }}
    };

    if (timeout_ms > 0)
        root["timing"]["timeoutMs"] = timeout_ms;

    if (command.empty())
    {
        root["command"]["message"] = "Query parameter 'command' is required.";
    }

    return root.dump();
}

std::string CDkEmbeddedServer::HandleModelRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;

    auto params = ParseQueryParams(query);

    auto ReadParam = [&](const std::initializer_list<const char*>& keys, const std::string& fallback = "") -> std::string {
        for (const auto* key : keys)
        {
            auto it = params.find(key);
            if (it != params.end())
            {
                std::string value = TrimAsciiWhitespace(it->second);
                if (!value.empty())
                    return value;
            }
        }
        return fallback;
    };

    auto ToLower = [](std::string text) -> std::string {
        std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return text;
    };

    auto ParseBool = [&](const std::string& value, bool fallback) -> bool {
        if (value.empty()) return fallback;
        const std::string lower = ToLower(value);
        if (lower == "1" || lower == "true" || lower == "yes" || lower == "on") return true;
        if (lower == "0" || lower == "false" || lower == "no" || lower == "off") return false;
        return fallback;
    };

    auto FormatHex = [](uint64_t value) -> std::string {
        std::ostringstream stream;
        stream << "0x" << std::hex << std::nouppercase << value;
        return stream.str();
    };

    auto VarTypeName = [](VARTYPE vt) -> std::string {
        switch (vt)
        {
        case VT_EMPTY: return "EMPTY";
        case VT_NULL: return "NULL";
        case VT_I1: return "I1";
        case VT_I2: return "I2";
        case VT_I4: return "I4";
        case VT_I8: return "I8";
        case VT_UI1: return "UI1";
        case VT_UI2: return "UI2";
        case VT_UI4: return "UI4";
        case VT_UI8: return "UI8";
        case VT_INT: return "INT";
        case VT_UINT: return "UINT";
        case VT_BOOL: return "BOOL";
        case VT_BSTR: return "BSTR";
        case VT_R4: return "R4";
        case VT_R8: return "R8";
        case VT_UNKNOWN: return "UNKNOWN";
        case VT_DISPATCH: return "DISPATCH";
        default:
            {
                std::ostringstream stream;
                stream << "VT(" << vt << ")";
                return stream.str();
            }
        }
    };

    auto VariantToString = [&](VARIANT& value) -> std::string {
        std::ostringstream stream;
        switch (value.vt)
        {
        case VT_EMPTY:
            return "";
        case VT_NULL:
            return "null";
        case VT_BOOL:
            return value.boolVal == VARIANT_TRUE ? "true" : "false";
        case VT_UI1:
            stream << static_cast<unsigned int>(value.bVal);
            return stream.str();
        case VT_UI2:
            stream << value.uiVal;
            return stream.str();
        case VT_UI4:
            stream << value.ulVal << " (" << FormatHex(value.ulVal) << ")";
            return stream.str();
        case VT_UI8:
            stream << value.ullVal << " (" << FormatHex(value.ullVal) << ")";
            return stream.str();
        case VT_I1:
            stream << static_cast<int>(value.cVal);
            return stream.str();
        case VT_I2:
            stream << value.iVal;
            return stream.str();
        case VT_I4:
        case VT_INT:
            stream << value.intVal;
            return stream.str();
        case VT_I8:
            stream << value.llVal;
            return stream.str();
        case VT_UINT:
            stream << value.uintVal;
            return stream.str();
        case VT_R4:
            stream << value.fltVal;
            return stream.str();
        case VT_R8:
            stream << value.dblVal;
            return stream.str();
        case VT_BSTR:
            return BSTR2str(value.bstrVal);
        default:
            return VarTypeName(value.vt);
        }
    };

    auto KindToString = [](ModelObjectKind kind) -> std::string {
        auto it = CModelAccess::s_map_kind_name.find(kind);
        if (it != CModelAccess::s_map_kind_name.end())
            return it->second;
        return "Unknown";
    };

    auto expr = ReadParam({ "expr", "expression", "path", "query" }, "@$cursession");
    auto trimmed_expr = TrimAsciiWhitespace(expr);

    uint64_t depth = 2;
    auto depth_text = ReadParam({ "depth", "r" }, "");
    if (!depth_text.empty())
    {
        uint64_t parsed = 0;
        if (TryParseU64(depth_text, parsed))
            depth = std::min<uint64_t>(8, parsed);
    }

    auto BuildPropertyPath = [](const std::string& parent, const std::string& child) -> std::string {
        if (parent.empty()) return child;
        if (child.empty()) return parent;
        return parent + "." + child;
    };

    auto SplitMethodPath = [](const std::string& fullPath) -> std::pair<std::string, std::string> {
        int bracket_depth = 0;
        for (int i = static_cast<int>(fullPath.size()) - 1; i >= 0; --i)
        {
            const char ch = fullPath[static_cast<size_t>(i)];
            if (ch == ']')
            {
                ++bracket_depth;
                continue;
            }
            if (ch == '[')
            {
                --bracket_depth;
                continue;
            }
            if (ch == '.' && bracket_depth == 0)
            {
                return { fullPath.substr(0, static_cast<size_t>(i)), fullPath.substr(static_cast<size_t>(i + 1)) };
            }
        }
        return { "", fullPath };
    };

    auto ParseArgList = [&](const std::string& text) -> std::vector<std::string> {
        std::vector<std::string> args;
        std::string current;
        bool in_quotes = false;
        char quote_char = '\0';

        auto PushCurrent = [&]() {
            const std::string trimmed = TrimAsciiWhitespace(current);
            if (!trimmed.empty())
                args.push_back(trimmed);
            current.clear();
        };

        for (size_t i = 0; i < text.size(); ++i)
        {
            const char ch = text[i];
            if ((ch == '"' || ch == '\'') && (i == 0 || text[i - 1] != '\\'))
            {
                if (!in_quotes)
                {
                    in_quotes = true;
                    quote_char = ch;
                    continue;
                }
                if (quote_char == ch)
                {
                    in_quotes = false;
                    quote_char = '\0';
                    continue;
                }
            }

            if (!in_quotes && ch == ',')
            {
                PushCurrent();
                continue;
            }

            current.push_back(ch);
        }

        PushCurrent();

        return args;
    };

    auto ParseInvocationExpression = [&](const std::string& expression, std::string& method_path, std::vector<std::string>& args) -> bool {
        method_path.clear();
        args.clear();

        const std::string trimmed = TrimAsciiWhitespace(expression);
        if (trimmed.size() < 3 || trimmed.back() != ')')
            return false;

        const size_t open_paren = trimmed.find_last_of('(');
        if (open_paren == std::string::npos || open_paren == 0)
            return false;

        method_path = TrimAsciiWhitespace(trimmed.substr(0, open_paren));
        if (method_path.empty())
            return false;

        const std::string arg_text = trimmed.substr(open_paren + 1, trimmed.size() - open_paren - 2);
        args = ParseArgList(arg_text);
        return true;
    };

    auto ResolveRelative = [&](DK_MOBJ_PTR root, const std::string& relativePath) -> DK_MOBJ_PTR {
        if (root == nullptr)
            return nullptr;
        if (relativePath.empty())
            return root;
        return DK_MODEL_ACCESS->get_pobj_tree(root, relativePath);
    };

    auto ResolveModelObject = [&](const std::string& expression) -> DK_MOBJ_PTR {
        const std::string trimmed = TrimAsciiWhitespace(expression);
        if (trimmed.empty())
            return nullptr;

        if (trimmed == "@$cursession")
            return DK_MODEL_ACCESS->get_current_session();
        if (trimmed.rfind("@$cursession.", 0) == 0)
            return ResolveRelative(DK_MODEL_ACCESS->get_current_session(), trimmed.substr(13));

        if (trimmed == "@$curprocess")
            return DK_MODEL_ACCESS->get_current_process();
        if (trimmed.rfind("@$curprocess.", 0) == 0)
            return ResolveRelative(DK_MODEL_ACCESS->get_current_process(), trimmed.substr(13));

        if (trimmed == "@$curthread")
            return DK_MODEL_ACCESS->get_current_thread();
        if (trimmed.rfind("@$curthread.", 0) == 0)
            return ResolveRelative(DK_MODEL_ACCESS->get_current_thread(), trimmed.substr(12));

        if (trimmed == "@$curstack")
            return DK_MODEL_ACCESS->get_current_stack();
        if (trimmed.rfind("@$curstack.", 0) == 0)
            return ResolveRelative(DK_MODEL_ACCESS->get_current_stack(), trimmed.substr(11));

        if (trimmed == "@$curframe")
            return DK_MODEL_ACCESS->get_current_frame();
        if (trimmed.rfind("@$curframe.", 0) == 0)
            return ResolveRelative(DK_MODEL_ACCESS->get_current_frame(), trimmed.substr(11));

        auto named = DK_MODEL_ACCESS->path2mobj(trimmed);
        if (named != nullptr)
            return named;

        return DK_MODEL_ACCESS->get_mobj_tree(trimmed);
    };

    auto SummarizeObject = [&](const std::string& path, const std::string& label, DK_MOBJ_PTR object) -> json {
        json summary = {
            {"label", label},
            {"path", path},
            {"kind", "Unavailable"},
            {"value", ""},
            {"valueType", ""},
            {"address", ""},
            {"display", "Unavailable"},
            {"browsable", object != nullptr}
        };

        if (object == nullptr)
        {
            summary["error"] = "Object unavailable";
            return summary;
        }

        summary["kind"] = KindToString(DK_MODEL_ACCESS->get_kind(object));

        Location location = {};
        if (SUCCEEDED(object->GetLocation(&location)) && location.Offset != 0)
            summary["address"] = FormatHex(location.Offset);

        VARIANT intrinsic = {};
        VariantInit(&intrinsic);
        if (SUCCEEDED(object->GetIntrinsicValue(&intrinsic)))
        {
            summary["valueType"] = VarTypeName(intrinsic.vt);
            summary["value"] = VariantToString(intrinsic);
            VariantClear(&intrinsic);
        }

        const std::string value = summary["value"].get<std::string>();
        const std::string address = summary["address"].get<std::string>();
        if (!value.empty())
            summary["display"] = value;
        else if (!address.empty())
            summary["display"] = address;
        else
            summary["display"] = summary["kind"];

        return summary;
    };

    json roots = json::array({
        "Debugger",
        "Debugger.Sessions",
        "@$cursession",
        "@$cursession.Processes",
        "@$curprocess",
        "@$curprocess.Threads",
        "@$curprocess.Modules",
        "@$curthread",
        "@$curstack",
        "@$curframe"
    });

    json snippets = json::array({
        { {"label", "List Sessions"}, {"expr", "Debugger.Sessions"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Session"}, {"expr", "@$cursession"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Session Processes"}, {"expr", "@$cursession.Processes"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Process"}, {"expr", "@$curprocess"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Thread"}, {"expr", "@$curthread"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Process Threads"}, {"expr", "@$curprocess.Threads"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Process Modules"}, {"expr", "@$curprocess.Modules"}, {"mode", "browse"}, {"depth", 2} },
        { {"label", "Current Stack"}, {"expr", "@$curstack"}, {"mode", "browse"}, {"depth", 1} },
        { {"label", "Current Frame"}, {"expr", "@$curframe"}, {"mode", "browse"}, {"depth", 1} },
        { {"label", "Process Memory"}, {"expr", "@$curprocess.Memory"}, {"mode", "browse"}, {"depth", 2} }
    });

    json notes = json::array({
        "Model Explorer uses direct model-object access and collection traversal. It no longer relies on dx text rendering.",
        "Prefer @$cursession / @$curprocess / @$curthread over Debugger.Sessions[0].Processes[0] style indexing. Indexed collections can be unavailable for some targets and may raise 0x8000000b.",
        "Invoke methods with expression syntax: <path.to.Method>() or <path.to.Method>(arg1, \"arg2\", true)."
    });

    const bool explicit_invoke = ParseBool(ReadParam({ "invoke" }, ""), false);
    const std::vector<std::string> explicit_args = ParseArgList(ReadParam({ "args" }, ""));

    json model = {
        {"expression", trimmed_expr},
        {"depth", depth},
        {"available", false},
        {"invocation", {
            {"requested", false},
            {"target", ""},
            {"args", json::array()},
            {"succeeded", false}
        }},
        {"roots", roots},
        {"snippets", snippets},
        {"notes", notes},
        {"summary", nullptr},
        {"properties", json::array()},
        {"items", json::array()},
        {"limits", {
            {"propertyLimit", 64},
            {"itemLimit", 64}
        }}
    };

    if (trimmed_expr.empty())
    {
        model["error"] = "Expression is required.";
    }
    else if (trimmed_expr.rfind("dx ", 0) == 0 || trimmed_expr.rfind("dx\t", 0) == 0)
    {
        model["error"] = "Model Explorer accepts model paths and aliases only, not raw dx commands.";
    }
    else
    {
        bool invocation_requested = false;
        std::string invocation_target = trimmed_expr;
        std::vector<std::string> invocation_args;

        if (ParseInvocationExpression(trimmed_expr, invocation_target, invocation_args))
        {
            invocation_requested = true;
        }
        else if (explicit_invoke)
        {
            invocation_requested = true;
            invocation_target = trimmed_expr;
            invocation_args = explicit_args;
        }

        model["invocation"]["requested"] = invocation_requested;
        model["invocation"]["target"] = invocation_target;
        model["invocation"]["args"] = invocation_args;

        DK_MOBJ_PTR object = nullptr;

        if (invocation_requested)
        {
            auto method_object = ResolveModelObject(invocation_target);
            if (method_object == nullptr)
            {
                model["error"] = "Unable to resolve method path in the current debugging context.";
            }
            else
            {
                std::vector<DK_MOBJ_PTR> arg_objects;
                bool args_ok = true;
                for (const auto& arg : invocation_args)
                {
                    const std::string raw_arg = TrimAsciiWhitespace(arg);

                    auto CreateStringArg = [&](std::string value) -> DK_MOBJ_PTR {
                        return DK_MODEL_ACCESS->create_str_intrinsic_obj(value);
                    };

                    auto ParseSignedI64 = [](const std::string& value, int64_t& out) -> bool {
                        if (value.empty())
                            return false;
                        char* end_ptr = nullptr;
                        const long long parsed = std::strtoll(value.c_str(), &end_ptr, 0);
                        if (end_ptr == value.c_str() || (end_ptr != nullptr && *end_ptr != '\0'))
                            return false;
                        out = static_cast<int64_t>(parsed);
                        return true;
                    };

                    DK_MOBJ_PTR arg_obj;
                    if (raw_arg.size() >= 2 && ((raw_arg.front() == '"' && raw_arg.back() == '"') || (raw_arg.front() == '\'' && raw_arg.back() == '\'')))
                    {
                        arg_obj = CreateStringArg(raw_arg.substr(1, raw_arg.size() - 2));
                    }
                    else
                    {
                        const std::string lower = ToLower(raw_arg);
                        if (lower == "true" || lower == "false")
                        {
                            arg_obj = DK_MODEL_ACCESS->create_bool_intrinsic_obj(lower == "true");
                        }
                        else
                        {
                            uint64_t unsigned_val = 0;
                            int64_t signed_val = 0;
                            if (TryParseU64(raw_arg, unsigned_val))
                            {
                                arg_obj = DK_MODEL_ACCESS->create_u64_intrinsic_obj(unsigned_val);
                            }
                            else if (ParseSignedI64(raw_arg, signed_val))
                            {
                                arg_obj = DK_MODEL_ACCESS->create_i64_intrinsic_obj(signed_val);
                            }
                            else
                            {
                                arg_obj = CreateStringArg(raw_arg);
                            }
                        }
                    }

                    if (arg_obj == nullptr)
                    {
                        args_ok = false;
                        break;
                    }
                    arg_objects.push_back(arg_obj);
                }

                if (!args_ok)
                {
                    model["error"] = "Failed to build invocation argument objects.";
                }
                else
                {
                    auto path_parts = SplitMethodPath(invocation_target);
                    DK_MOBJ_PTR context_object = path_parts.first.empty()
                        ? method_object
                        : ResolveModelObject(path_parts.first);
                    if (context_object == nullptr)
                        context_object = method_object;

                    auto call_result = DK_MODEL_ACCESS->call(method_object, context_object, arg_objects);
                    if (call_result == nullptr)
                    {
                        model["error"] = "Method invocation failed. Verify method path, context, and parameter types.";
                    }
                    else
                    {
                        object = call_result;
                        model["invocation"]["succeeded"] = true;
                        model["notes"].push_back("Method invoked through direct model-method call.");
                    }
                }
            }
        }
        else
        {
            object = ResolveModelObject(trimmed_expr);
        }

        if (object == nullptr)
        {
            if (!model.contains("error"))
                model["error"] = "Unable to resolve model path in the current debugging context.";
        }
        else
        {
            auto property_entries = DK_MODEL_ACCESS->enum_keys(object);
            auto item_entries = DK_MODEL_ACCESS->iterate(object);

            const std::string summary_path = invocation_requested
                ? (invocation_target + "()")
                : trimmed_expr;

            model["available"] = true;
            model["summary"] = SummarizeObject(summary_path, summary_path, object);
            model["summary"]["propertyCount"] = property_entries.size();
            model["summary"]["itemCount"] = item_entries.size();

            if (depth > 0)
            {
                const size_t property_limit = 64;
                const size_t item_limit = 64;

                size_t property_count = 0;
                for (auto& entry : property_entries)
                {
                    if (property_count++ >= property_limit)
                        break;

                    const std::string name = std::get<0>(entry);
                    const std::string path = BuildPropertyPath(summary_path, name);
                    json summary = SummarizeObject(path, name, std::get<2>(entry));
                    summary["declaredKind"] = std::get<1>(entry);
                    model["properties"].push_back(summary);
                }

                size_t item_count = 0;
                for (auto& entry : item_entries)
                {
                    if (item_count++ >= item_limit)
                        break;

                    const uint64_t index = std::get<0>(entry);
                    std::ostringstream label;
                    label << "[" << index << "]";
                    std::ostringstream path;
                    path << summary_path << "[" << index << "]";
                    json summary = SummarizeObject(path.str(), label.str(), std::get<1>(entry));
                    summary["index"] = index;
                    model["items"].push_back(summary);
                }

                if (property_entries.size() > property_limit)
                {
                    std::ostringstream message;
                    message << "Properties truncated to first " << property_limit << " entries.";
                    model["notes"].push_back(message.str());
                }

                if (item_entries.size() > item_limit)
                {
                    std::ostringstream message;
                    message << "Collection items truncated to first " << item_limit << " entries.";
                    model["notes"].push_back(message.str());
                }
            }
        }
    }

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"model", model}
    };

    return root.dump();
}
