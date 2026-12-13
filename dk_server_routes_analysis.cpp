// dk_server_routes_analysis.cpp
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

std::string CDkEmbeddedServer::HandlePeRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;

    auto FormatHex = [](uint64_t value) -> std::string {
        std::ostringstream stream;
        stream << "0x" << std::hex << std::nouppercase << value;
        return stream.str();
    };

    auto FormatHex32 = [](uint32_t value) -> std::string {
        std::ostringstream stream;
        stream << "0x" << std::hex << std::nouppercase << value;
        return stream.str();
    };

    auto ReadVirtualExact = [](uint64_t address, void* buffer, size_t size) -> bool {
        ULONG bytes_read = 0;
        if (address == 0 || buffer == nullptr || size == 0)
            return false;
        if (EXT_D_IDebugDataSpaces == nullptr)
            return false;
        HRESULT hr = EXT_D_IDebugDataSpaces->ReadVirtual(address, buffer, static_cast<ULONG>(size), &bytes_read);
        return SUCCEEDED(hr) && bytes_read == size;
    };

    auto ReadString = [&](uint64_t address, size_t max_len = 260) -> std::string {
        std::string out;
        if (address == 0 || max_len == 0)
            return out;
        out.reserve(max_len);
        for (size_t i = 0; i < max_len; ++i)
        {
            char ch = 0;
            if (!ReadVirtualExact(address + i, &ch, sizeof(ch)))
                break;
            if (ch == '\0')
                break;
            out.push_back(ch);
        }
        return out;
    };

    const char* directory_names[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {
        "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "ARCHITECTURE",
        "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED"
    };

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available", false},
        {"imageBase", ""},
        {"moduleName", ""},
        {"architecture", ""},
        {"headers", {
            {"dos", nullptr},
            {"nt", nullptr}
        }},
        {"sections", json::array()},
        {"dataDirectories", json::array()},
        {"imports", json::array()},
        {"exports", nullptr},
        {"relationships", json::array()},
        {"notes", json::array()}
    };

    uint64_t image_base = 0;
    auto params = ParseQueryParams(query);
    auto image_it = params.find("imageBase");
    if (image_it != params.end()) {
        TryParseU64(TrimAsciiWhitespace(image_it->second), image_base);
    }
    if (image_base == 0) {
        auto address_it = params.find("address");
        if (address_it != params.end()) {
            TryParseU64(TrimAsciiWhitespace(address_it->second), image_base);
        }
    }

    auto proc = DK_MODEL_ACCESS->get_current_process();
    if (image_base == 0 && proc != nullptr)
    {
        try { image_base = DK_MGET_PVAL<uint64_t, VT_UI8>(proc, "ImageBaseAddress"); } catch (...) {}
        if (image_base == 0)
        {
            try {
                auto env = DK_MGET_POBJ(proc, "Environment");
                if (env != nullptr) {
                    try { image_base = DK_MGET_PVAL<uint64_t, VT_UI8>(env, "ImageBaseAddress"); } catch (...) {}
                }
            } catch (...) {}
        }
        if (image_base == 0)
        {
            try {
                auto modules = DK_MGET_POBJ(proc, "Modules");
                if (modules != nullptr)
                {
                    auto first = DK_MODEL_ACCESS->at(modules, 0);
                    if (first != nullptr)
                    {
                        try { image_base = DK_MGET_PVAL<uint64_t, VT_UI8>(first, "BaseAddress"); } catch (...) {}
                        if (image_base == 0) {
                            try { image_base = DK_MGET_PVAL<uint64_t, VT_UI8>(first, "Address"); } catch (...) {}
                        }
                        try { root["moduleName"] = BSTR2str(DK_MGET_PVAL<BSTR, VT_BSTR>(first, "Name")); } catch (...) {}
                    }
                }
            } catch (...) {}
        }
    }

    if (image_base == 0)
    {
        root["notes"].push_back("Unable to resolve image base for current process.");
        return root.dump();
    }

    IMAGE_DOS_HEADER dos = {};
    if (!ReadVirtualExact(image_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        root["notes"].push_back("Image base does not point to a valid IMAGE_DOS_HEADER.");
        return root.dump();
    }

    uint64_t nt_address = image_base + static_cast<uint32_t>(dos.e_lfanew);
    DWORD nt_signature = 0;
    if (!ReadVirtualExact(nt_address, &nt_signature, sizeof(nt_signature)) || nt_signature != IMAGE_NT_SIGNATURE)
    {
        root["notes"].push_back("IMAGE_NT_HEADERS signature is invalid.");
        return root.dump();
    }

    IMAGE_FILE_HEADER file_header = {};
    if (!ReadVirtualExact(nt_address + sizeof(DWORD), &file_header, sizeof(file_header)))
    {
        root["notes"].push_back("Unable to read IMAGE_FILE_HEADER.");
        return root.dump();
    }

    WORD optional_magic = 0;
    if (!ReadVirtualExact(nt_address + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER), &optional_magic, sizeof(optional_magic)))
    {
        root["notes"].push_back("Unable to read IMAGE_OPTIONAL_HEADER magic.");
        return root.dump();
    }

    bool is_64 = optional_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    IMAGE_OPTIONAL_HEADER64 optional64 = {};
    IMAGE_OPTIONAL_HEADER32 optional32 = {};
    uint32_t size_of_headers = 0;
    uint32_t size_of_image = 0;
    uint32_t address_of_entry_point = 0;
    uint64_t image_base_from_optional = image_base;

    if (is_64)
    {
        IMAGE_NT_HEADERS64 nt64 = {};
        if (!ReadVirtualExact(nt_address, &nt64, sizeof(nt64)))
        {
            root["notes"].push_back("Unable to read IMAGE_NT_HEADERS64.");
            return root.dump();
        }
        optional64 = nt64.OptionalHeader;
        size_of_headers = nt64.OptionalHeader.SizeOfHeaders;
        size_of_image = nt64.OptionalHeader.SizeOfImage;
        address_of_entry_point = nt64.OptionalHeader.AddressOfEntryPoint;
        image_base_from_optional = nt64.OptionalHeader.ImageBase;
        root["architecture"] = "x64";
    }
    else
    {
        IMAGE_NT_HEADERS32 nt32 = {};
        if (!ReadVirtualExact(nt_address, &nt32, sizeof(nt32)))
        {
            root["notes"].push_back("Unable to read IMAGE_NT_HEADERS32.");
            return root.dump();
        }
        optional32 = nt32.OptionalHeader;
        size_of_headers = nt32.OptionalHeader.SizeOfHeaders;
        size_of_image = nt32.OptionalHeader.SizeOfImage;
        address_of_entry_point = nt32.OptionalHeader.AddressOfEntryPoint;
        image_base_from_optional = nt32.OptionalHeader.ImageBase;
        root["architecture"] = "x86";
    }

    root["available"] = true;
    root["imageBase"] = FormatHex(image_base);

    root["headers"]["dos"] = {
        {"id", "dos"},
        {"name", "IMAGE_DOS_HEADER"},
        {"address", FormatHex(image_base)},
        {"size", sizeof(IMAGE_DOS_HEADER)},
        {"fields", json::array({
            json{{"name", "e_magic"}, {"value", FormatHex32(dos.e_magic)}},
            json{{"name", "e_lfanew"}, {"value", FormatHex32(static_cast<uint32_t>(dos.e_lfanew))}},
            json{{"name", "ntHeaderAddress"}, {"value", FormatHex(nt_address)}}
        })}
    };

    root["headers"]["nt"] = {
        {"id", "nt"},
        {"name", is_64 ? "IMAGE_NT_HEADERS64" : "IMAGE_NT_HEADERS32"},
        {"address", FormatHex(nt_address)},
        {"size", is_64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32)},
        {"fields", json::array({
            json{{"name", "Signature"}, {"value", FormatHex32(nt_signature)}},
            json{{"name", "Machine"}, {"value", FormatHex32(file_header.Machine)}},
            json{{"name", "NumberOfSections"}, {"value", std::to_string(file_header.NumberOfSections)}},
            json{{"name", "TimeDateStamp"}, {"value", FormatHex32(file_header.TimeDateStamp)}},
            json{{"name", "Characteristics"}, {"value", FormatHex32(file_header.Characteristics)}},
            json{{"name", "AddressOfEntryPoint"}, {"value", FormatHex32(address_of_entry_point)}},
            json{{"name", "ImageBase"}, {"value", FormatHex(image_base_from_optional)}},
            json{{"name", "SizeOfImage"}, {"value", FormatHex32(size_of_image)}},
            json{{"name", "SizeOfHeaders"}, {"value", FormatHex32(size_of_headers)}}
        })}
    };

    uint64_t section_address = nt_address + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + file_header.SizeOfOptionalHeader;
    for (uint32_t i = 0; i < file_header.NumberOfSections; ++i)
    {
        IMAGE_SECTION_HEADER section = {};
        if (!ReadVirtualExact(section_address + (i * sizeof(IMAGE_SECTION_HEADER)), &section, sizeof(section)))
            break;
        std::string name(reinterpret_cast<const char*>(section.Name), reinterpret_cast<const char*>(section.Name) + 8);
        size_t zero = name.find('\0');
        if (zero != std::string::npos) name.resize(zero);

        root["sections"].push_back({
            {"name", name},
            {"virtualAddress", FormatHex32(section.VirtualAddress)},
            {"virtualSize", FormatHex32(section.Misc.VirtualSize)},
            {"rawSize", FormatHex32(section.SizeOfRawData)},
            {"characteristics", FormatHex32(section.Characteristics)},
            {"address", FormatHex(image_base + section.VirtualAddress)}
        });
    }

    const IMAGE_DATA_DIRECTORY* directories = is_64 ? optional64.DataDirectory : optional32.DataDirectory;
    for (int i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i)
    {
        const auto& dir = directories[i];
        json entry = {
            {"id", std::string("dir-") + std::to_string(i)},
            {"index", i},
            {"name", directory_names[i]},
            {"virtualAddress", FormatHex32(dir.VirtualAddress)},
            {"size", FormatHex32(dir.Size)},
            {"address", dir.VirtualAddress != 0 ? FormatHex(image_base + dir.VirtualAddress) : ""}
        };
        root["dataDirectories"].push_back(entry);
    }

    auto import_dir = directories[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import_dir.VirtualAddress != 0 && import_dir.Size != 0)
    {
        const uint64_t import_base = image_base + import_dir.VirtualAddress;
        const uint64_t thunk_size = is_64 ? sizeof(uint64_t) : sizeof(uint32_t);
        for (size_t descriptor_index = 0; descriptor_index < 512; ++descriptor_index)
        {
            IMAGE_IMPORT_DESCRIPTOR descriptor = {};
            uint64_t descriptor_addr = import_base + descriptor_index * sizeof(IMAGE_IMPORT_DESCRIPTOR);
            if (!ReadVirtualExact(descriptor_addr, &descriptor, sizeof(descriptor)))
                break;
            if (descriptor.Name == 0 && descriptor.FirstThunk == 0 && descriptor.OriginalFirstThunk == 0)
                break;

            json import_json = {
                {"id", std::string("import-") + std::to_string(descriptor_index)},
                {"name", ReadString(image_base + descriptor.Name)},
                {"descriptorAddress", FormatHex(descriptor_addr)},
                {"nameRva", FormatHex32(descriptor.Name)},
                {"originalFirstThunk", FormatHex32(descriptor.OriginalFirstThunk)},
                {"firstThunk", FormatHex32(descriptor.FirstThunk)},
                {"timeDateStamp", FormatHex32(descriptor.TimeDateStamp)},
                {"forwarderChain", FormatHex32(descriptor.ForwarderChain)},
                {"functions", json::array()}
            };

            uint32_t thunk_rva = descriptor.OriginalFirstThunk != 0 ? descriptor.OriginalFirstThunk : descriptor.FirstThunk;
            for (size_t thunk_index = 0; thunk_index < 256 && thunk_rva != 0; ++thunk_index)
            {
                uint64_t thunk_value = 0;
                uint64_t thunk_addr = image_base + thunk_rva + thunk_index * thunk_size;
                if (is_64)
                {
                    uint64_t raw_thunk = 0;
                    if (!ReadVirtualExact(thunk_addr, &raw_thunk, sizeof(raw_thunk)) || raw_thunk == 0)
                        break;
                    thunk_value = raw_thunk;
                }
                else
                {
                    uint32_t raw_thunk = 0;
                    if (!ReadVirtualExact(thunk_addr, &raw_thunk, sizeof(raw_thunk)) || raw_thunk == 0)
                        break;
                    thunk_value = raw_thunk;
                }

                json function_json = {
                    {"index", thunk_index},
                    {"thunkAddress", FormatHex(thunk_addr)},
                    {"iatAddress", FormatHex(image_base + descriptor.FirstThunk + thunk_index * thunk_size)},
                    {"ordinal", nullptr},
                    {"hint", nullptr},
                    {"name", ""}
                };

                bool is_ordinal = is_64
                    ? ((thunk_value & IMAGE_ORDINAL_FLAG64) != 0)
                    : ((thunk_value & IMAGE_ORDINAL_FLAG32) != 0);

                if (is_ordinal)
                {
                    function_json["ordinal"] = static_cast<uint32_t>(thunk_value & 0xFFFF);
                }
                else
                {
                    uint64_t import_by_name_addr = image_base + static_cast<uint32_t>(thunk_value & 0xFFFFFFFF);
                    WORD hint = 0;
                    if (ReadVirtualExact(import_by_name_addr, &hint, sizeof(hint)))
                    {
                        function_json["hint"] = hint;
                        function_json["name"] = ReadString(import_by_name_addr + sizeof(WORD), 512);
                    }
                }
                import_json["functions"].push_back(function_json);
            }

            root["imports"].push_back(import_json);
        }
    }

    auto export_dir = directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (export_dir.VirtualAddress != 0 && export_dir.Size != 0)
    {
        IMAGE_EXPORT_DIRECTORY export_descriptor = {};
        uint64_t export_addr = image_base + export_dir.VirtualAddress;
        if (ReadVirtualExact(export_addr, &export_descriptor, sizeof(export_descriptor)))
        {
            std::map<uint32_t, std::string> names_by_ordinal;
            for (uint32_t i = 0; i < export_descriptor.NumberOfNames && i < 2048; ++i)
            {
                uint32_t name_rva = 0;
                uint16_t ordinal_index = 0;
                if (!ReadVirtualExact(image_base + export_descriptor.AddressOfNames + i * sizeof(uint32_t), &name_rva, sizeof(name_rva)))
                    break;
                if (!ReadVirtualExact(image_base + export_descriptor.AddressOfNameOrdinals + i * sizeof(uint16_t), &ordinal_index, sizeof(ordinal_index)))
                    break;
                names_by_ordinal[ordinal_index] = ReadString(image_base + name_rva, 512);
            }

            json functions = json::array();
            for (uint32_t i = 0; i < export_descriptor.NumberOfFunctions && i < 2048; ++i)
            {
                uint32_t func_rva = 0;
                if (!ReadVirtualExact(image_base + export_descriptor.AddressOfFunctions + i * sizeof(uint32_t), &func_rva, sizeof(func_rva)))
                    break;
                if (func_rva == 0)
                    continue;
                bool is_forwarder = func_rva >= export_dir.VirtualAddress && func_rva < export_dir.VirtualAddress + export_dir.Size;
                json func = {
                    {"ordinal", export_descriptor.Base + i},
                    {"rva", FormatHex32(func_rva)},
                    {"address", FormatHex(image_base + func_rva)},
                    {"name", names_by_ordinal.count(i) ? names_by_ordinal[i] : ""},
                    {"forwarder", is_forwarder ? ReadString(image_base + func_rva, 256) : ""}
                };
                functions.push_back(func);
            }

            root["exports"] = {
                {"id", "export"},
                {"name", "IMAGE_EXPORT_DIRECTORY"},
                {"descriptorAddress", FormatHex(export_addr)},
                {"dllName", ReadString(image_base + export_descriptor.Name)},
                {"ordinalBase", export_descriptor.Base},
                {"numberOfFunctions", export_descriptor.NumberOfFunctions},
                {"numberOfNames", export_descriptor.NumberOfNames},
                {"addressOfFunctions", FormatHex32(export_descriptor.AddressOfFunctions)},
                {"addressOfNames", FormatHex32(export_descriptor.AddressOfNames)},
                {"addressOfNameOrdinals", FormatHex32(export_descriptor.AddressOfNameOrdinals)},
                {"functions", functions}
            };
        }
    }

    root["relationships"] = json::array({
        json{{"from", "dos"}, {"to", "nt"}, {"label", "e_lfanew"}},
        json{{"from", "nt"}, {"to", "dir-0"}, {"label", "Export Directory"}},
        json{{"from", "nt"}, {"to", "dir-1"}, {"label", "Import Directory"}}
    });
    for (size_t i = 0; i < root["imports"].size(); ++i)
    {
        root["relationships"].push_back({{"from", "dir-1"}, {"to", root["imports"][i]["id"]}, {"label", "descriptor"}});
    }
    if (!root["exports"].is_null())
    {
        root["relationships"].push_back({{"from", "dir-0"}, {"to", "export"}, {"label", "descriptor"}});
    }

    if (root["imports"].size() == 0)
        root["notes"].push_back("No import descriptors found or import directory is empty.");
    if (root["exports"].is_null())
        root["notes"].push_back("No export descriptor found or export directory is empty.");

    return root.dump();
}

std::string CDkEmbeddedServer::HandleFunctionCallsRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;

    auto FormatHexU64 = [](uint64_t value) -> std::string
    {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << value;
        return ss.str();
    };

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available", false},
        {"events", json::array()},
        {"returnedCount", 0},
        {"totalCount", 0},
        {"query", {
            {"input", ""},
            {"pattern", ""},
            {"resolvedSymbol", nullptr},
            {"mode", "symbol"}
        }}
    };

    auto params = ParseQueryParams(query);
    std::string target;

    auto target_iter = params.find("target");
    if (target_iter != params.end())
        target = TrimAsciiWhitespace(target_iter->second);

    if (target.empty())
    {
        auto query_iter = params.find("query");
        if (query_iter != params.end())
            target = TrimAsciiWhitespace(query_iter->second);
    }

    if (target.empty())
    {
        auto name_iter = params.find("name");
        if (name_iter != params.end())
            target = TrimAsciiWhitespace(name_iter->second);
    }

    root["query"]["input"] = target;

    uint64_t requested_limit = 200;
    auto limit_iter = params.find("limit");
    if (limit_iter != params.end())
    {
        uint64_t parsed_limit = 0;
        if (TryParseU64(limit_iter->second, parsed_limit) && parsed_limit > 0)
            requested_limit = std::min<uint64_t>(parsed_limit, 1000);
    }

    if (target.empty())
    {
        root["message"] = "Query parameter 'target' is required.";
        return root.dump();
    }

    if (!DK_MODEL_ACCESS->isTTD())
    {
        root["message"] = "Function-call search requires TTD mode.";
        return root.dump();
    }

    auto session = DK_MODEL_ACCESS->get_current_session();
    auto ttd = session != nullptr ? DK_MGET_POBJ(session, "TTD") : DK_MOBJ_PTR{};

    // Fallback only: some contexts may expose TTD under process.
    if (ttd == nullptr)
    {
        auto proc = DK_MODEL_ACCESS->get_current_process();
        if (proc != nullptr)
            ttd = DK_MGET_POBJ(proc, "TTD");
    }

    if (ttd == nullptr)
    {
        root["message"] = "TTD object unavailable.";
        return root.dump();
    }

    auto calls_pobj = DK_MGET_POBJ(ttd, "Calls");
    if (calls_pobj == nullptr)
    {
        root["message"] = "TTD call adapter unavailable.";
        return root.dump();
    }

    uint64_t target_address = 0;
    bool has_target_address = TryParseU64(target, target_address);
    std::string resolved_symbol;
    std::string call_pattern = target;

    if (has_target_address)
    {
        auto symbol_info = EXT_F_Addr2Sym(target_address);
        resolved_symbol = std::get<0>(symbol_info);
        if (!resolved_symbol.empty())
            call_pattern = resolved_symbol;

        root["query"]["mode"] = "address";
        root["query"]["address"] = FormatHexU64(target_address);
    }

    root["query"]["pattern"] = call_pattern;
    if (!resolved_symbol.empty())
        root["query"]["resolvedSymbol"] = resolved_symbol;

    auto arg = DK_MODEL_ACCESS->create_str_intrinsic_obj(call_pattern);
    std::vector<DK_MOBJ_PTR> vec_args;
    vec_args.push_back(arg);

    auto call_result = DK_MODEL_ACCESS->call(calls_pobj, ttd, vec_args);
    if (call_result == nullptr)
    {
        root["message"] = "TTD.Calls query returned no data.";
        return root.dump();
    }

    auto ExtractModuleName = [](const std::string& symbol_name) -> std::string
    {
        auto bang_pos = symbol_name.find('!');
        return bang_pos == std::string::npos ? "" : symbol_name.substr(0, bang_pos);
    };

    size_t total_count = 0;
    auto results = DK_MODEL_ACCESS->iterate(call_result);
    for (auto& result : results)
    {
        auto call_info = std::get<1>(result);
        if (call_info == nullptr)
            continue;

        std::tuple<uint64_t, uint64_t> start_pos{ 0, 0 };
        std::tuple<uint64_t, uint64_t> end_pos{ 0, 0 };
        std::string function;
        uint64_t function_address = 0;
        uint64_t return_address = 0;
        uint64_t return_value = 0;
        uint64_t thread_id = 0;
        uint64_t event_type = 0;

        try { start_pos = DK_MODEL_ACCESS->get_pos(call_info, "TimeStart"); } catch (...) {}
        try { end_pos = DK_MODEL_ACCESS->get_pos(call_info, "TimeEnd"); } catch (...) {}
        try { function = BSTR2str(DK_MODEL_ACCESS->get_pvalue<BSTR, VT_BSTR>(call_info, "Function")); } catch (...) {}
        try { function_address = DK_MODEL_ACCESS->get_pvalue<uint64_t, VT_UI8>(call_info, "FunctionAddress"); } catch (...) {}
        try { return_address = DK_MODEL_ACCESS->get_pvalue<uint64_t, VT_UI8>(call_info, "ReturnAddress"); } catch (...) {}
        try { return_value = DK_MODEL_ACCESS->get_pvalue<uint64_t, VT_UI8>(call_info, "ReturnValue"); } catch (...) {}
        try { thread_id = DK_MODEL_ACCESS->get_pvalue<uint64_t, VT_UI8>(call_info, "ThreadId"); } catch (...) {}
        try { event_type = DK_MODEL_ACCESS->get_pvalue<uint64_t, VT_UI8>(call_info, "EventType"); } catch (...) {}

        auto symbol_info = EXT_F_Addr2Sym(function_address);
        std::string symbol_name = std::get<0>(symbol_info);
        uint64_t displacement = std::get<1>(symbol_info);

        std::string display_name = !symbol_name.empty()
            ? symbol_name
            : (!function.empty() ? function : FormatHexU64(function_address));
        std::string module_name = ExtractModuleName(display_name);

        bool matches = true;
        if (has_target_address)
        {
            matches = function_address == target_address || return_address == target_address;
            if (!matches && !resolved_symbol.empty())
                matches = ContainsCaseInsensitive(display_name, resolved_symbol);
            if (!matches)
                matches = ContainsCaseInsensitive(display_name, target);
        }
        else
        {
            matches = ContainsCaseInsensitive(display_name, target)
                || ContainsCaseInsensitive(function, target)
                || ContainsCaseInsensitive(module_name, target);
        }

        if (!matches)
            continue;

        ++total_count;

        if (root["events"].size() >= requested_limit)
            continue;

        std::stringstream summary;
        summary << display_name
            << "  tid=" << thread_id
            << "  " << std::get<0>(start_pos) << ":" << std::get<1>(start_pos);

        json parameters = json::array();
        auto parameters_pobj = DK_MGET_POBJ(call_info, "Parameters");
        if (parameters_pobj != nullptr)
        {
            auto parameter_items = DK_MODEL_ACCESS->iterate(parameters_pobj);
            for (auto& parameter : parameter_items)
            {
                try
                {
                    uint64_t value = DK_MODEL_ACCESS->get_value<uint64_t, VT_UI8>(std::get<1>(parameter));
                    parameters.push_back(FormatHexU64(value));
                }
                catch (...)
                {
                }
            }
        }

        // Collect stack-based arguments (args 5-16) by seeking to TimeStart,
        // reading RSP, then reading [RSP+0x28], [RSP+0x30], ... (x64 calling convention:
        // RSP+0 = return address, RSP+8..+32 = shadow space, RSP+0x28 = arg5).
        if (std::get<0>(start_pos) != 0 && EXT_D_IDebugDataSpaces != nullptr)
        {
            try
            {
                std::tuple<uint64_t, uint64_t> original_pos{ 0, 0 };
                try { original_pos = DK_GET_CURPOS(); } catch (...) {}

                bool seeked = false;
                try
                {
                    DK_SEEK_TO(std::get<0>(start_pos), std::get<1>(start_pos));
                    seeked = true;
                }
                catch (...) {}

                if (seeked)
                {
                    // Read RSP from the calling thread's registers.
                    uint64_t rsp_value = 0;
                    bool has_rsp = false;

                    auto proc_obj = DK_MODEL_ACCESS->get_current_process();
                    if (proc_obj != nullptr)
                    {
                        auto threads_pobj = DK_MGET_POBJ(proc_obj, "Threads");
                        if (threads_pobj != nullptr)
                        {
                            for (auto& t : DK_MODEL_ACCESS->iterate(threads_pobj))
                            {
                                if (has_rsp) break;
                                auto t_obj = std::get<1>(t);
                                try
                                {
                                    uint64_t tid = DK_MGET_PVAL<uint64_t, VT_UI8>(t_obj, "Id");
                                    if (tid != thread_id) continue;
                                }
                                catch (...) { continue; }

                                auto regs_obj = DK_MGET_POBJ(t_obj, "Registers");
                                if (regs_obj == nullptr) continue;

                                std::vector<DK_MOBJ_PTR> reg_roots;
                                reg_roots.push_back(regs_obj);
                                auto user_obj2 = DK_MGET_POBJ(regs_obj, "User");
                                if (user_obj2 != nullptr) reg_roots.push_back(user_obj2);

                                for (auto& rr : reg_roots)
                                {
                                    if (has_rsp) break;
                                    for (const auto& rname : std::vector<std::string>{"rsp", "Rsp", "RSP"})
                                    {
                                        try
                                        {
                                            auto reg_obj = DK_MGET_POBJ(rr, rname);
                                            if (reg_obj != nullptr)
                                            {
                                                try
                                                {
                                                    rsp_value = DK_MODEL_ACCESS->get_value<uint64_t, VT_UI8>(reg_obj);
                                                    has_rsp = (rsp_value != 0);
                                                }
                                                catch (...) {}
                                            }
                                        }
                                        catch (...) {}
                                        if (has_rsp) break;
                                    }
                                }
                            }
                        }
                    }

                    if (has_rsp && rsp_value != 0)
                    {
                        // x64: arg5 starts at RSP+0x28 (return addr at RSP+0, then 4*8 shadow space).
                        // Read up to 12 additional args so the total can reach 16.
                        constexpr int kExtraArgs = 12;
                        for (int i = 0; i < kExtraArgs; ++i)
                        {
                            uint64_t addr = rsp_value + 0x28 + static_cast<uint64_t>(i) * 8;
                            uint64_t val = 0;
                            ULONG bytes_read = 0;
                            HRESULT hr = EXT_D_IDebugDataSpaces->ReadVirtual(
                                addr, reinterpret_cast<uint8_t*>(&val), sizeof(val), &bytes_read);
                            if (SUCCEEDED(hr) && bytes_read == sizeof(val))
                                parameters.push_back(FormatHexU64(val));
                            else
                                break; // stop at first unreadable address
                        }
                    }

                    // Restore original position.
                    try { DK_SEEK_TO(std::get<0>(original_pos), std::get<1>(original_pos)); } catch (...) {}
                }
            }
            catch (...) {}
        }

        std::stringstream event_id;
        event_id << std::get<0>(start_pos) << ":"
            << std::get<1>(start_pos) << ":"
            << thread_id << ":"
            << std::hex << function_address;

        root["events"].push_back({
            {"eventId", event_id.str()},
            {"summary", summary.str()},
            {"function", display_name},
            {"rawFunction", function},
            {"module", module_name},
            {"threadId", thread_id},
            {"eventType", event_type},
            {"functionAddress", FormatHexU64(function_address)},
            {"returnAddress", FormatHexU64(return_address)},
            {"returnValue", FormatHexU64(return_value)},
            {"symbolDisplacement", displacement},
            {"startPosition", PosToJson(start_pos)},
            {"endPosition", PosToJson(end_pos)},
            {"parameters", parameters}
        });
    }

    root["available"] = total_count > 0;
    root["returnedCount"] = root["events"].size();
    root["totalCount"] = total_count;

    if (total_count == 0)
        root["message"] = "No matching function-call events found.";

    return root.dump();
}

std::string CDkEmbeddedServer::HandleStringsRoute(const std::string& query)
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

        auto FormatHex = [](uint64_t value) -> std::string {
            std::ostringstream stream;
            stream << "0x" << std::hex << std::nouppercase << value;
            return stream.str();
        };

        auto Utf8ToUtf16 = [](const std::string& text) -> std::wstring {
            if (text.empty()) return std::wstring();
            int required = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
            if (required <= 0)
            {
                std::wstring fallback;
                fallback.reserve(text.size());
                for (unsigned char ch : text)
                    fallback.push_back(static_cast<wchar_t>(ch));
                return fallback;
            }
            std::wstring wide(static_cast<size_t>(required), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &wide[0], required);
            return wide;
        };

        json root = {
            {"schemaVersion", "1.0"},
            {"requestId", std::to_string(request_id)},
            {"available", false},
            {"query", { {"text", ""}, {"limit", 100}, {"rangeStart", "0x0"}, {"rangeEnd", "0x7fffffff0000"}, {"scope", "smart"} }},
            {"ascii", json::array()},
            {"unicode", json::array()},
            {"notes", json::array()}
        };

        if (!DK_MODEL_ACCESS->isUsermode())
        {
            root["notes"].push_back("Strings search is supported in user mode only.");
            return root.dump();
        }

        const std::string search_text = ReadParam({ "q", "query", "text", "pattern" });
        root["query"]["text"] = search_text;
        if (search_text.empty())
        {
            root["notes"].push_back("Query parameter 'q' is required.");
            return root.dump();
        }

        uint64_t limit = 100;
        uint64_t parsed_limit = 0;
        if (TryParseU64(ReadParam({ "limit" }, "100"), parsed_limit) && parsed_limit > 0)
            limit = std::min<uint64_t>(500, parsed_limit);
        root["query"]["limit"] = limit;

        uint64_t range_start = 0;
        uint64_t range_end = 0x7fffffff0000ULL;
        uint64_t parsed = 0;
        if (TryParseU64(ReadParam({ "start", "rangeStart" }, ""), parsed))
            range_start = parsed;
        if (TryParseU64(ReadParam({ "end", "rangeEnd" }, ""), parsed))
            range_end = parsed;
        if (range_end <= range_start)
            range_end = range_start + 0x8000000ULL;
        root["query"]["rangeStart"] = FormatHex(range_start);
        root["query"]["rangeEnd"] = FormatHex(range_end);

        const std::string scope = ReadParam({ "scope" }, "smart");
        const std::string writable_only_param = ReadParam({ "writableOnly", "writable" }, "");
        const bool writable_only =
            scope == "writable" || scope == "write" ||
            writable_only_param == "1" || writable_only_param == "true" || writable_only_param == "yes";
        const bool modules_only = scope == "modules" || scope == "images";
        const bool all_pages = scope == "all";
        root["query"]["scope"] = writable_only ? "writable" : (modules_only ? "modules" : (all_pages ? "all" : "smart"));

        auto proc = DK_MODEL_ACCESS->get_current_process();
        std::vector<std::pair<ULONG64, ULONG64>> module_ranges;
        if (proc != nullptr)
        {
            try
            {
                auto modules_obj = DK_MGET_POBJ(proc, "Modules");
                if (modules_obj != nullptr)
                {
                    auto module_entries = DK_MODEL_ACCESS->iterate(modules_obj);
                    for (auto& entry : module_entries)
                    {
                        try
                        {
                            auto mod = std::get<1>(entry);
                            auto info = DK_MGET_MODL(mod);
                            const ULONG64 base = std::get<0>(info);
                            const ULONG64 size = std::get<1>(info);
                            if (base == 0 || size == 0)
                                continue;

                            const ULONG64 mod_start = std::max<ULONG64>(base, range_start);
                            const ULONG64 mod_end = std::min<ULONG64>(base + size, range_end);
                            if (mod_end > mod_start)
                                module_ranges.push_back({ mod_start, mod_end });
                        }
                        catch (...) {}
                    }
                }
            }
            catch (...) {}
        }

        auto SearchPattern = [&](const void* pattern, ULONG pattern_size, ULONG pattern_granularity, uint64_t logical_length, const std::vector<std::pair<ULONG64, ULONG64>>& ranges, ULONG search_flags, json& out_results) {
            if (pattern == nullptr || pattern_size == 0)
                return;

            const ULONG64 chunk_length = 0x8000000ULL;
            std::unordered_set<ULONG64> seen_matches;

            for (const auto& range : ranges)
            {
                ULONG64 cursor = range.first;
                const ULONG64 range_limit = range.second;

                while (cursor < range_limit && out_results.size() < limit)
                {
                    ULONG64 match_offset = 0;
                    const ULONG64 current_length = std::min<ULONG64>(chunk_length, range_limit - cursor);
                    HRESULT hr = EXT_D_IDebugDataSpaces4->SearchVirtual2(
                        cursor,
                        current_length,
                        search_flags,
                        const_cast<void*>(pattern),
                        pattern_size,
                        pattern_granularity,
                        &match_offset);

                    if (hr == S_OK)
                    {
                        if (seen_matches.insert(match_offset).second)
                        {
                            out_results.push_back({
                                {"address", FormatHex(match_offset)},
                                {"page", FormatHex(match_offset & 0xFFFFFFFFFFFFF000ULL)},
                                {"offsetInPage", FormatHex(match_offset & 0xFFFULL)},
                                {"length", logical_length}
                            });
                        }
                        cursor = match_offset + std::max<ULONG64>(1, pattern_size);
                        continue;
                    }

                    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) || hr == static_cast<HRESULT>(0x9000001A))
                    {
                        cursor += current_length;
                        continue;
                    }

                    std::ostringstream note;
                    note << "SearchVirtual2 failed with HRESULT 0x" << std::hex << static_cast<uint32_t>(hr);
                    root["notes"].push_back(note.str());
                    return;
                }
            }
        };

        const std::vector<std::pair<ULONG64, ULONG64>> full_range = { { range_start, range_end } };

        auto ExecuteSearchPlan = [&](const void* pattern, ULONG pattern_size, ULONG pattern_granularity, uint64_t logical_length, json& out_results, const char* label) {
            if (writable_only)
            {
                root["notes"].push_back(std::string(label) + ": writable pages only.");
                SearchPattern(pattern, pattern_size, pattern_granularity, logical_length, full_range, DEBUG_VSEARCH_WRITABLE_ONLY, out_results);
                return;
            }

            if (modules_only)
            {
                root["notes"].push_back(std::string(label) + ": loaded module images only.");
                SearchPattern(pattern, pattern_size, pattern_granularity, logical_length, module_ranges, DEBUG_VSEARCH_DEFAULT, out_results);
                return;
            }

            if (all_pages)
            {
                root["notes"].push_back(std::string(label) + ": full user-mode scan. This is slower on large processes.");
                SearchPattern(pattern, pattern_size, pattern_granularity, logical_length, full_range, DEBUG_VSEARCH_DEFAULT, out_results);
                return;
            }

            root["notes"].push_back(std::string(label) + ": smart search uses writable pages first, then loaded module images if needed.");
            SearchPattern(pattern, pattern_size, pattern_granularity, logical_length, full_range, DEBUG_VSEARCH_WRITABLE_ONLY, out_results);
            if (out_results.empty() && !module_ranges.empty())
            {
                root["notes"].push_back(std::string(label) + ": no writable-page hits, falling back to loaded module images.");
                SearchPattern(pattern, pattern_size, pattern_granularity, logical_length, module_ranges, DEBUG_VSEARCH_DEFAULT, out_results);
            }
        };

        ExecuteSearchPlan(search_text.data(), static_cast<ULONG>(search_text.size()), 1, static_cast<uint64_t>(search_text.size()), root["ascii"], "ASCII");

        const std::wstring wide = Utf8ToUtf16(search_text);
        if (!wide.empty())
            ExecuteSearchPlan(wide.data(), static_cast<ULONG>(wide.size() * sizeof(wchar_t)), 1, static_cast<uint64_t>(wide.size()), root["unicode"], "UNICODE");

        root["available"] = true;
        if (root["ascii"].empty())
            root["notes"].push_back("No ASCII matches found.");
        if (root["unicode"].empty())
            root["notes"].push_back("No Unicode matches found.");

        return root.dump();
}

// ---------------------------------------------------------------------------
// /api/ttd/mem-access
// Queries TTD memory access events for a given address range and access mode.
// Parameters:
//   start_addr  - hex start address (required)
//   end_addr    - hex end address (required)
//   mode        - access type filter: R (read), W (write), E (execute), C (all) (default: W)
//   maxResults  - maximum results to return (default: 500, max: 5000; bypassed by noLimit)
//   timeoutMs   - soft timeout in milliseconds (default: 30000, max: 120000; bypassed by noLimit)
//   noLimit     - when "true", bypasses the caps on maxResults and timeoutMs
//
// Returns a structured JSON array of ttd_mem_access records with timing
// metadata. Sets timedOut=true when the soft timeout expires before all
// results are collected.
// ---------------------------------------------------------------------------
std::string CDkEmbeddedServer::HandleTtdMemAccessRoute(const std::string& query)
{
    uint64_t request_id = ++m_request_counter;
    uint64_t start_time_ms = NowMs();

    auto FormatHexU64 = [](uint64_t value) -> std::string {
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << value;
        return ss.str();
    };

    auto FormatHexCompact = [](uint64_t value) -> std::string {
        std::stringstream ss;
        ss << "0x" << std::hex << value;
        return ss.str();
    };

    json root = {
        {"schemaVersion", "1.0"},
        {"requestId", std::to_string(request_id)},
        {"available", false},
        {"accesses", json::array()},
        {"collectedCount", 0},
        {"timedOut", false},
        {"query", {
            {"startAddr", "0x0"},
            {"endAddr", "0x0"},
            {"mode", "W"}
        }},
        {"timing", {
            {"elapsedMs", 0},
            {"timeoutMs", 30000}
        }}
    };

    auto params = ParseQueryParams(query);

    // --- Parse required: start_addr ---
    std::string start_addr_str;
    {
        auto it = params.find("start_addr");
        if (it != params.end())
            start_addr_str = TrimAsciiWhitespace(it->second);
    }
    if (start_addr_str.empty())
    {
        auto it = params.find("start");
        if (it != params.end())
            start_addr_str = TrimAsciiWhitespace(it->second);
    }

    uint64_t start_addr = 0;
    if (start_addr_str.empty() || !TryParseU64(start_addr_str, start_addr))
    {
        root["message"] = "Query parameter 'start_addr' is required.";
        root["timing"]["elapsedMs"] = NowMs() - start_time_ms;
        return root.dump();
    }
    root["query"]["startAddr"] = FormatHexU64(start_addr);

    // --- Parse required: end_addr ---
    std::string end_addr_str;
    {
        auto it = params.find("end_addr");
        if (it != params.end())
            end_addr_str = TrimAsciiWhitespace(it->second);
    }
    if (end_addr_str.empty())
    {
        auto it = params.find("end");
        if (it != params.end())
            end_addr_str = TrimAsciiWhitespace(it->second);
    }

    uint64_t end_addr = 0;
    if (end_addr_str.empty() || !TryParseU64(end_addr_str, end_addr))
    {
        root["message"] = "Query parameter 'end_addr' is required.";
        root["timing"]["elapsedMs"] = NowMs() - start_time_ms;
        return root.dump();
    }
    root["query"]["endAddr"] = FormatHexU64(end_addr);

    if (end_addr <= start_addr)
    {
        root["message"] = "end_addr must be greater than start_addr.";
        root["timing"]["elapsedMs"] = NowMs() - start_time_ms;
        return root.dump();
    }

    // --- Parse optional: mode ---
    std::string mode = "W";
    {
        auto it = params.find("mode");
        if (it != params.end())
        {
            std::string raw = ToLowerAscii(TrimAsciiWhitespace(it->second));
            if (raw == "r" || raw == "read")
                mode = "R";
            else if (raw == "w" || raw == "write")
                mode = "W";
            else if (raw == "e" || raw == "exec" || raw == "execute")
                mode = "E";
            else if (raw == "c" || raw == "all")
                mode = "C";
            else if (raw == "rw")
                mode = "RW";
        }
    }
    root["query"]["mode"] = mode;

    // --- Parse optional: noLimit ---
    bool no_limit = false;
    {
        auto it = params.find("noLimit");
        if (it != params.end())
            no_limit = (it->second == "true" || it->second == "1");
    }

    // --- Parse optional: maxResults ---
    uint64_t max_results = 500;
    {
        auto it = params.find("maxResults");
        if (it == params.end())
            it = params.find("limit");
        if (it != params.end())
        {
            uint64_t parsed = 0;
            if (TryParseU64(it->second, parsed) && parsed > 0)
                max_results = no_limit ? parsed : std::min<uint64_t>(parsed, 5000);
        }
    }
    root["query"]["maxResults"] = max_results;

    // --- Parse optional: timeoutMs ---
    uint64_t timeout_ms = 30000;
    {
        auto it = params.find("timeoutMs");
        if (it == params.end())
            it = params.find("timeout");
        if (it != params.end())
        {
            uint64_t parsed = 0;
            if (TryParseU64(it->second, parsed) && parsed > 0)
                timeout_ms = no_limit ? parsed : std::min<uint64_t>(parsed, 120000);
        }
    }
    root["timing"]["timeoutMs"] = timeout_ms;

    // --- Parse optional: time range (major:minor position bounds) ---
    uint64_t ts_major = 0, ts_minor = 0, te_major = 0, te_minor = 0;
    {
        auto it = params.find("timeStartMajor");
        if (it != params.end()) TryParseU64(it->second, ts_major);
        it = params.find("timeStartMinor");
        if (it != params.end()) TryParseU64(it->second, ts_minor);
        it = params.find("timeEndMajor");
        if (it != params.end()) TryParseU64(it->second, te_major);
        it = params.find("timeEndMinor");
        if (it != params.end()) TryParseU64(it->second, te_minor);
    }
    bool has_time_range = (ts_major != 0 || ts_minor != 0 || te_major != 0 || te_minor != 0);
    if (has_time_range) {
        root["query"]["timeStart"] = { {"major", std::to_string(ts_major)}, {"minor", ts_minor} };
        root["query"]["timeEnd"]   = { {"major", std::to_string(te_major)}, {"minor", te_minor} };
    }

    // --- Parse optional: percentage-based time range ---
    double ts_pct = -1.0, te_pct = -1.0;
    {
        auto it = params.find("timeStartPct");
        if (it != params.end()) { TryParseDouble(it->second, ts_pct); root["query"]["timeStartPct"] = ts_pct; }
        it = params.find("timeEndPct");
        if (it != params.end()) { TryParseDouble(it->second, te_pct); root["query"]["timeEndPct"] = te_pct; }
    }

    // --- TTD guard ---
    if (!DK_MODEL_ACCESS->isTTD())
    {
        root["message"] = "TTD memory access query requires TTD mode.";
        root["timing"]["elapsedMs"] = NowMs() - start_time_ms;
        return root.dump();
    }

    // --- Convert percentage time range to Major:Minor positions ---
    bool has_pct_range = (ts_pct >= 0.0 || te_pct >= 0.0);
    if (has_pct_range && !has_time_range)
    {
        auto proc = DK_MODEL_ACCESS->get_current_process();
        if (proc != nullptr)
        {
            auto ttd_obj = DK_MGET_POBJ(proc, "TTD");
            if (ttd_obj != nullptr)
            {
                auto lifetime = DK_MGET_POBJ(ttd_obj, "Lifetime");
                if (lifetime != nullptr)
                {
                    auto min_pos = DK_MGET_POS(lifetime, "MinPosition");
                    auto max_pos = DK_MGET_POS(lifetime, "MaxPosition");

                    const uint64_t MAJOR_SCALE = 1000000ULL;
                    uint64_t min_linear = std::get<0>(min_pos) * MAJOR_SCALE + std::get<1>(min_pos);
                    uint64_t max_linear = std::get<0>(max_pos) * MAJOR_SCALE + std::get<1>(max_pos);
                    uint64_t range = max_linear - min_linear;

                    auto pctToPos = [&](double pct) -> std::pair<uint64_t, uint64_t> {
                        if (pct < 0.0) pct = 0.0;
                        if (pct > 100.0) pct = 100.0;
                        uint64_t target = min_linear + (uint64_t)((double)range * pct / 100.0);
                        return { target / MAJOR_SCALE, target % MAJOR_SCALE };
                    };

                    if (ts_pct >= 0.0) {
                        auto pos = pctToPos(ts_pct);
                        ts_major = pos.first; ts_minor = pos.second;
                    } else {
                        ts_major = std::get<0>(min_pos); ts_minor = std::get<1>(min_pos);
                    }
                    if (te_pct >= 0.0) {
                        auto pos = pctToPos(te_pct);
                        te_major = pos.first; te_minor = pos.second;
                    } else {
                        te_major = std::get<0>(max_pos); te_minor = std::get<1>(max_pos);
                    }
                    has_time_range = true;

                    root["query"]["timeStart"] = { {"major", std::to_string(ts_major)}, {"minor", ts_minor} };
                    root["query"]["timeEnd"]   = { {"major", std::to_string(te_major)}, {"minor", te_minor} };
                }
            }
        }
    }

    // --- Execute query ---
    auto accesses = has_time_range
        ? DK_MODEL_ACCESS->get_mem_access(start_addr, end_addr, mode,
                                          ts_major, ts_minor, te_major, te_minor)
        : DK_MODEL_ACCESS->get_mem_access(start_addr, end_addr, mode);

    size_t collected = 0;
    bool timed_out = false;

    for (auto& access : accesses)
    {
        // --- Timeout check ---
        uint64_t elapsed = NowMs() - start_time_ms;
        if (elapsed > timeout_ms)
        {
            timed_out = true;
            break;
        }

        // --- Max results check ---
        if (collected >= max_results)
            break;

        // --- Resolve symbol for IP ---
        std::string ip_symbol;
        uint64_t ip_displacement = 0;
        try
        {
            auto sym_info = EXT_F_Addr2Sym(access.ip_addr);
            ip_symbol = std::get<0>(sym_info);
            ip_displacement = std::get<1>(sym_info);
        }
        catch (...) {}

        std::string display_ip = ip_symbol.empty()
            ? FormatHexU64(access.ip_addr)
            : (ip_symbol + "+0x" + 
               ([](uint64_t v){ std::stringstream s; s << std::hex << v; return s.str(); })(ip_displacement));

        root["accesses"].push_back({
            {"startPos", {
                {"major", std::to_string(std::get<0>(access.start_pos))},
                {"minor", std::get<1>(access.start_pos)}
            }},
            {"endPos", {
                {"major", std::to_string(std::get<0>(access.end_pos))},
                {"minor", std::get<1>(access.end_pos)}
            }},
            {"accessType", access.access_type},
            {"ip", FormatHexU64(access.ip_addr)},
            {"ipSymbol", display_ip},
            {"address", FormatHexU64(access.addr)},
            {"size", access.size},
            {"value", FormatHexCompact(access.value)},
            {"overwrittenValue", FormatHexCompact(access.overwritten_value)},
            {"threadId", access.thread_id},
            {"eventType", access.event_type}
        });

        ++collected;
    }

    uint64_t total_elapsed = NowMs() - start_time_ms;

    root["available"] = collected > 0;
    root["collectedCount"] = collected;
    root["totalCount"] = accesses.size();
    root["timedOut"] = timed_out;
    root["timing"]["elapsedMs"] = total_elapsed;

    if (accesses.empty())
        root["message"] = "No memory access events found in the given range.";
    else if (timed_out)
        root["message"] = "Soft timeout reached; " + std::to_string(collected) +
                          " of " + std::to_string(accesses.size()) +
                          " results returned.";
    else if (collected < accesses.size())
        root["message"] = "maxResults limit reached; " + std::to_string(collected) +
                          " of " + std::to_string(accesses.size()) +
                          " results returned. Increase maxResults (max 5000) or narrow the address range.";

    return root.dump();
}
