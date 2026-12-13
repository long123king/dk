#pragma once

// Shared helpers extracted from the anonymous namespace that used to live at
// the top of dk_server.cpp.  They are declared here (in namespace dk_detail)
// and defined in dk_server_util.cpp so the route modules can share them.
//
// Exact set moved:
//   ParsedRequestLine (struct), NowMs, ParseRequestLine, HexDigitValue,
//   UrlDecode, ParseQueryParams, JoinLines, ReplaceAll,
//   TrimAsciiWhitespace, SanitizeCommandOutputLine,
//   SanitizeCommandOutputLines, TryParseU64, TryParseDouble, ToLowerAscii,
//   Basename, BuildModuleId, IsZeroPos, ContainsCaseInsensitive,
//   ClassifyLifetimeEventType, PosToJson, SeekToQueryPosition.

#include "model.h"

#include "json/json.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace dk_detail
{
    using json = nlohmann::json;

    struct ParsedRequestLine
    {
        std::string method;
        std::string path;
        std::string query;
        std::string body;
    };

    uint64_t NowMs();
    ParsedRequestLine ParseRequestLine(const std::string& request);
    int HexDigitValue(char c);
    std::string UrlDecode(const std::string& s);
    std::map<std::string, std::string> ParseQueryParams(const std::string& query);
    std::string JoinLines(const std::vector<std::string>& lines);
    void ReplaceAll(std::string& value, const std::string& needle, const std::string& replacement);
    std::string TrimAsciiWhitespace(const std::string& value);
    std::string SanitizeCommandOutputLine(std::string line);
    std::vector<std::string> SanitizeCommandOutputLines(const std::vector<std::string>& lines);
    bool TryParseU64(const std::string& value, uint64_t& out);
    bool TryParseDouble(const std::string& value, double& out);
    std::string ToLowerAscii(std::string value);
    std::string Basename(const std::string& path);
    std::string BuildModuleId(uint64_t base_address, uint64_t image_size, const std::string& module_name);
    bool IsZeroPos(const std::tuple<uint64_t, uint64_t>& pos);
    bool ContainsCaseInsensitive(const std::string& value, const std::string& token);
    std::string ClassifyLifetimeEventType(const std::string& event_type);
    json PosToJson(const std::tuple<uint64_t, uint64_t>& pos);
    bool SeekToQueryPosition(
        bool is_ttd,
        DK_MOBJ_PTR& proc,
        const std::map<std::string, std::string>& query_params,
        std::tuple<uint64_t, uint64_t>& original_pos,
        bool& should_restore_pos);
}
