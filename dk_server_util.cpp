// dk_server_util.cpp
// Definitions of the shared helpers declared in dk_server_internal.h.
// Split out of dk_server.cpp. Pure code move: no logic changes.

#include "dk_server.h"
#include "dk_server_internal.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

// Prevent Windows min/max macros from conflicting with std::min / std::max
#undef min
#undef max

namespace dk_detail
{
    uint64_t NowMs()
    {
        auto now = std::chrono::steady_clock::now().time_since_epoch();
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    }

    ParsedRequestLine ParseRequestLine(const std::string& request)
    {
        auto first_line_end = request.find("\r\n");
        auto first_line = first_line_end == std::string::npos ? request : request.substr(0, first_line_end);

        std::stringstream ss(first_line);
        std::string method;
        std::string path;
        std::string version;
        ss >> method >> path >> version;

        if (method.empty() || path.empty())
            return { "", "", "" };

        std::string query;
        auto q_pos = path.find('?');
        if (q_pos != std::string::npos)
        {
            query = path.substr(q_pos + 1);
            path = path.substr(0, q_pos);
        }

        return { method, path, query };

        // Extract body: everything after the first \\r\\n\\r\\n
        size_t body_start = request.find("\\r\\n\\r\\n");
        std::string body;
        if (body_start != std::string::npos)
            body = request.substr(body_start + 4);

        return { method, path, query, body };
    }

    int HexDigitValue(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    std::string UrlDecode(const std::string& s)
    {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); ++i)
        {
            if (s[i] == '%' && i + 2 < s.size())
            {
                int hi = HexDigitValue(s[i + 1]);
                int lo = HexDigitValue(s[i + 2]);
                if (hi >= 0 && lo >= 0)
                {
                    out.push_back(static_cast<char>((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }

            if (s[i] == '+')
                out.push_back(' ');
            else
                out.push_back(s[i]);
        }
        return out;
    }

    std::map<std::string, std::string> ParseQueryParams(const std::string& query)
    {
        std::map<std::string, std::string> params;
        if (query.empty())
            return params;

        size_t start = 0;
        while (start <= query.size())
        {
            size_t amp = query.find('&', start);
            std::string token = (amp == std::string::npos)
                ? query.substr(start)
                : query.substr(start, amp - start);

            if (!token.empty())
            {
                size_t eq = token.find('=');
                std::string key = UrlDecode(eq == std::string::npos ? token : token.substr(0, eq));
                std::string value = UrlDecode(eq == std::string::npos ? "" : token.substr(eq + 1));
                if (!key.empty())
                    params[key] = value;
            }

            if (amp == std::string::npos)
                break;
            start = amp + 1;
        }

        return params;
    }

    std::string JoinLines(const std::vector<std::string>& lines)
    {
        std::ostringstream stream;
        for (size_t index = 0; index < lines.size(); ++index)
        {
            if (index > 0)
                stream << "\n";
            stream << lines[index];
        }

        return stream.str();
    }

    void ReplaceAll(std::string& value, const std::string& needle, const std::string& replacement)
    {
        if (needle.empty())
            return;

        size_t start = 0;
        while ((start = value.find(needle, start)) != std::string::npos)
        {
            value.replace(start, needle.size(), replacement);
            start += replacement.size();
        }
    }

    std::string TrimAsciiWhitespace(const std::string& value)
    {
        if (value.empty())
            return value;

        size_t start = 0;
        while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start])) != 0)
            ++start;

        size_t end = value.size();
        while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])) != 0)
            --end;

        return value.substr(start, end - start);
    }

    std::string SanitizeCommandOutputLine(std::string line)
    {
        if (line.empty())
            return line;

        ReplaceAll(line, "\r", "");
        ReplaceAll(line, "</link>", "");
        ReplaceAll(line, "</col>", "");

        if (line.find("<link") != std::string::npos || line.find("cmd=\"") != std::string::npos)
        {
            size_t marker = line.rfind("\">");
            if (marker != std::string::npos)
                line = line.substr(marker + 2);
        }

        if (line.find("Debugger.Utility.Objects.Aggregate(") != std::string::npos)
        {
            size_t marker = line.rfind("\">");
            if (marker != std::string::npos)
                line = line.substr(marker + 2);
        }

        if (line.find("<col ") != std::string::npos)
        {
            std::string flattened;
            flattened.reserve(line.size());
            bool in_tag = false;
            for (char ch : line)
            {
                if (ch == '<')
                {
                    in_tag = true;
                    continue;
                }
                if (ch == '>')
                {
                    in_tag = false;
                    continue;
                }
                if (!in_tag)
                    flattened.push_back(ch);
            }
            line = flattened;
        }

        return TrimAsciiWhitespace(line);
    }

    std::vector<std::string> SanitizeCommandOutputLines(const std::vector<std::string>& lines)
    {
        std::vector<std::string> cleaned;
        cleaned.reserve(lines.size());

        for (const auto& line : lines)
        {
            cleaned.push_back(SanitizeCommandOutputLine(line));
        }

        return cleaned;
    }

    bool TryParseU64(const std::string& value, uint64_t& out)
    {
        if (value.empty())
            return false;

        char* end_ptr = nullptr;
        unsigned long long parsed = std::strtoull(value.c_str(), &end_ptr, 0);
        if (end_ptr == value.c_str() || (end_ptr != nullptr && *end_ptr != '\0'))
            return false;

        out = static_cast<uint64_t>(parsed);
        return true;
    }

    bool TryParseDouble(const std::string& value, double& out)
    {
        if (value.empty())
            return false;

        char* end_ptr = nullptr;
        double parsed = std::strtod(value.c_str(), &end_ptr);
        if (end_ptr == value.c_str() || (end_ptr != nullptr && *end_ptr != '\0'))
            return false;

        out = parsed;
        return true;
    }

    std::string ToLowerAscii(std::string value)
    {
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value;
    }

    std::string Basename(const std::string& path)
    {
        if (path.empty())
            return "";

        auto pos = path.find_last_of("/\\");
        if (pos == std::string::npos)
            return path;
        if (pos + 1 >= path.size())
            return "";
        return path.substr(pos + 1);
    }

    std::string BuildModuleId(uint64_t base_address, uint64_t image_size, const std::string& module_name)
    {
        std::stringstream ss;
        ss << std::hex << base_address << ":" << image_size << ":" << module_name;
        return ss.str();
    }

    bool IsZeroPos(const std::tuple<uint64_t, uint64_t>& pos)
    {
        return std::get<0>(pos) == 0 && std::get<1>(pos) == 0;
    }

    bool ContainsCaseInsensitive(const std::string& value, const std::string& token)
    {
        std::string lowered_value = ToLowerAscii(value);
        std::string lowered_token = ToLowerAscii(token);
        return lowered_value.find(lowered_token) != std::string::npos;
    }

    std::string ClassifyLifetimeEventType(const std::string& event_type)
    {
        bool is_module_event = ContainsCaseInsensitive(event_type, "module");
        bool is_thread_event = ContainsCaseInsensitive(event_type, "thread");

        if (is_module_event)
        {
            if (ContainsCaseInsensitive(event_type, "unload") || ContainsCaseInsensitive(event_type, "unloaded"))
                return "moduleUnload";
            if (ContainsCaseInsensitive(event_type, "load") || ContainsCaseInsensitive(event_type, "loaded"))
                return "moduleLoad";
        }

        if (is_thread_event)
        {
            if (ContainsCaseInsensitive(event_type, "terminate") || ContainsCaseInsensitive(event_type, "terminated") || ContainsCaseInsensitive(event_type, "exit"))
                return "threadTerminate";
            if (ContainsCaseInsensitive(event_type, "create") || ContainsCaseInsensitive(event_type, "created") || ContainsCaseInsensitive(event_type, "start"))
                return "threadCreate";
        }

        return "";
    }

    json PosToJson(const std::tuple<uint64_t, uint64_t>& pos)
    {
        return {
            {"major", std::to_string(std::get<0>(pos))},
            {"minor", std::get<1>(pos)}
        };
    }

    bool SeekToQueryPosition(
        bool is_ttd,
        DK_MOBJ_PTR& proc,
        const std::map<std::string, std::string>& query_params,
        std::tuple<uint64_t, uint64_t>& original_pos,
        bool& should_restore_pos)
    {
        if (!is_ttd || proc == nullptr)
            return false;

        try
        {
            auto ttd = DK_MGET_POBJ(proc, "TTD");
            auto lifetime = ttd != nullptr ? DK_MGET_POBJ(ttd, "Lifetime") : DK_MOBJ_PTR{};
            if (lifetime == nullptr)
                return false;

            auto min_pos = DK_MGET_POS(lifetime, "MinPosition");
            auto max_pos = DK_MGET_POS(lifetime, "MaxPosition");

            uint64_t seq = 0;
            uint64_t step = 0;
            bool has_major = false;
            bool has_minor = false;

            auto it_major = query_params.find("major");
            if (it_major != query_params.end())
                has_major = TryParseU64(it_major->second, seq);

            auto it_minor = query_params.find("minor");
            if (it_minor != query_params.end())
                has_minor = TryParseU64(it_minor->second, step);

            if (has_major)
            {
                if (!has_minor)
                    step = 0;

                const uint64_t min_major = std::get<0>(min_pos);
                const uint64_t min_minor = std::get<1>(min_pos);
                const uint64_t max_major = std::get<0>(max_pos);
                const uint64_t max_minor = std::get<1>(max_pos);

                const bool below_min = (seq < min_major) || (seq == min_major && step < min_minor);
                const bool above_max = (seq > max_major) || (seq == max_major && step > max_minor);

                if (below_min)
                {
                    seq = min_major;
                    step = min_minor;
                }
                else if (above_max)
                {
                    seq = max_major;
                    step = max_minor;
                }

                original_pos = DK_GET_CURPOS();
                DK_SEEK_TO(seq, step);
                should_restore_pos = true;
                return true;
            }

            auto it_time = query_params.find("time");
            if (it_time == query_params.end())
                return false;

            double requested_time = 0.0;
            if (!TryParseDouble(it_time->second, requested_time))
                return false;

            double ratio = requested_time;
            if (requested_time > 1.0)
                ratio = requested_time / 10000.0;
            ratio = std::max(0.0, std::min(1.0, ratio));

            seq = std::get<0>(min_pos);
            if (std::get<0>(max_pos) > std::get<0>(min_pos))
            {
                double span = static_cast<double>(std::get<0>(max_pos) - std::get<0>(min_pos));
                seq = std::get<0>(min_pos) + static_cast<uint64_t>(span * ratio);
            }

            step = std::get<1>(min_pos);
            if (std::get<1>(max_pos) > std::get<1>(min_pos))
            {
                double span = static_cast<double>(std::get<1>(max_pos) - std::get<1>(min_pos));
                step = std::get<1>(min_pos) + static_cast<uint64_t>(span * ratio);
            }

            original_pos = DK_GET_CURPOS();
            DK_SEEK_TO(seq, step);
            should_restore_pos = true;
            return true;
        }
        catch (...)
        {
            return false;
        }
    }
}
