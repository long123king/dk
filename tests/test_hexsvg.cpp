// Dependency-free unit tests for dk's pure SVG generation logic (hexsvg.h/.cpp).
//
// Builds as a plain console application; no test framework, no package restore.
// CHECK(cond, msg) records a failure (and prints it immediately); main() runs
// the named test functions, prints PASS/FAIL for each, and returns a non-zero
// exit code if any check failed.

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

#include "hexsvg.h"

namespace {

struct TestContext
{
    int failures = 0;
};

TestContext g_ctx;

void record_failure(const char* expression, const std::string& message, const char* file, int line)
{
    ++g_ctx.failures;
    std::printf("    CHECK failed: %s  (%s)  at %s:%d\n", expression, message.c_str(), file, line);
}

bool contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

#define CHECK(cond, msg) \
    do { if (!(cond)) { record_failure(#cond, (msg), __FILE__, __LINE__); } } while (0)

// Formats a geometry tuple as "(x, y, w, h)" for readable failure messages.
std::string rect_to_string(const std::tuple<size_t, size_t, size_t, size_t>& rect)
{
    const auto& [x, y, width, height] = rect;
    return "(" + std::to_string(x) + ", " + std::to_string(y) + ", " +
           std::to_string(width) + ", " + std::to_string(height) + ")";
}

void check_rect(const std::tuple<size_t, size_t, size_t, size_t>& actual,
                size_t x, size_t y, size_t width, size_t height,
                const std::string& what)
{
    const bool ok = std::get<0>(actual) == x && std::get<1>(actual) == y &&
                    std::get<2>(actual) == width && std::get<3>(actual) == height;
    CHECK(ok, what + " expected (" + std::to_string(x) + ", " + std::to_string(y) + ", " +
                   std::to_string(width) + ", " + std::to_string(height) + ") got " +
                   rect_to_string(actual));
}

void test_svg_theme()
{
    CSvgTheme theme;
    std::vector<std::string> highlight = theme.get_highlight();
    CHECK(highlight.size() == 6, "highlight palette has 6 entries");
    for (const std::string& color : highlight)
    {
        CHECK(!color.empty() && color.front() == '#', "highlight entry starts with '#'");
    }

    std::vector<std::string> trivial = theme.get_trivial();
    CHECK(trivial.size() == 4, "trivial palette has 4 entries");
    for (const std::string& color : trivial)
    {
        CHECK(!color.empty() && color.front() == '#', "trivial entry starts with '#'");
    }

    // Two separate instances initialize independently and must agree.
    CSvgTheme other;
    CHECK(other.get_highlight() == highlight, "highlight palette deterministic across instances");
    CHECK(other.get_trivial() == trivial, "trivial palette deterministic across instances");
}

void test_metrics()
{
    // Matches CHexSvg's defaults: 16 boxes/row, row header 200, column header 40,
    // row height 30, column width 40.
    CHexSvgMetrics metrics(16, 200, 40, 30, 40);

    check_rect(metrics.get_cell(0, 1), 200, 40, 40, 30, "get_cell(0, 1)");
    check_rect(metrics.get_cell(5, 2), 400, 40, 80, 30, "get_cell(5, 2) spans two columns");
    check_rect(metrics.get_cell(20, 1), 360, 70, 40, 30, "get_cell(20, 1) wraps to row 1");
    // A span past the end of the row is clamped to the remaining columns.
    check_rect(metrics.get_cell(15, 4), 800, 40, 40, 30, "get_cell(15, 4) clamps span");

    check_rect(metrics.get_row_header(2), 0, 100, 200, 30, "get_row_header(2)");
    check_rect(metrics.get_row_framework(1), 200, 70, 640, 30, "get_row_framework(1)");
    check_rect(metrics.get_column_header(3), 320, 0, 40, 40, "get_column_header(3)");
}

void test_generate()
{
    CHexSvg svg(16);
    svg.set_address(0x1000);
    // add_byte() only records a box when auto-coloring is enabled, so enable it
    // before adding the byte (this mirrors current behavior).
    svg.set_auto_color(true);
    svg.add_byte(0x41);
    svg.add_dword(0xDEADBEEF);
    svg.add_qword(0x0123456789ABCDEF);

    std::string out = svg.generate();

    CHECK(out.rfind("<?xml", 0) == 0, "generated output starts with the XML declaration");
    CHECK(contains(out, "<svg"), "generated output contains an <svg element");
    CHECK(out.size() >= 6 && out.compare(out.size() - 6, 6, "</svg>") == 0,
          "generated output ends with </svg>");

    CHECK(contains(out, "0x0000000000001000"), "generated output contains the start address");
    CHECK(contains(out, ">41</text>"), "generated output contains the added byte hex text");
    CHECK(contains(out, ">DEADBEEF</text>"), "generated output contains the added dword hex text");
    CHECK(contains(out, ">0123456789ABCDEF</text>"), "generated output contains the added qword hex text");
}

void test_toggles()
{
    CHexSvg svg(16);
    svg.set_ascii(false);
    svg.set_bitmap(false);
    svg.set_auto_color(true);
    svg.add_byte(0x41);
    svg.add_dword(0xDEADBEEF);

    std::string out = svg.generate();

    // Bitmap cells use these fills; the ASCII column uses text-anchor="end".
    CHECK(!contains(out, "#e0e0e0"), "bitmap '1' cells omitted when set_bitmap(false)");
    CHECK(!contains(out, "#606060"), "bitmap '0' cells omitted when set_bitmap(false)");
    CHECK(!contains(out, "text-anchor=\"end\""), "ASCII column omitted when set_ascii(false)");

    // Sanity check that the markers above really are the default sections.
    CHexSvg with_sections(16);
    with_sections.set_auto_color(true);
    with_sections.add_byte(0x41);
    std::string with = with_sections.generate();
    CHECK(contains(with, "text-anchor=\"end\""), "ASCII column present by default");
    CHECK(contains(with, "#e0e0e0") || contains(with, "#606060"), "bitmap cells present by default");

    CHexSvg first;
    CHexSvg second;
    CHECK(first.auto_calc_color(0x41) == second.auto_calc_color(0x41),
          "auto_calc_color deterministic across instances");
    CHECK(first.auto_calc_color(0x41) == first.auto_calc_color(0x41),
          "auto_calc_color deterministic within an instance");
    // 0x41 ('A') falls in the 0x41..0x5A bucket -> highlights[2] == "#f0f0a0".
    CHECK(first.auto_calc_color(0x41) == "#f0f0a0", "auto_calc_color(0x41) maps to the A-Z palette entry");
}

void test_hex_box()
{
    auto metrics = std::make_shared<CHexSvgMetrics>(16, 200, 40, 30, 40);
    CHexBox box("41", 0, 1);

    std::string text = box.gen_text(metrics);
    CHECK(contains(text, "<text"), "gen_text emits a <text> element");
    CHECK(contains(text, ">41</text>"), "gen_text contains the box value");
    CHECK(contains(text, "x=\"220\""), "gen_text uses centered x (200 + 40/2)");
    CHECK(contains(text, "y=\"63\""), "gen_text uses centered y (40 + (30 + 16)/2)");

    std::string background = box.gen_framework_bg(metrics);
    CHECK(contains(background, "<rect"), "gen_framework_bg emits a <rect> element");
    CHECK(contains(background, "x=\"200\""), "gen_framework_bg uses cell x");
    CHECK(contains(background, "y=\"40\""), "gen_framework_bg uses cell y");
    CHECK(contains(background, "width=\"40\""), "gen_framework_bg uses cell width");
    CHECK(contains(background, "height=\"30\""), "gen_framework_bg uses cell height");
    CHECK(contains(background, "#a0ffa0"), "gen_framework_bg uses the box fill color");
}

struct TestCase
{
    const char* name;
    void (*function)();
};

} // namespace

int main()
{
    const TestCase tests[] = {
        { "CSvgTheme palette", test_svg_theme },
        { "CHexSvgMetrics geometry", test_metrics },
        { "CHexSvg::generate output", test_generate },
        { "CHexSvg toggles and auto color", test_toggles },
        { "CHexBox fragments", test_hex_box },
    };

    const int total = static_cast<int>(sizeof(tests) / sizeof(tests[0]));
    int failed_tests = 0;

    for (const TestCase& test : tests)
    {
        const int failures_before = g_ctx.failures;
        std::printf("RUN  %s\n", test.name);
        test.function();

        if (g_ctx.failures == failures_before)
        {
            std::printf("PASS %s\n", test.name);
        }
        else
        {
            ++failed_tests;
            std::printf("FAIL %s (%d failed check(s))\n", test.name, g_ctx.failures - failures_before);
        }
    }

    const int passed_tests = total - failed_tests;
    std::printf("\n%d test(s) run, %d passed, %d failed, %d failed check(s)\n",
                total, passed_tests, failed_tests, g_ctx.failures);

    if (failed_tests != 0)
    {
        std::printf("RESULT: FAIL\n");
        return 1;
    }

    std::printf("RESULT: PASS\n");
    return 0;
}
