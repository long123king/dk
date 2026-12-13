# 🤝 Contributing to dk

Thanks for your interest in improving `dk`! This guide covers the prerequisites, how to
build and test the extension, the conventions we follow, and how to get a pull request
merged.

`dk` is an additive, community-friendly WinDbg extension. Small, focused changes with a
clear description are the easiest to review.

---

## 📋 Prerequisites

| Requirement | Notes |
|-------------|-------|
| Windows 10/11 | The extension targets Windows and is built with MSVC |
| [WinDbg Preview](https://apps.microsoft.com/detail/windbg-preview/9PGJGD53TN86) or classic WinDbg | Needed to load and test `dk.dll` |
| [Windows SDK / WDK](https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/) with **Debugging Tools for Windows** | Provides the WinDbg headers and libraries (`engextcpp.hpp`, `dbgeng.lib`) |
| Visual Studio 2019 or later | The solution builds with the MSVC toolset (C++17) |
| Git | To clone and create branches |

A kernel debugging setup (a VM with a kernel debugger attached) is not required for most
changes, but it is required to test kernel-mode commands.

---

## 🏗️ Build Steps

1. Clone the repository:
   ```sh
   git clone https://github.com/long123king/dk.git
   cd dk
   ```
2. Open `dk.sln` in Visual Studio.
3. Select the configuration that matches your WinDbg:
   - **Release | x64** — 64-bit WinDbg (recommended)
   - **Release | Win32** — 32-bit WinDbg
   - Use the corresponding **Debug** configurations when diagnosing the extension itself.
4. Build the solution. The output is `dk.dll`.
5. Load it in WinDbg and confirm it responds:
   ```windbg
   .load <path>\dk.dll
   !dk help
   ```

> **Important:** The project expects the Debugging Tools include and library paths.
> If Visual Studio cannot find `engextcpp.hpp`, add the paths as described in the
> "Building a New WinDbg C++ Extension" section of the [README](README.md) (Windows
> Kits `Debuggers\inc` and `Debuggers\lib\<arch>`).

---

## 🎨 Coding Conventions

- **Language standard:** C++17. Avoid introducing a newer standard or third-party
  dependencies without discussing it first.
- **Style:** Match the surrounding code. The codebase generally uses:
  - 4-space indentation, braces on their own line
  - `PascalCase` for types and methods, `m_` prefixes for member fields
  - `snake_case` for free functions where the existing file does so
- **Scope:** Keep changes focused and additive where possible. Avoid unrelated
  refactors or reformatting in the same pull request.
- **Memory and errors:** Use the existing debugger wrappers and exception handling
  patterns. WinDbg extension code must not let exceptions escape into the engine.
- **Strings and output:** Use the existing `EXT_F_*` output helpers so output renders
  consistently in WinDbg (DML links, colors, and so on).
- **Comments:** Explain non-obvious debugger/model assumptions. Cite structure layouts
  or offsets when they matter.

---

## ➕ Adding a New `!dk` Command

Commands are implemented with a small macro-based table. To add one:

1. **Declare and define the handler.** Add a `DEFINE_CMD(<name>)` function in the
   relevant source file (for example `memory.cpp`, `process.cpp`, or a new file added to
   the project):
   ```cpp
   DEFINE_CMD(my_command)
   {
       // args[0] is the command name; args[1..] are the user's arguments.
       if (args.size() < 2)
       {
           EXT_F_OUT("Usage: !dk my_command <address>\n");
           return;
       }

       // Implement the command...
   }
   ```
   The `DEFINE_CMD` / `DECLARE_CMD` / `CMD_HANDLER` macros live in `CmdInterface.h`.

2. **Register it.** In `CmdList.cpp`, inside `RegisterCmdHandlers()`, add:
   ```cpp
   CMD_LIST->RegisterCmdHandler("my_command",
       CMD_HANDLER(my_command),
       "One-line description shown in !dk help",
       "!dk my_command <address>");
   ```

3. **Document it.** Add the command to the appropriate table in `README.md` (and update
   `docs/http-api.md` if you also expose it through the HTTP API).

4. **Build and test** both x64 and x86 where practical (see below).

---

## 🩹 The `engextcpp.cpp` Patch Requirement

`dk` vendors a patched copy of the Windows SDK's `engextcpp.cpp`. When you update the
Windows SDK or the project's copy of `engextcpp.cpp`, re-apply the compatibility fixes
below. They resolve MSVC errors around string-literal constness and a buffer-size check:

```diff
248c248
<     m_OptionChars = "/-";
---
>     m_OptionChars = const_cast<PSTR>("/-");
286c286
<     PSTR Value = "";
---
>     PSTR Value = const_cast<PSTR>("");
2673c2673
<              BufferChars > 0)
---
>              *BufferChars > 0)
```

Without these patches the project will not compile against current SDK headers. Keep the
patched file in sync when bumping the SDK.

---

## 🧪 Testing in WinDbg

Test changes in a real debugger session before opening a pull request:

1. Build `dk.dll` for the architecture you are testing.
2. Start WinDbg and load symbols for the target:
   ```windbg
   .load <path>\dk.dll
   ```
3. Exercise the command:
   ```windbg
   !dk help
   !dk my_command <args>
   ```
4. Test both **x64** and **x86** sessions when the change touches pointer-size-sensitive
   code or structure layouts. A 32-bit extension must match 32-bit WinDbg.
5. For TTD or model-related commands, test against a TTD trace and a live/dump session as
   appropriate.
6. If your change affects the HTTP API, start the server and check the routes:
   ```windbg
   !dk serve_start
   ```
   ```sh
   curl http://127.0.0.1:8080/api/server/status
   curl "http://127.0.0.1:8080/api/command/execute?command=!dk%20help"
   ```
   Stop it with `GET /api/server/stop` when finished.

Include the session type, target architecture, and WinDbg version in your pull request.

---

## 🚀 Pull Request Process

1. **Open an issue first** for large features or behavioral changes, so the approach can
   be discussed. Use the
   [bug report](.github/ISSUE_TEMPLATE/bug_report.md) or
   [feature request](.github/ISSUE_TEMPLATE/feature_request.md) template.
2. **Fork/branch.** Create a feature branch off `main` (for example
   `feature/my-command` or `fix/page-render-crash`). Do not open pull requests from
   `main` directly.
3. **Make the change** with a focused diff. Add or update documentation and the README
   command table where relevant.
4. **Build and test** the affected configurations.
5. **Commit** with a clear message (for example `fix: handle unreadable page during
   render`). Keep commits reasonably scoped.
6. **Open the pull request** against `main` and fill in the
   [pull request template](.github/pull_request_template.md). Describe:
   - What changed and why
   - How you tested it (WinDbg version, architecture, session type)
   - Any behavior changes or compatibility notes
7. **Respond to review feedback.** Maintainers may ask for tests, a narrower diff, or
   documentation. Once approved, a maintainer will merge the change.

CI runs the repository workflows on pull requests; make sure the build is green before
requesting review.

By contributing, you agree that your contributions are licensed under the project's
[MIT License](LICENSE).

---

## 💬 Questions?

Open a [GitHub issue](https://github.com/long123king/dk/issues) for general questions or
design discussion. For security issues, follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.
