# 🔒 Security Policy

Thank you for helping keep `dk` and its users safe. This document explains which
versions receive security fixes, how to report a vulnerability privately, and the
security model you should keep in mind when running the extension.

---

## 📦 Supported Versions

`dk` is a WinDbg extension that is distributed as pre-built release archives. Security
fixes are applied to the most recent release line.

| Version | Supported |
|---------|-----------|
| v1.0.5 (latest release) | ✅ Yes |
| Older releases | ❌ No — upgrade to the latest release |

If you are building from source, security fixes land on the `main` branch first and are
included in the next tagged release. Always prefer the latest release or the tip of
`main`.

---

## 🛡️ Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

Report vulnerabilities privately through GitHub's **private security advisory**
feature:

1. Go to the repository's **Security** tab:
   <https://github.com/long123king/dk/security>
2. Click **Report a vulnerability** (or open
   <https://github.com/long123king/dk/security/advisories/new>).
3. Describe the issue in as much detail as you can:
   - The affected version (`!dk help` or the release tag)
   - The host environment (WinDbg version, Windows version, x64/x86)
   - Reproduction steps or a proof-of-concept
   - The impact you believe the issue has

You will receive an acknowledgement through the advisory thread. We will investigate,
keep you updated on remediation, and credit you in the advisory unless you prefer to
remain anonymous.

Please give us a reasonable amount of time to release a fix before any public
disclosure.

---

## ⚠️ Security Considerations

`dk` is a debugging tool, and it is intentionally powerful. Understand the
implications before you load it or expose its HTTP server:

### The extension runs with full debugger access

`dk` is a **WinDbg extension** (`dk.dll`). Once loaded into WinDbg, it executes in the
debugger's process and operates through the debugger engine interfaces. Depending on
the session, that means it can:

- Read and write the memory of the target being debugged
- Inspect and manipulate kernel or user-mode state
- Run debugger commands and query the Debugger Data Model
- Read and write the filesystem with the debugger's privileges

Only load `dk` in sessions where you trust the debugger, the target, and anyone who
can send it commands. Treat `dk` with the same care as the debugger itself.

### The embedded HTTP server binds to localhost by default

The embedded HTTP API is started with:

```windbg
!dk serve_start [host] [port]
```

By default it listens on **`http://127.0.0.1:8080`** (loopback only). The API has no
authentication or authorization layer, because it is designed for local tooling on a
single machine. Anyone who can reach the listening socket can query debugger state and
run `!dk` commands through `/api/command/execute`.

Therefore:

- **Do not expose the server to untrusted networks.** Do not bind it to `0.0.0.0`, a
  LAN address, or a public interface unless you fully understand and accept the risk.
- Keep the default loopback binding unless you have a specific reason to change it.
- Stop the server when you are finished (`GET /api/server/stop`).
- Be cautious with reverse proxies, port forwarding, tunnels, and shared or multi-user
  hosts.
- Debugging kernel targets or sensitive production dumps can expose credentials,
  tokens, keys, and other secrets. Handle captures and API responses accordingly.

If you believe the server's behavior or bind defaults are unsafe in your environment,
please report it through the private advisory process above.

---

## ✅ Scope

This policy covers the `dk` source code and the official pre-built releases in this
repository. It does not cover vulnerabilities in WinDbg, Windows, or third-party
dependencies, which should be reported to their respective maintainers.
