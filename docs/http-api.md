# 🌐 dk Embedded HTTP API

`dk` ships an embedded HTTP server that exposes debugger state as JSON — plus a few
specialized endpoints such as SVG page renderings — so external tools, scripts, and
front-ends can query a WinDbg session over a small REST-like API.

This document is the complete reference for the routes registered in
`dk_server.cpp`. Every route listed here is dispatched by
`CDkEmbeddedServer::BuildHttpResponse`.

---

## 🚀 Base URL and Startup

The server is started from inside a WinDbg session:

```windbg
!dk serve_start [host] [port]
```

| Setting | Default |
|---------|---------|
| Host | `127.0.0.1` |
| Port | `8080` |
| Base URL | `http://127.0.0.1:8080` |

Examples:

```windbg
!dk serve_start                  ; 127.0.0.1:8080
!dk serve_start 127.0.0.1 9000   ; custom port
```

`serve_start` runs in **blocking mode**: while the server is running, the command
thread is occupied in WinDbg, and control returns when the server stops. Start it in a
session where you can leave that command running.

### Stopping the server

```sh
curl http://127.0.0.1:8080/api/server/stop
```

`!dk serve_stop` and `!dk serve_status` are intentionally disabled in blocking mode; use
the HTTP endpoints instead. You can also check liveness with `/api/server/status`.

> ⚠️ **Security:** the server has no authentication and runs with debugger privileges.
> Keep the default loopback binding and never expose it to untrusted networks. See
> [SECURITY.md](../SECURITY.md) for details.

---

## 📜 Request and Response Conventions

### Methods

- **All routes accept `GET`.**
- `/api/command/execute` **also accepts `POST`**.
- Any other method, or `POST` to any other route, returns a `405` error:

  ```json
  {
    "schemaVersion": "1.0",
    "error": {
      "code": "METHOD_NOT_ALLOWED",
      "message": "Only GET is supported (POST accepted for /api/command/execute)",
      "status": 405
    }
  }
  ```

> **POST note:** the current request parser only captures the request line, so send the
> command through the query string (`?command=...`) even for `POST`. A JSON body is
> tolerated but is not required.

### Success envelope

JSON routes return `200 OK` with `Content-Type: application/json; charset=utf-8` and a
body shaped like:

```json
{
  "schemaVersion": "1.0",
  "requestId": "42",
  "...": "route-specific fields"
}
```

`requestId` is a monotonically increasing per-process counter. `/api/page/render*`
returns `schemaVersion` `"2.0"`. `/api/page/svg` is the exception: it returns raw
`image/svg+xml`, not a JSON envelope.

### Error envelope

Handled errors return an HTTP error status and:

```json
{
  "schemaVersion": "1.0",
  "error": {
    "code": "NOT_FOUND",
    "message": "Route not found",
    "status": 404
  }
}
```

Unknown routes return `404 NOT_FOUND`. A route-specific failure can also return `200`
with an `"available": false` plus `"message"`/`"error"` field (for example when no
process is active or a required query parameter is missing).

### Shared query parameters

Several state routes accept TTD position selectors and thread/address selectors:

| Parameter | Meaning |
|-----------|---------|
| `thread_id` (alias `threadId`) | Select a thread by ID; defaults to the current thread |
| `address`, `addr`, `va`, `page_base`, `page` | Target virtual address (decimal or `0x` hex); defaults to `RSP` for page routes |
| `major` + `minor` | Seek to a TTD position before collecting data |
| `time` | Seek by normalized trace position (`0.0`–`1.0`; values `> 1` are treated as `0`–`10000`) |

`major`/`minor` take precedence over `time`. Routes that accept position selectors
restore the original TTD position after they finish. Query keys and values are
URL-decoded, including `%xx` escapes and `+` as space.

`/api/function-calls` and `/api/ttd/mem-access` require a TTD session; without one they
return `"available": false` and an explanatory `message`. The other `/api/ttd/*` routes
still respond outside TTD, but with empty arrays and zero counts.

---

## 🗺️ Route Summary

| Route | Method(s) | Purpose |
|-------|-----------|---------|
| [`/`](#-root-index) | GET | Index of registered routes |
| `/api/server/status` | GET | Server state and uptime |
| `/api/server/stop` | GET | Stop the server |
| `/api/capabilities` | GET | Session flags and route list |
| `/api/command/execute` | GET, POST | Run a WinDbg command |
| `/api/ttd/trace-info` | GET | TTD trace bounds and current position |
| `/api/ttd/modules` | GET | Modules with TTD load/unload lifetimes |
| `/api/ttd/threads` | GET | Threads with TTD create/terminate lifetimes |
| `/api/ttd/events/lifetime` | GET | Raw and summarized module/thread lifetime events |
| `/api/ttd/mem-access` | GET | TTD memory-access search over an address range |
| `/api/function-calls` | GET | TTD function-call search |
| `/api/registers` | GET | Thread register values |
| `/api/callstack` | GET | Thread call stack |
| `/api/page` | GET | 4 KB page bytes plus pointer annotations |
| `/api/page/svg` | GET | Page rendered as an SVG document |
| `/api/page/render` | GET | Structured page layout, annotations, and disassembly |
| `/api/page/render/code` | GET | Same as render, disassembly only |
| `/api/page/render/data` | GET | Same as render, annotations only |
| `/api/pe` | GET | PE headers, sections, directories, imports, exports |
| `/api/strings` | GET | Search user-mode memory for ASCII/Unicode strings |
| `/api/memory/layout` | GET | Virtual-address-space regions for a layout view |
| `/api/environment` | GET | PEB/LDR/process-parameter and thread environment data |
| `/api/model` | GET | Browse and invoke the Debugger Data Model |

> **Note:** the route arrays returned by `/` and `/api/capabilities` are informational
> and currently omit `/api/page/render`, `/api/page/render/code`,
> `/api/page/render/data`, and `/api/ttd/mem-access`. Those routes are still fully
> dispatched — this table and `BuildHttpResponse` are authoritative.

---

## 🏠 Root Index

### `GET /`

Returns server name, phase, schema version, and the informational route list.

```sh
curl http://127.0.0.1:8080/
```

```json
{
  "schemaVersion": "1.0",
  "name": "dk embedded server",
  "phase": 2,
  "routes": ["/api/server/status", "/api/server/stop", "..."]
}
```

---

## 🖥️ Server Routes

### `GET /api/server/status`

Returns whether the server is running, its bind address, and uptime.

```sh
curl http://127.0.0.1:8080/api/server/status
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "1",
  "server": {
    "running": true,
    "host": "127.0.0.1",
    "port": 8080,
    "uptimeMs": 12345
  }
}
```

### `GET /api/server/stop`

Requests a graceful shutdown and returns control to WinDbg.

```sh
curl http://127.0.0.1:8080/api/server/stop
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "2",
  "server": {
    "running": false,
    "stopping": true,
    "message": "Stop requested. Server will exit and return control to WinDbg."
  }
}
```

### `GET /api/capabilities`

Reports server metadata, session-mode flags, pointer size, and the informational route
list. No query parameters.

```sh
curl http://127.0.0.1:8080/api/capabilities
```

```json
{
  "server": {
    "schemaVersion": "1.0",
    "name": "dk embedded server",
    "phase": 2,
    "uptimeMs": "12345",
    "requestCount": "7"
  },
  "session": {
    "isTTD": true,
    "isUsermode": true,
    "isKernelmode": false,
    "isDump": true,
    "isLive": false,
    "isNT": true,
    "pointerSize": 8,
    "is64Bit": true
  },
  "routes": ["/api/server/status", "/api/server/stop", "..."]
}
```

`pointerSize` is the host debugger's pointer size (4 for 32-bit WinDbg, 8 for 64-bit).

---

## ⌨️ Command Route

### `GET|POST /api/command/execute`

Executes a WinDbg command through the debugger engine and returns the captured output
lines. The call is **blocking** and is not interruptible from the same thread.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `command` | One of `command`/`cmd` | Command text to execute |
| `cmd` | alias | Alias for `command` |
| `timeoutMs` (alias `timeout`) | No | Recorded timeout intent for clients; not enforced by the server itself |

```sh
curl "http://127.0.0.1:8080/api/command/execute?command=!dk%20help"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "3",
  "command": {
    "input": "!dk help",
    "lineCount": 2,
    "lines": ["...", "..."],
    "output": "...\n..."
  },
  "timing": {
    "elapsedMs": 12
  }
}
```

If `command` is missing, the route returns `200` with
`command.message = "Query parameter 'command' is required."` and an empty `lines` array.

---

## ⏱️ TTD Routes

### `GET /api/ttd/trace-info`

Returns whether a trace is available, the dump file name, and — for TTD sessions — the
trace's first, last, and current positions.

```sh
curl http://127.0.0.1:8080/api/ttd/trace-info
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "4",
  "trace": {
    "available": true,
    "isTTD": true,
    "dumpFile": "C:\\dumps\\app.run",
    "firstPos": { "major": "1", "minor": 0 },
    "lastPos": { "major": "9", "minor": 100 },
    "currentPos": { "major": "3", "minor": 42 }
  }
}
```

`firstPos`, `lastPos`, and `currentPos` appear only when a trace is available.

### `GET /api/ttd/modules`

Lists modules with base address, image size, path, main-module flag, and per-module TTD
load/unload lifetimes. In TTD sessions it seeks to the end of the trace to enumerate
modules and then restores the position. No query parameters.

```json
{
  "schemaVersion": "1.0",
  "requestId": "5",
  "trace": { "isTTD": true },
  "modules": [
    {
      "moduleId": "7ff6...",
      "name": "app.exe",
      "path": "C:\\app\\app.exe",
      "baseAddress": 140700000000,
      "imageSize": 40960,
      "loadPosition": { "available": true, "major": "1", "minor": 0 },
      "unloadPosition": { "available": false, "major": "0", "minor": 0 },
      "lifetimes": [
        {
          "loadPosition": { "available": true, "major": "1", "minor": 0 },
          "unloadPosition": { "available": false, "major": "0", "minor": 0 }
        }
      ],
      "isMain": true,
      "laneOrderHint": 0
    }
  ],
  "moduleCount": 1
}
```

### `GET /api/ttd/threads`

Lists threads with process start address/symbol and TTD create/terminate lifetimes.
No query parameters.

```json
{
  "schemaVersion": "1.0",
  "requestId": "6",
  "trace": { "isTTD": true },
  "threads": [
    {
      "threadId": 1234,
      "procAddress": 140700001000,
      "procSymbol": { "available": false, "name": "", "displacement": 0 },
      "createPosition": { "available": true, "major": "1", "minor": 0 },
      "terminatePosition": { "available": false, "major": "0", "minor": 0 },
      "lifetimes": [
        {
          "createPosition": { "available": true, "major": "1", "minor": 0 },
          "terminatePosition": { "available": false, "major": "0", "minor": 0 }
        }
      ]
    }
  ],
  "threadCount": 1
}
```

### `GET /api/ttd/events/lifetime`

Returns raw module/thread lifetime events plus aggregated per-module and per-thread
summaries. In non-TTD sessions the arrays are empty and the counts are `0`.

```json
{
  "schemaVersion": "1.0",
  "requestId": "7",
  "trace": { "isTTD": true },
  "moduleLifetimeEvents": [
    {
      "eventType": "ModuleLoad",
      "kind": "moduleLoad",
      "position": { "major": "1", "minor": 0 },
      "module": {
        "moduleId": "7ff6...",
        "name": "app.exe",
        "path": "C:\\app\\app.exe",
        "baseAddress": 140700000000,
        "imageSize": 40960
      }
    }
  ],
  "threadLifetimeEvents": [
    {
      "eventType": "ThreadCreate",
      "kind": "threadCreate",
      "position": { "major": "1", "minor": 10 },
      "thread": { "id": 1234 }
    }
  ],
  "moduleLifetimes": [
    {
      "moduleId": "7ff6...",
      "name": "app.exe",
      "path": "C:\\app\\app.exe",
      "baseAddress": 140700000000,
      "imageSize": 40960,
      "firstEventPosition": { "major": "1", "minor": 0 },
      "lastEventPosition": { "major": "9", "minor": 0 },
      "loadPosition": { "available": true, "major": "1", "minor": 0 },
      "unloadPosition": { "available": false, "major": "0", "minor": 0 }
    }
  ],
  "threadLifetimes": [
    {
      "threadId": 1234,
      "firstEventPosition": { "major": "1", "minor": 10 },
      "lastEventPosition": { "major": "9", "minor": 0 },
      "createPosition": { "available": true, "major": "1", "minor": 10 },
      "terminatePosition": { "available": false, "major": "0", "minor": 0 }
    }
  ],
  "moduleLifetimeEventCount": 1,
  "threadLifetimeEventCount": 1
}
```

### `GET /api/ttd/mem-access`

Searches TTD memory-access events for an address range and optional time window.
Requires TTD mode.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `start_addr` (alias `start`) | Yes | Start of the address range |
| `end_addr` (alias `end`) | Yes | End of the address range; must be greater than start |
| `mode` | No | `R`/`read`, `W`/`write` (default), `E`/`exec`, `C`/`all`, `RW` |
| `noLimit` | No | `true`/`1` disables the default count/time caps |
| `maxResults` (alias `limit`) | No | Default `500`; capped at `5000` unless `noLimit` |
| `timeoutMs` (alias `timeout`) | No | Default `30000`; capped at `120000` unless `noLimit` |
| `timeStartMajor`, `timeStartMinor`, `timeEndMajor`, `timeEndMinor` | No | Explicit TTD position window |
| `timeStartPct`, `timeEndPct` | No | Percentage window (`0`–`100`) converted to positions |

```sh
curl "http://127.0.0.1:8080/api/ttd/mem-access?start_addr=0x7ff600000000&end_addr=0x7ff600001000&mode=W"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "8",
  "available": true,
  "accesses": [
    {
      "startPos": { "major": "3", "minor": 10 },
      "endPos": { "major": "3", "minor": 12 },
      "accessType": "W",
      "ip": "0x00007ff600001234",
      "ipSymbol": "app!main+0x14",
      "address": "0x00007ff600000100",
      "size": 8,
      "value": "0x2a",
      "overwrittenValue": "0x0",
      "threadId": 1234,
      "eventType": "..."
    }
  ],
  "collectedCount": 1,
  "totalCount": 1,
  "timedOut": false,
  "query": {
    "startAddr": "0x00007ff600000000",
    "endAddr": "0x00007ff600001000",
    "mode": "W",
    "maxResults": 500
  },
  "timing": { "elapsedMs": 15, "timeoutMs": 30000 }
}
```

`timedOut` is `true` when the soft timeout was hit; `message` explains partial results.

### `GET /api/function-calls`

Searches TTD `TTD.Calls` events for calls matching a symbol, module, or address.
Requires TTD mode.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `target` (alias `query`, `name`) | Yes | Symbol name, module, or address (`0x...`) |
| `limit` | No | Maximum events returned; default `200`, capped at `1000` |

```sh
curl "http://127.0.0.1:8080/api/function-calls?target=app!main&limit=50"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "9",
  "available": true,
  "events": [
    {
      "eventId": "3:10:1234:7ff600001000",
      "summary": "app!main  tid=1234  3:10",
      "function": "app!main",
      "rawFunction": "main",
      "module": "app",
      "threadId": 1234,
      "eventType": 0,
      "functionAddress": "0x00007ff600001000",
      "returnAddress": "0x00007ff600002000",
      "returnValue": "0x0000000000000000",
      "symbolDisplacement": 0,
      "startPosition": { "major": "3", "minor": 10 },
      "endPosition": { "major": "3", "minor": 12 },
      "parameters": ["0x0000000000000001"]
    }
  ],
  "returnedCount": 1,
  "totalCount": 1,
  "query": {
    "input": "app!main",
    "pattern": "app!main",
    "resolvedSymbol": null,
    "mode": "symbol"
  }
}
```

When `target` parses as an address, `query.mode` is `"address"` and `query.address` is
included. `parameters` holds register-based arguments (and stack arguments when they can
be read).

---

## 🧠 Debugger State Routes

### `GET /api/registers`

Returns register values for a thread as zero-padded hex strings. Select a thread with
`thread_id`/`threadId`, and optionally seek a TTD position with `major`/`minor` or
`time`.

```sh
curl "http://127.0.0.1:8080/api/registers?thread_id=1234"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "10",
  "trace": { "isTTD": true },
  "registers": {
    "rax": "0x0000000000000000",
    "rbx": "0x00007ff600000000",
    "rcx": "0x0000000000000001",
    "rdx": "0x0000000000000000",
    "rsi": "0x0000000000000000",
    "rdi": "0x0000000000000000",
    "rbp": "0x0000000000000000",
    "rsp": "0x000000a1b2c3d000",
    "rip": "0x00007ff600001234"
  },
  "available": true,
  "threadId": 1234
}
```

Only registers the debugger can read are present. `rip` and `rsp` fall back to the top
frame's `InstructionOffset`/`StackOffset` when direct register access is unavailable.

### `GET /api/callstack`

Returns stack frames for a thread.

| Parameter | Description |
|-----------|-------------|
| `thread_id` (alias `threadId`) | Thread to inspect; defaults to current |
| `major`, `minor`, `time` | Optional TTD position |

```sh
curl "http://127.0.0.1:8080/api/callstack?thread_id=1234"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "11",
  "trace": { "isTTD": true },
  "frames": [
    {
      "frameNumber": 0,
      "instructionOffset": 140700001234,
      "returnOffset": 0,
      "frameOffset": 0,
      "stackOffset": 173500000000,
      "function": "app!main",
      "displacement": 0
    }
  ],
  "available": true,
  "threadId": 1234,
  "frameCount": 1
}
```

### `GET /api/page`

Reads a 4 KB page (defaulting to the `RSP` page) and returns its raw bytes as a lowercase
hex string plus pointer/string/call annotations produced by `CMemoryAnalyzer`.

| Parameter | Description |
|-----------|-------------|
| `address` (alias `addr`, `va`, `page_base`, `page`) | Page address; defaults to `RSP` |
| `thread_id` (alias `threadId`) | Thread whose `RSP` is used |
| `major`, `minor`, `time` | Optional TTD position |

```sh
curl "http://127.0.0.1:8080/api/page?address=0x000000a1b2c3d000"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "12",
  "available": true,
  "pageAddr": "0x000000a1b2c3d000",
  "rsp": "0x000000a1b2c3d010",
  "bytes": "0000000000000000...",
  "ptr2sym": [
    { "offset": 16, "symbol": "app!main", "targetAddr": "0x00007ff600001234" }
  ],
  "ptr2local": [{ "fromOffset": 32, "toOffset": 48 }],
  "ptr2heap": [
    { "offset": 64, "targetAddr": "0x000001f000001000", "heapBase": "0x000001f000000000", "heapSize": 4096 }
  ],
  "ptr2astr": [{ "offset": 80, "text": "hello" }],
  "ptr2ustr": [{ "offset": 96, "text": "hello" }],
  "ptr2call": [
    { "offset": 112, "kind": "call", "targetAddr": "0x00007ff600001000", "symbol": "app!foo", "instrLen": 5, "inPage": false }
  ]
}
```

`bytes` is exactly `8192` hex characters (`4096` bytes). On an invalid `address`, the
route returns `200` with `"error": "Invalid address query parameter"` and
`available: false`.

### `GET /api/page/svg`

Renders a page as an SVG document. Unlike the JSON routes, the response body is the SVG
itself with `Content-Type: image/svg+xml; charset=utf-8`.

| Parameter | Description |
|-----------|-------------|
| `address` (alias `addr`, `va`, `page_base`, `page`) | Page address; defaults to `RSP` |
| `thread_id` (alias `threadId`) | Thread whose `RSP` is used |
| `dark` | `1` or `true` selects the dark theme |
| `major`, `minor`, `time` | Optional TTD position |

```sh
curl "http://127.0.0.1:8080/api/page/svg?address=0x000000a1b2c3d000&dark=1" -o page.svg
```

Errors: `503 NO_PROCESS`, `400 BAD_ADDRESS`, `503 NO_RSP`, `500 SVG_FAILED` (JSON error
envelope).

### `GET /api/page/render`

Returns a structured page description for the front-end: layout constants, light/dark
color schemes, byte data, annotations, and (for code pages) disassembly. Uses
`schemaVersion` `"2.0"` and the same address/thread/position parameters as
`/api/page`.

```json
{
  "schemaVersion": "2.0",
  "requestId": "13",
  "available": true,
  "pageAddr": "0x00007ff600001000",
  "rsp": "0x000000a1b2c3d010",
  "bytes": "4883ec28...",
  "layout": {
    "gridWidth": 40,
    "gridHeight": 30,
    "addrWidth": 180,
    "rows": 512,
    "columns": 8,
    "originX": 100,
    "originY": 100
  },
  "colorScheme": {
    "dark": { "zero": "#2f7ea0", "bg": "#161b22", "localColor": "#8ff79a" },
    "light": { "zero": "#a0f0f0", "bg": "#f6f8fa", "localColor": "green" }
  },
  "annotations": {
    "ptr2sym": [],
    "ptr2local": [],
    "ptr2heap": [],
    "ptr2astr": [],
    "ptr2ustr": [],
    "ptr2call": []
  },
  "disasm": [
    { "offset": 0, "bytes": "48 83 ec 28", "text": "sub     rsp,28h" }
  ]
}
```

### `GET /api/page/render/code`

Same response shape as `/api/page/render`, but emits **disassembly only** (annotation
arrays stay empty). Use this for pages the caller already knows are code pages.

### `GET /api/page/render/data`

Same response shape as `/api/page/render`, but emits **annotations only** (`disasm` is
omitted). Use this for data pages.

The split lets clients pick the cheapest endpoint for a page type; the legacy
`/api/page/render` returns both.

---

## 🔬 Analysis Routes

### `GET /api/pe`

Parses the PE image in the target. Without parameters it resolves the current process's
main image base; otherwise pass an explicit base.

| Parameter | Description |
|-----------|-------------|
| `imageBase` | PE image base |
| `address` | Fallback alias used when `imageBase` is absent |

```sh
curl "http://127.0.0.1:8080/api/pe"
curl "http://127.0.0.1:8080/api/pe?imageBase=0x00007ff600000000"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "14",
  "available": true,
  "imageBase": "0x7ff600000000",
  "moduleName": "",
  "architecture": "x64",
  "headers": {
    "dos": {
      "id": "dos",
      "name": "IMAGE_DOS_HEADER",
      "address": "0x7ff600000000",
      "size": 64,
      "fields": [
        { "name": "e_magic", "value": "0x5a4d" },
        { "name": "e_lfanew", "value": "0xf8" },
        { "name": "ntHeaderAddress", "value": "0x7ff6000000f8" }
      ]
    },
    "nt": {
      "id": "nt",
      "name": "IMAGE_NT_HEADERS64",
      "address": "0x7ff6000000f8",
      "size": 264,
      "fields": [
        { "name": "Signature", "value": "0x4550" },
        { "name": "Machine", "value": "0x8664" },
        { "name": "NumberOfSections", "value": "5" },
        { "name": "AddressOfEntryPoint", "value": "0x1234" },
        { "name": "ImageBase", "value": "0x7ff600000000" },
        { "name": "SizeOfImage", "value": "0xa000" },
        { "name": "SizeOfHeaders", "value": "0x400" }
      ]
    }
  },
  "sections": [
    {
      "name": ".text",
      "virtualAddress": "0x1000",
      "virtualSize": "0x8000",
      "rawSize": "0x8000",
      "characteristics": "0x60000020",
      "address": "0x7ff600001000"
    }
  ],
  "dataDirectories": [
    { "id": "dir-0", "index": 0, "name": "EXPORT", "virtualAddress": "0x0", "size": "0x0", "address": "" }
  ],
  "imports": [
    {
      "id": "import-0",
      "name": "KERNEL32.dll",
      "descriptorAddress": "0x7ff600002000",
      "nameRva": "0x2000",
      "originalFirstThunk": "0x2010",
      "firstThunk": "0x3000",
      "timeDateStamp": "0x0",
      "forwarderChain": "0x0",
      "functions": [
        {
          "index": 0,
          "thunkAddress": "0x7ff600002010",
          "iatAddress": "0x7ff600003000",
          "ordinal": null,
          "hint": 0,
          "name": "GetProcAddress"
        }
      ]
    }
  ],
  "exports": null,
  "relationships": [
    { "from": "dos", "to": "nt", "label": "e_lfanew" },
    { "from": "nt", "to": "dir-0", "label": "Export Directory" },
    { "from": "nt", "to": "dir-1", "label": "Import Directory" }
  ],
  "notes": ["No export descriptor found or export directory is empty."]
}
```

When the image cannot be resolved or parsed, the route returns `200` with
`available: false` and an explanatory `notes` entry.

### `GET /api/strings`

Searches user-mode process memory for an ASCII and Unicode string. User-mode sessions
only.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `q` (alias `query`, `text`, `pattern`) | Yes | Text to search for |
| `limit` | No | Max matches per encoding; default `100`, capped at `500` |
| `start` (alias `rangeStart`) | No | Range start; default `0x0` |
| `end` (alias `rangeEnd`) | No | Range end; default `0x7fffffff0000` |
| `scope` | No | `smart` (default), `modules`/`images`, `all`, `writable`/`write` |
| `writableOnly` (alias `writable`) | No | `1`/`true`/`yes` to restrict to writable pages |

```sh
curl "http://127.0.0.1:8080/api/strings?q=password&scope=modules&limit=20"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "15",
  "available": true,
  "query": {
    "text": "password",
    "limit": 20,
    "rangeStart": "0x0",
    "rangeEnd": "0x7fffffff0000",
    "scope": "modules"
  },
  "ascii": [
    { "address": "0x7ff600003000", "page": "0x7ff600003000", "offsetInPage": "0x0", "length": 8 }
  ],
  "unicode": [],
  "notes": ["ASCII: loaded module images only.", "No Unicode matches found."]
}
```

`smart` mode searches writable pages first, then loaded module images if nothing is
found. `all` is slower on large processes.

### `GET /api/memory/layout`

Returns a snapshot of the process virtual address space for a multi-level Memory Layout
visualization: deterministic VA landmarks plus modules, threads/stacks, and heaps.
Takes no query parameters.

```json
{
  "schemaVersion": "1.0",
  "requestId": "16",
  "available": true,
  "isUsermode": true,
  "isKernelmode": false,
  "isTTD": false,
  "landmarks": [
    { "name": "Null / Reserved", "base": "0x0000000000000000", "end": "0x0000000000010000", "kind": "reserved", "color": "#3a3a3a" },
    { "name": "User Space", "base": "0x0000000000010000", "end": "0x00007FFFFFFFFFFF", "kind": "user", "color": "#1a2a1a" },
    { "name": "Kernel Space", "base": "0xFFFF000000000000", "end": "0xFFFFFFFFFFFFFFFF", "kind": "kernel", "color": "#2a1a2a" }
  ],
  "modules": [
    { "name": "app.exe", "path": "C:\\app\\app.exe", "base": "0x00007ff600000000", "end": "0x00007ff60000a000", "size": 40960, "kind": "module" }
  ],
  "threads": [],
  "heaps": []
}
```

### `GET /api/environment`

Returns process environment anchors (PEB, LDR, process parameters, environment block,
image base), thread descriptors, the three LDR module list orders, and parsed
PEB/LDR/process-parameter fields. Takes no query parameters.

```json
{
  "schemaVersion": "1.0",
  "requestId": "17",
  "available": true,
  "isTTD": false,
  "process": {
    "environmentBlockAddress": "0x000000a1b2c00000",
    "pebAddress": "0x000000a1b2c01000",
    "ldrAddress": "0x000000a1b2c02000",
    "processParametersAddress": "0x000000a1b2c03000",
    "imageBaseAddress": "0x00007ff600000000"
  },
  "threads": [],
  "ldrLists": {
    "inLoadOrder": [],
    "inMemoryOrder": [],
    "inInitializationOrder": []
  },
  "pebFields": [],
  "ldrFields": [],
  "processParametersFields": [],
  "structures": [],
  "notes": []
}
```

### `GET /api/model`

Browses the Debugger Data Model or invokes model methods. This is the API equivalent of
the `!dk ls_model` / `!dk mobj` / `!dk call` commands.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `expr` (alias `expression`, `path`, `query`) | No | Model expression; default `@$cursession` |
| `depth` (alias `r`) | No | Expansion depth; default `2`, capped at `8` |
| `invoke` | No | `1`/`true` to treat `expr` as a method invocation |
| `args` | No | Comma-separated arguments for the invocation |

Supported roots include `@$cursession`, `@$curprocess`, `@$curthread`, `@$curstack`,
`@$curframe`, and the `Debugger.*` paths. Method calls use
`<path.to.Method>(arg1, "arg2", true)` syntax.

```sh
curl "http://127.0.0.1:8080/api/model?expr=@$curprocess.Threads&depth=2"
curl "http://127.0.0.1:8080/api/model?expr=@$curprocess&invoke=false"
```

```json
{
  "schemaVersion": "1.0",
  "requestId": "18",
  "model": {
    "expression": "@$curprocess.Threads",
    "depth": 2,
    "available": true,
    "invocation": {
      "requested": false,
      "target": "",
      "args": [],
      "succeeded": false
    },
    "roots": ["Debugger", "Debugger.Sessions", "@$cursession", "..."],
    "snippets": [
      { "label": "List Sessions", "expr": "Debugger.Sessions", "mode": "browse", "depth": 2 }
    ],
    "notes": ["..."],
    "summary": {
      "label": "Threads",
      "path": "@$curprocess.Threads",
      "kind": "Collection",
      "value": "",
      "valueType": "",
      "address": "",
      "display": "Collection",
      "browsable": true
    },
    "properties": [],
    "items": [
      {
        "label": "[0]",
        "path": "@$curprocess.Threads[0]",
        "kind": "Thread",
        "value": "",
        "valueType": "",
        "address": "0x...",
        "display": "Thread",
        "browsable": true
      }
    ],
    "limits": { "propertyLimit": 64, "itemLimit": 64 }
  }
}
```

`model.error` is set when the expression is missing, malformed, or a raw `dx` command is
passed (only model paths and aliases are accepted). A failed model or method lookup yields
`available: false` with an `error` description.

---

## 🧪 Example Session

```sh
# Check that the server is up
curl http://127.0.0.1:8080/api/server/status

# Inspect the current session's capabilities
curl http://127.0.0.1:8080/api/capabilities

# Run a debugger command
curl "http://127.0.0.1:8080/api/command/execute?command=!dk%20pses"

# Dump the current thread's registers and call stack
curl "http://127.0.0.1:8080/api/registers"
curl "http://127.0.0.1:8080/api/callstack"

# Render the RSP page as JSON and as SVG
curl "http://127.0.0.1:8080/api/page/render"
curl "http://127.0.0.1:8080/api/page/svg?dark=1" -o stack-page.svg

# Stop the server and return control to WinDbg
curl http://127.0.0.1:8080/api/server/stop
```

---

## ⚠️ Notes and Limitations

- **No authentication.** The server trusts any client that can reach the socket. Keep it
  on loopback. See [SECURITY.md](../SECURITY.md).
- **Blocking execution.** `/api/command/execute` blocks while the command runs, and
  `timeoutMs` is recorded for clients but not enforced by the server.
- **Single-threaded serve loop.** Requests are handled by the serving command thread;
  long-running queries delay subsequent requests.
- **TTD only:** `/api/function-calls`, `/api/ttd/mem-access`, and the lifetime routes
  return empty/`available: false` results outside a TTD session.
- **No-store.** All responses set `Cache-Control: no-store`; they are snapshots of a live
  debugger session and can change between requests.
- **Route list accuracy:** use this document and `BuildHttpResponse` in `dk_server.cpp`
  as the source of truth; the arrays in `/` and `/api/capabilities` are informational.
