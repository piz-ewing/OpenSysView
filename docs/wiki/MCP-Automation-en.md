[简体中文](MCP-自动化.md) · **English**

# MCP Automation

OpenSysView includes a built-in local MCP (Model Context Protocol) server, so AI clients or automation agents can directly call system analysis and operation capabilities without deploying an extra server.

## Basic Architecture

- Transport: **Streamable HTTP** (`POST /mcp`)
- Default address: `127.0.0.1:15334`
- Default endpoint: `http://127.0.0.1:15334/mcp`
- Authentication: `Authorization: Bearer <token>`
- Listens on loopback only by default; non-loopback listening requires explicitly enabling `mcp_allow_remote` (check **Allow non-loopback listening (including 0.0.0.0)** on the MCP tab in Settings)

The service runs on a dedicated thread with its own Tokio Runtime and does not block UI rendering.

## Enable and Configure

1. Open OpenSysView.
2. Go to **Options → Settings → MCP**.
3. Ensure MCP auto-start is enabled, or start the service manually.
4. Copy the generated client configuration snippet from the UI and paste it into an MCP client that supports Streamable HTTP.

With default settings, the MCP server starts automatically after the application launches. You can also manage it from the console with `.mcp start`, `.mcp stop`, `.mcp status`, and `.mcp token`.

### Listen on 0.0.0.0 (Remote Access)

1. Open **Options → Settings → MCP**.
2. Check **Allow non-loopback listening (including 0.0.0.0)** (corresponding to `mcp_allow_remote = true`).
3. Change the listen address to `0.0.0.0` and confirm the port (default `15334`).
4. Stop and start the MCP service (or restart OpenSysView); the status will then show the actual reachable network interface address: `http://<local-nic-ip>:15334/mcp`.
5. Allow that TCP port in Windows Firewall (only for trusted networks); clients connect with `Authorization: Bearer <token>`.
6. If you cannot find a usable remote address, check `mcp_addr`/`mcp_allow_remote` under `[settings]` in `%APPDATA%\OpenSysView\config.toml`, then restart the application.

> If **Allow non-loopback listening** is not checked, binding to `0.0.0.0` is rejected with an error by design as a security safeguard. The server still validates the Host header (accepting only loopback, local NIC IPs, the computer name, or a configured non-wildcard address). Use the address shown in the status bar or the corresponding local IP.

### Configuration Example

The actual token is shown on the application Settings page; do not commit real tokens to the repository or share them publicly.

```json
{
  "mcpServers": {
    "opensysview": {
      "url": "http://127.0.0.1:15334/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_TOKEN>"
      }
    }
  }
}
```

### Available Options

| Setting | Description |
| --- | --- |
| Start automatically | Start the MCP service automatically after the application launches |
| Listen address | Defaults to `127.0.0.1`; keeping loopback is recommended |
| Listen port | Defaults to `15334` |
| Allow remote listening | Off by default; make sure the network is trusted before enabling |
| Allow dangerous write operations | Off by default; recommended only in isolated virtual machines. When enabled, dangerous write operations that require explicit authorization are allowed; actual execution is still constrained by administrator privileges and kernel driver policy |
| Disabled tools | Disable individual MCP tools |
| Token | 256-bit random access token; view or regenerate it on the Settings page |

## Supported Clients

Any client or Agent Harness that supports standard MCP Streamable HTTP transport and Bearer Token authentication can connect. The UI provides usage guidance for mainstream AI clients. After connecting, read `tools/list` first to get tool names, descriptions, and `inputSchema`; do not guess parameter formats.

Recommended workflow:

1. Configure the OpenSysView MCP endpoint and token in your AI client.
2. After connecting, call `tools/list` to inspect the currently available tools and parameter structures.
3. Describe your goal in natural language; the AI selects and combines tools to query, locate, or operate.
4. For long-running operations, tools return a `job_id`; query task status and results with the task tools, and cancel when necessary.

## Tool Capabilities Overview

MCP tools are organized by domain and cover:

- Processes: list, details, modules, threads, handles, operations, and kill
- Memory: statistics, layout, read, write, search, protection attributes, and regions
- Kernel: status, drivers, devices, kernel tables, callbacks, and events
- Network: connections, interfaces, routes, firewall, WFP, and DNS
- Files and storage: file read/write, copy/rename/delete, attributes and access control, Toolbox, and cleanup
- Security: services, tasks, startup items, hijack items, Defender, firewall, and event logs
- System: hardware information, environment variables, windows, objects, Hosts, and system utilities
- Coding helpers: encoding, hashing, constant lookup, assembly/disassembly, PE scanning, and file analysis

Because the tool set may change between releases, always rely on the `tools/list` result from the connected server.

## Security Notes

> MCP tools have real local system query and control capabilities. Keep your access token safe.

- Listens on `127.0.0.1` only by default to avoid exposing the service to untrusted networks.
- All tool requests require Bearer Token authentication.
- Before enabling `mcp_allow_remote` or changing the listen address, make sure the network environment is trusted and control firewall access yourself.
- By design, the audit log records raw call parameters without redaction. Avoid passing passwords, keys, or other sensitive information through MCP.
- The token is stored in plaintext in `%APPDATA%\OpenSysView\config.toml`; do not share that file publicly.
- High-risk write operations still require Windows privileges and final backend validation; insufficient privileges return an explicit error.
- You can disable high-risk tools you do not need in Settings to reduce the risk of accidental operations.

## Troubleshooting Connection Issues

1. Confirm the MCP status on the Settings page is Started, and note the actual listen address, port, and token.
2. Confirm the client uses the `POST /mcp` endpoint and sends the correct `Authorization: Bearer <token>`.
3. Check whether port `15334` is occupied by another program; you can change the port in Settings and update the client configuration accordingly.
4. Check application logs under `%APPDATA%\OpenSysView\logs` for startup/authentication failures.
5. If the client only supports legacy transports, use a client or gateway that supports Streamable HTTP.
