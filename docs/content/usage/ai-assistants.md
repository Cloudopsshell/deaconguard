---
title: Use with AI assistants
description: Let Claude, Cursor, VS Code and other AI assistants read your DeaconGuard server through MCP, read-only, with an API token.
---

From 1.46.0, an AI assistant can read your DeaconGuard server and answer questions about it in plain language, such as:

- "Which servers have critical vulnerabilities that are known to be exploited?"
- "What did the last scan of web-01 find, and what should I fix first?"
- "Explain the live detection alert on db-02 and what I should check."
- "Which containers on docker-01 run as root?"

It works with any assistant that supports the [Model Context Protocol](https://modelcontextprotocol.io) (MCP): Claude Desktop, Claude Code, VS Code, Cursor and others. DeaconGuard doesn't contain an AI and sends nothing to one: your assistant asks, and `deaconguard mcp` answers from your server.

## How it works

`deaconguard mcp` runs on your own computer, started by your assistant. It reads the DeaconGuard server's [API](../reference/api.md) with an API token, and gives the assistant tools to read hosts, scans and their findings, vulnerabilities, live detection alerts, Kubernetes clusters and registry images.

- **Read-only.** It changes nothing on your servers or in DeaconGuard. The one exception, starting a scan, is off unless you turn it on, and a scan only reads the machine.
- **The token decides what it sees.** Give it a token with the **Viewer** role: it can read what a viewer sees in the dashboard, and nothing else. Secrets found by scans stay masked, as in the dashboard.
- **Nothing new on the server.** It uses the API the dashboard uses; there is nothing to install or open on the server.

:::caution What your AI provider sees
When you connect an assistant that runs in the cloud, such as Claude or ChatGPT, what it reads from DeaconGuard goes to that provider: host names, addresses, vulnerabilities, findings and alerts. Check that this is allowed where you work, or use an assistant that runs on your own computer.
:::

## Set it up

### 1. Install DeaconGuard on your computer

On a Mac or Linux computer, download the release for it from [GitHub](https://github.com/Cloudopsshell/deaconguard/releases/latest), such as `deaconguard_1.46.0_darwin_arm64.tar.gz` for an Apple silicon Mac, and put `deaconguard` in your PATH. Only the command is needed: don't set up an agent or server. On Windows, use it in WSL.

```bash
deaconguard version
```

### 2. Create an API token

In the dashboard, open **My account → API tokens**, and create one named after the assistant, such as `Claude on my laptop`, with the **Viewer** role. Save it in a file only you can read:

```bash
mkdir -p ~/.config/deaconguard
printf '%s' 'dgt_…' > ~/.config/deaconguard/api-token
chmod 600 ~/.config/deaconguard/api-token
```

### 3. Trust the server's certificate

If the server uses its own self-signed certificate, copy that certificate to your computer. It's public, not a secret: on the server it is `/var/lib/deaconguard/tls/server.crt`, or `tls/server.crt` in the data volume of a container.

```bash
scp admin@dg.example.com:/var/lib/deaconguard/tls/server.crt ~/.config/deaconguard/server.crt
```

With a certificate from a public authority or your company's, skip this and leave out `--ca-file` below. Use the address the certificate names, such as the server's name or IP address.

### 4. Check it

```bash
deaconguard mcp --url https://dg.example.com:8443 --token-file ~/.config/deaconguard/api-token \
  --ca-file ~/.config/deaconguard/server.crt < /dev/null
```

It ends at once without an error. A wrong token, address or certificate says which.

### 5. Add it to your assistant

Use the full paths, and your server's address.

**Claude Code:**

```bash
claude mcp add --scope user deaconguard -- deaconguard mcp --url https://dg.example.com:8443 \
  --token-file ~/.config/deaconguard/api-token --ca-file ~/.config/deaconguard/server.crt
```

**Claude Desktop:** in **Settings → Developer → Edit Config**, add to `claude_desktop_config.json`, then restart Claude:

```json
{
  "mcpServers": {
    "deaconguard": {
      "command": "/usr/local/bin/deaconguard",
      "args": ["mcp", "--url", "https://dg.example.com:8443",
               "--token-file", "/Users/you/.config/deaconguard/api-token",
               "--ca-file", "/Users/you/.config/deaconguard/server.crt"]
    }
  }
}
```

**Cursor:** the same `mcpServers` entry in `~/.cursor/mcp.json`.

**VS Code:** run **MCP: Open User Configuration** and add:

```json
{
  "servers": {
    "deaconguard": {
      "type": "stdio",
      "command": "/usr/local/bin/deaconguard",
      "args": ["mcp", "--url", "https://dg.example.com:8443",
               "--token-file", "/Users/you/.config/deaconguard/api-token",
               "--ca-file", "/Users/you/.config/deaconguard/server.crt"]
    }
  }
}
```

Keep these in your own settings, not in a project's files that others share.

Other assistants: run `deaconguard mcp` with the same arguments as a local (stdio) MCP server. Instead of the arguments, it also takes `DEACONGUARD_URL`, `DEACONGUARD_API_TOKEN` and `DEACONGUARD_CA_FILE`.

## Tools

| Tool | What it reads |
| --- | --- |
| `get_summary` | The dashboard's numbers: hosts, vulnerabilities to fix, known exploited, overdue |
| `list_hosts` | Every host, with its system, tags, agent and latest scan; by tag too |
| `get_host` | One host, with its scan history |
| `get_findings` | What a host's latest scan, or any scan, found, most severe first: packages and every other check. By check, severity or text |
| `list_vulnerabilities` | CVEs across every host, most urgent first; one CVE's hosts and packages; only those known to be exploited |
| `get_live_detection` | A host's live detection and its latest alerts |
| `get_alert_steps` | What to do about an alert, with commands for you to review and run |
| `get_cluster` | A Kubernetes cluster's nodes, workloads and pods, with their problems |
| `list_images` | The registry images DeaconGuard checks, and who signed them |
| `start_scan` | Only with `--allow-scans`: starts a scan of a host |

Hosts can be named by ID, name or address. An answer is at most 100 KB: ask about one host or check, or a higher severity, for less.

### Starting scans

To let the assistant start scans, add `--allow-scans`, and give it a token with the **Operator** role. Scans only read the machine. Each one is in the **Audit log** as started by your account's API token, such as `admin (API token Claude on my laptop)`. Without `--allow-scans`, the tool isn't offered at all, whatever the token's role.

## Keeping it safe

- **Use a Viewer token**, one per assistant and computer, with an end date. **My account** shows when and from where each was last used; revoke it there if the computer is lost.
- **Treat what the assistant reads as data.** Findings and alerts come from your machines, containers and images: a container's name, a file path or a command line can be written by whoever controls them, including to trick an assistant. `deaconguard mcp` tells the assistant this, and it can only read; still, review any command an assistant suggests before you run it, as you would the steps DeaconGuard shows.
- **Commands are for you.** Like the dashboard's [alert steps](./live-detection.md), DeaconGuard never runs a fix itself, and gives the assistant no way to.
- What `deaconguard mcp` does is written to its standard error, which most assistants keep in their MCP logs: each tool and the arguments it was given.

## For AI tools: llms.txt

The documentation has a [llms.txt](https://docs.deaconguard.io/llms.txt): a plain list of every page with its description, for AI tools that read documentation.
