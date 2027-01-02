---
title: Use with AI assistants
description: Let Claude, Cursor, Codex, Gemini CLI, GitHub Copilot and other AI assistants read your DeaconGuard server through MCP, read-only, with an API token.
---

import ThemedImage from '@theme/ThemedImage';

From 1.46.0, an AI assistant can read your DeaconGuard server and answer questions about it in plain language, such as:

- "Which servers have critical vulnerabilities that are known to be exploited?"
- "What did the last scan of web-01 find, and what should I fix first?"
- "Explain the live detection alert on db-02 and what I should check."
- "Which containers on docker-01 run as root?"

It works with any assistant that supports the [Model Context Protocol](https://modelcontextprotocol.io) (MCP) and can run a local MCP server: Claude Desktop and Claude Code, Cursor, OpenAI Codex, Gemini CLI, GitHub Copilot (in VS Code, JetBrains IDEs and Visual Studio), Windsurf, Cline and others. It was tested with the official MCP client; the setup for each assistant below follows its own documentation. Chat websites, such as claude.ai in a browser, ChatGPT, the Gemini app and Microsoft Copilot, can't use it: see [Add it to your assistant](#5-add-it-to-your-assistant). DeaconGuard doesn't contain an AI and sends nothing to one: your assistant asks, and `deaconguard mcp` answers from your server.

<div className="screenshot">
  <ThemedImage
    alt="An AI assistant connected to deaconguard mcp answers &quot;What should I fix first on upgrade-01?&quot;: it calls get_host and get_findings, then lists 11 high findings in login/passwd, dbus and libc6, all with fixes and none known exploited, two low configuration findings, and the commands to run, which DeaconGuard doesn't run."
    sources={{ light: '/img/screens/ai-assistant-light.png', dark: '/img/screens/ai-assistant-dark.png' }}
  />
</div>

The tool calls show what the assistant read; the answer is the assistant's own summary of it, and the commands are for you to check and run.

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

Every assistant below runs `deaconguard mcp` itself, as a local (stdio) MCP server, with the same arguments. Use full paths and your server's address. Keep the settings in your own account, not in a project's files that others share.

| Assistant | Where it goes |
| --- | --- |
| Claude Code | The `claude mcp add` command below |
| Claude Desktop | **Settings → Developer → Edit Config**: `claude_desktop_config.json`, then restart Claude |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Gemini CLI | `~/.gemini/settings.json` |
| Cline | **MCP Servers → Configure**: `cline_mcp_settings.json` |
| GitHub Copilot in VS Code | **MCP: Open User Configuration**, in the format below |
| GitHub Copilot in JetBrains IDEs or Visual Studio | Their MCP settings, with the same command and arguments |
| OpenAI Codex CLI | `~/.codex/config.toml`, in the format below |

**Claude Code:**

```bash
claude mcp add --scope user deaconguard -- deaconguard mcp --url https://dg.example.com:8443 \
  --token-file ~/.config/deaconguard/api-token --ca-file ~/.config/deaconguard/server.crt
```

**Claude Desktop, Cursor, Windsurf, Gemini CLI and Cline** use the same `mcpServers` entry. Add it to the file's `mcpServers`, or create the file with:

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

**GitHub Copilot in VS Code:**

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

**OpenAI Codex CLI:**

```toml title="~/.codex/config.toml"
[mcp_servers.deaconguard]
command = "/usr/local/bin/deaconguard"
args = ["mcp", "--url", "https://dg.example.com:8443",
        "--token-file", "/Users/you/.config/deaconguard/api-token",
        "--ca-file", "/Users/you/.config/deaconguard/server.crt"]
```

**Other assistants:** any that can run a local (stdio) MCP server, such as JetBrains AI Assistant or Zed, take the same command and arguments in their MCP settings. Instead of the arguments, `deaconguard mcp` also reads `DEACONGUARD_URL`, `DEACONGUARD_API_TOKEN` and `DEACONGUARD_CA_FILE`.

**Chat websites,** such as claude.ai in a browser, ChatGPT, the Gemini app or Microsoft Copilot, can't start a program on your computer, so they can't use `deaconguard mcp`. DeaconGuard has no MCP server on the internet for them on purpose, so your server stays closed: use one of the assistants above.

After adding it, ask the assistant "What does DeaconGuard say about my servers?". Most assistants ask your permission the first time each tool is used.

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
| `get_cluster` | A Kubernetes cluster's nodes, workloads and pods, with their problems, and the deploys its admission webhook warned about or blocked (1.47.0 and later) |
| `list_images` | The registry images DeaconGuard checks, and who signed them |
| `start_scan` | Only with `--allow-scans`: starts a scan of a host |

Hosts can be named by ID, name or address. An answer is at most 100 KB: ask about one host or check, or a higher severity, for less.

### Starting scans

To let the assistant start scans, add `--allow-scans`, and give it a token with the **Operator** role. Scans only read the machine. Each one is in the **Audit log** as started by your account's API token, such as `admin (API token Claude on my laptop)`. Without `--allow-scans`, the tool isn't offered at all, whatever the token's role.

## Getting good answers

The assistant reads what DeaconGuard found; it doesn't look at your machines itself. A few habits help:

- **Start wide, then narrow.** "Summarize DeaconGuard" first, then one host, then one check: "Show web-01's configuration findings, high and above".
- **Name the host,** by its name in the dashboard or its address.
- **Ask what to fix first.** "Which vulnerabilities on prod hosts are known to be exploited, and which have a fix?" DeaconGuard already ranks them; the assistant can group them into a plan.
- **Ask for the evidence.** Each finding has its rule, evidence and the fix DeaconGuard suggests; ask the assistant to quote them, so you can check its summary.
- **Results are as fresh as the last scan.** The answer says when the scan ran and which checks it had. A check that wasn't run found nothing because it didn't look: run it from the dashboard, or with `--allow-scans`, and ask again.
- **You run the commands.** Treat a suggested command like one from a colleague: read it, then run it yourself.

Questions to start with:

| For | Ask |
| --- | --- |
| A morning check | "What's new or urgent in DeaconGuard since yesterday?" |
| Planning fixes | "Make a plan to fix the critical and high vulnerabilities on hosts tagged prod, grouped by package." |
| One server | "Go through db-02's latest scan: what's wrong, and in what order should I fix it?" |
| An alert | "Explain the latest live detection alert on web-01, and the steps DeaconGuard suggests." |
| Docker | "Which containers on docker-01 are privileged or get passwords in environment variables?" |
| Kubernetes | "Which workloads in the shop cluster run as root or without limits?" |
| A report | "Write a short summary of our security for this week's team meeting." |

## Keeping it safe

- **Use a Viewer token**, one per assistant and computer, with an end date. **My account** shows when and from where each was last used; revoke it there if the computer is lost.
- **Treat what the assistant reads as data.** Findings and alerts come from your machines, containers and images: a container's name, a file path or a command line can be written by whoever controls them, including to trick an assistant. `deaconguard mcp` tells the assistant this, and it can only read; still, review any command an assistant suggests before you run it, as you would the steps DeaconGuard shows.
- **Commands are for you.** Like the dashboard's [alert steps](./live-detection.md), DeaconGuard never runs a fix itself, and gives the assistant no way to.
- What `deaconguard mcp` does is written to its standard error, which most assistants keep in their MCP logs: each tool and the arguments it was given.

## For AI tools: llms.txt

The documentation has a [llms.txt](https://docs.deaconguard.io/llms.txt): a plain list of every page with its description, for AI tools that read documentation.
