#!/usr/bin/env python3
"""Drive `vroom mcp` with a model, to see that an agent gets along with its tools.

  scripts/mcp-agent-smoke.py --key-file KEY --model ID [--max-turns N] TASK -- vroom mcp [--root DIR ...]

KEY: a file holding an OpenRouter API key (the key alone, or NAME=key).
Everything after `--` is the MCP server to start (stdio). Standard library
only. Prints each tool call and the start of its answer; exits 0 when the
model ends with a line starting `DONE`, 1 otherwise.
"""
import argparse
import json
import subprocess
import sys
import urllib.request

API = "https://openrouter.ai/api/v1/chat/completions"


class Mcp:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.n = 0
        init = self.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp-agent-smoke", "version": "0"}})
        self.instructions = init.get("instructions", "")
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg):
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()

    def call(self, method, params=None):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}})
        line = self.p.stdout.readline()
        if not line:
            sys.exit("the MCP server hung up")
        answer = json.loads(line)
        if "error" in answer:
            sys.exit(f"{method}: {answer['error']}")
        return answer["result"]


def chat(key, model, messages, tools):
    body = json.dumps({"model": model, "messages": messages, "tools": tools, "temperature": 0}).encode()
    req = urllib.request.Request(API, body, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        answer = json.load(r)
    if "choices" not in answer:
        sys.exit(f"the model's API: {json.dumps(answer)[:500]}")
    return answer["choices"][0]["message"]


def main():
    argv = sys.argv[1:]
    server = argv[argv.index("--") + 1:] if "--" in argv else []
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("task")
    a = ap.parse_args(argv[: argv.index("--")] if "--" in argv else argv)
    if not server:
        ap.error("give the MCP server after --")
    key = open(a.key_file).read().strip().splitlines()[0].split("=", 1)[-1].strip().strip("\"'")
    mcp = Mcp(server)
    tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["inputSchema"]}} for t in mcp.call("tools/list")["tools"]]
    print(f"{len(tools)} tools", flush=True)
    system = mcp.instructions + "\nDo the task with the tools. When it is done, answer with a line starting DONE and a short report; if you can't, a line starting FAILED and why."
    messages = [{"role": "system", "content": system}, {"role": "user", "content": a.task}]
    for _ in range(a.max_turns):
        m = chat(key, a.model, messages, tools)
        messages.append(m)
        calls = m.get("tool_calls") or []
        if not calls:
            print(m.get("content") or "", flush=True)
            return 0 if (m.get("content") or "").lstrip().startswith("DONE") else 1
        for c in calls:
            f = c["function"]
            try:
                args = json.loads(f["arguments"] or "{}")
            except ValueError as e:
                args, text, err = None, f"arguments aren't JSON: {e}", True
            if args is not None:
                r = mcp.call("tools/call", {"name": f["name"], "arguments": args})
                # Images (vm_screenshot) stay out of a text-only chat.
                text = "\n".join(x["text"] if x["type"] == "text" else f"<{x['type']}, {len(x.get('data', ''))} base64 chars>" for x in r["content"])
                err = r.get("isError")
            print(f"> {f['name']} {f['arguments']}\n  {'ERROR ' if err else ''}{' '.join(text.split())[:300]}", flush=True)
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": text})
    print("out of turns")
    return 1


if __name__ == "__main__":
    sys.exit(main())
