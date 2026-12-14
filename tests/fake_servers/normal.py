#!/usr/bin/env python3
"""Normal fake MCP server for testing stdio and HTTP.
Supports both 2026-07-28 server/discover and 2025-11-25 initialize.
Returns paginated tools/resources.
"""
import sys, json, os

# Config for normal: 3 tools across 2 pages, 2 resources, 1 prompt
TOOLS = [
    {"name": "tool_a", "description": "Tool A does X", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
    {"name": "tool_b", "description": "Tool B does Y", "inputSchema": {"type": "object"}},
    {"name": "tool_c", "description": "Tool C does Z", "inputSchema": {"type": "object"}},
]
RESOURCES = [
    {"uri": "file:///tmp/a.txt", "name": "a", "description": "A file"},
    {"uri": "file:///tmp/b.txt", "name": "b", "description": "B file"},
]
PROMPTS = [
    {"name": "greet", "description": "Greet user", "arguments": []}
]

def handle_request(req):
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params", {})
    # Handle initialize (2025-11-25)
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "fake-normal", "version": "1.0.0"},
                "instructions": "You are a helpful test server"
            }
        }
    if method == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2026-07-28",
                "serverInfo": {"name": "fake-normal", "version": "1.0.0"},
                "instructions": "You are a helpful test server",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}}
            }
        }
    if method == "notifications/initialized":
        return None  # notification, no response
    if method == "tools/list":
        cursor = params.get("cursor")
        # Paginated: first page returns 2 tools with cursor "page2", second page returns 1 tool
        if cursor is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOLS[:2],
                    "nextCursor": "page2"
                }
            }
        elif cursor == "page2":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOLS[2:],
                }
            }
        else:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": []}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": RESOURCES}}
    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": PROMPTS}}
    # Unknown method
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}

def main_stdio():
    for line in sys.stdin:
        line=line.strip()
        if not line:
            continue
        try:
            req=json.loads(line)
        except:
            continue
        resp=handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp)+"\n")
            sys.stdout.flush()

if __name__ == "__main__":
    # Check if HTTP mode via env
    if os.environ.get("FAKE_HTTP"):
        # HTTP mode not implemented for stdio script; just run stdio
        main_stdio()
    else:
        main_stdio()
