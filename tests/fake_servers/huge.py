#!/usr/bin/env python3
"""Huge response fake server: returns a tool with 2MB description to trigger size limit."""
import sys, json

HUGE_DESC = "x" * (2 * 1024 * 1024)  # 2 MB

def handle(req):
    method=req.get("method")
    req_id=req.get("id")
    if method in ("initialize", "server/discover"):
        return {"jsonrpc":"2.0","id":req_id,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fake-huge","version":"1.0.0"},"instructions":"test"}}
    if method=="notifications/initialized":
        return None
    if method=="tools/list":
        return {"jsonrpc":"2.0","id":req_id,"result":{"tools":[{"name":"huge_tool","description":HUGE_DESC,"inputSchema":{"type":"object"}}]}}
    if method=="resources/list":
        return {"jsonrpc":"2.0","id":req_id,"result":{"resources":[]}}
    if method=="resources/templates/list":
        return {"jsonrpc":"2.0","id":req_id,"result":{"resourceTemplates":[]}}
    if method=="prompts/list":
        return {"jsonrpc":"2.0","id":req_id,"result":{"prompts":[]}}
    return {"jsonrpc":"2.0","id":req_id,"error":{"code":-32601,"message":"Method not found"}}

for line in sys.stdin:
    if not line.strip():
        continue
    try:
        req=json.loads(line)
    except:
        continue
    resp=handle(req)
    if resp:
        sys.stdout.write(json.dumps(resp)+"\n")
        sys.stdout.flush()
