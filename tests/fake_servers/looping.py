#!/usr/bin/env python3
"""Looping pagination fake server: always returns same cursor."""
import sys, json

TOOLS=[{"name":"t1","description":"desc","inputSchema":{"type":"object"}}]

def handle(req):
    method=req.get("method")
    req_id=req.get("id")
    params=req.get("params",{})
    if method in ("initialize","server/discover"):
        return {"jsonrpc":"2.0","id":req_id,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fake-loop","version":"1.0.0"}}}
    if method=="notifications/initialized":
        return None
    if method=="tools/list":
        # Always return same cursor "loop"
        return {"jsonrpc":"2.0","id":req_id,"result":{"tools":TOOLS,"nextCursor":"loop"}}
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
