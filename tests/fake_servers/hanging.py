#!/usr/bin/env python3
"""Hanging fake server: never responds, to trigger timeout."""
import sys, time, json

# Handle initialize but then hang on tools/list
for line in sys.stdin:
    if not line.strip():
        continue
    try:
        req=json.loads(line)
    except:
        continue
    method=req.get("method")
    req_id=req.get("id")
    if method in ("initialize", "server/discover"):
        resp={"jsonrpc":"2.0","id":req_id,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fake-hanging","version":"1.0.0"}}}
        sys.stdout.write(json.dumps(resp)+"\n")
        sys.stdout.flush()
    elif method=="notifications/initialized":
        pass
    else:
        # Hang forever
        time.sleep(3600)
