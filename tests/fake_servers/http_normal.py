#!/usr/bin/env python3
"""HTTP fake server for Streamable HTTP transport (normal)."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys

TOOLS = [
    {"name": "tool_a", "description": "Tool A", "inputSchema": {"type": "object"}},
    {"name": "tool_b", "description": "Tool B", "inputSchema": {"type": "object"}},
]

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length=int(self.headers.get('Content-Length',0))
        body=self.rfile.read(length).decode()
        try:
            req=json.loads(body)
        except:
            self.send_response(400)
            self.end_headers()
            return
        method=req.get("method")
        req_id=req.get("id")
        resp=None
        if method=="initialize" or method=="server/discover":
            resp={"jsonrpc":"2.0","id":req_id,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fake-http-normal","version":"1.0.0"}}}
        elif method=="tools/list":
            resp={"jsonrpc":"2.0","id":req_id,"result":{"tools":TOOLS}}
        elif method=="resources/list":
            resp={"jsonrpc":"2.0","id":req_id,"result":{"resources":[]}}
        elif method=="resources/templates/list":
            resp={"jsonrpc":"2.0","id":req_id,"result":{"resourceTemplates":[]}}
        elif method=="prompts/list":
            resp={"jsonrpc":"2.0","id":req_id,"result":{"prompts":[]}}
        else:
            resp={"jsonrpc":"2.0","id":req_id,"error":{"code":-32601,"message":"not found"}}

        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        self.wfile.write(json.dumps(resp).encode())

    def log_message(self, format, *args):
        pass

if __name__=="__main__":
    port=int(sys.argv[1]) if len(sys.argv)>1 else 8765
    server=HTTPServer(("127.0.0.1",port),Handler)
    print(f"Serving HTTP fake on {port}", file=sys.stderr)
    server.serve_forever()
