"""Follow one receive request and queue each confirmed output once."""
import argparse
from contextlib import closing
import json
import os
import sqlite3
import subprocess
import time


class Mcp:
    def __init__(self, bridge):
        self.bridge = bridge
        self.request_id = 0

    def send(self, method, params, request_id=None):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            message["id"] = request_id
        self.bridge.stdin.write(json.dumps(message) + "\n")
        self.bridge.stdin.flush()

    def call(self, method, params):
        self.request_id += 1
        self.send(method, params, self.request_id)
        for line in self.bridge.stdout:
            reply = json.loads(line)
            if reply.get("id") == self.request_id:
                if "error" in reply:
                    raise RuntimeError(reply["error"]["message"])
                return reply["result"]
        raise RuntimeError("Olivine closed the MCP connection")


def initialize(mcp):
    result = mcp.call("initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "Olivine receipt example", "version": "1"},
    })
    if result["protocolVersion"] != "2025-11-25":
        raise RuntimeError("Unsupported MCP version")
    mcp.send("notifications/initialized", {})


def apply_page(db, scope, data):
    """Persist fulfillment intents and the cursor in a single transaction."""
    cursor = data["next_cursor"] or data["change_position"]
    with db:
        for row in data["payments"]:
            if (row["evidence"] == "confirmed" and int(row["confirmations"]) >= 1
                    and not row["token_bearing"]):
                db.execute(
                    "INSERT OR IGNORE INTO fulfillment VALUES (?, ?, ?, ?, ?, ?)",
                    (data["network"], data["wallet_id"], data["account_id"],
                     row["txid"], row["output_index"], row["amount_sat"]),
                )
        db.execute("INSERT OR REPLACE INTO position VALUES (?, ?)", (scope, cursor))
    return cursor


def follow(mcp, db, args):
    scope = json.dumps([args.wallet_id, args.account_id, args.receive_operation_id])
    saved = db.execute("SELECT cursor FROM position WHERE scope = ?", (scope,)).fetchone()
    cursor = saved[0] if saved else None
    while True:
        arguments = {
            "wallet_id": args.wallet_id,
            "account_id": args.account_id,
            "receive_operation_id": args.receive_operation_id,
        }
        if cursor is not None:
            arguments["cursor"] = cursor
        reply = mcp.call("tools/call", {
            "name": "list_incoming_payments",
            "arguments": arguments,
        })["structuredContent"]
        if not reply["ok"]:
            if cursor is not None and reply["error"]["code"] == "staleCursor":
                cursor = None
                continue
            raise RuntimeError(reply["error"]["message"])
        data = reply["data"]
        cursor = apply_page(db, scope, data)
        if not data["next_cursor"]:
            time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--olivine", default="olivine")
    parser.add_argument("--directory", required=True)
    parser.add_argument("--client", default="mcp")
    parser.add_argument("--wallet-id", required=True)
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--receive-operation-id", required=True)
    parser.add_argument("--database", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with closing(sqlite3.connect(args.database)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS position (
                scope TEXT PRIMARY KEY, cursor TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fulfillment (
                network INTEGER, wallet TEXT, account TEXT, txid TEXT,
                output_index INTEGER, amount_sat INTEGER,
                PRIMARY KEY (network, wallet, account, txid, output_index)
            );
        """)
        command = [args.olivine, "setup", "mcp", "--directory", args.directory,
                   "--client", args.client]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, encoding="utf-8") as bridge:
            try:
                mcp = Mcp(bridge)
                initialize(mcp)
                follow(mcp, db, args)
            except KeyboardInterrupt:
                pass
            finally:
                bridge.stdin.close()


if __name__ == "__main__":
    main()
