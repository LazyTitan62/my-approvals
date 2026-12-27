"""A tiny fake of HyperSync, public RPCs and the name list, for tests."""
import http.server
import io
import json
import tarfile
import tempfile
import threading
import time

import approvals as app

WALLET = "0x1111111111111111111111111111111111111111"
OTHER = "0x2222222222222222222222222222222222222222"
P2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
STATE = {"revoked": set(), "lag": 60, "lists": 200, "asked": [], "tokens": []}
NOW = int(time.time()) + 3600  # the fake chain's newest block, kept ahead of the real clock


def addr(n):
    return "0x%040x" % n


def w(n):
    return "%064x" % n


def log(contract, topic0, t2, t3=None, data=0, block=1):
    return {"address": contract, "topic0": topic0, "topic1": app.pad(WALLET), "topic2": "0x" + w(t2),
            "topic3": None if t3 is None else "0x" + w(t3), "data": "0x" + w(data), "block_number": block,
            "log_index": 0, "transaction_hash": "0x" + w(block)}


A, ALL, PA = app.T_APPROVAL, app.T_APPROVAL_ALL, app.T_P2_APPROVAL
PAGES = [
    [log(addr(1), A, 0x99, data=5, block=1), log(addr(1), A, 0x98, data=5, block=2)],
    [log(addr(1), A, 0x99, data=2 ** 256 - 1, block=3), log(addr(1), A, 0x98, data=0, block=4),
     log(addr(2), A, int(P2, 16), data=2500000, block=5), log(addr(3), ALL, 0x97, data=1, block=6),
     log(addr(3), A, 0x96, 7, block=7), log(addr(3), A, 0x96, 8, block=8), log(P2, PA, 2, 0x95, data=2 ** 160 - 1, block=9),
     log(P2, PA, 1, 0x95, data=9, block=10), log(addr(66), A, 0x99, data=1, block=11),
     log(addr(67), A, 0x99, data=1, block=12)],
]


def archive(files):
    """A .tar.gz like the ones GitHub serves."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in files.items():
            raw = json.dumps(data).encode()
            member = tarfile.TarInfo("repo-main/" + name)
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
    return out.getvalue()


LISTS = {
    "/names": archive({"data/manual/spenders/1/%s.json" % app.checksum(addr(0x97)):
                       {"name": "Bad", "label": "Bad Market", "riskFactors": [{"type": "exploit"}]},
                       "data/manual/spenders/scamsniffer/50828234.json": {"name": "No address", "riskFactors": []}}),
    "/exploits": archive({"exploits/test.json": {"name": "Test Hack", "date": "2024-01-01",
                                                 "addresses": [{"chainId": 1, "address": addr(0x99)}]}}),
}


def view(to, data):
    sel, body = data[:10], data[10:]
    args = [int(body[i:i + 64], 16) for i in range(0, len(body), 64)]
    n = int(to, 16)
    if n == 66:
        return "REVERT"
    if n == 67:
        return "BUSY"
    if sel == app.F_ALLOWANCE:
        if (n, args[1]) in STATE["revoked"]:
            return w(0)
        return w({(1, 0x99): 2 ** 256 - 1, (1, 0x98): 0, (2, int(P2, 16)): 2500000}[(n, args[1])])
    if sel == app.F_APPROVED_ALL:
        return w(1)
    if sel == app.F_GET_APPROVED:
        return w(0x96)
    if sel == app.F_OWNER_OF:
        return w(int(WALLET, 16) if args[0] == 7 else 5)
    if sel == app.F_P2_ALLOWANCE:
        return w(2 ** 160 - 1) + w(int(time.time()) + (9999999 if args[1] == 2 else -5)) + w(0)
    if sel == app.F_SYMBOL:
        name = b"<img src=x onerror=alert(1)>"[:24] if n == 3 else b"TK%d" % n
        return w(32) + w(len(name)) + name.hex().ljust(64, "0")
    if sel == app.F_DECIMALS:
        return "REVERT" if n == 3 else w(6)
    return w(0 if n == 1 else 1500000)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, data):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        STATE["asked"].append(self.path)
        self.send(STATE["lists"], LISTS[self.path] if STATE["lists"] == 200 else {})

    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _, kind, chain_id = self.path.split("/")
        chain_id = int(chain_id)
        if kind == "hypersync":
            token = self.headers["Authorization"].split()[1]
            STATE["tokens"].append(token)
            if token.startswith("rejected"):
                return self.send(401, {})
            if "topics" not in ask["logs"][0]:  # the token check, which must not name a wallet
                return self.send(200, {"data": [], "archive_height": 100, "next_block": 1})
            if chain_id == 10:
                return self.send(500, {})
            if chain_id != 1 or ask["logs"][0]["topics"][1][0] != app.pad(WALLET):
                return self.send(200, {"data": [], "archive_height": 100, "next_block": 101})
            page = 0 if ask["from_block"] == 0 else 1
            blocks = [{"number": x["block_number"], "timestamp": hex(1700000000 + x["block_number"] * 86400)} for x in PAGES[page]]
            return self.send(200, {"data": [{"logs": PAGES[page]}, {"blocks": blocks}], "archive_height": 100,
                                   "next_block": [50, 101][page]})
        if kind == "single" and isinstance(ask, list):
            return self.send(200, {"error": {"message": "batch not supported"}})
        self.send(200, [self.rpc(x, chain_id) for x in ask] if isinstance(ask, list) else self.rpc(ask, chain_id))

    @staticmethod
    def rpc(x, chain_id):
        out = {"jsonrpc": "2.0", "id": x["id"]}
        if x["method"] == "eth_chainId":
            out["result"] = hex(chain_id)
        elif x["method"] == "eth_getBlockByNumber":
            out["result"] = {"timestamp": hex(NOW - (0 if x["params"][0] == "latest" else STATE["lag"]))}
        elif x["method"] == "eth_getCode":
            out["result"] = "0xef0100" + "ab" * 20 if chain_id == 56 else "0x"
        else:
            value = view(x["params"][0]["to"], x["params"][0]["data"])
            if value == "REVERT":
                out["error"] = {"code": 3, "message": "execution reverted"}
            elif value == "BUSY":
                out["error"] = {"code": -32005, "message": "limit exceeded"}
            else:
                out["result"] = "0x" + value
        return out


def install(kind="rpc"):
    """Point approvals.py at the fake services."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_port
    STATE.update(revoked=set(), lag=60, lists=200, asked=[], tokens=[])
    app.CACHE = tempfile.mkdtemp(prefix="my-approvals-test-")
    for public, path in ((app.NAMES, "/names"), (app.EXPLOITS, "/exploits")):
        public.url, public.table, public.retry_at = base + path, None, 0
    app.HYPERSYNC = base + "/hypersync/{chain_id}"
    app.CHAINS = {i: (n, [base + "/rpc/999", base + "/%s/%d" % (kind, i)])
                  for i, n in ((1, "Ethereum"), (56, "BNB Chain"), (10, "Optimism"))}
    real = time.sleep
    app.time = type("T", (), {"sleep": staticmethod(lambda s: real(0)), "time": staticmethod(time.time),
                              "strftime": staticmethod(time.strftime), "gmtime": staticmethod(time.gmtime)})
    return server
