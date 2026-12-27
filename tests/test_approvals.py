"""Run with: python3 -m unittest discover tests"""
import contextlib
import http.client
import io
import json
import os
import re
import sys
import threading
import time
import unittest

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
import approvals as app
import fake_chain as fake
from fake_chain import addr


def selector(text):
    return "0x" + app.keccak(text.encode()).hex()


class Constants(unittest.TestCase):
    def test_signatures(self):
        self.assertEqual(app.checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        for value, text in {
            app.T_APPROVAL: "Approval(address,address,uint256)", app.T_APPROVAL_ALL: "ApprovalForAll(address,address,bool)",
            app.T_P2_APPROVAL: "Approval(address,address,address,uint160,uint48)",
            app.T_P2_PERMIT: "Permit(address,address,address,uint160,uint48,uint48)",
            app.F_ALLOWANCE: "allowance(address,address)", app.F_APPROVED_ALL: "isApprovedForAll(address,address)",
            app.F_GET_APPROVED: "getApproved(uint256)", app.F_OWNER_OF: "ownerOf(uint256)",
            app.F_P2_ALLOWANCE: "allowance(address,address,address)", app.F_SYMBOL: "symbol()",
            app.F_DECIMALS: "decimals()", app.F_BALANCE: "balanceOf(address)",
        }.items():
            self.assertEqual(value, selector(text)[:len(value)], text)

    def test_page_only_reads(self):
        with open(app.PAGE, encoding="utf-8") as f:
            page = f.read()
        for text in ("ethereum", "eth_", "wallet_", "localStorage", "0x095ea7b3", "0xa22cb465", "0x87517c45"):
            self.assertNotIn(text, page.replace("Ethereum", ""))


class Scan(unittest.TestCase):
    def scan(self, kind):
        server = fake.install(kind)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return app.check(1, fake.WALLET, "t")

    def test_open_approvals(self):
        for kind in ("rpc", "single"):  # with and without batch support
            r = self.scan(kind)
            self.assertEqual(r["error"], "")
            rows = {(x["kind"], x["token"], x["spender"]): x for x in r["rows"]}
            self.assertEqual(set(rows), {
                ("token", addr(1), addr(0x99)), ("token", addr(2), fake.P2), ("collection", addr(3), addr(0x97)),
                ("nft", addr(3), addr(0x96)), ("permit2", addr(2), addr(0x95))})
            self.assertEqual(r["unknown"], 2)  # the busy and the refusing token must be reported, not dropped
            self.assertLess(r["behind"], app.STALE_HOURS)
            self.assertTrue(all(x["looked_up"] for x in r["rows"]))
            first = rows[("token", addr(1), addr(0x99))]
            self.assertEqual((first["amount"], first["exploit"], first["balance"], first["live"]),
                             ("Unlimited", "Test Hack, 2024-01-01", "0", False))
            self.assertEqual(first["updated"], 1700000000 + 3 * 86400)
            second = rows[("token", addr(2), fake.P2)]
            self.assertEqual((second["amount"], second["balance"], second["live"]), ("2.5", "1.5", True))
            self.assertEqual(rows[("collection", addr(3), addr(0x97))]["risks"], ["exploit"])
            self.assertEqual(rows[("nft", addr(3), addr(0x96))]["note"], "NFT #7")
            json.dumps(r)  # everything the page gets must fit in JSON

    def test_failed_chain_is_not_clean(self):
        self.scan("rpc")
        self.assertIn("500", app.check(10, fake.WALLET, "t")["error"])

    def test_old_history_is_not_clean(self):
        self.scan("rpc")
        fake.STATE["lag"] = 36000
        self.assertEqual(app.check(56, fake.WALLET, "t")["behind"], 10)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            app.report(fake.WALLET, [app.check(56, fake.WALLET, "t")])
        self.assertIn("Nothing open:  none", out.getvalue())
        self.assertIn("BNB Chain (10 hours old)", out.getvalue())

    def test_failed_name_lookup_is_reported_and_retried(self):
        self.scan("rpc")
        app.NAMES.clear()
        fake.STATE["names"] = 403
        self.assertFalse(app.who_is(1, addr(0x99))[2])
        fake.STATE["names"] = 404
        self.assertTrue(app.who_is(1, addr(0x99))[2])

    def test_delegation(self):
        self.scan("rpc")
        self.assertEqual(app.check(56, fake.WALLET, "t")["delegate"], "0x" + "ab" * 20)


class Server(unittest.TestCase):
    def test_only_the_page_can_ask(self):
        chain = fake.install()
        app.webbrowser.open = lambda url: None
        port = 18787
        threading.Thread(target=app.serve, args=([1], "SECRETTOKEN", port, fake.WALLET), daemon=True).start()
        time.sleep(0.5)

        def ask(method, path, host="localhost:%d" % port, key="", body=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            c.request(method, path, body, {"Host": host, "X-Key": key})
            r = c.getresponse()
            return r.status, r.read().decode()

        status, page = ask("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn("SECRETTOKEN", page)
        self.assertIn(fake.WALLET, page)
        key = re.search(r'"key": "([^"]+)"', page).group(1)
        good = json.dumps({"wallet": fake.WALLET, "chain": 1})
        self.assertEqual(ask("GET", "/", host="evil.example")[0], 404)
        self.assertEqual(ask("GET", "/approvals.py")[0], 404)
        self.assertEqual(ask("POST", "/scan", body=good)[0], 403)
        self.assertEqual(ask("POST", "/scan", host="evil.example", key=key, body=good)[0], 403)
        self.assertEqual(ask("POST", "/scan", key=key, body='{"wallet":"x","chain":1}')[0], 400)
        self.assertEqual(len(json.loads(ask("POST", "/scan", key=key, body=good)[1])["rows"]), 5)
        chain.shutdown()
        chain.server_close()


if __name__ == "__main__":
    unittest.main()
