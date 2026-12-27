#!/usr/bin/env python3
"""Your own token approval dashboard. All chains and wallets on one page.

  python3 approvals.py            open the dashboard in your browser
  python3 approvals.py --text     print the list in the terminal instead
  python3 approvals.py 0xabc...   add wallets, the page remembers them

Needs Python 3.8+, nothing to install, and a free HyperSync token from
https://envio.dev/app/api-tokens (set ENVIO_API_TOKEN, or paste it when asked).

How it works
  1. HyperSync returns every approval event a wallet ever had on a chain.
  2. A public RPC says what each approval is worth right now, so anything
     already revoked or used up is dropped.
  3. To revoke, the page hands your own browser wallet a transaction to sign.
     This script never sees a private key or seed phrase and never asks for one.

The page is served to this computer only. A chain that could not be read is
shown as not checked, never as clean.

Spender names: github.com/RevokeCash/whois (MIT)
Exploit list:  github.com/RevokeCash/approval-exploit-list (MIT)
Prices:        DefiLlama
"""
import argparse
import csv
import getpass
import http.client
import http.server
import io
import json
import os
import re
import secrets
import ssl
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor

HYPERSYNC = "https://{chain_id}.hypersync.xyz/query"

# chain id: (name, public RPCs tried in order)
CHAINS = {
    1: ("Ethereum", ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"]),
    56: ("BNB Chain", ["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.bnbchain.org"]),
    8453: ("Base", ["https://base-rpc.publicnode.com", "https://mainnet.base.org"]),
    42161: ("Arbitrum", ["https://arbitrum-one-rpc.publicnode.com", "https://arb1.arbitrum.io/rpc"]),
    137: ("Polygon", ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"]),
    10: ("Optimism", ["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"]),
    43114: ("Avalanche", ["https://avalanche-c-chain-rpc.publicnode.com", "https://api.avax.network/ext/bc/C/rpc"]),
    59144: ("Linea", ["https://linea-rpc.publicnode.com", "https://rpc.linea.build"]),
    324: ("zkSync Era", ["https://mainnet.era.zksync.io", "https://zksync.drpc.org"]),
    534352: ("Scroll", ["https://scroll-rpc.publicnode.com", "https://rpc.scroll.io"]),
    81457: ("Blast", ["https://blast-rpc.publicnode.com", "https://rpc.blast.io"]),
    5000: ("Mantle", ["https://mantle-rpc.publicnode.com", "https://rpc.mantle.xyz"]),
    100: ("Gnosis", ["https://gnosis-rpc.publicnode.com", "https://rpc.gnosischain.com"]),
    42220: ("Celo", ["https://celo-rpc.publicnode.com", "https://forno.celo.org"]),
    146: ("Sonic", ["https://sonic-rpc.publicnode.com", "https://rpc.soniclabs.com"]),
    80094: ("Berachain", ["https://berachain-rpc.publicnode.com", "https://rpc.berachain.com"]),
    130: ("Unichain", ["https://unichain-rpc.publicnode.com", "https://mainnet.unichain.org"]),
    999: ("HyperEVM", ["https://rpc.hyperliquid.xyz/evm", "https://hyperliquid.drpc.org"]),
    143: ("Monad", ["https://rpc.monad.xyz", "https://monad-mainnet.drpc.org"]),
    480: ("World Chain", ["https://worldchain-mainnet.g.alchemy.com/public", "https://worldchain.drpc.org"]),
    57073: ("Ink", ["https://rpc-gel.inkonchain.com", "https://ink.drpc.org"]),
    1868: ("Soneium", ["https://soneium-rpc.publicnode.com", "https://rpc.soneium.org"]),
    9745: ("Plasma", ["https://rpc.plasma.to", "https://plasma.drpc.org"]),
    2741: ("Abstract", ["https://api.mainnet.abs.xyz", "https://abstract.drpc.org"]),
    204: ("opBNB", ["https://opbnb-mainnet-rpc.bnbchain.org", "https://opbnb-rpc.publicnode.com"]),
    250: ("Fantom", ["https://fantom-rpc.publicnode.com", "https://rpcapi.fantom.network"]),
}

# chain id: (native coin, DefiLlama name, block explorer)
META = {
    1: ("ETH", "ethereum", "https://etherscan.io"), 56: ("BNB", "bsc", "https://bscscan.com"),
    8453: ("ETH", "base", "https://basescan.org"), 42161: ("ETH", "arbitrum", "https://arbiscan.io"),
    137: ("POL", "polygon", "https://polygonscan.com"), 10: ("ETH", "optimism", "https://optimistic.etherscan.io"),
    43114: ("AVAX", "avax", "https://snowscan.xyz"), 59144: ("ETH", "linea", "https://lineascan.build"),
    324: ("ETH", "era", "https://explorer.zksync.io"), 534352: ("ETH", "scroll", "https://scrollscan.com"),
    81457: ("ETH", "blast", "https://blastscan.io"), 5000: ("MNT", "mantle", "https://mantlescan.xyz"),
    100: ("XDAI", "xdai", "https://gnosisscan.io"), 42220: ("CELO", "celo", "https://celoscan.io"),
    146: ("S", "sonic", "https://sonicscan.org"), 80094: ("BERA", "berachain", "https://berascan.com"),
    130: ("ETH", "unichain", "https://uniscan.xyz"), 999: ("HYPE", "hyperliquid", "https://hyperevmscan.io"),
    143: ("MON", "monad", "https://monadscan.com"), 480: ("ETH", "wc", "https://worldscan.org"),
    57073: ("ETH", "ink", "https://explorer.inkonchain.com"), 1868: ("ETH", "soneium", "https://soneium.blockscout.com"),
    9745: ("XPL", "plasma", "https://plasmascan.to"), 2741: ("ETH", "abstract", "https://abscan.org"),
    204: ("BNB", "op_bnb", "https://opbnbscan.com"), 250: ("FTM", "fantom", "https://ftmscan.com"),
}

WHOIS = "https://raw.githubusercontent.com/RevokeCash/whois/main/data/manual/spenders/{}/{}.json"
EXPLOITS = "https://codeload.github.com/RevokeCash/approval-exploit-list/tar.gz/refs/heads/main"
PRICES = "https://coins.llama.fi/prices/current/"

# Event signatures
T_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
T_APPROVAL_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
T_P2_APPROVAL = "0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"
T_P2_PERMIT = "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"

# Function selectors
F_ALLOWANCE = "0xdd62ed3e"
F_APPROVED_ALL = "0xe985e9c5"
F_GET_APPROVED = "0x081812fc"
F_OWNER_OF = "0x6352211e"
F_P2_ALLOWANCE = "0x927da105"
F_SYMBOL = "0x95d89b41"
F_DECIMALS = "0x313ce567"
F_BALANCE = "0x70a08231"

PERMIT2 = {
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x0000000000225e31d15943971f47ad3022f714fa",  # zkSync Era and Abstract
}

KNOWN = {
    "0x000000000022d473030f116ddee9f6b43ac78ba3": "Permit2",
    "0x0000000000225e31d15943971f47ad3022f714fa": "Permit2",
    "0x1111111254eeb25477b68fb85ed929f73a960582": "1inch v5",
    "0x111111125421ca6dc452d289314280a0f8842a65": "1inch v6",
    "0x1e0049783f008a0085193e00003d00cd54003c71": "OpenSea",
    "0x7a250d5630b4cf539739df2c5dacb4c659f2488d": "Uniswap V2",
    "0xe592427a0aece92de3edee1f18e0157c05861564": "Uniswap V3",
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45": "Uniswap V3 router 2",
    "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae": "LI.FI",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "0x Exchange",
}

REVERTED = object()  # the contract itself refused the call
BATCH = 20


class Failed(Exception):
    """A source could not be read, so the result is unknown."""


def tls_context():
    ctx = ssl.create_default_context()
    # Python from python.org on a Mac can start with no root certificates.
    if not ctx.cert_store_stats().get("x509_ca") and os.path.exists("/etc/ssl/cert.pem"):
        ctx.load_verify_locations("/etc/ssl/cert.pem")
    return ctx


TLS = tls_context()


def fetch(url, data=None, headers=None, tries=5, timeout=60):
    head = {"User-Agent": "my-approvals/1.0"}
    head.update(headers or {})
    error = "no answer"
    for attempt in range(tries):
        wait = 1.5 * (attempt + 1)
        try:
            request = urllib.request.Request(url, data=data, headers=head)
            with urllib.request.urlopen(request, timeout=timeout, context=TLS) as reply:
                return reply.read()
        except urllib.error.HTTPError as e:
            error = "HTTP %d" % e.code
            if e.code in (401, 403) and "hypersync" in url:
                raise Failed("HyperSync rejected the token (%s)" % error)
            if e.code != 429 and e.code < 500:
                break
            if e.code == 429:
                wait = 5 * (attempt + 1)
        except (OSError, http.client.HTTPException) as e:
            error = str(getattr(e, "reason", e)) or type(e).__name__
        if attempt + 1 < tries:
            time.sleep(wait)
    raise Failed(error)


def post(url, body, headers=None, tries=5, timeout=60):
    head = {"Content-Type": "application/json"}
    head.update(headers or {})
    try:
        return json.loads(fetch(url, json.dumps(body).encode(), head, tries, timeout))
    except ValueError:
        raise Failed("reply was not JSON")


# ---------- step 1: history ----------

def pad(address):
    return "0x" + address[2:].lower().rjust(64, "0")


def number(value):
    if isinstance(value, str):
        return int(value, 16 if value.lower().startswith("0x") else 10) if value else 0
    return int(value or 0)


def topic_address(topic):
    return "0x" + topic[-40:].lower()


def fetch_logs(chain_id, wallet, token):
    url = HYPERSYNC.format(chain_id=chain_id)
    query = {
        "from_block": 0,
        "logs": [{"topics": [
            [T_APPROVAL, T_APPROVAL_ALL, T_P2_APPROVAL, T_P2_PERMIT],
            [pad(wallet)],
        ]}],
        "field_selection": {
            "log": ["address", "data", "topic0", "topic1", "topic2", "topic3",
                    "block_number", "log_index", "transaction_hash"],
            "block": ["number", "timestamp"],
        },
    }
    logs, times = [], {}
    while True:
        reply = post(url, query, {"Authorization": "Bearer " + token})
        if not isinstance(reply, dict) or "next_block" not in reply:
            raise Failed("unexpected reply from HyperSync")
        for chunk in reply.get("data") or []:
            logs.extend(chunk.get("logs") or [])
            for block in chunk.get("blocks") or []:
                times[number(block.get("number"))] = number(block.get("timestamp"))
        height, following = reply.get("archive_height"), reply["next_block"]
        if height is None:
            raise Failed("HyperSync did not say how far its data goes")
        if following > height:
            break
        if following <= query["from_block"]:
            if following >= height:
                break
            raise Failed("HyperSync stopped at block %s of %s" % (following, height))
        query["from_block"] = following
    logs.sort(key=lambda x: (number(x.get("block_number")), number(x.get("log_index"))))
    for log in logs:
        log["time"] = times.get(number(log.get("block_number")), 0)
    return logs, height


def describe(log):
    """(kind, contract, token, spender or token id) for one event, or None."""
    contract = log["address"].lower()
    t0, t2, t3 = (log.get("topic0") or "").lower(), log.get("topic2"), log.get("topic3")
    if t0 == T_APPROVAL and t2 and t3:
        return ("nft", contract, contract, t3.lower())
    if t0 == T_APPROVAL and t2:
        return ("token", contract, contract, topic_address(t2))
    if t0 == T_APPROVAL_ALL and t2:
        return ("collection", contract, contract, topic_address(t2))
    if t0 in (T_P2_APPROVAL, T_P2_PERMIT) and contract in PERMIT2 and t2 and t3:
        return ("permit2", contract, topic_address(t2), topic_address(t3))
    return None


def candidates(logs):
    """Every approval in the history, with the time it was last changed."""
    found = {}
    for log in logs:
        item = describe(log)
        if item:
            found[item] = log["time"]
    return found


# ---------- step 2: what is open now ----------

class Rpc:
    def __init__(self, chain_id, urls):
        self.chain_id = chain_id
        self.urls = list(urls)
        self.checked = set()

    def _good(self, url):
        if url not in self.checked:
            reply = post(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
                         tries=2, timeout=20)
            if not isinstance(reply, dict) or int(str(reply.get("result") or "0x0"), 16) != self.chain_id:
                raise Failed("wrong chain")
            self.checked.add(url)

    @staticmethod
    def _read(reply):
        """A value, REVERTED, or None when the RPC failed."""
        if not isinstance(reply, dict):
            return None
        if isinstance(reply.get("result"), (str, dict)):
            return reply["result"]
        error = reply.get("error") or {}
        text = str(error.get("message", "")).lower() if isinstance(error, dict) else str(error).lower()
        code = error.get("code") if isinstance(error, dict) else None
        if code == 3 or "revert" in text or "invalid opcode" in text:
            return REVERTED
        return None

    def many(self, requests):
        """Results in order. None marks a request that no RPC could answer."""
        results = [None] * len(requests)
        for url in self.urls:
            todo = [i for i, r in enumerate(results) if r is None]
            if not todo:
                break
            try:
                self._good(url)
            except (Failed, ValueError):
                continue
            for start in range(0, len(todo), BATCH):
                part = todo[start:start + BATCH]
                body = [{"jsonrpc": "2.0", "id": i, "method": requests[i][0], "params": requests[i][1]}
                        for i in part]
                try:
                    reply = post(url, body, tries=3, timeout=30)
                except Failed:
                    reply = None
                if isinstance(reply, list):
                    for item in reply:
                        if isinstance(item, dict) and item.get("id") in part:
                            results[item["id"]] = self._read(item)
                for i in part:  # one by one where the batch gave nothing
                    if results[i] is None:
                        try:
                            results[i] = self._read(post(url, body[part.index(i)], tries=2, timeout=20))
                        except Failed:
                            break
        return results

    def calls(self, pairs):
        return self.many([("eth_call", [{"to": to, "data": data}, "latest"]) for to, data in pairs])


def arg(value):
    return value[2:].lower().rjust(64, "0")


def word(result, index=0):
    """One 32 byte number from a result, or None if there is no such number."""
    if not isinstance(result, str) or len(result) < 2 + 64 * (index + 1):
        return None
    return int(result[2 + 64 * index:2 + 64 * (index + 1)], 16)


def text_value(result):
    if not isinstance(result, str) or len(result) <= 2:
        return ""
    try:
        raw = bytes.fromhex(result[2:])
        if len(raw) >= 96:
            offset = int.from_bytes(raw[:32], "big")
            size = int.from_bytes(raw[offset:offset + 32], "big")
            raw = raw[offset + 32:offset + 32 + size]
        text = raw.decode("utf-8", "ignore")
    except ValueError:
        return ""
    return "".join(c for c in text if c.isprintable()).strip()[:24]


def amount_text(value, decimals):
    if decimals is None or decimals > 77:
        return "%d raw units" % value
    whole = value / 10 ** decimals
    return "{:,.0f}".format(whole) if whole >= 1000 else "{:.6g}".format(whole)


def token_info(rpc, wallet, tokens):
    tokens = sorted(set(tokens))
    raw = rpc.calls([(t, data) for t in tokens for data in (F_SYMBOL, F_DECIMALS, F_BALANCE + arg(wallet))])
    return {t: (text_value(raw[i * 3]), word(raw[i * 3 + 1]), word(raw[i * 3 + 2])) for i, t in enumerate(tokens)}


def is_unlimited(kind, value):
    return value >= (2 ** 160 - 1 if kind == "permit2" else 2 ** 256 - 1) // 2 ** 32


def hours_behind(rpc, height):
    """How old the approval history is, in hours. None when that is not known."""
    try:
        ends = rpc.many([("eth_getBlockByNumber", [tag, False]) for tag in ("latest", hex(height))])
        return max(0, number(ends[0]["timestamp"]) - number(ends[1]["timestamp"])) / 3600
    except (KeyError, TypeError, ValueError):
        return None


def open_approvals(rpc, wallet, found):
    """(rows still open, number that could not be confirmed)"""
    items, me, pairs = sorted(found), arg(wallet), []
    for kind, contract, token, last in items:
        if kind == "token":
            pairs.append((contract, F_ALLOWANCE + me + arg(last)))
        elif kind == "collection":
            pairs.append((contract, F_APPROVED_ALL + me + arg(last)))
        elif kind == "nft":
            pairs.append((contract, F_GET_APPROVED + arg(last)))
        else:
            pairs.append((contract, F_P2_ALLOWANCE + me + arg(token) + arg(last)))
    results = rpc.calls(pairs)

    # A single NFT approval only matters while this wallet still owns the NFT.
    nfts = [i for i, item in enumerate(items) if item[0] == "nft" and word(results[i])]
    owners = dict(zip(nfts, rpc.calls([(items[i][1], F_OWNER_OF + arg(items[i][3])) for i in nfts])))

    rows, unknown, now = [], 0, time.time()
    for i, (kind, contract, token, last) in enumerate(items):
        if results[i] is None or (i in owners and owners[i] is None):
            unknown += 1
            continue
        if results[i] is REVERTED and kind != "nft":  # normal for a burned NFT, odd for the rest
            unknown += 1
            continue
        value = word(results[i])
        if not value:
            continue  # revoked, used up, or the contract is gone
        row = {"kind": kind, "token": token, "spender": last, "value": value, "note": "",
               "contract": contract, "token_id": "", "updated": found[items[i]]}
        if kind == "nft":
            if word(owners[i]) != int(wallet, 16):
                continue
            row["spender"] = "0x%040x" % value
            row["token_id"] = str(int(last, 16))
            row["note"] = "NFT #" + row["token_id"]
        elif kind == "permit2":
            expires = word(results[i], 1) or 0
            if expires <= now:
                continue
            try:
                row["note"] = "via Permit2, until " + time.strftime("%Y-%m-%d", time.gmtime(expires))
            except (ValueError, OverflowError, OSError):
                row["note"] = "via Permit2, no real expiry"
        rows.append(row)

    info = token_info(rpc, wallet, [r["token"] for r in rows])
    prices = get_prices(rpc.chain_id, [r["token"] for r in rows if r["kind"] in ("token", "permit2")])
    for row in rows:
        symbol, decimals, balance = info[row["token"]]
        row["symbol"], row["usd"] = symbol or "?", None
        if row["kind"] in ("token", "permit2"):
            row["amount"] = ("Unlimited" if is_unlimited(row["kind"], row["value"])
                             else amount_text(row["value"], decimals))
            row["balance"] = "unknown" if balance is None else amount_text(balance, decimals)
            if balance == 0:
                row["usd"] = 0
            elif balance and decimals is not None and decimals <= 77 and row["token"] in prices:
                row["usd"] = min(balance, row["value"]) / 10 ** decimals * prices[row["token"]]
        else:
            row["amount"] = "Whole collection" if row["kind"] == "collection" else "One NFT"
            row["balance"] = "unknown" if balance is None else "%d held" % balance
        row["live"] = balance is None or balance > 0
        row["name"], row["risks"], row["looked_up"] = who_is(rpc.chain_id, row["spender"])
        row["exploit"] = exploit_for(rpc.chain_id, row["spender"])
    return rows, unknown


HISTORY_LIMIT = 300


def history(rpc, wallet, logs, limit=HISTORY_LIMIT):
    """Newest approval events first, in words."""
    recent = [(log, describe(log)) for log in reversed(logs)]
    recent = [x for x in recent if x[1]][:limit]
    info = token_info(rpc, wallet, [item[2] for _, item in recent])
    out = []
    for log, (kind, contract, token, last) in recent:
        value, spender = word(log.get("data")) or 0, last
        symbol, decimals, _ = info[token]
        if kind == "nft":
            spender, what = topic_address(log["topic2"]), "NFT #%d" % int(last, 16)
            value = int(spender, 16)
        elif kind == "collection":
            what = "Whole collection"
        else:
            what = "Unlimited" if is_unlimited(kind, value) else amount_text(value, decimals)
        out.append({"time": log["time"], "tx": log.get("transaction_hash") or "", "symbol": symbol or "?",
                    "token": token, "spender": spender, "revoked": not value, "amount": what,
                    "permit2": kind == "permit2"})
    return out


# ---------- names, exploits, prices ----------

def keccak(data):
    """Keccak 256, which Python does not ship. Used for checksum addresses."""
    mask, lanes, rate = 2 ** 64 - 1, [[0] * 5 for _ in range(5)], 136
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % rate)
    data[-1] |= 0x80

    def rol(a, n):
        n %= 64
        return ((a << n) | (a >> (64 - n))) & mask if n else a

    for start in range(0, len(data), rate):
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(data[start + i * 8:start + i * 8 + 8], "little")
        r = 1
        for _ in range(24):
            c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            x, y, current = 1, 0, lanes[1][0]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                current, lanes[x][y] = lanes[x][y], rol(current, (t + 1) * (t + 2) // 2)
            for y in range(5):
                row = [lanes[x][y] for x in range(5)]
                for x in range(5):
                    lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
            for j in range(7):
                r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
                if r & 2:
                    lanes[0][0] ^= 1 << ((1 << j) - 1)
    return b"".join(lanes[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def checksum(address):
    low = address[2:].lower()
    digest = keccak(low.encode()).hex()
    return "0x" + "".join(c.upper() if int(digest[i], 16) > 7 else c for i, c in enumerate(low))


NAMES = {}
NAMES_LOCK = threading.Lock()


def who_is(chain_id, spender):
    """(name, list of risk words, lookup worked) from the public Revoke.cash name list."""
    key = (chain_id, spender)
    with NAMES_LOCK:
        if key in NAMES:
            return NAMES[key]
    name, risks = KNOWN.get(spender, ""), []
    try:
        data = json.loads(fetch(WHOIS.format(chain_id, checksum(spender)), tries=2, timeout=15))
        name = str(data.get("label") or data.get("name") or name)[:60]
        for risk in data.get("riskFactors") or []:
            risks.append(str(risk.get("type") if isinstance(risk, dict) else risk).replace("_", " ")[:40])
    except (Failed, ValueError, AttributeError) as e:
        if str(e) != "HTTP 404":  # 404 means it is not in the list
            return name, risks, False
    with NAMES_LOCK:
        NAMES[key] = (name, risks, True)
    return name, risks, True


class Exploits:
    lock = threading.Lock()
    table = None
    error = ""


def load_exploits():
    with Exploits.lock:
        if Exploits.table is not None:
            return Exploits.table
        table = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(fetch(EXPLOITS, tries=3)), mode="r:gz") as tar:
                for member in tar:
                    if member.isfile() and "/exploits/" in member.name and member.name.endswith(".json"):
                        data = json.loads(tar.extractfile(member).read())
                        for x in data.get("addresses") or []:
                            table[(int(x["chainId"]), x["address"].lower())] = "%s, %s" % (
                                data.get("name", "Exploit"), data.get("date", "no date"))
            if not table:
                raise ValueError("the list was empty")
            Exploits.table, Exploits.error = table, ""
        except Exception as e:
            Exploits.error = str(e) or type(e).__name__
        return Exploits.table


def exploit_for(chain_id, spender):
    return (load_exploits() or {}).get((chain_id, spender), "")


def get_prices(chain_id, tokens):
    slug, out, tokens = META[chain_id][1], {}, sorted(set(tokens))
    for start in range(0, len(tokens), 50):
        coins = ",".join("%s:%s" % (slug, t) for t in tokens[start:start + 50])
        try:
            data = json.loads(fetch(PRICES + coins, tries=2, timeout=20))
            for key, item in (data.get("coins") or {}).items():
                out[key.split(":", 1)[1].lower()] = float(item["price"])
        except (Failed, ValueError, KeyError, TypeError, AttributeError):
            pass  # shown as "no price", never as zero
    return out


def check(chain_id, wallet, token):
    name, urls = CHAINS[chain_id]
    out = {"wallet": wallet, "chain_id": chain_id, "chain": name, "rows": [], "unknown": 0,
           "history": [], "events": 0, "behind": 0, "error": "", "delegate": ""}
    rpc = Rpc(chain_id, urls)
    try:
        logs, height = fetch_logs(chain_id, wallet, token)
        out["behind"] = hours_behind(rpc, height)
        found = candidates(logs)
        out["events"] = len(logs)
        if found:
            out["rows"], out["unknown"] = open_approvals(rpc, wallet, found)
            out["history"] = history(rpc, wallet, logs)
    except Failed as e:
        out["error"] = str(e)
    except Exception as e:  # a surprise must never look like a clean chain
        out["error"] = "%s: %s" % (type(e).__name__, e)
    try:  # EIP-7702: code on the wallet means a contract can act as the wallet
        code = rpc.many([("eth_getCode", [wallet, "latest"])])[0]
        if not isinstance(code, str):
            out["delegate"] = "unknown"
        elif code.lower().startswith("0xef0100"):
            out["delegate"] = "0x" + code[8:48]
    except Exception:
        out["delegate"] = "unknown"
    return out


# ---------- report ----------

STALE_HOURS = 2


def report(wallet, results):
    print("\n" + "=" * 78 + "\n" + wallet + "\n" + "=" * 78)
    clean, failed, no_delegate_check, stale = [], [], [], []
    for r in results:
        if r["error"]:
            failed.append("%s (%s)" % (r["chain"], r["error"]))
        elif r["behind"] is None or r["behind"] > STALE_HOURS:
            stale.append("%s (%s)" % (r["chain"], "age unknown" if r["behind"] is None else "%d hours old" % r["behind"]))
        elif not r["rows"] and not r["unknown"]:
            clean.append(r["chain"])
        if r["rows"] or r["unknown"]:
            print("\n%s: %d open    https://revoke.cash/address/%s?chainId=%d"
                  % (r["chain"], len(r["rows"]), wallet, r["chain_id"]))
        for row in sorted(r["rows"], key=lambda x: not x["live"]):
            name = row["name"] or "unknown contract"
            print("  %s %s  %s" % ("!" if row["live"] else " ", row["symbol"], row["token"]))
            print("      can spend: %s    you hold: %s    %s" % (row["amount"], row["balance"], row["note"]))
            print("      spender:   %s  (%s)" % (row["spender"], name))
            if row["exploit"] or row["risks"]:
                print("      WARNING:   %s" % (row["exploit"] or ", ".join(row["risks"])))
        if r["unknown"]:
            print("  ? %d approval(s) could not be confirmed, check this chain by hand" % r["unknown"])
        if r["delegate"] == "unknown":
            no_delegate_check.append(r["chain"])
        elif r["delegate"]:
            print("\n%s: wallet is delegated (EIP-7702) to %s" % (r["chain"], r["delegate"]))
    print("\nNothing open:  " + (", ".join(clean) or "none"))
    if failed:
        print("NOT CHECKED:   " + "\n               ".join(failed))
    if stale:
        print("MAY MISS RECENT APPROVALS, history is not current: " + ", ".join(stale))
    if any(not row["looked_up"] for r in results for row in r["rows"]):
        print("Some spender names and risk flags could not be loaded.")
    if no_delegate_check:
        print("Delegation not checked: " + ", ".join(no_delegate_check))
    if Exploits.table is None and any(r["rows"] for r in results):
        print("Exploit list could not be loaded, so spenders were not checked against it.")
    print("\n! = you still hold this token, so look at these first")


# ---------- dashboard ----------

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "page.html")


def serve(wallets, ids, token, port):
    key = secrets.token_urlsafe(24)  # only the page we serve knows this
    setup = {"key": key, "wallets": [checksum(w) for w in wallets], "chains": [
        {"id": i, "name": CHAINS[i][0], "rpc": CHAINS[i][1], "coin": META[i][0], "explorer": META[i][2]} for i in ids]}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body, kind):
            self.send_response(code)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; img-src data:; "
                             "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % key)
            self.end_headers()
            self.wfile.write(body)

        def local(self):
            return self.headers.get("Host", "") in ("localhost:%d" % self.server.server_port,
                                                    "127.0.0.1:%d" % self.server.server_port)

        def do_GET(self):
            if not self.local() or self.path.split("?")[0] != "/":
                return self.reply(404, b"Not found", "text/plain")
            text = json.dumps(setup).replace("<", "\\u003c")
            with open(PAGE, encoding="utf-8") as f:
                page = f.read().replace("__KEY__", key).replace("__SETUP__", text)
            self.reply(200, page.encode(), "text/html")

        def do_POST(self):
            if not self.local() or not secrets.compare_digest(self.headers.get("X-Key", ""), key):
                return self.reply(403, b"{}", "application/json")
            try:
                ask = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10000)))
                wallet, chain_id = str(ask["wallet"]), int(ask["chain"])
                if self.path != "/scan" or chain_id not in ids or not re.fullmatch(r"0x[0-9a-fA-F]{40}", wallet):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, b"{}", "application/json")
            result = check(chain_id, wallet, token)
            result["cut"] = result["events"] > HISTORY_LIMIT
            result["stale"] = result["behind"] is None or result["behind"] > STALE_HOURS
            result["exploits_ok"] = Exploits.table is not None
            for row in result["rows"]:
                row.pop("value")  # too big for JavaScript, the page uses "amount"
            self.reply(200, json.dumps(result).encode(), "application/json")

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = os.name != "nt"

    try:
        server = Server(("127.0.0.1", port), Handler)
    except OSError:
        sys.exit("Port %d is in use. Try: python3 approvals.py --port %d" % (port, port + 1))
    url = "http://localhost:%d" % port
    print("Dashboard: %s\nKeep this window open while you use it. Press Ctrl+C to stop." % url)
    threading.Thread(target=load_exploits, daemon=True).start()
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    parser = argparse.ArgumentParser(description="Your own token approval dashboard.")
    parser.add_argument("wallets", nargs="*", help="wallet addresses, the page remembers them")
    parser.add_argument("--chains", help="chain ids, comma separated (default: all)")
    parser.add_argument("--text", action="store_true", help="print in the terminal, no dashboard")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--csv", default="approvals.csv", help="where --text saves the list")
    options = parser.parse_args()

    for wallet in options.wallets:
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", wallet):
            parser.error("not a wallet address: " + wallet)
    if options.text and not options.wallets:
        parser.error("--text needs at least one wallet address")
    try:
        ids = [int(x) for x in options.chains.split(",")] if options.chains else list(CHAINS)
    except ValueError:
        parser.error("--chains takes numbers, for example 1,8453")
    for chain_id in ids:
        if chain_id not in CHAINS:
            parser.error("chain %d is not in the list" % chain_id)

    token = os.environ.get("ENVIO_API_TOKEN", "").strip()
    if not token:
        print("Free token: https://envio.dev/app/api-tokens")
        token = getpass.getpass("HyperSync token (hidden while you paste): ").strip()
    if not token:
        sys.exit("No token, so nothing was checked.")

    if not options.text:
        serve(options.wallets, ids, token, options.port)
        return

    jobs = [(chain_id, wallet) for wallet in options.wallets for chain_id in ids]
    results = []
    with ThreadPoolExecutor(6) as pool:
        for done, result in enumerate(pool.map(lambda j: check(j[0], j[1], token), jobs), 1):
            results.append(result)
            print("\rChecked %d of %d" % (done, len(jobs)), end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)

    for wallet in options.wallets:
        report(wallet, [r for r in results if r["wallet"] == wallet])

    with open(options.csv, "w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerow(["wallet", "chain", "status", "kind", "symbol", "token", "spender",
                      "spender_name", "can_spend", "you_hold", "note"])
        for r in results:
            start = [r["wallet"], r["chain"]]
            if r["error"]:
                out.writerow(start + ["NOT CHECKED", "", "", "", "", "", "", "", r["error"]])
            elif r["unknown"]:
                out.writerow(start + ["UNCONFIRMED", "", "", "", "", "", "", "",
                                      "%d approvals could not be confirmed" % r["unknown"]])
            elif r["behind"] is None or r["behind"] > STALE_HOURS:
                out.writerow(start + ["HISTORY NOT CURRENT"] + [""] * 8)
            for x in r["rows"]:
                symbol = "'" + x["symbol"] if x["symbol"][:1] in "=+-@" else x["symbol"]
                out.writerow(start + ["OPEN", x["kind"], symbol, x["token"], x["spender"],
                                      x["name"], x["amount"], x["balance"], x["note"]])
    print("Saved to " + os.path.abspath(options.csv))


if __name__ == "__main__":
    main()
