# My approvals

A small page that runs on your own computer. Type a wallet address and it lists every open token approval for that wallet across 26 EVM chains, riskiest first. Each chain with something open gets a link to [Revoke.cash](https://revoke.cash), where you do the revoking.

It only reads. There is no wallet code in it and nothing to sign.

## Start

1. Get a free HyperSync token at https://envio.dev/app/api-tokens
2. Run it:

```
python3 approvals.py
```

3. Paste the token when asked. This happens once: on a Mac it is then kept in your Keychain, never in this folder. On other systems, set `ENVIO_API_TOKEN` to avoid being asked.
4. The page opens at http://localhost:8787. Type an address and press Scan.

It needs Python 3.8 or newer and nothing else.

Other options:

```
python3 approvals.py 0xYourWallet                    open the page and scan this address
python3 approvals.py --text 0xWallet 0xOtherWallet   print the list in the terminal instead
python3 approvals.py --chains 1,8453                 only Ethereum and Base
python3 approvals.py --new-key                       replace the saved token
```

## What it shows

| | |
| --- | --- |
| Open approvals | Tokens, single NFTs, whole collections and Permit2, on all chains at once |
| What matters first | Known exploited or risky spenders, then tokens you still hold, then unlimited amounts |
| Spender names | From the public Revoke.cash name list, checked against its exploit list |
| Delegations | Shows if the wallet is delegated to a contract (EIP-7702) |
| Revoke link | Opens that wallet and chain on Revoke.cash |

It does not revoke anything, show prices, keep a history, or watch wallets in the background.

## How it works

HyperSync returns every approval event the wallet ever had on a chain. A public RPC then says what each approval is worth right now, so anything already revoked or used up is dropped.

## Safety

* It never asks for a private key or seed phrase, and it never talks to a browser wallet.
* A chain that failed, is out of date, or has approvals that could not be confirmed is shown that way. It is never counted as clean.
* The page is only reachable from your own computer.
* The wallet address you scan is sent to HyperSync and to public RPCs. Spenders are compared on your computer, with lists downloaded from GitHub once a day.

## Tests

```
python3 -m unittest discover tests
```

## Data sources

Spender names from [RevokeCash/whois](https://github.com/RevokeCash/whois) and exploits from [RevokeCash/approval-exploit-list](https://github.com/RevokeCash/approval-exploit-list), both MIT. The name list is archived, so newer contracts show as "Unknown contract". This project is not affiliated with Revoke.cash.
