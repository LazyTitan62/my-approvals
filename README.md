# My approvals

A token approval dashboard that runs on your own computer. It shows every open approval for all your wallets across 26 chains on one page, and lets you revoke them from your own browser wallet.

## Start

1. Get a free token at https://envio.dev/app/api-tokens
2. Run it with your wallet addresses. The page remembers them, so you only pass them once.

```
python3 approvals.py 0xYourWallet 0xYourOtherWallet
```

3. Paste the token when asked. To skip this step next time, set `ENVIO_API_TOKEN`.

It needs Python 3.8 or newer and nothing else. The dashboard opens at http://localhost:8787. Open it in the browser where your wallet extension is installed.

Other options:

```
python3 approvals.py --text 0xYourWallet     print the list and save approvals.csv
python3 approvals.py --chains 1,8453         only Ethereum and Base
```

## What it does

| Feature | Notes |
| --- | --- |
| All chains on one page | Tokens, NFTs, whole collections and Permit2 |
| History | Every approval and revoke, newest first |
| Exploit check | Compares spenders with the public Revoke.cash exploit list |
| Value at risk | The smaller of what you hold and what the spender can take |
| Revoke many | One by one, or bundled into one signature if your wallet supports it. No added fee, you only pay gas |
| Delegations | Shows if a wallet is delegated to a contract (EIP-7702). Removing one happens on Revoke.cash |

It does not watch your wallets in the background, and it does not detect past transfers made through an approval.

## Safety

* It never asks for a private key or seed phrase. Every revoke is a transaction you check and sign in your own wallet.
* A chain that could not be read is shown as not checked. It is never counted as clean.
* A revoke that would fail, or that asks for unusually high gas, is skipped.
* The page is only reachable from your own computer.
* Your wallet addresses are sent to HyperSync and to public RPCs. Token addresses go to DefiLlama for prices, and spender addresses go to GitHub for names.

## Tests

```
python3 -m unittest discover tests
```

## Data sources

Spender names from [RevokeCash/whois](https://github.com/RevokeCash/whois) and exploits from [RevokeCash/approval-exploit-list](https://github.com/RevokeCash/approval-exploit-list), both MIT. This project is not affiliated with Revoke.cash.
