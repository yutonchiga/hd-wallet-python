"""Positional CLI entrypoint for HD Wallet Python."""

from __future__ import annotations

from dataclasses import asdict
import json
import sys

from hdwallet import ExtendedKey, HDWallet

USAGE = (
    "Usage:\n"
    "  hd-wallet-python derive <mnemonic_or_xprv> [account] [count]\n"
    "  hd-wallet-python watch <account_xpub> [change] [count]\n"
    "  hd-wallet-python inspect <xprv_or_xpub> [subpath]"
)


def _load_wallet(source: str) -> HDWallet:
    trimmed = source.strip()
    if " " not in trimmed and len(trimmed) > 80:
        return HDWallet.from_xprv(trimmed)
    return HDWallet.from_mnemonic(trimmed)


def run_cli(argv: list[str] | None = None) -> tuple[int, str]:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return 1, USAGE
    cmd = args[0]
    try:
        if cmd == "derive":
            if len(args) < 2:
                return 1, USAGE
            wallet = _load_wallet(args[1])
            account = int(args[2]) if len(args) > 2 else 0
            count = int(args[3]) if len(args) > 3 else 3
            payload = {
                "account": account,
                "account_xpub": wallet.account_xpub(account),
                "receive": [asdict(s) for s in wallet.derive_receive(account=account, count=count)],
                "change": [asdict(s) for s in wallet.derive_change(account=account, count=count)],
            }
            return 0, json.dumps(payload, indent=2)
        if cmd == "watch":
            if len(args) < 2:
                return 1, USAGE
            change = int(args[2]) if len(args) > 2 else 0
            count = int(args[3]) if len(args) > 3 else 3
            slots = HDWallet.watch_only_chain(args[1], change=change, count=count)
            payload = {
                "change": change,
                "slots": [asdict(s) for s in slots],
            }
            return 0, json.dumps(payload, indent=2)
        if cmd == "inspect":
            if len(args) < 2:
                return 1, USAGE
            node = ExtendedKey.from_extended(args[1])
            if len(args) > 2:
                node = node.derive_path(args[2])
            payload = {
                "depth": node.depth,
                "xpub": node.to_xpub(),
                "public_hex": node.public_bytes().hex(),
                "address": node.to_p2pkh_address(),
            }
            return 0, json.dumps(payload, indent=2)
        return 1, USAGE
    except ValueError as exc:
        return 1, f"Error: {exc}"


def main() -> int:
    code, output = run_cli()
    stream = sys.stdout if code == 0 else sys.stderr
    print(output, file=stream)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
