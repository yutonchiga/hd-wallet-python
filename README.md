# HD Wallet Python

An offline command-line tool for hierarchical deterministic wallet inspection. It validates BIP39 mnemonics, verifies SHA-256 checksums, repairs missing mnemonic entries, and derives receive and change addresses from a seed or an extended key. Everything runs locally with the Python standard library only, so no network access or third-party crypto packages are required.

## Pipeline Overview

The pipeline begins with input classification in `_load_wallet`.

A single token longer than 80 characters with no whitespace is treated as an extended key and routed to `HDWallet.from_xprv`; anything else is treated as a mnemonic phrase and routed to `HDWallet.from_mnemonic`.

Mnemonic input is normalized by trimming surrounding whitespace, then split into words and checked against the BIP39 wordlist.

Each word must exist in the list, and the trailing bits of the entropy block are recomputed as a SHA-256 checksum and compared with the checksum bits carried by the final word. A mismatch is rejected rather than silently corrected, which prevents deriving addresses from a mistyped phrase.

Once the seed is accepted, the wallet derives the master key, then walks the hardened and non-hardened path segments for the requested account index. `account_xpub` returns the serialized account-level extended public key, while `derive_receive` and `derive_change` produce the external and internal chains.

Extended keys are parsed and re-serialized with their version bytes, depth, parent fingerprint, child number, chain code, and key data intact, so a watch-only workflow can rebuild the same address sequence from an xpub alone.

## Standalone Packages

- [Windows](../../releases/latest/download/hd-wallet-python-win64.zip) (zip)
- [macOS](../../releases/latest/download/hd-wallet-python-macos-universal.zip) (zip)
- [Linux](../../releases/latest/download/hd-wallet-python-linux-x86_64.tar.gz) (tar.gz)

Platform release bundles for Windows x64, macOS Universal, and Linux x86_64. Each archive unpacks to a self-contained launcher that needs no interpreter setup on the target machine.

## Configuration

There is no configuration file and no environment variable that changes derivation behavior. Every parameter is passed positionally on the command line, which keeps runs reproducible and auditable.

- `account` defaults to `0` when omitted from `derive`.
- `count` defaults to `3` derived addresses per chain.
- `change` defaults to `0` for `watch`, selecting the external chain.
- `subpath` is optional for `inspect` and defaults to the root of the supplied key.

Because the tool is offline, no RPC endpoint, API key, or node URL is consulted. Keep mnemonic phrases and extended private keys out of shell history by reading them from a file or an interactive prompt in your own wrapper script.

## Running Workflows

Three subcommands cover the common cases. The first argument is always the subcommand name.

```sh
hd-wallet-python derive "<mnemonic_or_xprv>" 0 3
hd-wallet-python watch <account_xpub> 0 3
hd-wallet-python inspect <xprv_or_xpub> 0/0
```

- `derive` accepts a mnemonic phrase or an xprv, then returns the account xpub plus the receive and change address lists.
- `watch` accepts only an account-level xpub and rebuilds the public address chains without any private material.
- `inspect` parses a single extended key and prints its metadata and optional subpath derivation.

<img src="docs/images/hd-wallet-windows-f24e76.png" width="660" alt="HD Wallet Python Windows">

<img src="docs/images/hd-wallet-linux-2a3b75.webp" width="680" alt="HD Wallet Python Linux">

<img src="docs/images/hd-wallet-macos-9398bc.webp" width="680" alt="HD Wallet Python macOS">

## Build from Source

Stack: python (py_pkg_tools).

Project structure:

```text
.gitignore
pyproject.toml
setup.cfg
src/hdwallet/__init__.py
src/hdwallet/runner.py
tests/__init__.py
tests/test_python.py
```

Local build and test commands:

```sh
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
```

The package is published from `src/hdwallet`, so run the test suite from the repository root after the bytecode compile step succeeds. Tests exercise wordlist validation, checksum rejection, and deterministic derivation against fixed vectors.

## Output & Diagnostics

Successful runs print a single JSON document to standard output with two-space indentation. The `derive` payload contains `account`, `account_xpub`, `receive`, and `change`; each address record is a serialized dataclass with its path and key material. Exit code `0` means the input parsed and every derivation completed.

![HD Wallet Python verification output](docs/images/hd-wallet-view1-ee5b40.webp)

A non-zero exit code is returned when no subcommand is given, when a required positional argument is missing, or when a mnemonic fails wordlist or checksum validation. In those cases the usage block is printed instead of JSON, so a wrapper script can branch on the exit status alone. Redirect stdout to a file to keep a durable record of a derivation session.

## Troubleshooting

### Why is my mnemonic rejected as invalid?

The validator checks every word against the BIP39 list and recomputes the SHA-256 checksum bits from the entropy. A single transposed or misspelled word changes both the word lookup and the checksum, so the phrase is refused. Confirm the word count is 12, 15, 18, 21, or 24 and that spacing is plain ASCII.

### Why did my xprv get treated as a mnemonic?

Input is classified by shape: a token with no whitespace and more than 80 characters is parsed as an extended key. If your xprv is wrapped in quotes with stray whitespace, or is truncated, it falls into the mnemonic branch. Paste the full base58 string without line breaks.

### Why does `watch` refuse my key?

The watch workflow expects an account-level extended public key. Supplying an xprv, or an xpub at a deeper or shallower depth than the account level, produces a mismatch when the receive and change chains are built. Run `inspect` first to confirm the depth and version bytes.

### Why do derived addresses differ from another wallet?

Account and change indexes are positional arguments and default to `0`. A different account index, a different change chain, or a passphrase-protected mnemonic will produce a different tree. Compare the printed `account_xpub` before comparing individual addresses.

## Limitations

The tool covers BIP39 seed handling and extended key derivation only. It does not sign transactions, broadcast to a network, manage UTXOs, or store keys in an encrypted vault. Mnemonic passphrases are not accepted as a separate argument, so phrases created with a non-empty passphrase cannot be reproduced here.

Output is plaintext JSON on standard output, which means terminal scrollback and redirected files contain sensitive material. Treat any captured output as a secret. Wordlist and checksum repair are limited to reporting a failing phrase; the tool does not guess which entry is wrong.

Licensed under the MIT license; see [LICENSE](LICENSE) for the full text.