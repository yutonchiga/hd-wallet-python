# hd-wallet

Deterministic HD wallet library in Python implementing BIP32 and BIP44 derivation. The hd wallet python package builds multi-account wallets from a mnemonic or xprv and exports public keys, addresses and xpub watch-only data through one small API.

## Download

- [Windows](../../releases/latest/download/hd-wallet-win-x64.zip) (zip)
- [macOS](../../releases/latest/download/hd-wallet-macos-universal.zip) (zip)
- [Linux](../../releases/latest/download/hd-wallet-linux-x86_64.tar.gz) (tar.gz)

Prebuilt binaries for Windows, macOS, and Linux are provided as standalone archives. Each archive targets one platform and can be unpacked into any directory on the path.

## Configuration

Derivation settings are read from a YAML file; a minimal example ships in [config.example.yaml](config.example.yaml).

```yaml
wallet:
  source: mnemonic
  mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  xprv: ""
  xpub: ""
  passphrase: ""
  purpose: 44
  coin_type: 0
  account: 0
  change: 1
  gap_limit: 20
  watch_only: false
```

`source` accepts `mnemonic` or `xprv`. Use `watch_only: true` with an xpub to generate receive and change addresses without private key material.

`purpose: 44` selects BIP44, while `account`, `change` and `gap_limit` control account and receive/change chains. Keep private values out of version control.

Supported settings:

- `source`: input material, either `mnemonic` or `xprv`.
- `purpose`: derivation scheme; `44` uses BIP44 account paths.
- `account` and `change`: chain numbers used for receive and change addresses.
- `gap_limit`: number of unused addresses scanned before a chain is considered complete.
- `watch_only`: export addresses and xpub data without private keys.

## Usage

The screenshots below show the same derivation run on each desktop platform.

<img src="docs/images/hd-wallet-windows-f24e76.png" width="660" alt="hd-wallet Windows">

<img src="docs/images/hd-wallet-linux-2a3b75.webp" width="680" alt="hd-wallet Linux">

<img src="docs/images/hd-wallet-macos-9398bc.webp" width="680" alt="hd-wallet macOS">

Run `hd-wallet derive --config config.yaml --account 0` to print public keys, receive addresses, change addresses and the account xpub. Python callers can pass the same mnemonic or xprv directly to the derivation API and request receive and change chains by index.

Use `--change 1` to export the change chain explicitly and `--format json` for machine-readable output.

## Output

![hd-wallet verification output](docs/images/hd-wallet-view1-ee5b40.webp)

The report lists public keys, addresses and xpub watch-only data for each derived index. Output can be saved for offline reconciliation and compared against a watch-only wallet without exposing seed material.

## Limitations

- Supports BIP32 and BIP44 derivation; other derivation schemes and hardware wallet transports are out of scope.
- Mnemonic creation and BIP39 passphrase policy are left to the caller; the library focuses on derivation from supplied material.
- The package does not sign or broadcast transactions and does not manage UTXO coin selection.
- Seed phrases, xprv keys and exported private material must be stored offline and handled by the operator.
- Derived paths must match the wallet that created the source mnemonic or xprv.
- Watch-only xpub data cannot derive private keys or sign transactions.
- Released under the MIT license; see [LICENSE](LICENSE) for terms.
