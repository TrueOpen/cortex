# Install and check a GPU node

中文说明见 [README.zh-CN.md](README.zh-CN.md). Every step prints Chinese and English; `--lang en` (before the command) prints English only.

```
./node.sh models                                             # card x model support table / 支持表
sudo ./node.sh doctor --network net.json                     # check only / 只体检，不改动
sudo ./install.sh --operator trueopen1... --network net.json --public-host <address>
sudo ./node.sh next-steps                                    # transactions to sign / 需要你签名的交易
sudo ./node.sh start | status | pause | resume | stop | rollback
```

## What it does

`install.sh` checks the machine first and changes nothing if a check fails. Then it installs system packages, `cortexd` and `cortexctl`, the registered model files, the engine package, keys, certificates, configuration and services. Running it again skips what is done.

It does not start the node, never asks for the operator's private key, and never sends a transaction.

`start` checks the machine again and reads the service address's account, the bond, the model support and the environment class from the chain. It refuses to start if one is missing. `stop` asks you to `pause` first, because stopping with open orders can cost part of the bond.

## What you must supply

- a network file: fill in a copy of `networks/testnet.example.json`. Gateways are read from the chain;
- `cortexd` and `cortexctl`: a URL and SHA-256 in the network file, or `--bin-dir` with your own build (`make build`);
- the inference engine: a package in the network file, see [engines/README.md](engines/README.md). No engine package is published yet, so an install stops there.

## Files

| Path under `--root` (default `/opt/trueopen-gpu`) | Content |
|---|---|
| `keys/` | service key (encrypted) and its password, mode 600. Back it up. Kept by `rollback` |
| `secrets/` | certificates and tokens of the local engine link, mode 600 |
| `ram/` | ramfs for audit keys; empty after every reboot |
| `data/` | the node's order records. Kept by `rollback` |
| `transactions/` | unsigned transactions for the operator |
| `state/` | what was installed, for `rollback` |

The password lies next to the key so that the node can restart by itself: the encryption protects a copied key file, not a machine someone else controls. The service key cannot withdraw the bond or the earnings.

## Support table

`support-table.json` lists card and model pairs that were calibrated and registered. Anything else is unsupported. `ask_first` pairs need `--accept-ask-first`, after TrueOpen has confirmed them.

## Containers

See [docker/Dockerfile](docker/Dockerfile) and [platforms/README.md](platforms/README.md). A container needs `--gpus all` and `--cap-add SYS_ADMIN` (to mount ramfs; where Docker applies its AppArmor profile, as on Ubuntu, also `--security-opt apparmor=unconfined`) and a volume at `/data`.

## Tests

```
python3 -m unittest discover -s deploy/onboarding/tests      # no GPU, root or network
deploy/onboarding/tests/e2e_no_gpu.sh <bin dir> <network file>   # root, on a throwaway VM
```

The second one downloads about 4.3 GB. Not covered by any test: a real engine package, a real supported GPU, the platform templates, cortexd past the lookup of a registered operator, taking an order.
