# Engine package

The installer does not build an inference engine. It installs a package named in
the network file (`engines.<image|speech|video>`: `url` and `sha256`; a local
path also works). Without one it stops before changing anything.

A package is a `tar.gz` with two executables:

| File | Called | Must |
|---|---|---|
| `bin/install <dir>` | once, as root, after the package is unpacked to `<dir>` | install the pinned Python environment under `<dir>`; exit non-zero on any mismatch |
| `bin/start` | as the service user | run in the foreground and stop on SIGTERM |

`bin/start` gets these variables:

| Variable | Meaning |
|---|---|
| `TRUEOPEN_ENGINE_WEIGHTS` | model files, already checked against the registration |
| `TRUEOPEN_ENGINE_REGISTRY` | directory with `registry.json` |
| `TRUEOPEN_ENGINE_ENTRIES` | registry entries to serve, comma separated |
| `TRUEOPEN_ENGINE_CHAIN_MODEL_IDS` | their chain model ids, same order |
| `TRUEOPEN_ENGINE_LISTEN` | `127.0.0.1:<port>` |
| `TRUEOPEN_ENGINE_SECRETS` | directory with `loopback`, `verifier_token`, `api_key` (mode 600) |
| `TRUEOPEN_ENGINE_DATA` | writable directory |
| `TRUEOPEN_ENGINE_CHAIN_REST` | chain REST endpoint |

Image and speech engines are reached through a local TLS tunnel (stunnel) that
the installer sets up. The engine itself must refuse to start when the card, the
packages or the source do not match the registered environment class.
