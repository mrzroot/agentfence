<p align="center"><a href="https://mrzroot.github.io/showcase/agentfence/"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/mrz-banner-dark.svg"><img src=".github/assets/mrz-banner-light.svg" alt="agentfence (ایجنت‌فنس): Capability firewall for agents" width="100%"></picture></a></p>

<p align="center">
  <a href="https://github.com/mrzroot/agentfence/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/mrzroot/agentfence?style=flat-square"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/mrzroot/agentfence?style=flat-square"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-brightgreen?style=flat-square">
  <a href="https://github.com/mrzroot/agentfence/commits"><img alt="Last commit" src="https://img.shields.io/github/last-commit/mrzroot/agentfence?style=flat-square"></a>
</p>

<p align="center"><a href="https://mrzroot.github.io/agentfence/">Website</a> · <a href="README.fa.md">فارسی</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a></p>

# agentfence

> **Dry-run capability firewall, blast-radius simulator, and hash-chained audit ledger for AI coding agents.**

[فارسی](README.fa.md) · [Interactive Firewall & Docs](https://mrzroot.github.io/agentfence/)

Before an AI agent runs a shell command, SQL query, or git operation, `agentfence` evaluates it against a local policy (`fence.toml`), simulates its filesystem blast radius without touching disk, and records every gate decision in a tamper-evident SHA-256 hash-chained ledger.

## Quick Start

```bash
pip install .
agentfence check "git push --force origin main" --json
agentfence run --ledger .agentfence/audit.jsonl -- pytest -q
agentfence verify-ledger .agentfence/audit.jsonl
```

## License

[MIT](LICENSE)
