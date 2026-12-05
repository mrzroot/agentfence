<p align="center"><a href="https://mrzroot.github.io/showcase/agentfence/"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/mrz-banner-dark.svg"><img src=".github/assets/mrz-banner-light.svg" alt="agentfence (ایجنت‌فنس): Capability firewall for agents" width="100%"></picture></a></p>

<p align="center">
  <a href="https://github.com/mrzroot/agentfence/releases"><img alt="آخرین نسخه" src="https://img.shields.io/github/v/release/mrzroot/agentfence?style=flat-square"></a>
  <a href="LICENSE"><img alt="مجوز MIT" src="https://img.shields.io/github/license/mrzroot/agentfence?style=flat-square"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square">
  <img alt="بدون وابستگی" src="https://img.shields.io/badge/dependencies-none-brightgreen?style=flat-square">
  <a href="https://github.com/mrzroot/agentfence/commits"><img alt="آخرین کمیت" src="https://img.shields.io/github/last-commit/mrzroot/agentfence?style=flat-square"></a>
</p>

<p align="center"><a href="https://mrzroot.github.io/agentfence/?lang=fa">سایت معرفی</a> · <a href="README.md">English README</a> · <a href="CHANGELOG.md">تغییرات</a> · <a href="LICENSE">مجوز</a></p>

# agentfence (ایجنت‌فنس)

> **فایروال قابلیت‌ها، شبیه‌ساز Blast Radius و دفتر کل ممیزی مقاوم در برابر دستکاری برای ایجنت‌های هوش مصنوعی**

[English](README.md) · [شبیه‌ساز تعاملی و مستندات](https://mrzroot.github.io/agentfence/?lang=fa)

پیش از آنکه ایجنت یک دستور Shell، کوئری SQL یا عملیات Git را اجرا کند، `agentfence` آن را با سیاست محلی (`fence.toml`) می‌سنجد، دامنه اثر (Blast Radius) روی فایل‌ها را بدون تغییر دیسک شبیه‌سازی می‌کند و هر تصمیم را در یک دفتر زنجیره‌ای SHA-256 ثبت می‌کند.

```bash
agentfence check "git push --force origin main" --json
agentfence run --ledger .agentfence/audit.jsonl -- pytest -q
agentfence verify-ledger .agentfence/audit.jsonl
```

## مجوز

[MIT](LICENSE)
