# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic upstream repo plus the fork transformations the tests exercise."""
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GPL3 = (ROOT / "LICENSE").read_text("utf-8")
MIT = """MIT License

Copyright (c) 2025 Evil Corp

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction.
"""
HDR_PY = "# Copyright (c) 2024 Jane Doe\n# SPDX-License-Identifier: GPL-3.0-or-later\n"
HDR_C = "// Copyright (c) 2024 Jane Doe\n// SPDX-License-Identifier: GPL-3.0-or-later\n"

UPSTREAM = {
    "LICENSE": GPL3,
    "README.md": "# AcmeCalc\n\nA ledger calculator by Jane Doe. Source: https://github.com/janedoe/acmecalc\n",
    "pyproject.toml": '[project]\nname = "acmecalc"\nversion = "1.2.0"\nlicense = "GPL-3.0-or-later"\n'
                      'authors = [{name = "Jane Doe", email = "jane@example.org"}]\n',
    ".gitignore": "__pycache__/\n*.pyc\n",
    "acmecalc/__init__.py": HDR_PY + '"""AcmeCalc package."""\nfrom .ledger import Ledger\n',
    "acmecalc/ledger.py": HDR_PY + '''"""Double-entry ledger with running balances."""
import decimal


class Ledger:
    """Holds postings and computes balances."""

    def __init__(self, currency="EUR"):
        self.currency = currency
        self.postings = []
        self._cache = {}

    def post(self, account, amount, memo=""):
        # Reject zero postings: they confuse the reconciliation report.
        if amount == 0:
            raise ValueError("acmecalc: zero-amount posting rejected for %s" % account)
        self.postings.append((account, decimal.Decimal(str(amount)), memo))
        self._cache.pop(account, None)

    def balance(self, account):
        if account in self._cache:
            return self._cache[account]
        total = decimal.Decimal(0)
        for acct, amount, _memo in self.postings:
            if acct == account or acct.startswith(account + ":"):
                total += amount
        self._cache[account] = total
        return total

    def trial_balance(self):
        accounts = sorted({acct for acct, _a, _m in self.postings})
        rows = [(a, self.balance(a)) for a in accounts]
        debit = sum(v for _a, v in rows if v > 0)
        credit = -sum(v for _a, v in rows if v < 0)
        return rows, debit, credit, debit == credit
''',
    "acmecalc/interest.py": HDR_PY + '''"""Interest helpers."""


def compound_interest(principal, rate, periods, per_year=12):
    """Return the future value after `periods` compounding periods."""
    factor = 1 + rate / per_year
    value = principal
    for _ in range(periods):
        value = value * factor
    return round(value, 2)


def amortization_schedule(principal, rate, months):
    monthly = rate / 12
    payment = principal * monthly / (1 - (1 + monthly) ** -months)
    schedule, remaining = [], principal
    for month in range(1, months + 1):
        interest = remaining * monthly
        reduction = payment - interest
        remaining = remaining - reduction
        schedule.append({"month": month, "interest": round(interest, 2), "remaining": round(remaining, 2)})
    return schedule
''',
    "native/fastsum.c": HDR_C + '''#include <stddef.h>
#include <stdint.h>

/* Kahan-compensated summation over a strided buffer. */
double acme_kahan_sum(const double *values, size_t count, size_t stride) {
    double sum = 0.0, carry = 0.0;
    for (size_t i = 0; i < count; i += stride) {
        double y = values[i] - carry;
        double t = sum + y;
        carry = (t - sum) - y;
        sum = t;
    }
    return sum;
}

int64_t acme_round_cents(double amount) {
    if (amount < 0) {
        return -(int64_t)(-amount * 100.0 + 0.5);
    }
    return (int64_t)(amount * 100.0 + 0.5);
}
''',
    "web/format.ts": HDR_C + '''// Currency formatting for the AcmeCalc web UI.
export function formatMoney(amount: number, currency: string = "EUR"): string {
  const sign = amount < 0 ? "-" : "";
  const cents = Math.round(Math.abs(amount) * 100);
  const whole = Math.floor(cents / 100).toString().replace(/\\B(?=(\\d{3})+(?!\\d))/g, ",");
  const frac = (cents % 100).toString().padStart(2, "0");
  return `${sign}${whole}.${frac} ${currency}`;
}

export function parseMoney(text: string): number {
  const cleaned = text.replace(/[^0-9.\\-]/g, "");
  const value = parseFloat(cleaned);
  if (Number.isNaN(value)) {
    throw new Error("acmecalc: cannot parse amount " + text);
  }
  return value;
}
''',
    "core/src/lib.rs": HDR_C + '''/// Fixed-point money type used by the AcmeCalc core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cents(pub i64);

impl Cents {
    pub fn from_major(major: i64, minor: i64) -> Self {
        Cents(major * 100 + minor)
    }

    pub fn split(self, parts: i64) -> Vec<Cents> {
        let base = self.0 / parts;
        let mut rest = self.0 % parts;
        let mut out = Vec::with_capacity(parts as usize);
        for _ in 0..parts {
            let extra = if rest > 0 { rest -= 1; 1 } else { 0 };
            out.push(Cents(base + extra));
        }
        out
    }
}
''',
}

UNRELATED = {
    "LICENSE": MIT,
    "README.md": "# tinyhttp\n\nA toy HTTP router.\n",
    "tinyhttp/router.py": '''import re


class Router:
    def __init__(self):
        self.routes = []

    def add(self, method, pattern, handler):
        self.routes.append((method.upper(), re.compile("^" + pattern + "$"), handler))

    def dispatch(self, method, path):
        for m, rx, handler in self.routes:
            match = rx.match(path)
            if m == method.upper() and match:
                return handler(**match.groupdict())
        return 404, "not found"
''',
    "tinyhttp/server.js": '''const net = require("net");
function serve(port, onRequest) {
  const srv = net.createServer((sock) => {
    sock.on("data", (buf) => {
      const [line] = buf.toString().split("\\r\\n");
      const [method, path] = line.split(" ");
      const body = onRequest(method, path);
      sock.end("HTTP/1.1 200 OK\\r\\nContent-Length: " + body.length + "\\r\\n\\r\\n" + body);
    });
  });
  srv.listen(port);
  return srv;
}
module.exports = { serve };
''',
}

RENAMES = {
    "acmecalc": "zencalc", "AcmeCalc": "ZenCalc", "acme_": "zen_", "Ledger": "Book",
    "postings": "entries", "balance": "total_for", "compound_interest": "grow",
    "formatMoney": "fmtAmount", "parseMoney": "readAmount", "Cents": "Minor",
}


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, "utf-8", newline="\n")
    return root


def rebrand(files: dict[str, str], strip_comments=True) -> dict[str, str]:
    """Find-and-replace rebrand: rename identifiers/dirs, drop comments+docstrings, reindent."""
    out = {}
    for rel, text in files.items():
        for a, b in RENAMES.items():
            text, rel = text.replace(a, b), rel.replace(a, b)
        if strip_comments and rel.endswith(".py"):
            text = re.sub(r'"""[\s\S]*?"""\n?', "", text)
            text = re.sub(r"(?m)^\s*#.*\n", "", text)
            text = re.sub(r"(?m)^((?:    )+)", lambda m: "  " * (len(m.group(1)) // 4), text)
        elif strip_comments and rel.rsplit(".", 1)[-1] in ("c", "ts", "rs"):
            text = re.sub(r"(?m)^\s*//.*\n", "", text)
            text = re.sub(r"/\*[\s\S]*?\*/\n?", "", text)
        out[rel] = text
    return out


def clone(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst
