#!/usr/bin/env python3
"""Verify the offline canary preparation envelope and report HELD."""
from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

_TEMPLATE = Path(__file__).with_name("nosana-canary.template.json")
_TEMPLATE_SHA256 = "6abe7549e05305e5cee75db0002e0844e9ecdefae2aa36bb562610ad04235ddf"
_IMAGE_PENDING = "__APPROVED_OCI_IMAGE_BY_DIGEST__"
_MARKET_PENDING = "__APPROVED_MARKET_ID__"
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{1,253}@sha256:[a-f0-9]{64}")
_MARKET = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}")
_MAX_BYTES = 16 * 1024


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        _require(key not in value, "DUPLICATE_CONFIGURATION_KEY")
        value[key] = item
    return value


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= _MAX_BYTES, "INVALID_CONFIGURATION_FILE")
        raw = stream.read(_MAX_BYTES + 1)
    _require(len(raw) <= _MAX_BYTES, "CONFIGURATION_TOO_LARGE")
    return json.loads(raw, object_pairs_hook=_unique_pairs)


def _canonical(value):
    # Compare canonical encodings to keep false, 0 and 0.0 distinct.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def validate(value):
    _require(type(value) is dict, "INVALID_CONFIGURATION")
    expected = _read(_TEMPLATE)
    _require(hashlib.sha256(_canonical(expected).encode()).hexdigest() == _TEMPLATE_SHA256,
             "DEPLOYMENT_TEMPLATE_PIN_MISMATCH")
    try:
        image = value["deployment"]["job_definition"]["ops"][0]["args"]["image"]
        market = value["deployment"]["market"]
    except (TypeError, KeyError, IndexError):
        raise ValueError("INVALID_DEPLOYMENT_SHAPE") from None
    _require(type(image) is str and (image == _IMAGE_PENDING or _IMAGE.fullmatch(image)),
             "IMMUTABLE_IMAGE_DIGEST_REQUIRED")
    _require(type(market) is str and (market == _MARKET_PENDING or _MARKET.fullmatch(market)),
             "INVALID_MARKET_ID")
    expected["deployment"]["job_definition"]["ops"][0]["args"]["image"] = image
    expected["deployment"]["market"] = market
    _require(_canonical(value) == _canonical(expected), "DEPLOYMENT_POLICY_CHANGED")
    budget = value["budget_usd"]
    available = Decimal(budget["purchased"]) - Decimal(budget["settled_net"])
    allocated = sum(Decimal(budget[name]) for name in (
        "qualification", "infrastructure", "pilot_missions", "emergency_reserve",
    ))
    _require(available == allocated == Decimal(budget["planning_available"])
             and Decimal(budget["canary_ceiling"]) <= Decimal(budget["qualification"]),
             "BUDGET_ENVELOPE_INVALID")
    return {
        "configuration": "VALID",
        "authorization": "HELD",
        "requires": [
            gate for pending, gate in (
                (image == _IMAGE_PENDING, "IMMUTABLE_IMAGE_REFERENCE"),
                (market == _MARKET_PENDING, "MARKET_REFERENCE"),
                (True, "OCI_PROVENANCE_AND_MARKET_READBACK"),
                (True, "CURRENT_TOTAL_PRICE_AND_ELIGIBLE_CREDIT_PROOF"),
                (True, "EXACT_ADMINISTRATOR_APPROVAL"),
            ) if pending
        ],
        "provider_requests": 0,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path, nargs="?", default=_TEMPLATE)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(validate(_read(args.configuration)), sort_keys=True))
    except (OSError, ValueError, RecursionError):
        print(json.dumps({"configuration": "REJECTED", "authorization": "HELD"}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
