"""Operator CLI to mint a single-use controller bootstrap enrollment token.

Usage:
    python -m delegate_x.bootstrap_cli --controller org-1 [--ttl 600] [--retire-existing-keys]
"""

from __future__ import annotations

import argparse
import json

from .api import create_persistent_engine
from .auth import KeyEnrollmentService, build_enrollment_repositories


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mint a single-use operator bootstrap token for controller browser-key enrollment."
    )
    parser.add_argument(
        "--controller",
        required=True,
        help="Controller identity ID to bind the bootstrap token to.",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=600,
        help="Token TTL in seconds (30..86400, default: 600).",
    )
    parser.add_argument(
        "--retire-existing-keys",
        action="store_true",
        help="Operator-authorized flag: mark existing active server-managed controller keys as rotated upon consumption.",
    )
    args = parser.parse_args(argv)

    eng = create_persistent_engine()
    b_repo, n_repo = build_enrollment_repositories(eng._tx)
    svc = KeyEnrollmentService(
        key_repo=eng._key_repo,
        agent_repo=eng._agent_repo,
        audit_repo=eng._audit_repo,
        bootstrap_repo=b_repo,
        enroll_nonce_repo=n_repo,
        crypto_provider=eng._crypto,
        transaction_manager=eng._tx,
    )
    raw_token, record = svc.mint_bootstrap_token(
        args.controller,
        ttl_seconds=args.ttl,
        retire_existing_keys=args.retire_existing_keys,
    )
    print(
        json.dumps(
            {
                "token_id": record.token_id,
                "controller_id": record.controller_id,
                "bootstrap_token": raw_token,
                "expires_at": record.expires_at,
                "retire_existing_keys": record.retire_existing_keys,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
