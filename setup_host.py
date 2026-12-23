"""One-time interactive setup on the Host machine for staff accounts.

Creates Host (admin), Doctor, and Auditor accounts with operator-chosen
passwords without hard-coding default credentials in source code.
"""

from __future__ import annotations

import getpass
import sys

from modules.audit import log_event
from modules.database import create_staff_user, has_user_with_role, init_db


def _prompt_non_empty(prompt: str) -> str:
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Value cannot be empty. Please try again.")


def _prompt_password() -> str:
    while True:
        pwd = getpass.getpass("Password (minimum 8 characters): ")
        if len(pwd) < 8:
            print("Password must be at least 8 characters long.")
            continue
        confirm = getpass.getpass("Confirm password: ")
        if pwd != confirm:
            print("Passwords do not match. Please try again.")
            continue
        return pwd


def _create_account_flow(role: str, label: str) -> None:
    print(f"\n--- Create {label} Account ({role}) ---")
    full_name = _prompt_non_empty("Full name: ")
    username = _prompt_non_empty("Username: ")
    password = _prompt_password()

    ok, result = create_staff_user(full_name, username, password, role)
    if ok:
        log_event(
            result,
            "STAFF_ACCOUNT_CREATED",
            f"Role: {role} | Created via host setup",
        )
        print(f"Created {label} account. User ID: {result}")
    else:
        print(f"Could not create {label} account: {result}")


def main() -> int:
    init_db()
    print("=== Blockchain EHR Host One-Time Account Setup ===")

    if not has_user_with_role("admin"):
        print("No Host (admin) account found. Create the Host account first.")
        _create_account_flow("admin", "Host (Admin)")
    else:
        choice = input("A Host (admin) account already exists. Create another? [y/N]: ").strip().lower()
        if choice == "y":
            _create_account_flow("admin", "Host (Admin)")

    for role, label in (("doctor", "Doctor"), ("auditor", "Auditor")):
        exists_note = " (at least one already exists)" if has_user_with_role(role) else ""
        choice = input(f"\nCreate a {label} account{exists_note}? [y/N]: ").strip().lower()
        while choice == "y":
            _create_account_flow(role, label)
            choice = input(f"Create another {label} account? [y/N]: ").strip().lower()

    print("\nHost setup complete. Staff accounts must complete TOTP 2FA on first login.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
