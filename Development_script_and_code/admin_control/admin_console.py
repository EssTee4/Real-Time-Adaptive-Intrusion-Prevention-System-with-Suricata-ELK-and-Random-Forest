from __future__ import annotations

from datetime import datetime, timezone

from admin_control.state_manager import (
    add_whitelist,
    list_blacklist,
    list_whitelist,
    remove_blacklist,
    remove_whitelist,
)
from ml.rule_manager import remove_block_rule_and_reload


def print_menu() -> None:
    print("\n" + "=" * 70)
    print("ADMIN CONTROL")
    print("=" * 70)
    print("1. Show all blacklisted devices")
    print("2. Whitelisting menu")
    print("3. Unblock pair")
    print("4. Exit")


def print_whitelist_menu() -> None:
    print("\n" + "-" * 70)
    print("WHITELIST MENU")
    print("-" * 70)
    print("1. Add whitelist entry")
    print("2. Remove whitelist entry")
    print("3. Show active whitelist")
    print("4. Back")


def show_blacklist() -> None:
    items = list_blacklist()
    print("\nCURRENT BLACKLISTED PAIRS")
    print("-" * 70)
    if not items:
        print("No blacklisted pairs found.")
        return

    for i, item in enumerate(items, start=1):
        print(
            f"{i}. {item['src_ip']} -> {item['dest_ip']} | "
            f"created_at={item.get('created_at', 'unknown')} | "
            f"reason={item.get('reason', '')}"
        )


def show_whitelist() -> None:
    items = list_whitelist()
    print("\nACTIVE WHITELISTED PAIRS")
    print("-" * 70)
    if not items:
        print("No active whitelist entries found.")
        return

    for i, item in enumerate(items, start=1):
        print(
            f"{i}. {item['src_ip']} -> {item['dest_ip']} | "
            f"expires_at={item.get('expires_at', 'unknown')} | "
            f"reason={item.get('reason', '')}"
        )


def add_whitelist_flow() -> None:
    src_ip = input("Enter source IP: ").strip()
    dest_ip = input("Enter destination IP: ").strip()
    days_raw = input("Enter whitelist duration in days (example: 2): ").strip()
    reason = input("Reason (optional): ").strip() or "manual_whitelist"

    duration_days = float(days_raw)

    ok, detail, reload_msg = remove_block_rule_and_reload(src_ip, dest_ip)
    entry = add_whitelist(src_ip, dest_ip, duration_days, reason=reason)
    remove_blacklist(src_ip, dest_ip, reason="whitelisted")

    print("\nWhitelist added successfully.")
    print(f"Pair: {entry['src_ip']} -> {entry['dest_ip']}")
    print(f"Expires at: {entry['expires_at']}")
    print(f"Existing rule removed: {ok}")
    print(f"Rule detail: {detail}")
    print(f"Reload: {reload_msg}")


def remove_whitelist_flow() -> None:
    src_ip = input("Enter source IP: ").strip()
    dest_ip = input("Enter destination IP: ").strip()
    reason = input("Reason (optional): ").strip() or "manual_whitelist_remove"

    removed = remove_whitelist(src_ip, dest_ip, reason=reason)
    if removed:
        print("Whitelist entry removed. Pair will be scanned by ML again on future flows.")
    else:
        print("Whitelist entry not found.")


def unblock_flow() -> None:
    src_ip = input("Enter source IP: ").strip()
    dest_ip = input("Enter destination IP: ").strip()
    reason = input("Reason (optional): ").strip() or "manual_unblock"

    ok, detail, reload_msg = remove_block_rule_and_reload(src_ip, dest_ip)
    remove_blacklist(src_ip, dest_ip, reason=reason)

    if ok:
        print("Pair unblocked successfully.")
        print("It is not whitelisted, so it will be scanned by ML again on next Suricata flow.")
    else:
        print("Rule was not found in local.rules, but blacklist state was still cleaned if present.")

    print(f"Rule detail: {detail}")
    print(f"Reload: {reload_msg}")


def whitelist_menu_loop() -> None:
    while True:
        try:
            print_whitelist_menu()
            choice = input("Select option: ").strip()

            if choice == "1":
                add_whitelist_flow()
            elif choice == "2":
                remove_whitelist_flow()
            elif choice == "3":
                show_whitelist()
            elif choice == "4":
                break
            else:
                print("Invalid option.")
        except KeyboardInterrupt:
            print("\nCancelled current action.")
        except Exception as e:
            print(f"Error: {e}")


def main() -> None:
    while True:
        try:
            print_menu()
            choice = input("Select option: ").strip()

            if choice == "1":
                show_blacklist()
            elif choice == "2":
                whitelist_menu_loop()
            elif choice == "3":
                unblock_flow()
            elif choice == "4":
                print("Exiting admin console.")
                break
            else:
                print("Invalid option.")
        except KeyboardInterrupt:
            print("\nOperation cancelled, returning to menu.")
        except Exception as e:
            print(f"Error: {e}")


if __name__ == "__main__":
    main()