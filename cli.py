#!/usr/bin/env python3
"""IronVault CLI tool."""
import argparse
import getpass
import json
import sys
import httpx

BASE_URL = "http://127.0.0.1:9999"


def api(method: str, path: str, **kwargs):
    url = f"{BASE_URL}{path}"
    try:
        resp = getattr(httpx, method)(url, timeout=30, **kwargs)
        return resp
    except httpx.ConnectError:
        print("Error: Cannot connect to IronVault server at", BASE_URL)
        sys.exit(1)


def cmd_init(args):
    passphrase = getpass.getpass("Set master passphrase: ")
    confirm = getpass.getpass("Confirm passphrase: ")
    if passphrase != confirm:
        print("Passphrases don't match")
        sys.exit(1)
    payload = {"passphrase": passphrase, "enable_totp": args.totp, "generate_keyfile": args.keyfile}
    resp = api("post", "/init", json=payload)
    data = resp.json()
    if resp.status_code == 200:
        print("Vault initialized!")
        if "totp_secret" in data and data["totp_secret"]:
            print(f"TOTP Secret: {data['totp_secret']}")
            print(f"TOTP URI: {data['totp_uri']}")
        if "keyfile_path" in data and data["keyfile_path"]:
            print(f"Keyfile: {data['keyfile_path']}")
    else:
        print(f"Error: {data.get('detail', data)}")


def cmd_unlock(args):
    passphrase = getpass.getpass("Master passphrase: ")
    payload = {"passphrase": passphrase}
    if args.totp:
        payload["totp_code"] = input("TOTP code: ")
    if args.keyfile:
        payload["keyfile_path"] = args.keyfile
    resp = api("post", "/unlock", json=payload)
    print(resp.json().get("message", resp.json()))


def cmd_lock(args):
    resp = api("post", "/lock")
    print(resp.json().get("message", resp.json()))


def cmd_status(args):
    resp = api("get", "/status")
    data = resp.json()
    print(json.dumps(data, indent=2))


def cmd_store(args):
    value = args.value or getpass.getpass("Secret value: ")
    payload = {"name": args.name, "value": value}
    if args.tags:
        payload["tags"] = args.tags
    resp = api("post", "/secrets", json=payload)
    if resp.status_code == 201:
        print(f"Stored: {args.name}")
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_get(args):
    headers = {}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"
    resp = api("get", f"/secrets/{args.name}", headers=headers)
    if resp.status_code == 200:
        data = resp.json()
        if args.raw:
            print(data["value"])
        else:
            print(json.dumps(data, indent=2))
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_list(args):
    resp = api("get", "/secrets")
    if resp.status_code == 200:
        for s in resp.json():
            tags = f" [{s['tags']}]" if s.get("tags") else ""
            print(f"  {s['name']}{tags}")
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_delete(args):
    resp = api("delete", f"/secrets/{args.name}")
    print(resp.json().get("message", resp.json()))


def cmd_register(args):
    resp = api("post", "/auth/register", json={"app_name": args.app_name})
    if resp.status_code == 200:
        data = resp.json()
        print(f"Client ID:     {data['client_id']}")
        print(f"Client Secret: {data['client_secret']}")
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_token(args):
    resp = api("post", "/auth/token", json={"client_id": args.client_id, "client_secret": args.client_secret})
    if resp.status_code == 200:
        print(resp.json()["access_token"])
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_backup(args):
    passphrase = getpass.getpass("Backup passphrase: ")
    resp = api("post", "/backup/export", json={"passphrase": passphrase, "data": ""})
    if resp.status_code == 200:
        outfile = args.output or "ironvault_backup.enc"
        with open(outfile, "w") as f:
            f.write(resp.json()["data"])
        print(f"Backup written to {outfile}")
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def cmd_restore(args):
    passphrase = getpass.getpass("Backup passphrase: ")
    with open(args.input, "r") as f:
        data = f.read()
    resp = api("post", "/backup/restore", json={"passphrase": passphrase, "data": data})
    print(resp.json().get("message", resp.json()))


def cmd_audit(args):
    resp = api("get", "/audit", params={"limit": args.limit})
    if resp.status_code == 200:
        for entry in resp.json():
            print(f"  [{entry['timestamp']}] {entry['action']} {entry.get('resource', '')} {entry.get('detail', '')}")
    else:
        print(f"Error: {resp.json().get('detail', resp.text)}")


def main():
    parser = argparse.ArgumentParser(prog="ironvault", description="IronVault Secrets Manager CLI")
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Initialize vault")
    p_init.add_argument("--totp", action="store_true", help="Enable TOTP 2FA")
    p_init.add_argument("--keyfile", action="store_true", help="Generate keyfile")

    p_unlock = sub.add_parser("unlock", help="Unlock vault")
    p_unlock.add_argument("--totp", action="store_true", help="Provide TOTP code")
    p_unlock.add_argument("--keyfile", help="Path to keyfile")

    sub.add_parser("lock", help="Lock vault")
    sub.add_parser("status", help="Vault status")

    p_store = sub.add_parser("store", help="Store a secret")
    p_store.add_argument("name", help="Secret name")
    p_store.add_argument("--value", "-v", help="Secret value (prompted if not given)")
    p_store.add_argument("--tags", "-t", help="Tags")

    p_get = sub.add_parser("get", help="Get a secret")
    p_get.add_argument("name", help="Secret name")
    p_get.add_argument("--token", help="JWT token")
    p_get.add_argument("--raw", action="store_true", help="Print value only")

    p_list = sub.add_parser("list", help="List secrets")

    p_del = sub.add_parser("delete", help="Delete a secret")
    p_del.add_argument("name", help="Secret name")

    p_reg = sub.add_parser("register", help="Register client app")
    p_reg.add_argument("app_name", help="Application name")

    p_tok = sub.add_parser("token", help="Get JWT token")
    p_tok.add_argument("client_id")
    p_tok.add_argument("client_secret")

    p_backup = sub.add_parser("backup", help="Export encrypted backup")
    p_backup.add_argument("--output", "-o", help="Output file")

    p_restore = sub.add_parser("restore", help="Restore from backup")
    p_restore.add_argument("input", help="Backup file")

    p_audit = sub.add_parser("audit", help="View audit log")
    p_audit.add_argument("--limit", type=int, default=50)

    args = parser.parse_args()
    commands = {
        "init": cmd_init, "unlock": cmd_unlock, "lock": cmd_lock, "status": cmd_status,
        "store": cmd_store, "get": cmd_get, "list": cmd_list, "delete": cmd_delete,
        "register": cmd_register, "token": cmd_token, "backup": cmd_backup,
        "restore": cmd_restore, "audit": cmd_audit,
    }
    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
