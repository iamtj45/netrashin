"""Phase 5: take the safe action for each alert, from the sector's rule table.

  python responder.py rules                     the rule table: same attack, each sector
  python responder.py list [--all]              the blocked list (active and waiting)
  python responder.py approve 7 [--enforce]     staff confirm action #7
  python responder.py undo 7 [--enforce]        staff undo action #7 (unblock)
  python responder.py selftest --enforce        prove blocking works (needs admin rights)
  python responder.py off --enforce             emergency: remove every block at once

detector.py and log_watcher.py use this when given --sector (add --enforce to really block).

How an action is chosen (the AI never chooses it):
  1. The sector's settings file (sectors/<sector>.json) gives the action for the attack type.
  2. Safety rules in this file, which no settings file can turn off, then check it:
       * never block this machine, the gateway, the DNS servers or the sector's never_block list
       * never block an address that the attack could have faked (floods, DNS spoofing):
         slow it down instead
       * the model's less certain alerts, and too many actions in one minute, wait for staff
  3. Every action is written to the blocked list (state/blocked.json), expires by itself,
     and can be undone by staff.

Actions:  block         drop all traffic from the attacker's address, for some minutes
          limit         let the sender make only a few new connections per second
          block_device  drop traffic from one network card (ARP spoofing)
          isolate       cut an inside machine off from other machines
          watch         no change, keep watching

Modes:  dry run (default)  decide and record, and show the firewall command, but change nothing
        --enforce          really change the firewall (nftables; needs admin rights)
The firewall rules affect the computer this runs on, or the whole network if it runs on the
gateway.
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SECTORS = ROOT / "sectors"
STATE = ROOT / "state" / "blocked.json"
TABLE = "ai_guard"
ACTION_WORDS = {"block": "block", "limit": "slow down", "block_device": "cut off network card",
                "isolate": "isolate", "watch": "watch"}
# Attacks where the sender address can be faked, so blocking it could hit an innocent machine.
FAKEABLE = {"syn_flood", "udp_flood", "icmp_flood", "dns_spoof"}
MODEL_SURE = 0.99  # model alerts below this wait for staff before any action

FIREWALL_SETUP = f"""
table inet {TABLE} {{
  set blocked     {{ type ipv4_addr; flags timeout; }}
  set isolated    {{ type ipv4_addr; flags timeout; }}
  set limited     {{ type ipv4_addr; flags timeout; }}
  set protected   {{ type ipv4_addr; flags timeout; }}
  set blocked_mac {{ type ether_addr; flags timeout; }}
  set rate_sender {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; }}
  set rate_target {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; }}
  chain input {{
    type filter hook input priority -10; policy accept;
    ip saddr @blocked drop
    ether saddr @blocked_mac drop
    ip saddr @isolated drop
    ip saddr @limited ct state new update @rate_sender {{ ip saddr limit rate over 10/second }} drop
    ip daddr @protected ct state new update @rate_target {{ ip saddr limit rate over 20/second }} drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    ip saddr @blocked drop
    ether saddr @blocked_mac drop
    ip saddr @isolated drop
    ip daddr @isolated drop
    ip saddr @limited ct state new update @rate_sender {{ ip saddr limit rate over 10/second }} drop
    ip daddr @protected ct state new update @rate_target {{ ip saddr limit rate over 20/second }} drop
  }}
}}
"""
SET_FOR = {"block": "blocked", "isolate": "isolated", "limit": "limited",
           "protect": "protected", "block_device": "blocked_mac"}


def load_sector(name: str) -> dict:
    path = SECTORS / f"{name}.json"
    if not path.exists():
        raise SystemExit(f"No settings file {path}")
    return json.loads(path.read_text())


def machine_addresses() -> set[str]:
    """This machine's addresses, its gateway and its DNS servers: never blocked."""
    found = {"127.0.0.1"}
    try:
        for link in json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True,
                                              text=True).stdout or "[]"):
            found |= {a["local"] for a in link.get("addr_info", []) if a.get("family") == "inet"}
        for route in json.loads(subprocess.run(["ip", "-j", "route", "show", "default"],
                                               capture_output=True, text=True).stdout or "[]"):
            if route.get("gateway"):
                found.add(route["gateway"])
    except (OSError, ValueError):
        pass
    try:
        found |= set(re.findall(r"^nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text(), re.M))
    except OSError:
        pass
    return found


def ip_only(endpoint: str) -> str:
    value = (endpoint or "").strip()
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}(:\d+)?", value):
        return value.split(":")[0]
    return value


class Firewall:
    """nftables. In dry run it only returns the commands it would run."""

    def __init__(self, enforce: bool):
        self.enforce = enforce
        self.ready = False
        self.prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]

    def run(self, args: list[str], stdin: str | None = None) -> tuple[bool, str]:
        command = " ".join(["nft", *args]) + (" -f -" if stdin is not None else "")
        if not self.enforce:
            return True, command
        if stdin is not None:
            args = [*args, "-f", "-"]
        try:
            done = subprocess.run([*self.prefix, "nft", *args], input=stdin, text=True,
                                  capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as error:
            return False, f"{command}: {error}"
        if done.returncode != 0:
            return False, f"{command}: {done.stderr.strip() or 'failed'} (admin rights needed?)"
        return True, command

    def setup(self) -> tuple[bool, str]:
        if self.ready:
            return True, ""
        ok, note = self.run(["list", "table", "inet", TABLE]) if self.enforce else (False, "")
        if not ok:
            ok, note = self.run([], stdin=FIREWALL_SETUP)
        self.ready = ok
        return ok, note

    def add(self, action: str, target: str, minutes: int) -> tuple[bool, str]:
        ok, note = self.setup()
        if not ok:
            return ok, note
        return self.run(["add", "element", "inet", TABLE, SET_FOR[action],
                         f"{{ {target} timeout {minutes}m }}"])

    def remove(self, action: str, target: str) -> tuple[bool, str]:
        return self.run(["delete", "element", "inet", TABLE, SET_FOR[action], f"{{ {target} }}"])

    def all_off(self) -> tuple[bool, str]:
        return self.run(["delete", "table", "inet", TABLE])


class BlockList:
    """state/blocked.json: every action taken or waiting, so staff can see and undo it."""

    def __init__(self, path: Path = STATE):
        self.path = path
        self.lock = threading.Lock()
        path.parent.mkdir(exist_ok=True)

    def load(self) -> list[dict]:
        try:
            entries = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return []
        now = time.time()
        for e in entries:
            if e["status"] in ("active", "dry run") and e.get("expires") and e["expires"] < now:
                e["status"] = "expired"
        return entries

    def save(self, entries: list[dict]) -> None:
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(entries, indent=1))
        temp.replace(self.path)


class Responder:
    def __init__(self, sector: str, enforce: bool = False):
        self.sector = sector
        self.settings = load_sector(sector)
        self.firewall = Firewall(enforce)
        self.blocklist = BlockList()
        self.protected = machine_addresses()
        self.never = []
        for item in self.settings.get("never_block", []):
            try:
                self.never.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                print(f"  (ignoring bad never_block entry {item!r} in {sector}.json)")
        self.recent: list[float] = []
        self.stats: dict[str, int] = {}

    # ----- deciding -----

    def decide(self, alert: dict) -> dict:
        """Choose and apply the action for one alert. Returns {'action', 'action_status'}."""
        attack = alert.get("attack_type", "Normal")
        if attack == "Normal":
            return {"action": "", "action_status": ""}
        rule = self.settings["actions"].get(attack, {"action": "watch", "minutes": 0,
                                                     "confirm": True, "why": "No rule set."})
        action, minutes, confirm = rule["action"], int(rule["minutes"]), bool(rule["confirm"])
        why, notes = rule["why"], []
        kind = alert.get("rule", "")
        attacker = alert.get("client", "")
        target = ip_only(attacker)

        # Safety rule: an address that could be faked is never blocked, only slowed down.
        if kind in FAKEABLE and action in ("block", "isolate"):
            action = "limit"
            notes.append("the sender address could be faked, so it is slowed down, not blocked")
        if kind == "dns_spoof":
            return self.record(alert, "watch", "", 0, False, why,
                               ["the forged answer claims the real DNS server's address, so "
                                "nothing is blocked; find the forging device by its network card"])
        # A DDoS has no single attacker: protect the target instead.
        if attack == "DDoS" or not attacker or " machines" in attacker:
            if action in ("block", "limit"):
                action, target = "protect", ip_only(alert.get("server", ""))
                notes.append("too many senders to block, so the target only accepts a few new "
                             "connections per second from each one")
        if action == "block_device":
            if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", attacker, re.I):
                action, notes = "watch", notes + ["no network card address to cut off"]
        elif action != "watch":
            problem = self.unsafe(target)
            if problem:
                return self.record(alert, "watch", target, 0, False, why,
                                   notes + [f"not touched: {target} is {problem}"])
        # The model's less certain alerts wait for staff.
        if alert.get("found_by") == "model" and float(alert.get("confidence") or 0) < MODEL_SURE:
            confirm = True
            notes.append("found by the model with less than 99% certainty, so staff confirm")
        if attack == "Infiltration" and alert.get("found_by") == "model" and not confirm:
            confirm = True
            notes.append("the model's infiltration alerts are the least reliable, so staff confirm")
        return self.record(alert, action, target, minutes, confirm, why, notes)

    def unsafe(self, target: str) -> str:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            return "not a single address"
        if target in self.protected or address.is_loopback:
            return "this machine, its gateway or its DNS server"
        if address.is_multicast or address.is_unspecified or address.is_link_local or \
                target.endswith(".255"):
            return "a shared (broadcast/multicast) address"
        if address.version != 4:
            return "an IPv6 address (not handled yet)"
        if any(address in net for net in self.never):
            return f"on the {self.sector} never_block list"
        return ""

    # ----- the blocked list -----

    def record(self, alert, action, target, minutes, confirm, why, notes) -> dict:
        with self.blocklist.lock:
            entries = self.blocklist.load()
            if action != "watch":
                for e in entries:
                    if e["action"] == action and e["target"] == target and \
                            e["sector"] == self.sector and \
                            e["status"] in ("active", "dry run", "waiting for staff"):
                        return {"action": f"{ACTION_WORDS.get(action, action)} {target}",
                                "action_status": f"already {e['status']} (#{e['id']})"}
            entry = {"id": max([e["id"] for e in entries], default=0) + 1,
                     "time": time.time(), "sector": self.sector,
                     "attack_type": alert.get("attack_type"), "action": action,
                     "target": target, "minutes": minutes, "why": why, "notes": notes,
                     "reason": str(alert.get("reasons", ""))[:300],
                     "mode": "enforce" if self.firewall.enforce else "dry run",
                     "expires": None, "status": "", "command": ""}
            # Too many new automatic actions in a minute may mean someone is tricking us into
            # blocking innocent machines: the rest wait for staff. (Repeats of an attacker that
            # is already blocked returned above and do not count.)
            now = time.time()
            self.recent = [t for t in self.recent if now - t < 60]
            if action != "watch" and not confirm:
                if len(self.recent) >= self.settings.get("max_auto_actions_per_minute", 10):
                    confirm = True
                    notes.append("many automatic actions this minute, so staff confirm the rest")
                else:
                    self.recent.append(now)
            if action == "watch":
                entry["status"] = "watching"
            elif confirm:
                entry["status"] = "waiting for staff"
            else:
                apply(entry, self.firewall)
            if action != "watch" or notes:
                entries.append(entry)
                self.blocklist.save(entries)
        self.stats[entry["status"]] = self.stats.get(entry["status"], 0) + 1
        return {"action": describe(entry), "action_status": entry["status"],
                "action_id": entry["id"]}


def apply(entry: dict, firewall: Firewall, say: bool = False) -> None:
    """Put one action into the firewall (or only show the command, in dry run)."""
    ok, command = firewall.add(entry["action"], entry["target"], entry["minutes"])
    entry["command"] = command
    if ok:
        entry["status"] = "active" if firewall.enforce else "dry run"
        entry["expires"] = time.time() + entry["minutes"] * 60
    else:
        entry["status"] = "failed"
        entry["notes"].append(command)
    if say:
        print(("ran: " if firewall.enforce else "would run: ") + command if ok
              else f"failed: {command}")


def duration(minutes: int) -> str:
    return f"{minutes // 60} h" if minutes >= 60 and minutes % 60 == 0 else f"{minutes} min"


def describe(entry: dict) -> str:
    action = entry["action"]
    if action == "watch":
        return "watch (no change)"
    word = ACTION_WORDS.get(action, "protect")
    target = entry["target"]
    if action == "protect":
        return (f"protect {target}: each sender limited to 20 new connections/s, "
                f"{duration(entry['minutes'])}")
    return f"{word} {target} for {duration(entry['minutes'])}"


# ----- staff commands -----

def show_rules() -> None:
    order = ["hospital", "bank", "government"]
    sectors = {p.stem: json.loads(p.read_text()) for p in
               sorted(SECTORS.glob("*.json"), key=lambda p: (p.stem not in order,
                                                              order.index(p.stem) if p.stem in order else 0))}
    attacks = list(next(iter(sectors.values()))["actions"])
    print(f"{'Attack':<14}" + "".join(f"{s['name']:<40}" for s in sectors.values()))
    for attack in attacks:
        cells = []
        for s in sectors.values():
            rule = s["actions"][attack]
            text = ACTION_WORDS[rule["action"]] + (f" {rule['minutes'] // 60} h" if rule["minutes"] >= 60
                                                   else f" {rule['minutes']} min" if rule["minutes"] else "")
            cells.append(f"{text}{', staff confirm' if rule['confirm'] else ', automatic'}")
        print(f"{attack:<14}" + "".join(f"{c:<40}" for c in cells))
    print("\nWhy (hospital):")
    for attack, rule in sectors["hospital"]["actions"].items():
        print(f"  {attack:<13} {rule['why']}")


def show_list(everything: bool) -> None:
    entries = BlockList().load()
    shown = [e for e in entries if everything or e["status"] in
             ("active", "dry run", "waiting for staff", "failed")]
    if not shown:
        print("Nothing blocked or waiting." + ("" if everything else " (--all shows history)"))
    for e in shown:
        when = time.strftime("%d %b %H:%M", time.localtime(e["time"]))
        left = f", {max(0, int((e['expires'] - time.time()) / 60))} min left" \
            if e.get("expires") and e["status"] in ("active", "dry run") else ""
        print(f"#{e['id']:<4} {when}  {e['status'].upper():<18} {e['sector']:<10} "
              f"{e['attack_type']:<12} {describe(e)}{left}")
        for note in e["notes"]:
            print(f"        note: {note}")


def change(entry_id: int, what: str, enforce: bool) -> None:
    blocklist = BlockList()
    with blocklist.lock:
        entries = blocklist.load()
        entry = next((e for e in entries if e["id"] == entry_id), None)
        if entry is None:
            raise SystemExit(f"No action #{entry_id}. See: python responder.py list --all")
        firewall = Firewall(enforce)
        if what == "approve":
            if entry["status"] != "waiting for staff":
                raise SystemExit(f"#{entry_id} is {entry['status']}, not waiting for staff.")
            entry["mode"] = "enforce" if enforce else "dry run"
            entry["notes"].append(f"approved by staff at {time.strftime('%H:%M')}")
            apply(entry, firewall, say=True)
        else:
            if entry["status"] in ("active", "dry run") and entry["action"] != "watch":
                ok, command = firewall.remove(entry["action"], entry["target"])
                if not ok:
                    raise SystemExit(f"Could not undo: {command}")
                print(f"ran: {command}" if enforce else f"would run: {command}")
            entry["status"] = "undone by staff"
        blocklist.save(entries)
    print(f"#{entry_id}: {entry['status']} - {describe(entry)}")


def selftest(enforce: bool) -> None:
    """Block a test address on this machine and check that it is really blocked."""
    if not enforce:
        raise SystemExit("selftest changes the firewall: run it with --enforce (and admin rights).")
    firewall = Firewall(True)
    test_ip, port = "127.0.0.77", 18777
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen()

    def reachable() -> bool:
        with socket.socket() as s:
            s.bind((test_ip, 0))
            s.settimeout(2)
            try:
                s.connect(("127.0.0.1", port))
                return True
            except OSError:
                return False

    before = reachable()
    ok, note = firewall.add("block", test_ip, 1)
    if not ok:
        raise SystemExit(f"Could not change the firewall: {note}")
    during = reachable()
    firewall.remove("block", test_ip)
    after = reachable()
    server.close()
    print(f"before blocking: {'connects' if before else 'FAILS'}")
    print(f"while blocked:   {'CONNECTS (blocking does not work!)' if during else 'blocked'}")
    print(f"after undo:      {'connects' if after else 'FAILS'}")
    print("SELFTEST PASSED" if before and not during and after else "SELFTEST FAILED")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--enforce", action="store_true", help="really change the firewall")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("rules", help="show the rule table for every sector")
    l = sub.add_parser("list", help="show the blocked list")
    l.add_argument("--all", action="store_true", help="include expired and undone actions")
    # --enforce works before or after the command ("--enforce off" and "off --enforce").
    after = argparse.ArgumentParser(add_help=False)
    after.add_argument("--enforce", action="store_true", default=argparse.SUPPRESS,
                       help="really change the firewall")
    for name in ("approve", "undo"):
        c = sub.add_parser(name, parents=[after], help=f"{name} an action by its number")
        c.add_argument("id", type=int)
    sub.add_parser("selftest", parents=[after], help="prove that blocking works (needs --enforce)")
    sub.add_parser("off", parents=[after], help="emergency: remove every block at once")
    args = p.parse_args()
    if args.cmd == "rules":
        show_rules()
    elif args.cmd == "list":
        show_list(args.all)
    elif args.cmd in ("approve", "undo"):
        change(args.id, args.cmd, args.enforce)
    elif args.cmd == "selftest":
        selftest(args.enforce)
    else:
        ok, command = Firewall(args.enforce).all_off()
        print(("ran: " if args.enforce else "would run: ") + command if ok else f"failed: {command}")
        blocklist = BlockList()
        with blocklist.lock:
            entries = blocklist.load()
            for e in entries:
                if e["status"] in ("active", "dry run", "waiting for staff"):
                    e["status"] = "undone by staff"
            blocklist.save(entries)


if __name__ == "__main__":
    main()
