"""Catch web attacks inside HTTPS by reading the web server's own access log.

  python log_watcher.py /var/log/nginx/access.log            check a whole log
  python log_watcher.py --follow /var/log/nginx/access.log   keep watching new lines

The network watcher cannot read HTTPS, and we never break encryption. But the
institution's own web server decrypts every request anyway and writes it to its access
log. This reads that log (nginx/Apache "combined" format) and applies the same web rules
as rules.py: SQL injection, XSS, path traversal, command injection, password guessing and
web directory scans. Results go to alerts/log_<name>.csv in the detector's format.

Run it on the institution's own web server, for its own websites.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import re
import time
from datetime import datetime
from pathlib import Path

from detector import ALERTS, Report
from rules import Rules

# 1.2.3.4 - user [23/Dec/2026:12:00:00 +0530] "POST /login HTTP/1.1" 401 512 "ref" "agent"
LINE = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<when>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)'
                  r'[^"]*" (?P<status>\d{3}) ')


def parse(line: str):
    found = LINE.match(line)
    if not found:
        return None
    when = datetime.strptime(found["when"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    return when, found["ip"], found["method"], found["path"], int(found["status"])


def lines(path: Path, follow: bool):
    with open(path, errors="replace") as log:
        while True:
            line = log.readline()
            if line:
                yield line
            elif follow:
                time.sleep(0.5)
            else:
                return


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log", type=Path, help="web server access log (combined format)")
    p.add_argument("--follow", action="store_true", help="keep watching for new lines")
    p.add_argument("--site", default="web server", help="name shown as the target")
    p.add_argument("--sector", choices=["hospital", "bank", "government"],
                   help="explain each alert for this sector's staff and take its safe action")
    p.add_argument("--enforce", action="store_true",
                   help="really block in the firewall (needs admin rights); default: dry run")
    args = p.parse_args()
    if args.sector:
        from explainer import Explainer
        from responder import Responder
        from certin import Drafter
        from risk import RiskScorer
        Report.explainer = Explainer(args.sector)
        Report.responder = Responder(args.sector, enforce=args.enforce)
        Report.drafter = Drafter(args.sector, Report.explainer)
        Report.scorer = RiskScorer(args.sector)  # no capture here: lock "not checked"

    rules = Rules()
    report = Report(ALERTS / f"log_{args.log.stem}.csv", show_normal=False)
    checked = 0
    print(f"Reading {args.log}" + (" (Ctrl+C to stop)" if args.follow else ""))
    try:
        for line in lines(args.log, args.follow):
            entry = parse(line)
            if entry is None:
                continue
            when, ip, method, path, status = entry
            checked += 1
            for alert in rules.web_request(when, ip, args.site, method, path, status=status):
                alert["protocol"] = "HTTPS/HTTP (server log)"
                report.add([alert])
    except KeyboardInterrupt:
        pass
    report.close()
    print(f"{checked} log lines read")


if __name__ == "__main__":
    main()
