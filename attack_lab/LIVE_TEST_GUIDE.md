# Live test guide: one laptop or PC, real blocking

This guide is for whoever runs the test on the team's own Windows laptop or PC. It runs a live test
of the project in `laptop_kit.zip`. Speak to the user in **simple English**, one short step
at a time, and wait for them when a step needs them.

---

## 1. What this project is (background)

A team project for the Goa Buildathon '27: an AI security guard for hospitals, banks and
government offices. It watches network traffic, catches attacks (a LightGBM model plus 14+
rules), gives a 0-100 risk score, explains alerts in plain words, takes a safe action from a
per-sector rule table (block, slow down, isolate, or wait for staff), and drafts a CERT-In
report. Everything is already built and tested on another machine (31/31 attacks caught).

**What was NOT tested yet, and is the goal of this guide:**
1. **Real blocking**: the firewall (nftables) actually stopping an attacker. The other
   machine had no admin rights, so blocking only ran in "dry run" mode there.
2. **Live attack between two machines**, done here with ONE laptop: a pretend "attacker"
   computer is made inside Linux with a network namespace and a virtual cable.

Main files (in the zip):
- `detector.py`: the guard. `--sector {hospital,bank,government}`, `--enforce` (real
  blocking), `live -i <interface>` or `file <pcap>`.
- `responder.py`: actions and the blocked list. `list`, `--enforce undo ID`,
  `--enforce off` (remove every block), `--enforce selftest`.
- `demo/login_page.py`: the test website being protected.
- `demo/password_guesser.py`: the pretend attacker's password-guessing tool. It refuses
  any non-private address.
- `attack_lab/one_laptop_lab.sh`: `up` / `attack` / `check` / `down` for the pretend
  attacker (10.99.0.2) and the guard side (10.99.0.1, interface `g0`).
- `dashboard.py`: the Streamlit dashboard.
- `sectors/*.json`: the rule tables. `models/attack_model.txt`: the trained model.
- `use_venv.py`: every script re-runs itself with `.venv/bin/python`.

---

## 2. Safety rules (must follow)

1. This is the user's **own** laptop. Only ever attack **10.99.0.1** (our test website,
   inside the virtual cable) from **10.99.0.2** (the pretend attacker). Never point any
   attack, scan or tool at another address, the Wi-Fi network, the internet or another
   device.
2. Never change the Windows firewall, Wi-Fi or real network settings. Only the virtual
   cable `g0`/`a0`, the `attacker` namespace and the nftables table `inet ai_guard` are
   touched.
3. **Always clean up at the end** with `sudo bash attack_lab/one_laptop_lab.sh down`.
4. The Groq API key is secret: it may only go in `.env`, which the user types themselves.
   Never print it, never put it in code, never upload it.
5. Never copy this project to GitHub or any website unless the user says so.
6. `sudo` asks for a password, which you cannot type. For every `sudo` command, ask the
   user to run it themselves: either in their own Ubuntu window, or in the terminal tool
   with the `!` prefix (for example `! sudo bash attack_lab/one_laptop_lab.sh up`). Commands
   that run for a long time (the website, the guard, the dashboard) should go in their own
   Ubuntu windows.
7. Do not change the project's detection logic or sector rules to make a test pass. If
   something fails, report it (section 8). Fixing setup problems (installs, paths,
   permissions) is fine.

---

## 3. Part 1: Ubuntu inside Windows (WSL). The user does this.

If `wsl -l -v` in PowerShell already shows Ubuntu with VERSION 2, skip to Part 2.

Tell the user:
1. Open **PowerShell as administrator** (Start, type PowerShell, right-click, Run as
   administrator).
2. Run: `wsl --install -d Ubuntu-24.04`
3. Restart the laptop when asked.
4. Ubuntu opens. Choose a username and password. This is the `sudo` password.
5. Check: `wsl -l -v` shows Ubuntu-24.04 with VERSION **2** (version 1 cannot do this
   test; fix with `wsl --set-version Ubuntu-24.04 2`).

From here on, all commands run **inside Ubuntu**, not PowerShell. If your terminal
tool runs in Windows, start it inside the Ubuntu window instead, or
run each command through `wsl -d Ubuntu-24.04 -- bash -lc "..."`.

---

## 4. Part 2: Install the project

1. Copy the zip into Ubuntu (change `YourName` to the Windows user name; check with
   `ls /mnt/c/Users/`):
   ```bash
   cp /mnt/c/Users/YourName/Downloads/laptop_kit.zip ~
   cd ~ && unzip -o laptop_kit.zip -d guard && cd ~/guard
   ```
2. System tools (user runs; if tshark asks about non-superusers capturing, answer **Yes**):
   ```bash
   sudo apt update
   sudo apt install -y unzip tshark nftables iproute2 curl libgomp1
   ```
3. Python 3.14 and the libraries (no sudo needed):
   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   source ~/.local/bin/env
   cd ~/guard
   uv venv -p 3.14 .venv
   uv pip install -p .venv -r requirements.txt
   ```
4. Check the install:
   ```bash
   .venv/bin/python -c "import lightgbm, pandas, shap, streamlit; print('libraries OK')"
   .venv/bin/python detector.py --sector hospital file attack_lab/pcaps/login_guessing_one_connection.pcap
   ```
   **Expected:** a `BRUTE FORCE ... risk 98` line from 10.0.0.66 and
   `⛔ [hospital] block 10.0.0.66 for 1 h (dry run)`.
5. Optional, for AI-written messages: the user creates `.env` themselves with
   `nano .env`, one line `GROQ_API_KEY=<their key>`, then `chmod 600 .env`. Without it,
   the system uses ready-made messages and everything else works the same.

---

## 5. Part 3: Real-blocking self-test

User runs:
```bash
cd ~/guard
sudo .venv/bin/python responder.py --enforce selftest
```
**Expected:** it blocks the test address 127.0.0.77, shows that the block is in the
firewall, then removes it. Report the full output.

If it fails with an nftables error, see section 9.

---

## 6. Part 4: The live test (the main goal)

### 6.1 Make the pretend attacker (user runs)
```bash
cd ~/guard
sudo bash attack_lab/one_laptop_lab.sh up
```
**Expected:** "Pretend attacker ready: 10.99.0.2 ..." and "Cable works."

### 6.2 Three Ubuntu windows, all in `~/guard`

**Window 1: the test website** (no sudo):
```bash
cd ~/guard && .venv/bin/python demo/login_page.py --host 10.99.0.1 --port 8080
```

**Window 2: the guard with REAL blocking** (user runs):
```bash
cd ~/guard && sudo .venv/bin/python detector.py --sector hospital --enforce live -i g0
```
Wait about 10 seconds until it is watching.

**Window 3: the attacker** (user runs):
```bash
cd ~/guard
sudo bash attack_lab/one_laptop_lab.sh check
sudo bash attack_lab/one_laptop_lab.sh attack
sleep 5
sudo bash attack_lab/one_laptop_lab.sh check
```

### 6.3 Expected results

| Step | Expected |
|---|---|
| First `check` | "Attacker CAN still reach the site (not blocked)." |
| Port scan (window 2) | A `RECON` alert from 10.99.0.2 ("Port scan: ... tried N different ports"). Hospital rule for Recon = **watch only**, so no block yet. |
| Password guessing (window 2) | A `BRUTE FORCE` alert from 10.99.0.2 with risk about 98, then `⛔ [hospital] block 10.99.0.2 for 1 h (active)`. "active" means really blocked. "dry run" would mean `--enforce` was missing. |
| password_guesser output | Its later tries fail or time out once the block is active. |
| Second `check` | "Attacker CANNOT reach the site: the block works." **This is the main proof.** |

Then (window 3):
```bash
sudo .venv/bin/python responder.py list               # shows the block on 10.99.0.2
sudo nft list table inet ai_guard                     # shows 10.99.0.2 in the "blocked" set
sudo .venv/bin/python responder.py --enforce undo <ID from the list>
sudo bash attack_lab/one_laptop_lab.sh check          # CAN reach again
```

### 6.4 Same attack as a bank (shows the sector difference)
Stop window 2 (Ctrl+C). Run `sudo .venv/bin/python responder.py --enforce off`, then
start the guard again with `--sector bank`, and repeat `attack` and `check`.
**Expected:** Recon now gives `block 10.99.0.2 for 1 h`, and password guessing gives a
24-hour block (the first block may already cover it, shown as "already active").

### 6.5 Optional: the dashboard (good for the demo video)
Stop window 2 first (only one guard at a time). User runs:
```bash
cd ~/guard && sudo .venv/bin/python -m streamlit run dashboard.py --server.headless true
```
Open the printed link (http://localhost:8501) in the Windows browser. In the sidebar:
sector Hospital, **Live traffic**, interface **g0**, switch on **Really block attackers**,
press Start. Then run the attack from window 3. The incident card should show the risk,
the plain message, "What we did" (block, active) and the CERT-In draft.

### 6.6 Repeat for reliability
Run 6.2 to 6.3 **five times in a row** (run `down` then `up` between rounds, or
`responder.py --enforce off`). Count how many rounds give "CANNOT reach" at the end.

---

## 7. Part 5: Clean up (always)

Stop windows 1 and 2 (Ctrl+C), then:
```bash
cd ~/guard && sudo bash attack_lab/one_laptop_lab.sh down
sudo nft list tables          # inet ai_guard should no longer be listed
ip link show g0               # should say the device does not exist
```
Closing Ubuntu (`wsl --shutdown` in PowerShell) or restarting the laptop also removes
everything.

---

## 8. What to report back to the user (they will pass it to the project's main session)

Write a short report in simple English, saved as `~/guard/LAPTOP_TEST_REPORT.md`, with:
1. Laptop setup: Windows version, `wsl -l -v` output, Python version, any install problems
   and how they were fixed.
2. Self-test (Part 3): passed or failed, with the output.
3. Live test, hospital: the alert lines and the ⛔ lines from window 2, and both `check`
   results.
4. Live test, bank: the same.
5. Undo: did `check` say CAN reach again?
6. Five-round reliability: how many out of 5 ended with "CANNOT reach".
7. Dashboard: worked or not (a screenshot is welcome).
8. Clean-up: confirm `g0` and `inet ai_guard` are gone.
9. Anything unexpected, with exact error text.

Do not include the API key, `.env` contents or anything from the Windows user's files.

---

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `wsl -l -v` shows VERSION 1 | `wsl --set-version Ubuntu-24.04 2` in PowerShell. |
| `uv venv -p 3.14` fails | `uv python install 3.14`, then retry. If still failing: `uv venv -p 3.12 .venv`; if some pinned version then fails to install, install that package without the pin (for example `uv pip install -p .venv scikit-learn`) and note it in the report. |
| `nft: command not found` | `sudo apt install -y nftables`. |
| nftables errors like "Could not process rule: No such file or directory" or "Operation not supported" | The WSL kernel may lack a firewall feature. Run `wsl --update` in PowerShell, then `wsl --shutdown`, reopen Ubuntu and retry. Report the exact error if it persists. |
| `ip netns add` fails | Must use sudo; WSL must be version 2. |
| `Cable works.` missing after `up` | Run `down`, then `up` again. Check `ip addr show g0` shows 10.99.0.1. |
| `dumpcap: g0 not found` or no packets in window 2 | Run `up` first and start the guard after it. Check `ip link show g0` says UP. |
| Window 2 shows only "dry run" | `--enforce` is missing, or the guard was not run with sudo. |
| Attack shows no BRUTE FORCE alert | Make sure window 1 is running on 10.99.0.1:8080; run `check` (it must say CAN reach before the attack). |
| `check` still says CAN reach after the block | Run `sudo nft list table inet ai_guard` and `sudo .venv/bin/python responder.py list`, and report both outputs. Do not change the rules. |
| `ModuleNotFoundError` | Always run with `.venv/bin/python` from `~/guard`, never the system python. |
| Streamlit page does not open | Use http://localhost:8501 in the Windows browser; WSL forwards it. |
