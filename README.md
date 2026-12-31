# NetraShin: See the attack. Understand it. Act safely.

Live demo: https://netrashin.streamlit.app

By Team AstraKage. An AI security guard for hospitals, banks and government offices.

Goa Buildathon '27, Open Innovation track. A working prototype.

The guard watches an institution's network traffic. It catches attacks, checks whether
each secure connection uses a quantum-safe "lock", explains every alert in plain words for
staff who are not security experts, takes the safe action for that kind of institution, gives
a 0-100 risk score, and drafts the CERT-In incident report (due within 6 hours in India).

**Try the dashboard:** open the online demo at **https://netrashin.streamlit.app**, choose
**Live replay** and press **Start**. Recorded test attacks play again (about 75 seconds each) like a
simple Wireshark, and each alert pops up the moment the guard catches it.

Or choose **Attack me now**: each press makes a fresh 75-second attack (a new attacker address, made at that moment, mixed with normal office traffic), the real guard checks it packet by packet, the alert pops up, and the attacker's next packets are shown dropped. Online, blocking is simulated: the exact firewall command is shown, not run. Nothing is sent on any network.

## What it does

| Step | How |
|---|---|
| Watch traffic | `watcher.py`, `detector.py live` (dumpcap). It never decrypts anything. |
| Check the lock | `lock_checker.py` reads the TLS handshake: quantum-safe, old, downgraded, or none |
| Find attacks | A LightGBM model trained on CSE-CIC-IDS2018 (`models/`), plus 14 multi-packet rules (`rules.py`) |
| Say why | The top 3 traffic signs from SHAP, or the rule's own words |
| Explain simply | An LLM gets only a short masked summary (no addresses, no raw traffic) and writes 2-3 plain sentences; ready-made messages if it is unavailable (`explainer.py`) |
| Act safely | One rule table per sector (`sectors/*.json`). The AI never chooses the action. Safety rules in `responder.py`: never block this machine, its gateway or DNS; never block an address that could be faked; uncertain alerts wait for staff; every block expires and can be undone |
| Risk score | `risk.py`: 100 × (0.6 attack + 0.2 lock + 0.2 sector sensitivity) |
| CERT-In draft | `certin.py`: one draft per incident, with the 6-hour deadline. Humans send it |
| Dashboard | `dashboard.py` (Streamlit): live, live replay, recorded samples, upload |

The same attack gets a different response in each sector. For example, password guessing
is blocked for 1 h in a hospital, 24 h in a bank and 6 h in a government office. An intruder
inside the network is isolated at once in a bank, but a hospital waits for staff, because
cutting off a machine there can affect patient care.

## Results

- **32 of 32 test attacks caught and 4 of 4 normal tests quiet**: recorded attacks, real
  CSE-CIC-IDS2018 traffic, live attacks on our own machine, and attacks over HTTPS read from
  the web server's log. See `attack_lab/results.md`.
- **Model on the held-out 20% test set** (1,984,405 flows): F1 0.99+ for Botnet, Brute
  force, DoS and Normal, 0.98 for DDoS; false alarms 0.43%. Weak classes (Infiltration,
  the model's Web attack class) are covered by rules.
- **Real firewall blocking tested live** on our own PC: the attacker was cut off, and undo
  restored access (`LAPTOP_TEST_REPORT.md`).

## Run it

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
# Linux tools: tshark (Wireshark), and nftables for real blocking

python dashboard.py                                    # dashboard at http://localhost:8501
python detector.py --sector hospital file attack_lab/pcaps/port_scan.pcap
python attack_lab/make_test_traffic.py                 # rebuild the recorded test attacks
python attack_lab/run_all.py recorded                  # the coverage tests
python responder.py rules                              # the rule table for every sector
```

Optional: put `GROQ_API_KEY=...` in a `.env` file for AI-written messages. The key never
goes in the code or on GitHub.

Live test with real blocking on one PC (a virtual second machine): `attack_lab/LIVE_TEST_GUIDE.md`.

## Honest limits

- The live test used one PC with a virtual second machine; spoofing and DDoS were recorded
  traffic replayed live. Next: two real laptops.
- HTTPS to outside websites cannot be read (we never decrypt); the institution's own sites
  are checked from their server log.
- The dataset has known label errors, and brand-new attacks that look normal may be missed.
- IPv6 is not handled yet. Next step: a pilot with one hospital or bank, with permission.

## Rules we follow

Only watch networks you own or have written permission to watch. All test attacks in this
project target our own machines or are recordings with private test addresses (10.0.x.x).
