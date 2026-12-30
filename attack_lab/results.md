| Test | Attack | Result | Caught by | Wrong-type or false alerts |
|---|---|---|---|---|
| recorded | SYN flood, one sender | ✅ caught | rule: DoS | 0 |
| recorded | SYN flood, 200 senders (DDoS) | ✅ caught | rule: DDoS | 0 |
| recorded | UDP flood | ✅ caught | rule: DoS | 0 |
| recorded | ICMP (ping) flood | ✅ caught | rule: DoS | 0 |
| recorded | Ping sweep (254 hosts) | ✅ caught | rule: Recon | 0 |
| recorded | SYN port scan, nmap-style (1,000 ports) | ✅ caught | rule: Recon | 0 |
| recorded | Mirai-style Telnet scanning (300 hosts) | ✅ caught | rule: Botnet, rule: Recon | 0 |
| recorded | ARP spoofing of the gateway | ✅ caught | rule: Spoofing | 0 |
| recorded | DNS spoofing (forged answer) | ✅ caught | rule: Spoofing | 0 |
| recorded | SQL injection | ✅ caught | rule: Web attack | 0 |
| recorded | Cross-site scripting (XSS) | ✅ caught | rule: Web attack | 0 |
| recorded | Path traversal | ✅ caught | rule: Web attack | 0 |
| recorded | Command injection | ✅ caught | rule: Web attack | 0 |
| recorded | Password guessing, one connection | ✅ caught | rule: Brute force | 0 |
| recorded | Normal browsing + logins | ✅ quiet | - | 0 |
| recorded | Intruder spreading to 15 inside machines (infiltration) | ✅ caught | rule: Infiltration | 0 |
| recorded | 40 PCs opening the shared drive (normal) | ✅ quiet | - | 0 |
| recorded | Slowloris (30 slow web requests) | ✅ caught | rule: DoS | 0 |
| dataset | SSH password guessing (real, CSE-CIC-IDS2018) | ✅ 100.0% of attack flows | model | 2.7% of 73 normal flows |
| dataset | DoS GoldenEye + Slowloris (real, CSE-CIC-IDS2018) | ✅ 100.0% of attack flows | model | 0.0% of 349 normal flows |
| dataset | Web brute force, XSS, SQLi (real, CSE-CIC-IDS2018) | ✅ 97.2% of attack flows | model | 0.0% of 354 normal flows |
| dataset | Infiltration victim's traffic (real, CSE-CIC-IDS2018): intruder scans 21 inside machines; internet bots guess remote-desktop passwords | ✅ caught | model: Infiltration, rule: Brute force, rule: Recon | 0 |
| live | Normal use (pages + 3 wrong passwords) | ✅ quiet | - | 0 |
| live | Port scan (200 ports) | ✅ caught | rule: Recon | 0 |
| live | Telnet sweep, Mirai-style (40 hosts) | ✅ caught | rule: Botnet, rule: Recon | 0 |
| live | Ping sweep (30 hosts) | ✅ caught | rule: Recon | 0 |
| live | UDP flood (3,000 packets) | ✅ caught | model: DDoS, rule: DoS | 0 |
| live | HTTP flood, HULK-style (400 requests) | ✅ caught | rule: DoS | 0 |
| live | Slowloris (60 slow connections) | ✅ caught | rule: DoS | 0 |
| live | Web attacks: SQLi, XSS, traversal, command | ✅ caught | rule: Web attack | 0 |
| live | Password guessing, new connection per try | ✅ caught | rule: Brute force | 0 |
| live | Password guessing, one connection | ✅ caught | rule: Brute force | 0 |
| https log | Normal use over HTTPS | ✅ quiet | - | 0 |
| https log | SQLi, XSS, traversal, command injection over HTTPS | ✅ caught | rule: Web attack | 0 |
| https log | Password guessing over HTTPS | ✅ caught | rule: Brute force | 0 |
| https log | Hidden-page scan over HTTPS (60 missing pages) | ✅ caught | rule: Recon | 0 |
