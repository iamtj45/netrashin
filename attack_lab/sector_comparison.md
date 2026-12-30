# Same attacks, three sectors (dry run, nothing really blocked)

Live attacks came from this machine (127.0.0.1), which the safety rule never blocks, so they show as 'watch'. The second table replays the same alerts as if they came from another machine (10.0.0.99).

## Live attacks on this machine (from 127.0.0.1)

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| Botnet | risk 88, 1 alerts: watch (no change) [watching] ×1 | risk 90, 1 alerts: watch (no change) [watching] ×1 | risk 86, 1 alerts: watch (no change) [watching] ×1 |
| Brute force | risk 98, 2 alerts: watch (no change) [watching] ×2 | risk 100, 2 alerts: watch (no change) [watching] ×2 | risk 96, 2 alerts: watch (no change) [watching] ×2 |
| DDoS | risk 88, 1 alerts: watch (no change) [watching] ×1 | risk 90, 1 alerts: watch (no change) [watching] ×1 | risk 86, 1 alerts: watch (no change) [watching] ×1 |
| DoS | risk 98, 3 alerts: watch (no change) [watching] ×3 | risk 100, 3 alerts: watch (no change) [watching] ×3 | risk 96, 3 alerts: watch (no change) [watching] ×3 |
| Recon | risk 98, 3 alerts: watch (no change) [watching] ×3 | risk 100, 3 alerts: watch (no change) [watching] ×3 | risk 96, 3 alerts: watch (no change) [watching] ×3 |
| Web attack | risk 98, 4 alerts: watch (no change) [watching] ×4 | risk 100, 4 alerts: watch (no change) [watching] ×4 | risk 96, 4 alerts: watch (no change) [watching] ×4 |

## Same live attacks, as if from another machine (10.0.0.99)

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| Botnet | risk 88, 1 alerts: isolate 10.0.0.99 for 4 h [waiting for staff] ×1 | risk 90, 1 alerts: isolate 10.0.0.99 for 24 h [dry run] ×1 | risk 86, 1 alerts: isolate 10.0.0.99 for 12 h [waiting for staff] ×1 |
| Brute force | risk 98, 2 alerts: block 10.0.0.99 [already dry run (#3)] ×2 | risk 100, 2 alerts: block 10.0.0.99 [already dry run (#1)] ×2 | risk 96, 2 alerts: block 10.0.0.99 [already dry run (#1)] ×2 |
| DDoS | risk 88, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 30 min [dry run] ×1 | risk 90, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 1 h [dry run] ×1 | risk 86, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 1 h [dry run] ×1 |
| DoS | risk 98, 3 alerts: slow down 10.0.0.99 [already dry run (#2)] ×2; slow down 10.0.0.99 for 30 min [dry run] ×1 | risk 100, 3 alerts: slow down 10.0.0.99 for 1 h [dry run] ×1; slow down 10.0.0.99 [already dry run (#3)] ×1; block 10.0.0.99 [already dry run (#1)] ×1 | risk 96, 3 alerts: slow down 10.0.0.99 [already dry run (#3)] ×2; slow down 10.0.0.99 for 1 h [dry run] ×1 |
| Recon | risk 98, 3 alerts: watch (no change) [watching] ×3 | risk 100, 3 alerts: block 10.0.0.99 [already dry run (#1)] ×2; block 10.0.0.99 for 1 h [dry run] ×1 | risk 96, 3 alerts: block 10.0.0.99 [already dry run (#1)] ×2; block 10.0.0.99 for 30 min [dry run] ×1 |
| Web attack | risk 98, 4 alerts: block 10.0.0.99 [already dry run (#3)] ×3; block 10.0.0.99 for 2 h [dry run] ×1 | risk 100, 4 alerts: block 10.0.0.99 [already dry run (#1)] ×4 | risk 96, 4 alerts: block 10.0.0.99 [already dry run (#1)] ×4 |

## SYN flood from 200 outside senders (DDoS)

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| DDoS | risk 98, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 30 min [dry run] ×1 | risk 100, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 1 h [dry run] ×1 | risk 96, 1 alerts: protect 10.0.0.5: each sender limited to 20 new connections/s, 1 h [dry run] ×1 |

## ARP spoofing of the gateway

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| Spoofing | risk 88, 1 alerts: cut off network card 02:00:00:00:00:66 for 1 h [waiting for staff] ×1 | risk 90, 1 alerts: cut off network card 02:00:00:00:00:66 for 4 h [dry run] ×1 | risk 86, 1 alerts: cut off network card 02:00:00:00:00:66 for 2 h [waiting for staff] ×1 |

## Mirai-style bots scanning Telnet

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| Botnet | risk 88, 1 alerts: isolate 10.0.0.66 for 4 h [waiting for staff] ×1 | risk 90, 1 alerts: isolate 10.0.0.66 for 24 h [dry run] ×1 | risk 86, 1 alerts: isolate 10.0.0.66 for 12 h [waiting for staff] ×1 |
| Recon | risk 98, 2 alerts: watch (no change) [watching] ×2 | risk 100, 2 alerts: block 10.0.0.66 for 1 h [dry run] ×1; block 10.0.0.66 [already dry run (#33)] ×1 | risk 96, 2 alerts: block 10.0.0.66 for 30 min [dry run] ×1; block 10.0.0.66 [already dry run (#52)] ×1 |

## Intruder spreading to 15 inside machines

| Attack type | Hospital | Bank | Government |
|---|---|---|---|
| Infiltration | risk 88, 1 alerts: isolate 10.0.0.20 for 4 h [waiting for staff] ×1 | risk 90, 1 alerts: isolate 10.0.0.20 for 24 h [dry run] ×1 | risk 86, 1 alerts: isolate 10.0.0.20 for 12 h [waiting for staff] ×1 |
