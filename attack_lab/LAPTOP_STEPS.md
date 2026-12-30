# One laptop as two computers (Windows laptop)

Your own laptop only. Everything here can be removed at the end (Part 5).

## Part 1: Install Ubuntu inside Windows (once, about 15 minutes)

1. Click Start, type **PowerShell**, right-click it, choose **Run as administrator**.
2. Type:
   ```
   wsl --install -d Ubuntu-24.04
   ```
3. Restart the laptop when it asks.
4. Ubuntu opens by itself. Choose a username and password (remember the password,
   this is your `sudo` password).

## Part 2: Put the project in Ubuntu (about 10 minutes)

1. Copy `laptop_kit.zip` to the laptop (pen drive, Google Drive, etc.), for example into
   `Downloads`.
2. In the Ubuntu window, type (change `YourName` to your Windows user name):
   ```
   sudo apt update
   sudo apt install -y unzip tshark nftables iproute2 curl libgomp1
   cp /mnt/c/Users/YourName/Downloads/laptop_kit.zip ~
   cd ~ && unzip laptop_kit.zip -d guard && cd guard
   curl -LsSf https://astral.sh/uv/install.sh | sh
   source ~/.local/bin/env
   uv venv -p 3.14 .venv
   uv pip install -p .venv -r requirements.txt
   ```
   If tshark asks "Should non-superusers be able to capture packets?", choose **Yes**.
3. Optional (better messages): create the key file. Type `nano .env`, write one line
   `GROQ_API_KEY=` followed by your key, press Ctrl+O, Enter, Ctrl+X.
   Without it the system still works and uses ready-made messages.

## Part 3: Make the pretend attacker

```
sudo bash attack_lab/one_laptop_lab.sh up
```
You should see "Cable works."

## Part 4: The test (open 3 Ubuntu windows, all in `~/guard`)

**Window 1: the website being protected**
```
.venv/bin/python demo/login_page.py --host 10.99.0.1 --port 8080
```

**Window 2: the guard, with REAL blocking**
```
sudo .venv/bin/python detector.py --sector hospital --enforce live -i g0
```

**Window 3: the attacker**
```
sudo bash attack_lab/one_laptop_lab.sh check     # should say: CAN reach
sudo bash attack_lab/one_laptop_lab.sh attack    # scan + password guessing
sudo bash attack_lab/one_laptop_lab.sh check     # should now say: CANNOT reach
```

What you should see in window 2: a RECON alert (port scan), a BRUTE FORCE alert
(password guessing), and a line with ⛔ saying 10.99.0.2 is blocked.
If the last check says **CANNOT reach**, real blocking works.

Also try (window 3): `sudo .venv/bin/python responder.py list` to see the block, and
`sudo .venv/bin/python responder.py --enforce undo 1` to remove it, then `check` again.

To show it on the dashboard instead of window 2:
```
sudo .venv/bin/python -m streamlit run dashboard.py
```
open the link it prints, choose Live traffic, interface g0, and switch on real blocking.

## Part 5: Clean up (always do this at the end)

Stop windows 1 and 2 with Ctrl+C, then:
```
sudo bash attack_lab/one_laptop_lab.sh down
```
Restarting the laptop also removes everything.
