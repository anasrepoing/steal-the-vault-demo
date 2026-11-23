# Steal the Vault Demo

A demo for our CSCI 180 final project on passwords and password managers. 

This project simulates a cloud-based password manager (modeled after LastPass and its 2022 breach) and shows what an attacker can learn/crack from stolen vault data.

**Note**: Everything runs locally and uses only fake users and passwords. No real accounts or services are involved :)

## Team
- Autiana: code demo/documentation
- Brooke: research paper 
- Jessica: presentation

## Setup
Requires Python 3.9+ and git.

```bash
git clone https://github.com/anasrepoing/steal-the-vault-demo.git
cd steal-the-vault-demo
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running the demo
1. Generate the vaults.
   ```bash
   python generate_vaults.py
   ```
2. In terminal 1, start the server (runs on http://127.0.0.1:5001).
   ```bash
   python server.py
   ```
3. In terminal 2 (activate the venv here too), log in as a normal user.
   ```bash
   python client.py amy@example.com sunshine1
   ```
4. In terminal 2, run the breach as the attacker (saves every vault to `loot/`).
   ```bash
   python steal.py
   ```
5. Stop the server with Ctrl+C in terminal 1.
6. Run the benchmark.
   ```bash
   python benchmark.py
   ```
   
## Status
(Update 11/22)
- Done so far: vault generator, mock server + client, breach script, benchmark
- What's next: code documentation!!!
