# generate_vaults.py notes

- Makes fake vaults -> data/vaults.json (the "cloud storage" that gets stolen later)
- USERS = answer key, master pwds never saved to output
- deriveKey: PBKDF2, email as salt, iterations = attacker cost per guess (Scarlata)
- deriveAuthHash, 1 more PBKDF2 round on key w/ master pwd as salt -> login hash (Scarlata)
- pad/toText: AES needs 16-byte blocks; base64 so bytes fit in JSON
- ECB = same pwd -> same ciphertext -> reuse visible. CBC = random IV, no leak
- URLs + iteration count left unencrypted on purpose: iteration count unencrypted (Scarlata), unencrypted metadata in 2022 breach (Gentles)
- We are modeling the old breach-era LastPass (today's LastPass encrypts URLs per Scarlata)
- ECB only shows reuse in one person's vault since everyone has their own key
- Iteration counts, 600,000 current default (Scarlata), 1/500/5000/100,100 history (Palant)
- ECB reuse leak, same plaintext block -> same ciphertext block under one key (NIST SP 800-38A, section 6.1)

# server.py notes

- Flask mock cloud on localhost, serves data/vaults.json 
- Server stores login hash, checks it matches at login
- /iterations gives client the count before it derives the key
- /login checks auth hash -> token, never sees master pwd
- /vault needs token, returns only your own encrypted vault
- /internal/backup gives all vaults w/ backup key, stand-in for stolen backup keys

# client.py notes

- iterations -> deriveKey -> deriveAuthHash -> login -> fetch vault -> decrypt locally

# steal.py notes

- Stolen backup key -> every vault saved to loot/
- Sorts users by iterations, flags ECB reuse

# benchmark.py notes

- Times 1 guess (1 key derivation) per setting, same test pwd so only the setting changes
- Settings from group outline, PBKDF2 1 iter (baseline), PBKDF2 100,000 iter, Argon2id
- Argon2id uses RFC 9106 2nd option params, which is suited for memory-constrained setups (eg. a laptop demo…)
- Cost per setting = $6 anchor x its time vs 100,000 iter
- More iterations = attacker pays more per guess (Scarlata)
- Some limitations… demo uses one CPU core, assumes our time ratios carry over to the $6 hardware, and Goldberg doesn't explain the $6 cost
- ^ RFC 9106 1st option is the one built to max cost on dedicated cracking hardware so CPU timing can't show that
- 1 iter row mostly Python overhead so it’s practically free