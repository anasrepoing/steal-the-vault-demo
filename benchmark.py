import hashlib
import os
import time

from argon2.low_level import Type, hash_secret_raw

# we use the same test password so only the setting changes
TEST_PASSWORD = "lollipops1"
TEST_SALT = "amy@example.com" 
ARGON2_SALT = os.urandom(16)   # 128-bit salt
GUESSES = 2 ** 32              # guess count matches 1Password estimate
COST_AT_100000 = 6.00          # $6 for 2^32 guesses at 100,000 PBKDF2 iterations (from Goldberg, 1Password)
RUNS = 5                       # time each setting a few times and average


def pbkdf2Guess(iterations):
    """One guess against a PBKDF2 account = one full key derivation."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        TEST_PASSWORD.encode("utf-8"),
        TEST_SALT.encode("utf-8"),
        iterations,   # only setting that changes
        dklen=32,
    )


def argon2Guess():
    """One guess against an Argon2id account (params from RFC 9106)."""
    return hash_secret_raw(
        TEST_PASSWORD.encode("utf-8"),
        ARGON2_SALT,
        time_cost=3,         # 3 passes over memory
        memory_cost=65536,   # 64 MiB
        parallelism=4,       # 4 lanes
        hash_len=32,         # 256-bit tag
        type=Type.ID,
    )


# name -> function that makes one guess
SETTINGS = [
    ("PBKDF2, 1 iteration", lambda: pbkdf2Guess(1)),
    ("PBKDF2, 100,000 iterations", lambda: pbkdf2Guess(100000)),
    ("Argon2id", argon2Guess),
]


def timeOneGuess(guess):
    """Average seconds for one guess over RUNS tries."""
    guess()   # warm up run, not timed
    start = time.perf_counter()
    for _ in range(RUNS):
        guess()
    return (time.perf_counter() - start) / RUNS


def main():
    times = {name: timeOneGuess(guess) for name, guess in SETTINGS}
    baseline = times["PBKDF2, 100,000 iterations"]   # the setting the $6 figure is for

    print(f"Estimated cost of {GUESSES:,} guesses, scaled from $6 at 100,000 iterations\n")
    print(f"{'Setting':28} {'Per guess':>12} {'vs 100,000':>12} {'Est. cost':>12}")
    for name, seconds in times.items():
        ratio = seconds / baseline   # how many times slower than the baseline
        cost = COST_AT_100000 * ratio
        print(f"{name:28} {seconds * 1000:>9.3f} ms {ratio:>11.4f}x {'$' + format(cost, ',.4f'):>12}")


if __name__ == "__main__":
    main()
