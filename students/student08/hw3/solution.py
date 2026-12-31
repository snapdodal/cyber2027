"""Homework 3 - Vigenere and Kasiski. student08

All texts are uppercase A-Z only, with no spaces.
"""
import random
import string
from collections import Counter
from pathlib import Path

ABC = string.ascii_uppercase

# Relative frequencies of letters in English (percent).
LETTER_FREQ = {
    'A': 8.2, 'B': 1.5, 'C': 2.8, 'D': 4.3, 'E': 12.7, 'F': 2.2, 'G': 2.0,
    'H': 6.1, 'I': 7.0, 'J': 0.15, 'K': 0.77, 'L': 4.0, 'M': 2.4, 'N': 6.7,
    'O': 7.5, 'P': 1.9, 'Q': 0.095, 'R': 6.0, 'S': 6.3, 'T': 9.1, 'U': 2.8,
    'V': 0.98, 'W': 2.4, 'X': 0.15, 'Y': 2.0, 'Z': 0.074,
}

# Common English letter sequences (the text has no spaces, so we look for
# these inside the stream of letters). Longer sequences get more weight.
COMMON_SEQUENCES = [
    "THE", "AND", "ING", "ION", "TION", "ENT", "ERE", "HER", "THAT", "WITH",
    "TH", "HE", "IN", "ER", "AN", "RE", "ON", "AT", "EN", "ND", "TI", "ES",
    "OR", "TE", "OF", "ED", "IS", "IT", "AL", "AR", "ST", "TO", "NT", "NG",
    "SE", "HA", "AS", "OU", "IO", "LE", "VE", "CO", "ME", "DE", "HI", "RI",
    "RO", "IC", "NE", "EA", "RA", "CE", "LI", "CH", "LL", "BE", "MA", "SI",
    "OM", "UR",
]


def load_ciphertext(path=None):
    """Read hw3.txt and return the ciphertext as one string of letters. (Ready - do not change.)"""
    path = Path(path) if path else Path(__file__).with_name("hw3.txt")
    lines = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()]
    return "".join(l for l in lines if l and not l.startswith("#"))


def encrypt(plaintext: str, key: str) -> str:
    """Vigenere encryption.  encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR" """
    return "".join(
        ABC[(ABC.index(c) + ABC.index(key[i % len(key)])) % 26]
        for i, c in enumerate(plaintext)
    )


def decrypt(ciphertext: str, key: str) -> str:
    """The inverse of encrypt."""
    return "".join(
        ABC[(ABC.index(c) - ABC.index(key[i % len(key)])) % 26]
        for i, c in enumerate(ciphertext)
    )


def find_repeats(ciphertext: str, length: int = 3) -> dict[str, list[int]]:
    """Every sequence of `length` letters that appears at least twice.

    Returns {sequence: [all start positions, ascending, counted from 0]}.
    """
    positions = {}
    for i in range(len(ciphertext) - length + 1):
        seq = ciphertext[i:i + length]
        positions.setdefault(seq, []).append(i)
    return {seq: pos for seq, pos in positions.items() if len(pos) >= 2}


def english_score(text: str) -> float:
    """How much `text` (no spaces) looks like English. Higher is better.

    Two signals: letter frequencies compared with English (chi-squared
    distance, normalized per letter), and common letter sequences.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    chi2 = 0.0
    for letter, freq in LETTER_FREQ.items():
        expected = n * freq / 100.0
        chi2 += (counts.get(letter, 0) - expected) ** 2 / expected
    sequence_score = sum(text.count(seq) * len(seq) for seq in COMMON_SEQUENCES)
    return sequence_score / n * 10 - chi2 / n


def _column_score(column: str, shift: int) -> float:
    """Score decrypting one column (a Caesar cipher) with the given shift.

    Instead of only asking "is the most frequent letter E?", we compare the
    whole decrypted column with the English frequency table (chi-squared).
    """
    decrypted = "".join(ABC[(ABC.index(c) - shift) % 26] for c in column)
    counts = Counter(decrypted)
    n = len(decrypted)
    chi2 = 0.0
    for letter, freq in LETTER_FREQ.items():
        expected = n * freq / 100.0
        chi2 += (counts.get(letter, 0) - expected) ** 2 / expected
    return -chi2 / n


def recover_key(ciphertext: str, key_length: int) -> str:
    """Given the key length, find the key by frequency analysis of each column."""
    key = []
    for col in range(key_length):
        column = ciphertext[col::key_length]
        best_shift = max(range(26), key=lambda s: _column_score(column, s))
        key.append(ABC[best_shift])
    return "".join(key)


def _index_of_coincidence(text: str) -> float:
    """Probability that two random letters of `text` are equal.

    English text: about 0.066. Random letters: about 0.0385.
    """
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def guess_key_length(ciphertext: str, max_length: int = 12) -> int:
    """The most likely key length between 2 and max_length.

    Two signals are combined:
    1. Kasiski: distances between repeated sequences tend to be multiples
       of the key length, so each length gets a vote for every distance it
       divides.
    2. Index of coincidence: when the text is split into the right number
       of columns, each column is a Caesar cipher of English, so its index
       of coincidence jumps to the English value (~0.066).

    Multiples of the true length score just as well, so among lengths whose
    score is close to the best we return the shortest one.
    """
    distances = []
    for length in (3, 4):
        for positions in find_repeats(ciphertext, length).values():
            for a, b in zip(positions, positions[1:]):
                distances.append(b - a)

    scores = {}
    for key_length in range(2, max_length + 1):
        votes = sum(1 for d in distances if d % key_length == 0)
        vote_share = votes / len(distances) if distances else 0
        columns = [ciphertext[i::key_length] for i in range(key_length)]
        avg_ioc = sum(_index_of_coincidence(c) for c in columns) / key_length
        # How far the IoC is from random (0.0385) towards English (0.066).
        ioc_score = (avg_ioc - 0.0385) / (0.066 - 0.0385)
        scores[key_length] = vote_share + ioc_score

    best = max(scores.values())
    for key_length in sorted(scores):
        if scores[key_length] >= best - 0.15:
            return key_length
    return max(scores, key=scores.get)


def break_cipher(ciphertext: str) -> tuple[str, str]:
    """Full attack with no hints. Returns (key, plaintext)."""
    key_length = guess_key_length(ciphertext)
    key = recover_key(ciphertext, key_length)
    return key, decrypt(ciphertext, key)


# ---------------------------------------------------------------------------
# Part B experiment: what happens as the key gets longer?
# ---------------------------------------------------------------------------

def run_experiment(plaintext: str, seed: int = 8) -> dict:
    """Encrypt `plaintext` with random keys of length 5, 20, 100 and
    len(plaintext). For each, count repeated 3-letter sequences in the
    ciphertext and check whether break_cipher still succeeds."""
    rng = random.Random(seed)
    results = {}
    for key_length in (5, 20, 100, len(plaintext)):
        key = "".join(rng.choice(ABC) for _ in range(key_length))
        ciphertext = encrypt(plaintext, key)
        repeats = find_repeats(ciphertext, 3)
        found_key, found_plain = break_cipher(ciphertext)
        results[key_length] = {
            "repeated_trigrams": len(repeats),
            "broken": found_plain == plaintext,
        }
    return results


def make_graph(results: dict, path: str = "graph.png") -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    lengths = sorted(results)
    repeats = [results[l]["repeated_trigrams"] for l in lengths]
    labels = [str(l) if l < 1000 else f"{l}\n(full length)" for l in lengths]

    fig, ax = plt.subplots(figsize=(8, 5))
    bars = ax.bar(labels, repeats, color="steelblue")
    ax.set_xlabel("Key length")
    ax.set_ylabel("Repeated 3-letter sequences in ciphertext")
    ax.set_title("Kasiski signal vs. key length")
    for bar, length in zip(bars, lengths):
        status = "breaker works" if results[length]["broken"] else "breaker fails"
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f"{results[length]['repeated_trigrams']}\n{status}",
                ha="center", fontsize=9)
    ax.set_ylim(0, max(repeats) * 1.25 + 5)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    key, plaintext = break_cipher(load_ciphertext())
    print("key:", key)
    print(plaintext[:200])
    print()
    print("experiment:")
    results = run_experiment(plaintext)
    for length in sorted(results):
        print(length, results[length])
    make_graph(results, str(Path(__file__).with_name("graph.png")))
    print("graph saved to graph.png")
