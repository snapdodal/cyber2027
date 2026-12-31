"""
Homework 1 - student08
Automatic breaker for Caesar cipher and columnar transposition cipher.

Idea (Kerckhoffs' principle): the method is public, only the key is secret.
So we try every possible key (brute force), decrypt with each one, and let
english_score() decide automatically which decryption looks most like English.
Nobody reads the outputs by eye - the program picks the key by itself.
"""

import math
import random
import re
from collections import Counter

# ---------------------------------------------------------------------------
# English scoring
# ---------------------------------------------------------------------------

# Common English words. A real English text contains many of these;
# a wrong decryption almost never does.
COMMON_WORDS = set(
    """
    the of and a an to in is you that it he was for on are as with his they i
    at be this have from or one had by word but not what all were we when your
    can said there use each which she do how their if will up other about out
    many then them these so some her would make like him into time has look
    two more write go see number no way could people my than first water been
    call who oil its now find long down day did get come made may part over
    new sound take only little work know place year live me back give most
    very after thing our just name good sentence man think say great where
    help through much before line right too mean old any same tell boy follow
    came want show also around form three small set put end does another well
    large must big even such because turn here why ask went men read need land
    different home us move try kind hand picture again change off play spell
    air away animal house point page letter mother answer found study still
    learn should world high every near add food between own below country
    plant last school father keep tree never start city earth eye light
    thought head under story saw left few while along might close something
    seem next hard open example begin life always those both paper together
    got group often run morning evening night today tomorrow yesterday week
    committee will meet thursday discuss budget harbor weather fisherman
    walked checked scientists discovered birds library
    """.split()
)

# Relative frequencies of letters in English (percent).
LETTER_FREQ = {
    'a': 8.2, 'b': 1.5, 'c': 2.8, 'd': 4.3, 'e': 12.7, 'f': 2.2, 'g': 2.0,
    'h': 6.1, 'i': 7.0, 'j': 0.15, 'k': 0.77, 'l': 4.0, 'm': 2.4, 'n': 6.7,
    'o': 7.5, 'p': 1.9, 'q': 0.095, 'r': 6.0, 's': 6.3, 't': 9.1, 'u': 2.8,
    'v': 0.98, 'w': 2.4, 'x': 0.15, 'y': 2.0, 'z': 0.074,
}


def english_score(text):
    """
    Return a score for how much `text` looks like English.
    Higher is more English-like.

    Two signals are combined:
    1. Common words: every word from COMMON_WORDS found in the text adds
       points (longer words add more, because they are harder to hit by luck).
    2. Letter frequencies: English uses e, t, a, o a lot and z, q, x almost
       never. We compare the text's letter distribution with the known
       English distribution (chi-squared distance; smaller = more English),
       and subtract a scaled version of it.
    """
    words = re.findall(r"[a-z]+", text.lower())
    word_score = sum(len(w) for w in words if w in COMMON_WORDS)

    letters = [c for c in text.lower() if c.isalpha()]
    if not letters:
        return float(word_score)
    counts = Counter(letters)
    n = len(letters)
    chi2 = 0.0
    for letter, freq in LETTER_FREQ.items():
        expected = n * freq / 100.0
        observed = counts.get(letter, 0)
        chi2 += (observed - expected) ** 2 / expected
    # chi2 grows with text length, so normalize per letter.
    letter_score = -chi2 / n
    return word_score + letter_score


# ---------------------------------------------------------------------------
# Caesar cipher
# ---------------------------------------------------------------------------

def caesar_encrypt(text, key):
    """Shift every letter forward by `key` places (wrapping around)."""
    out = []
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            out.append(chr((ord(c) - base + key) % 26 + base))
        else:
            out.append(c)
    return ''.join(out)


def caesar_decrypt(text, key):
    """Undo caesar_encrypt: shift every letter back by `key` places."""
    return caesar_encrypt(text, -key)


def break_caesar(ciphertext):
    """
    Try all 26 keys and return (best_key, plaintext).
    The program chooses the key whose decryption has the best English score.
    """
    best_key, best_text, best_score = None, None, None
    for key in range(26):
        candidate = caesar_decrypt(ciphertext, key)
        score = english_score(candidate)
        if best_score is None or score > best_score:
            best_key, best_text, best_score = key, candidate, score
    return best_key, best_text


# ---------------------------------------------------------------------------
# Columnar transposition cipher
# ---------------------------------------------------------------------------
# Encryption: write the text in rows into a grid with `columns` columns,
# then read it column by column (top to bottom, left to right).
# The letters themselves do not change - only their order. Spaces are part
# of the text and move around like any other character.
# The key is the number of columns.

def transposition_encrypt(text, columns):
    rows = [text[i:i + columns] for i in range(0, len(text), columns)]
    out = []
    for col in range(columns):
        for row in rows:
            if col < len(row):
                out.append(row[col])
    return ''.join(out)


def transposition_decrypt(ciphertext, columns):
    n = len(ciphertext)
    rows_count = math.ceil(n / columns)
    # The last row may be shorter: only the first (n % columns) columns
    # reach the last row (unless the text divides evenly).
    remainder = n % columns
    heights = [
        rows_count if (remainder == 0 or col < remainder) else rows_count - 1
        for col in range(columns)
    ]
    # Split the ciphertext back into columns.
    cols, pos = [], 0
    for h in heights:
        cols.append(ciphertext[pos:pos + h])
        pos += h
    # Read row by row to get the original text.
    out = []
    for r in range(rows_count):
        for col in range(columns):
            if r < len(cols[col]):
                out.append(cols[col][r])
    return ''.join(out)


def break_transposition(ciphertext):
    """
    Try every possible number of columns and return (best_columns, plaintext).

    How many keys are there? The number of columns can be 2, 3, ..., n-1
    where n is the length of the message (1 column or n columns would not
    change the text at all). So for a message of length n there are n-2
    possible keys - the key space grows only linearly with the message.
    """
    best_cols, best_text, best_score = None, None, None
    for columns in range(2, len(ciphertext)):
        candidate = transposition_decrypt(ciphertext, columns)
        score = english_score(candidate)
        if best_score is None or score > best_score:
            best_cols, best_text, best_score = columns, candidate, score
    return best_cols, best_text


# ---------------------------------------------------------------------------
# Experiment: how well does the Caesar breaker do on short texts?
# ---------------------------------------------------------------------------

SAMPLE_TEXT = (
    "THE HISTORY OF SECRET WRITING IS ALMOST AS OLD AS WRITING ITSELF "
    "GENERALS AND KINGS HAVE ALWAYS NEEDED TO SEND MESSAGES THAT THEIR "
    "ENEMIES COULD NOT READ EVEN IF THE MESSENGER WAS CAUGHT ON THE WAY "
    "A GOOD CIPHER HIDES THE MEANING OF A MESSAGE FROM EVERYONE EXCEPT "
    "THE PERSON WHO HOLDS THE KEY AND THE STUDY OF SUCH METHODS IS CALLED "
    "CRYPTOGRAPHY WHILE THE ART OF BREAKING THEM IS CALLED CRYPTANALYSIS "
    "EVERY MORNING THE OLD FISHERMAN WALKED TO THE HARBOR AND CHECKED THE "
    "WEATHER BEFORE HE TOOK HIS SMALL BOAT OUT TO SEA THE COMMITTEE WILL "
    "MEET ON THURSDAY TO DISCUSS THE NEW BUDGET FOR THE SCHOOL LIBRARY "
    "AND THE SCIENTISTS HAVE DISCOVERED THAT SOME BIRDS CAN LEARN TO SING "
    "NEW SONGS WHEN THEY ARE STILL VERY YOUNG IN THE SPRING THE FARMERS "
    "PLANT THEIR FIELDS AND HOPE FOR RAIN BEFORE THE LONG HOT SUMMER COMES "
)


def run_experiment(lengths=(5, 10, 20, 50, 100), trials=30, seed=8):
    """
    For each text length, encrypt `trials` random pieces of English with
    random Caesar keys and measure how often the breaker finds the right key.
    Returns a dict {length: success_percent}.
    """
    rng = random.Random(seed)
    results = {}
    for length in lengths:
        successes = 0
        for _ in range(trials):
            start = rng.randrange(0, len(SAMPLE_TEXT) - length)
            plain = SAMPLE_TEXT[start:start + length]
            key = rng.randrange(26)
            cipher = caesar_encrypt(plain, key)
            found_key, _ = break_caesar(cipher)
            if found_key == key:
                successes += 1
        results[length] = 100.0 * successes / trials
    return results


def make_graph(results, path="graph.png"):
    """Save a bar chart of the experiment results."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    lengths = sorted(results)
    percents = [results[length] for length in lengths]
    plt.figure(figsize=(8, 5))
    plt.bar([str(length) for length in lengths], percents, color="steelblue")
    plt.xlabel("Text length (characters)")
    plt.ylabel("Breaker success (%)")
    plt.title("Caesar breaker success rate vs. text length (30 trials each)")
    plt.ylim(0, 105)
    for i, p in enumerate(percents):
        plt.text(i, p + 2, f"{p:.0f}%", ha="center")
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()


# ---------------------------------------------------------------------------
# Main: break the two personal ciphertexts of student08
# ---------------------------------------------------------------------------

CAESAR_CIPHERTEXT = (
    "HVS QCAAWHHSS KWZZ ASSH CB HVIFGROM HC RWGQIGG HVS BSK PIRUSH TCF "
    "HVS GQVCCZ ZWPFOFM GQWSBHWGHG VOJS RWGQCJSFSR HVOH GCAS PWFRG"
)

TRANSPOSITION_CIPHERTEXT = (
    "ENFAEDHTOWN  CDVGIL  EHP  HCIEE SKHC EEEAIOPNRTHEAHW NXBSDHTYHEDREEMEHOTEES "
    "ER BCAUDIUOSRM MTOKTS BTR SOOAOREHEAI YA RLN  DEU TT NSND TA RMNIHODTI WHNT  EOEF U"
)


def main():
    key, plain = break_caesar(CAESAR_CIPHERTEXT)
    print("=== Caesar ===")
    print("Key:", key)
    print("Plaintext:", plain)
    print()

    columns, plain = break_transposition(TRANSPOSITION_CIPHERTEXT)
    print("=== Transposition ===")
    print("Key (number of columns):", columns)
    print("Plaintext:", plain)
    print()

    print("=== Experiment ===")
    results = run_experiment()
    for length in sorted(results):
        print(f"length {length:>3}: {results[length]:.1f}% success")
    make_graph(results)
    print("Graph saved to graph.png")


if __name__ == "__main__":
    main()
