"""
Homework 2 - student08
Substitution cipher: manual breaking + automatic frequency-order breaker.

The key space has 26! keys, so brute force is hopeless. But a substitution
cipher always replaces a letter by the same letter, so the letter
frequencies of English leak into the ciphertext - and that is enough.
"""

import random
import statistics
import string
from collections import Counter

CIPHERTEXT = (
    "SYH WHQ NBJTJLH DXSY JRWWHJSV SYH SEXBW VSXSBRW QBSY SYH CWBOHEVBST "
    "JXZDCV LRWA XAR MBWAV VHWS ZHVVHWAHEV RW YREVHNXJM XWK X EHDLT JRCLK "
    "SXMH ZXWT QHHMV SR XEEBOH VJBHWSBVSV VSCKTBWA SYH KHHD RJHXW YXOH "
    "GRCWK XWBZXLV SYXS ZXMH SYHBE RQW LBAYS BW SRSXL KXEMWHVV SYH "
    "KHSHJSBOH WRSBJHK SYXS SYH JLRJM BW SYH YXLLQXT YXK VSRDDHK XS "
    "HFXJSLT ZBKWBAYS VSCKHWSV QYR VLHHD QHLL NHGREH XW HFXZ CVCXLLT "
    "EHZHZNHE ZREH SYXW SYRVH QYR VSXT CD LXSH ZRCWSXBWV BW SYH WRESY XEH "
    "JROHEHK QBSY VWRQ GRE YXLG SYH THXE XWK QBSY GLRQHEV GRE SYH EHVS XW "
    "RJSRDCV YXV SYEHH YHXESV XWK JXW JYXWAH SYH JRLRE RG BSV VMBW BW LHVV "
    "SYXW X VHJRWK SYH VJYRRL AXEKHW DERKCJHK VR ZXWT SRZXSRHV SYXS QH "
    "VYXEHK SYHZ QBSY SYH WHBAYNREV SYH ERNRS JRZDHSBSBRW EHPCBEHK HXJY "
    "SHXZ SR NCBLK X ZXJYBWH SYXS JRCLK JLBZN VSXBEV SYH RLK ZXD VYRQHK "
    "ERXKV SYXS WR LRWAHE HFBVSHK XWK OBLLXAHV SYXS YXK NHHW XNXWKRWHK "
    "NHHV JRZZCWBJXSH SYH KBEHJSBRW RG GLRQHEV SR HXJY RSYHE NT "
    "DHEGREZBWA X MBWK RG KXWJH SYH GREHVS EXWAHEV JRCWSHK SYH KHHE GERZ "
    "X VZXLL DLXWH GLTBWA LRQ ROHE SYH SEHHV ZRVS RG SYH QXSHE RW RCE "
    "DLXWHS BV VXLST XWK RWLT X VZXLL DXES JXW NH CVHK GRE KEBWMBWA SYH "
    "EBOHE GLRRKHK SYH GBHLKV HOHET VDEBWA XWK LHGS NHYBWK EBJY VRBL GRE "
    "SYH GXEZHEV X VSERWA QBWK DCVYHK SYH VXBLNRXS XJERVV SYH LXMH GXVSHE "
    "SYXW XWT RG CV YXK YRDHK SYH ZXEMHS VHLLV GEHVY GECBS GERZ SYH "
    "OXLLHT HOHET GEBKXT ZREWBWA X VBWALH JLRCK JXW QHBAY ZREH SYXW X "
    "YCWKEHK HLHDYXWSV THS BS GLRXSV XNROH CV ORLCWSHHEV JLHXWHK SYH "
    "NHXJY XWK JRLLHJSHK ZREH DLXVSBJ NRSSLHV SYXW XWTRWH YXK HFDHJSHK "
    "HXELT JRZDCSHEV GBLLHK HWSBEH ERRZV XWK QHEH LHVV DRQHEGCL SYXW X "
    "ZRKHEW JXLJCLXSRE KCEBWA SYH HJLBDVH SYH NBEKV VSRDDHK VBWABWA XWK "
    "SYH XBE VCKKHWLT GHLS JRLK SYH DBLRS XWWRCWJHK SYXS QH QRCLK LXWK "
    "HXELT NHJXCVH RG X VSERWA SXBL QBWK VRZH NBEKV JXW VHWVH SYH "
    "ZXAWHSBJ GBHLK RG SYH HXESY XWK CVH BS SR GBWK SYHBE QXT VRCSY "
    "QRLOHV QHEH NERCAYS NXJM SR SYH WXSBRWXL DXEM XWK SYH QYRLH "
    "HJRVTVSHZ VLRQLT JYXWAHK X ZHVVXAH YBKKHW BWVBKH XW REKBWXET LHSSHE "
    "BV ZCJY YXEKHE SR WRSBJH SYXW X JRKHK RWH"
)

# The key found in part 1 (cipher letter -> plain letter).
# Cipher letters I and U never appear in the text, and plain letters J and Z
# never appear either, so those two pairs cannot be determined from this
# text - they are marked with '?'.
TRUE_KEY = dict(zip(
    string.ascii_uppercase,
    "G I U P R X F E ? C D L K B V Q W O T Y ? S N A H M".split(),
))

# English letters from most to least frequent.
ENGLISH_ORDER = "ETAOINSHRDLUCMFWYPVBGKJQXZ"


def decrypt(text, key):
    return "".join(key.get(c, c) for c in text)


def frequency_breaker(text):
    """
    Automatic breaker that uses ONLY the frequency order:
    the most frequent cipher letter is guessed to be E, the second T,
    and so on down ENGLISH_ORDER. Ties are broken alphabetically so the
    result is deterministic. Letters that never appear go last.
    Returns the guessed key (cipher letter -> plain letter).
    """
    counts = Counter(c for c in text if c.isalpha())
    cipher_by_frequency = sorted(
        string.ascii_uppercase, key=lambda c: (-counts[c], c)
    )
    return dict(zip(cipher_by_frequency, ENGLISH_ORDER))


def count_correct(guessed_key):
    """How many of the 24 determinable letters were mapped correctly."""
    return sum(
        1 for cipher, plain in TRUE_KEY.items()
        if plain != "?" and guessed_key[cipher] == plain
    )


def run_experiment(lengths=(100, 250, 500, 1000, 2000)):
    """Run the frequency breaker on prefixes of the ciphertext."""
    results = {}
    for length in lengths:
        guessed = frequency_breaker(CIPHERTEXT[:length])
        results[length] = count_correct(guessed)
    return results


def noise_experiment(trials=30, seed=8):
    """
    Alice's idea: insert one random letter between every two words before
    encrypting. (Here the noise is added to the ciphertext, which has the
    same effect on frequencies: random letters are random either way.)
    Measure how many letters the frequency breaker still gets right,
    averaged over `trials` random insertions, vs. the clean text.
    """
    clean = count_correct(frequency_breaker(CIPHERTEXT))
    rng = random.Random(seed)
    scores = []
    words = CIPHERTEXT.split(" ")
    for _ in range(trials):
        noisy = words[0]
        for word in words[1:]:
            noisy += " " + rng.choice(string.ascii_uppercase) + " " + word
        scores.append(count_correct(frequency_breaker(noisy)))
    return clean, statistics.mean(scores), min(scores), max(scores)


def make_graph(results, path="graph.svg"):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    lengths = sorted(results)
    correct = [results[length] for length in lengths]
    plt.figure(figsize=(8, 5))
    plt.plot(lengths, correct, marker="o", color="steelblue", linewidth=2)
    plt.xlabel("Text length (characters)")
    plt.ylabel("Letters mapped correctly (out of 24)")
    plt.title("Frequency-order breaker: correct letters vs. text length")
    plt.ylim(0, 26)
    plt.grid(alpha=0.3)
    for x, y in zip(lengths, correct):
        plt.annotate(str(y), (x, y), textcoords="offset points",
                     xytext=(0, 8), ha="center")
    plt.tight_layout()
    plt.savefig(path)
    plt.close()


def main():
    print("=== Part 1: decrypted text ===")
    print(decrypt(CIPHERTEXT, TRUE_KEY))
    print()
    print("Key (cipher -> plain):")
    print(" ".join(f"{c}->{TRUE_KEY[c]}" for c in string.ascii_uppercase))
    print()

    print("=== Part 2: frequency-order breaker ===")
    results = run_experiment()
    for length in sorted(results):
        print(f"length {length:>4}: {results[length]} / 24 letters correct")
    make_graph(results)
    print("Graph saved to graph.svg")
    print()

    print("=== Alice's random letters ===")
    clean, mean, low, high = noise_experiment()
    print(f"clean text: {clean} / 24 correct")
    print(f"with a random letter between words: {mean:.1f} / 24 on average "
          f"(min {low}, max {high}, 30 trials)")


if __name__ == "__main__":
    main()
