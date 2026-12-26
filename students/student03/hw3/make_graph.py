import random
from pathlib import Path
import matplotlib.pyplot as plt
from solution import load_ciphertext, encrypt, find_repeats, break_cipher


def main():
    hw_dir = Path(__file__).resolve().parent
    ciphertext = load_ciphertext(hw_dir / "hw3.txt")
    _, plaintext = break_cipher(ciphertext)

    rng = random.Random(2027)
    key_lengths = [5, 20, 100, len(plaintext)]
    repeat_counts = []
    success_labels = []

    for length in key_lengths:
        key = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(length))
        new_cipher = encrypt(plaintext, key)
        repeats = find_repeats(new_cipher, 3)

        # מספר הרצפים הייחודיים באורך 3 שמופיעים פעמיים או יותר
        repeat_counts.append(len(repeats))

        _, recovered_plain = break_cipher(new_cipher)
        succeeded = (recovered_plain == plaintext)
        success_labels.append("Succeeded" if succeeded else "Failed")

    labels = [f"Len {l}\n({s})" for l, s in zip(key_lengths, success_labels)]
    colors = ["#2e7d32" if s == "Succeeded" else "#c62828" for s in success_labels]

    plt.figure(figsize=(8, 5))
    bars = plt.bar(labels, repeat_counts, color=colors, width=0.5)
    plt.title("Repeating 3-Grams & break_cipher Success by Key Length (student03)")
    plt.xlabel("Random Key Length & Attack Result")
    plt.ylabel("Number of Distinct Repeating 3-Grams")
    plt.grid(axis="y", linestyle="--", alpha=0.5)

    for bar, count in zip(bars, repeat_counts):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 4,
            str(count),
            ha="center",
            va="bottom",
            fontweight="bold",
        )

    plt.tight_layout()
    output_path = hw_dir / "experiment.png"
    plt.savefig(output_path, dpi=150)
    print(f"Saved graph to {output_path}")


if __name__ == "__main__":
    main()
