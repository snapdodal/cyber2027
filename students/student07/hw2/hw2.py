f = open("hw2.txt", encoding="utf-8")
lines = f.readlines()
f.close()

cipher = lines[3].strip()

print(cipher[:100]) 
print(len(cipher))

counts = {}
for ch in cipher:
    if ch ==" ":
        continue
    if ch in counts:
        counts[ch] = counts[ch] + 1
    else:
        counts[ch] = 1

total = sum(counts.values())
print("Total number of characters:", total)

ordered_counts = sorted(counts.items(), key=lambda pair: pair[1], reverse=True)

for letter ,n in ordered:
    percent = n / total * 100
    print(letter, n, round(percent, 1),"%")
    
