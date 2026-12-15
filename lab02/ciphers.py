"""
Лабораторна робота №2. Порівняльний аналіз класичних шифрів (Цезар, Віженер, Атбаш).
Автор: Балакірський Роман Володимирович, група 6.04.122.010.23.3

Підтримуються український (33 літери) та англійський (26 літер) алфавіти;
регістр зберігається, інші символи (пробіли, розділові знаки) не змінюються.

Запуск:
    python ciphers.py                       # повна демонстрація
    python ciphers.py enc caesar "текст"    # шифрування одним алгоритмом
    python ciphers.py dec vigenere "текст"
"""
import sys
from collections import Counter

STUDENT = {"surname": "Балакірський", "name": "Роман", "birth_date": "10.10.2006"}

UA = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"
EN = "abcdefghijklmnopqrstuvwxyz"
ALPHABETS = (UA, EN)

# Частоти літер української мови (%, за корпусом художніх текстів, округлено)
UA_FREQ = {"о": 9.4, "а": 7.2, "н": 6.5, "и": 6.1, "і": 5.8, "в": 5.4, "т": 5.0, "е": 4.9, "р": 4.6,
           "с": 4.3, "к": 3.6, "л": 3.5, "у": 3.5, "д": 3.3, "м": 3.0, "п": 2.8, "з": 2.3, "я": 2.2,
           "ь": 1.7, "г": 1.6, "б": 1.6, "ч": 1.4, "х": 1.2, "й": 1.2, "ц": 1.0, "ж": 0.9, "ш": 0.8,
           "ю": 0.8, "ї": 0.7, "є": 0.4, "щ": 0.4, "ф": 0.2, "ґ": 0.01}


# ------------------------- Генерація ключів з персональних даних -------------------------
def caesar_key_from_birthdate(date: str) -> int:
    """Зсув = сума цифр дати народження. 10.10.2006 -> 1+0+1+0+2+0+0+6 = 10."""
    return sum(int(ch) for ch in date if ch.isdigit())


def vigenere_key_from_surname(surname: str) -> str:
    """Ключ = прізвище у нижньому регістрі, лише літери."""
    return "".join(ch for ch in surname.lower() if ch in UA or ch in EN)


def _alphabet_of(ch: str):
    low = ch.lower()
    for alph in ALPHABETS:
        if low in alph:
            return alph
    return None


def _shift_char(ch: str, shift: int) -> str:
    alph = _alphabet_of(ch)
    if alph is None:
        return ch
    new = alph[(alph.index(ch.lower()) + shift) % len(alph)]
    return new.upper() if ch.isupper() else new


# ------------------------------------- Шифр Цезаря -------------------------------------
def caesar_encrypt(text: str, shift: int) -> str:
    return "".join(_shift_char(ch, shift) for ch in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


# ------------------------------------- Шифр Віженера -----------------------------------
def _vigenere(text: str, key: str, sign: int) -> str:
    result, k = [], 0
    for ch in text:
        alph = _alphabet_of(ch)
        if alph is None:
            result.append(ch)
            continue
        key_ch = key[k % len(key)]
        key_alph = _alphabet_of(key_ch)
        # зсув = позиція літери ключа у ЇЇ алфавіті; ключ просувається лише на літерах тексту
        shift = key_alph.index(key_ch)
        result.append(_shift_char(ch, sign * shift))
        k += 1
    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, +1)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, -1)


# ------------------------------------- Шифр Атбаш --------------------------------------
def atbash(text: str) -> str:
    out = []
    for ch in text:
        alph = _alphabet_of(ch)
        if alph is None:
            out.append(ch)
            continue
        new = alph[len(alph) - 1 - alph.index(ch.lower())]
        out.append(new.upper() if ch.isupper() else new)
    return "".join(out)


# --------------------------------------- Аналіз ----------------------------------------
def letters(text: str) -> str:
    return "".join(ch.lower() for ch in text if _alphabet_of(ch))


def index_of_coincidence(text: str) -> float:
    """Індекс збігу: ~0.055 для української мови, ~0.030 для випадкового тексту (1/33)."""
    t = letters(text)
    n = len(t)
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in Counter(t).values()) / (n * (n - 1))


def chi_squared_ua(text: str) -> float:
    """Наскільки розподіл літер схожий на українську мову (менше = схожіше)."""
    t = [ch for ch in letters(text) if ch in UA]
    n = len(t)
    if n == 0:
        return float("inf")
    counts = Counter(t)
    return sum((counts.get(ch, 0) - n * f / 100) ** 2 / (n * f / 100) for ch, f in UA_FREQ.items())


def caesar_bruteforce(ciphertext: str):
    """Перебір усіх 32 зсувів; кандидати впорядковуються за χ²."""
    results = [(s, caesar_decrypt(ciphertext, s)) for s in range(1, len(UA))]
    return sorted(results, key=lambda r: chi_squared_ua(r[1]))


def frequency_profile(text: str, top: int = 6) -> str:
    t = letters(text)
    return ", ".join(f"{ch}:{c}" for ch, c in Counter(t).most_common(top))


def compare(plaintext: str, caesar_shift: int, vig_key: str) -> list:
    rows = []
    variants = [
        ("Відкритий текст", plaintext, "—", "—"),
        ("Цезар", caesar_encrypt(plaintext, caesar_shift), f"зсув {caesar_shift}", "32 ключі (5 біт)"),
        ("Віженер", vigenere_encrypt(plaintext, vig_key), f"«{vig_key}» ({len(vig_key)} л.)",
         f"33^{len(vig_key)} ≈ 2^{len(vig_key) * 5.04:.0f}"),
        ("Атбаш", atbash(plaintext), "без ключа", "1 (ключа немає)"),
    ]
    for name, ct, key, space in variants:
        rows.append({"name": name, "ct": ct, "key": key, "space": space,
                     "len": len(ct), "ic": index_of_coincidence(ct), "chi": chi_squared_ua(ct)})
    return rows


def demo():
    shift = caesar_key_from_birthdate(STUDENT["birth_date"])
    vkey = vigenere_key_from_surname(STUDENT["surname"])
    print("=" * 74)
    print(" ПОРІВНЯЛЬНИЙ АНАЛІЗ КЛАСИЧНИХ ШИФРІВ")
    print("=" * 74)
    print(f"Ключ Цезаря   = сума цифр дати {STUDENT['birth_date']} = {shift}")
    print(f"Ключ Віженера = прізвище «{vkey}»")
    print()

    print("── 1. Шифрування імені (аналог перевірки на Cryptii) ──")
    for label, text in [("ПІБ (укр.)", "Балакірський Роман"), ("Ім'я (лат.)", "Roman Balakirskyi")]:
        print(f"{label:<12} {text}")
        print(f"  Цезар, зсув 7 : {caesar_encrypt(text, 7)}")
        print(f"  Віженер «{vkey if label.startswith('ПІБ') else 'balakirskyi'}»: "
              f"{vigenere_encrypt(text, vkey if label.startswith('ПІБ') else 'balakirskyi')}")
    print()

    text = "Захист інформації - важлива дисципліна для кожного програміста"
    print("── 2. Порівняння трьох шифрів на власному тексті ──")
    print(f"Текст ({len(text)} символів): {text}\n")
    rows = compare(text, shift, vkey)
    for r in rows:
        print(f"{r['name']:<16}: {r['ct']}")
    print()
    print(f"{'Метод':<16}{'Довжина':>8}{'Індекс збігу':>14}{'χ² (укр.)':>12}   Простір ключів")
    for r in rows:
        print(f"{r['name']:<16}{r['len']:>8}{r['ic']:>14.4f}{r['chi']:>12.1f}   {r['space']}")
    print("Індекс збігу: ~0.055 — мовний текст, ~0.030 — рівномірний (випадковий).")
    print()

    print("── 3. Перевірка розшифрування ──")
    for name, enc, dec in [
        ("Цезар", caesar_encrypt(text, shift), caesar_decrypt(caesar_encrypt(text, shift), shift)),
        ("Віженер", vigenere_encrypt(text, vkey), vigenere_decrypt(vigenere_encrypt(text, vkey), vkey)),
        ("Атбаш", atbash(text), atbash(atbash(text))),
    ]:
        print(f"{name:<8} розшифровано коректно: {'✔' if dec == text else '✘'}")
    print()

    print("── 4. Brute force шифру Цезаря (без знання ключа) ──")
    ct = caesar_encrypt(text, shift)
    print(f"Шифротекст: {ct}")
    ranked = caesar_bruteforce(ct)
    print("Перебрано 32 зсуви; 5 найкращих за χ² (з 32):")
    for s, cand in ranked[:5]:
        print(f"  зсув {s:>2}: {cand[:44]}...  χ²={chi_squared_ua(cand):8.1f}")
    best_s, best = ranked[0]
    print(f"Найкращий кандидат за частотним аналізом: зсув {best_s} → «{best[:40]}...»")
    print(f"Ключ знайдено {'правильно ✔' if best_s == shift else 'неправильно ✘'} серед {len(UA) - 1} варіантів")
    print()

    print("── 5. Частотний аналіз ──")
    print(f"Відкритий текст: {frequency_profile(text)}")
    print(f"Цезар          : {frequency_profile(caesar_encrypt(text, shift))}  ← той самий профіль, зсунутий")
    print(f"Віженер        : {frequency_profile(vigenere_encrypt(text, vkey))}  ← частоти розмиті")


def cli(argv):
    mode, algo, text = argv[0], argv[1], " ".join(argv[2:])
    shift = caesar_key_from_birthdate(STUDENT["birth_date"])
    vkey = vigenere_key_from_surname(STUDENT["surname"])
    table = {
        ("enc", "caesar"): lambda t: caesar_encrypt(t, shift), ("dec", "caesar"): lambda t: caesar_decrypt(t, shift),
        ("enc", "vigenere"): lambda t: vigenere_encrypt(t, vkey), ("dec", "vigenere"): lambda t: vigenere_decrypt(t, vkey),
        ("enc", "atbash"): atbash, ("dec", "atbash"): atbash,
    }
    print(table[(mode, algo)](text))


if __name__ == "__main__":
    if len(sys.argv) >= 4:
        cli(sys.argv[1:])
    else:
        demo()
