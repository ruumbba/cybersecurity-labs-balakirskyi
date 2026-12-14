"""
Лабораторна робота №1. Аналізатор безпеки паролів з урахуванням персональних даних.
Автор: Балакірський Роман Володимирович, група 6.04.122.010.23.3

Запуск:
    python password_analyzer.py            # демонстрація на 6 тестових паролях
    python password_analyzer.py -i         # інтерактивний режим (пароль вводиться приховано)
"""
import argparse
import getpass
import math
import re

# ---------------- Персональні дані студента ----------------
STUDENT = {
    "surname": "Балакірський",
    "name": "Роман",
    "patronymic": "Володимирович",
    "birth_date": "10.10.2006",
    "student_id": "XA14358371",
    "email": "bort0091@gmail.com",
}

# Транслітерація за постановою КМУ №55 (спрощено) — щоб знаходити "roman", "balakirskyi" у латинських паролях
TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d", "е": "e", "є": "ie", "ж": "zh",
    "з": "z", "и": "y", "і": "i", "ї": "i", "й": "i", "к": "k", "л": "l", "м": "m", "н": "n",
    "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "shch", "ь": "", "ю": "iu", "я": "ia", "'": "",
}

# Зворотна "leet"-заміна: p@ssw0rd -> password
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

# Невеликий словник найпоширеніших паролів і слів (у реальній системі — rockyou / HIBP Pwned Passwords)
COMMON_WORDS = {
    "password", "qwerty", "admin", "welcome", "letmein", "dragon", "monkey", "football", "iloveyou",
    "login", "master", "hello", "freedom", "whatever", "sunshine", "princess", "secret", "parol",
    "ukraine", "kyiv", "love", "user", "test", "root", "pass", "abc", "qwertyuiop", "zaq", "asdf",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "йцукенгшщзхї", "фівапролджє"]


def translit(text: str) -> str:
    return "".join(TRANSLIT.get(ch, ch) for ch in text.lower())


def personal_tokens(data: dict) -> dict:
    """Формує множину "особистих" фрагментів, які не повинні з'являтися в паролі."""
    d, m, y = data["birth_date"].split(".")
    tokens = {}
    labels = {"surname": "прізвище", "name": "ім'я", "patronymic": "по батькові"}
    for key in ("surname", "name", "patronymic"):
        word = data[key].lower()
        lat = translit(word)
        for variant in {word, lat, lat[:4], word[:4]}:
            if len(variant) >= 3:
                tokens[variant] = labels[key]
    # популярні варіанти транслітерації прізвища
    tokens["balakirskiy"] = tokens["balakirsky"] = "прізвище"
    for value, label in [
        (y, "рік народження"), (y[2:] + d, "рік+день"), (d + m, "день+місяць"), (d + m + y, "повна дата"),
        (d + m + y[2:], "дата ДДММРР"), (y + m + d, "дата РРРРММДД"),
    ]:
        tokens[value] = label
    login = data["email"].split("@")[0].lower()
    tokens[login] = "логін e-mail"
    tokens[re.sub(r"\d", "", login)] = "логін e-mail (без цифр)"
    digits_id = re.sub(r"\D", "", data["student_id"])
    tokens[digits_id] = "номер студентського квитка"
    tokens[digits_id[-4:]] = "останні 4 цифри квитка"
    return {k: v for k, v in tokens.items() if len(k) >= 3}


def find_personal(password: str, data: dict) -> list:
    pw = password.lower()
    stripped = re.sub(r"[^\wа-яіїєґ]", "", pw)          # 10.10.06 -> 101006
    candidates = {pw, stripped, pw.translate(LEET), stripped.translate(LEET), translit(pw)}
    found = set()
    for token, label in personal_tokens(data).items():
        if any(token in c for c in candidates):
            found.add((token, label))
    # прибираємо фрагменти, що є частиною довшого знайденого (roma ⊂ roman)
    found = {(t, l) for t, l in found if not any(t != t2 and t in t2 for t2, _ in found)}
    return sorted(found, key=lambda t: -len(t[0]))


def char_classes(password: str) -> dict:
    return {
        "малі літери": bool(re.search(r"[a-zа-яіїєґ]", password)),
        "великі літери": bool(re.search(r"[A-ZА-ЯІЇЄҐ]", password)),
        "цифри": bool(re.search(r"\d", password)),
        "спецсимволи": bool(re.search(r"[^\w]", password)),
    }


def pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[а-яіїєґ]", password): pool += 33
    if re.search(r"[А-ЯІЇЄҐ]", password): pool += 33
    if re.search(r"\d", password): pool += 10
    if re.search(r"[^\w]", password): pool += 32
    return max(pool, 1)


def find_patterns(password: str) -> list:
    issues = []
    low = password.lower()
    if re.search(r"(.)\1{2,}", password):
        issues.append("повтор одного символу 3+ рази")
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            if row[i:i + 4] in low or row[i:i + 4][::-1] in low:
                issues.append(f"клавіатурна послідовність «{row[i:i + 4]}»")
                break
    for i in range(len(low) - 2):
        a, b, c = low[i:i + 3]
        if a.isalnum() and ord(b) - ord(a) == 1 and ord(c) - ord(b) == 1:
            issues.append(f"алфавітна/цифрова послідовність «{low[i:i + 3]}»")
            break
    clean = re.sub(r"[^a-z]", "", low.translate(LEET))
    for word in sorted(COMMON_WORDS, key=len, reverse=True):
        if len(word) >= 4 and word in clean:
            issues.append(f"словникове слово «{word}»")
            break
    return issues


def analyze(password: str, data: dict = STUDENT) -> dict:
    personal = find_personal(password, data)
    classes = char_classes(password)
    patterns = find_patterns(password)
    entropy = len(password) * math.log2(pool_size(password))

    # Бальна система: 0..10 => фінальна оцінка 1..10
    score = 0.0
    score += min(len(password), 16) / 16 * 4          # довжина: до 4 балів
    score += sum(classes.values()) * 0.75              # різноманітність: до 3 балів
    score += min(entropy, 80) / 80 * 3                 # ентропія: до 3 балів
    score -= 2.5 * len(personal) ** 0.5 if personal else 0   # особисті дані — найбільший штраф
    score -= 1.5 * len(patterns)
    if personal:
        score = min(score, 4)   # пароль з особистими даними не може бути "надійним": його вгадують цільовим словником
    score = max(1, min(10, round(score)))

    recs = []
    if personal:
        recs.append("Приберіть особисті дані (" + ", ".join(sorted({l for _, l in personal})) + ") — їх легко дізнатися з соцмереж.")
    if len(password) < 12:
        recs.append(f"Збільшіть довжину до 12–16+ символів (зараз {len(password)}).")
    for name, present in classes.items():
        if not present:
            recs.append(f"Додайте {name}.")
    if patterns:
        recs.append("Уникайте шаблонів: " + "; ".join(patterns) + ".")
    if score <= 6:
        recs.append("Скористайтеся фразою-паролем з 4–5 випадкових слів або менеджером паролів (Bitwarden, KeePassXC).")
    if not recs:
        recs.append("Пароль надійний. Не використовуйте його повторно на інших сайтах і ввімкніть 2FA.")

    level = "КРИТИЧНО СЛАБКИЙ" if score <= 3 else "СЛАБКИЙ" if score <= 5 else "СЕРЕДНІЙ" if score <= 7 else "НАДІЙНИЙ"
    return {"password": password, "length": len(password), "classes": classes, "entropy": entropy,
            "personal": personal, "patterns": patterns, "score": score, "level": level, "recommendations": recs}


def print_report(r: dict, show_password: bool = True) -> None:
    shown = r["password"] if show_password else "*" * r["length"]
    bar = "█" * r["score"] + "░" * (10 - r["score"])
    print(f"Пароль: {shown}")
    print(f"  Довжина: {r['length']}   Ентропія (оцінка): {r['entropy']:.1f} біт")
    print("  Класи символів: " + ", ".join(f"{k} {'✔' if v else '✘'}" for k, v in r["classes"].items()))
    if r["personal"]:
        print("  ⚠ Особисті дані: " + "; ".join(f"«{t}» → {l}" for t, l in r["personal"][:4]))
    if r["patterns"]:
        print("  ⚠ Шаблони: " + "; ".join(r["patterns"]))
    print(f"  Оцінка: {bar} {r['score']}/10 — {r['level']}")
    print("  Рекомендації:")
    for rec in r["recommendations"]:
        print(f"    • {rec}")
    print()


DEMO_PASSWORDS = [
    "roman2006",
    "Balakirskyi1010",
    "R0man10.10.06",
    "bort0091",
    "Roma_Balak!2006",
    "Ozero-Ptakh-Kaktus-Mayak-73",
]


def main():
    parser = argparse.ArgumentParser(description="Аналізатор безпеки паролів")
    parser.add_argument("-i", "--interactive", action="store_true", help="інтерактивний режим")
    args = parser.parse_args()

    print("=" * 72)
    print(" АНАЛІЗАТОР БЕЗПЕКИ ПАРОЛІВ  |  користувач: "
          f"{STUDENT['surname']} {STUDENT['name']}, {STUDENT['birth_date']}")
    print("=" * 72)
    if args.interactive:
        while True:
            pw = getpass.getpass("Введіть пароль (порожній рядок — вихід): ")
            if not pw:
                break
            print_report(analyze(pw), show_password=False)
        return

    results = [analyze(p) for p in DEMO_PASSWORDS]
    for r in results:
        print_report(r)
    print("ПІДСУМКОВА ТАБЛИЦЯ")
    print(f"{'Пароль':<30}{'Довж.':>6}{'Ентр.':>8}{'Особ.дані':>11}{'Оцінка':>8}")
    for r in results:
        print(f"{r['password']:<30}{r['length']:>6}{r['entropy']:>8.1f}{len(r['personal']):>11}{r['score']:>6}/10")


if __name__ == "__main__":
    main()
