"""
Лабораторна робота №4. Спрощена система цифрових підписів.
Автор: Балакірський Роман Володимирович, група 6.04.122.010.23.3

Реалізовано дві схеми:
  1) "Методична" спрощена схема (XOR + множення) — щоб показати, ЧОМУ вона не є асиметричною;
  2) Навчальний RSA-підпис ("textbook RSA" над SHA-256) з ключами, детерміновано
     згенерованими з персональних даних. Математика реалізована вручну
     (тест Міллера–Рабіна, розширений алгоритм Евкліда, модульне піднесення до степеня).

УВАГА: ключі з персональних даних — лише для демонстрації. Реальні ключі генеруються
з криптографічно стійкого генератора випадкових чисел (GPG, OpenSSL).

Запуск:
    python signature.py demo
    python signature.py keygen
    python signature.py sign   <файл>
    python signature.py verify <файл> <файл.sig>
"""
import hashlib
import json
import os
import sys

STUDENT = {"surname": "Балакірський", "name": "Роман", "birth_date": "10.10.2006"}
SECRET_WORD = "kashtan"          # секретне слово (у реальній роботі — не публікувати!)

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(HERE, "keys")


# =============================== Математика ===============================
def sha256_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Тест Міллера–Рабіна з детермінованими основами (досить для навчальних цілей)."""
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for i in range(rounds):
        a = 2 + sha256_int(f"{n}:{i}".encode()) % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime_from_seed(seed: str, bits: int) -> int:
    """Детермінований пошук простого числа: розширюємо seed хешем до потрібної довжини."""
    counter = 0
    while True:
        material = b""
        block = 0
        while len(material) * 8 < bits:
            material += hashlib.sha256(f"{seed}|{counter}|{block}".encode()).digest()
            block += 1
        candidate = int.from_bytes(material, "big") >> (len(material) * 8 - bits)
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1   # потрібна довжина + непарність
        if is_probable_prime(candidate):
            return candidate
        counter += 1


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("оберненого елемента не існує")
    return x % m


# ======================= Схема 1: "методична" (НЕбезпечна) =======================
P_SIMPLE = 1000007


def simple_keys():
    priv = sha256_int(f"{STUDENT['surname']}{STUDENT['birth_date'].replace('.', '')}{SECRET_WORD}".encode()) % P_SIMPLE
    pub = priv * 7 % P_SIMPLE
    return priv, pub


def simple_sign(doc: bytes, priv: int) -> int:
    return sha256_int(doc) ^ priv


def simple_verify_with_private(doc: bytes, sig: int, priv: int) -> bool:
    return sig ^ priv == sha256_int(doc)


# ============================ Схема 2: навчальний RSA ============================
def rsa_keygen(bits: int = 1024) -> dict:
    seed = f"{STUDENT['surname']}|{STUDENT['name']}|{STUDENT['birth_date']}|{SECRET_WORD}"
    p = prime_from_seed(seed + "|p", bits // 2)
    q = prime_from_seed(seed + "|q", bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = modinv(e, phi)
    return {"public": {"n": n, "e": e}, "private": {"n": n, "d": d, "p": p, "q": q}}


def rsa_sign(doc: bytes, private: dict) -> int:
    h = sha256_int(doc)                         # 1) хеш документа
    return pow(h, private["d"], private["n"])   # 2) s = h^d mod n  ("шифрування" хешу приватним ключем)


def rsa_verify(doc: bytes, signature: int, public: dict) -> bool:
    recovered = pow(signature, public["e"], public["n"])   # h' = s^e mod n
    return recovered == sha256_int(doc)                     # порівнюємо з хешем поточного документа


# ================================= Файлові операції =================================
def save_keys(keys: dict):
    os.makedirs(KEYS, exist_ok=True)
    with open(os.path.join(KEYS, "public.key"), "w") as f:
        json.dump({k: hex(v) for k, v in keys["public"].items()}, f, indent=2)
    with open(os.path.join(KEYS, "private.key"), "w") as f:
        json.dump({k: hex(v) for k, v in keys["private"].items()}, f, indent=2)


def load_key(name: str) -> dict:
    with open(os.path.join(KEYS, name)) as f:
        return {k: int(v, 16) for k, v in json.load(f).items()}


def sign_file(path: str) -> str:
    with open(path, "rb") as f:
        sig = rsa_sign(f.read(), load_key("private.key"))
    sig_path = path + ".sig"
    with open(sig_path, "w") as f:
        f.write(hex(sig))
    return sig_path


def verify_file(path: str, sig_path: str) -> bool:
    with open(path, "rb") as f:
        doc = f.read()
    with open(sig_path) as f:
        sig = int(f.read().strip(), 16)
    return rsa_verify(doc, sig, load_key("public.key"))


def verdict(ok: bool) -> str:
    return "Підпис ДІЙСНИЙ ✔" if ok else "Підпис ПІДРОБЛЕНИЙ / документ змінено ✘"


def short(x: int, n: int = 24) -> str:
    h = hex(x)
    return h if len(h) <= n + 6 else f"{h[:n]}…({x.bit_length()} біт)"


def demo():
    docs = os.path.join(HERE, "documents")
    os.makedirs(docs, exist_ok=True)
    doc_path = os.path.join(docs, "resume_Balakirskyi.txt")
    with open(doc_path, "w", encoding="utf-8") as f:
        f.write("РЕЗЮМЕ\nБалакірський Роман Володимирович\nДата народження: 10.10.2006\n"
                "Освіта: бакалавр, 122 Комп'ютерні науки (4 курс)\n"
                "Навички: Python, C++, SQL, Git, основи кібербезпеки\n")

    print("=" * 74)
    print(" СИСТЕМА ЦИФРОВИХ ПІДПИСІВ  |  власник ключів: Балакірський Роман")
    print("=" * 74)

    print("── 1. Спрощена схема з методички та її вразливість ──")
    priv, pub = simple_keys()
    print(f"  Приватний ключ = hash(«Балакірський»+«10102006»+секрет) mod 1000007 = {priv}")
    print(f"  Публічний ключ = приватний·7 mod 1000007 = {pub}")
    with open(doc_path, "rb") as f:
        doc = f.read()
    sig = simple_sign(doc, priv)
    print(f"  Підпис = SHA256(док) XOR приватний = {short(sig)}")
    inv7 = modinv(7, P_SIMPLE)
    recovered = pub * inv7 % P_SIMPLE
    print(f"  Атака: приватний = публічний · 7⁻¹ mod p = {pub}·{inv7} mod p = {recovered}"
          f"  → {'ключ ВІДНОВЛЕНО ✘' if recovered == priv else 'не вдалося'}")
    forged_doc = doc.replace(b"Python", b"Java  ")
    forged_sig = simple_sign(forged_doc, recovered)
    print(f"  Зловмисник підписав змінений документ: перевірка → "
          f"{verdict(simple_verify_with_private(forged_doc, forged_sig, priv))}")
    print("  Висновок: схема симетрична (для перевірки потрібен приватний ключ),"
          "\n  а приватний ключ тривіально виводиться з публічного. Потрібна одностороння функція → RSA.")
    print()

    print("── 2. Генерація пари ключів RSA-1024 з персональних даних ──")
    keys = rsa_keygen()
    save_keys(keys)
    pk, sk = keys["public"], keys["private"]
    print(f"  p = {short(sk['p'])}")
    print(f"  q = {short(sk['q'])}")
    print(f"  n = p·q = {short(pk['n'])}")
    print(f"  e = {pk['e']}   d = e⁻¹ mod φ(n) = {short(sk['d'])}")
    print(f"  Перевірка e·d mod φ(n) = {pk['e'] * sk['d'] % ((sk['p'] - 1) * (sk['q'] - 1))}")
    print("  Збережено: keys/public.key, keys/private.key")
    print()

    print("── 3. Підписання документа ──")
    h = sha256_int(doc)
    print(f"  Документ: documents/resume_Balakirskyi.txt ({len(doc)} байт)")
    print(f"  SHA-256:  {h:064x}")
    sig_path = sign_file(doc_path)
    with open(sig_path) as f:
        s = int(f.read(), 16)
    print(f"  Підпис s = h^d mod n = {short(s, 40)}")
    print(f"  Збережено: documents/resume_Balakirskyi.txt.sig")
    print(f"  Перевірка публічним ключем: s^e mod n == SHA-256 → {verdict(verify_file(doc_path, sig_path))}")
    print()

    print("── 4. Тестування підробок ──")
    tampered = os.path.join(docs, "resume_Balakirskyi_TAMPERED.txt")
    with open(tampered, "w", encoding="utf-8") as f:
        f.write(doc.decode("utf-8").replace("бакалавр", "магістр "))
    print(f"  а) Змінено одне слово («бакалавр» → «магістр»): {verdict(verify_file(tampered, sig_path))}")
    print(f"     SHA-256 зміненого: {sha256_int(open(tampered, 'rb').read()):064x}")
    fake_sig = pow(sha256_int(open(tampered, "rb").read()), 3, pk["n"])
    print(f"  б) Підпис підібрано без приватного ключа (h^3 mod n): {verdict(rsa_verify(open(tampered, 'rb').read(), fake_sig, pk))}")
    other = rsa_keygen_other()
    s_other = rsa_sign(doc, other["private"])
    print(f"  в) Документ підписано ЧУЖИМ приватним ключем: {verdict(rsa_verify(doc, s_other, pk))}")
    print(f"  г) Оригінальний документ з оригінальним підписом: {verdict(verify_file(doc_path, sig_path))}")


def rsa_keygen_other():
    """Ключі "зловмисника" для тесту в)."""
    seed = "attacker|random"
    p, q = prime_from_seed(seed + "p", 512), prime_from_seed(seed + "q", 512)
    n, phi = p * q, (p - 1) * (q - 1)
    return {"private": {"n": n, "d": modinv(65537, phi)}}


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] == "demo":
        demo()
    elif args[0] == "keygen":
        save_keys(rsa_keygen()); print("Ключі збережено в keys/")
    elif args[0] == "sign":
        print("Підпис:", sign_file(args[1]))
    elif args[0] == "verify":
        print(verdict(verify_file(args[1], args[2])))
