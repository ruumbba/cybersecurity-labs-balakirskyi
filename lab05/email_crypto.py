"""
Лабораторна робота №5. Шифратор електронних повідомлень (симетричне шифрування).
Автор: Балакірський Роман Володимирович, група 6.04.122.010.23.3

Алгоритм: AES-256-GCM (автентифіковане шифрування: конфіденційність + цілісність).
Ключ:     PBKDF2-HMAC-SHA256(спільна фраза з персональних даних обох учасників, сіль, 200 000 ітерацій).
Формат пакета (Base64):  "RB1" | сіль (16 Б) | nonce (12 Б) | шифротекст + тег (16 Б)

Залежність: pip install cryptography

Запуск:
    python email_crypto.py demo
    python email_crypto.py encrypt "текст"  -p "фраза"
    python email_crypto.py decrypt "RB1..." -p "фраза"
"""
import argparse
import base64
import hashlib
import os
from email.message import EmailMessage

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

VERSION = b"RB1"
ITERATIONS = 200_000

SENDER = {"name": "Роман Балакірський", "email": "bort0091@gmail.com", "birth_date": "10.10.2006"}
RECIPIENT = {"name": "Одногрупник (демо)", "email": "groupmate.demo@example.com", "birth_date": "01.01.2006"}


def passphrase_from_personal(a: dict, b: dict, secret: str) -> str:
    """Спільна фраза: обидва e-mail (у відсортованому порядку — однаково в обох учасників)
    + секретне слово, яке передається окремим каналом (особисто, в месенджері)."""
    emails = sorted([a["email"].lower(), b["email"].lower()])
    return f"{emails[0]}|{emails[1]}|{secret}"


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """PBKDF2 робить перебір повільним: 200 000 ітерацій HMAC-SHA256 на одну спробу."""
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, ITERATIONS, dklen=32)


def encrypt_message(plaintext: str, passphrase: str, aad: bytes = b"") -> str:
    salt = os.urandom(16)
    nonce = os.urandom(12)                 # унікальний для кожного повідомлення
    key = derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(VERSION + salt + nonce + ct).decode("ascii")


def decrypt_message(packet_b64: str, passphrase: str, aad: bytes = b"") -> str:
    raw = base64.b64decode(packet_b64)
    if raw[:3] != VERSION:
        raise ValueError("Невідомий формат пакета")
    salt, nonce, ct = raw[3:19], raw[19:31], raw[31:]
    key = derive_key(passphrase, salt)
    return AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")   # InvalidTag, якщо ключ хибний / дані змінено


def build_email(sender: dict, recipient: dict, subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"{sender['name']} <{sender['email']}>"
    msg["To"] = f"{recipient['name']} <{recipient['email']}>"
    msg["Subject"] = subject
    msg["Date"] = "Thu, 10 Dec 2026 15:00:00 +0200"
    msg.set_content(body)
    return msg


def wrap(s: str, width: int = 64) -> str:
    return "\n".join("    " + s[i:i + width] for i in range(0, len(s), width))


def demo():
    print("=" * 74)
    print(" ЗАХИЩЕНИЙ EMAIL-ШИФРАТОР  |  AES-256-GCM + PBKDF2")
    print("=" * 74)
    secret = "Kashtan#2006"
    phrase = passphrase_from_personal(SENDER, RECIPIENT, secret)
    print("── 1. Генерація ключа з персональних даних ──")
    print(f"  Відправник: {SENDER['email']}   Отримувач: {RECIPIENT['email']}")
    print(f"  Секретне слово (передано особисто): {secret}")
    print(f"  Фраза: {phrase}")
    salt_demo = bytes(16)
    print(f"  Ключ = PBKDF2-SHA256(фраза, сіль, {ITERATIONS:,} ітерацій) → 256 біт")
    print(f"  (приклад для нульової солі: {derive_key(phrase, salt_demo).hex()[:48]}...)")
    print()

    body = "Привіт! Зустрічаємося завтра о 15:00 біля 3-го корпусу. Пароль від Wi-Fi лабораторії: Lab-122-Secure"
    subject = "Лаба 5"
    aad = subject.encode()      # тема не шифрується, але автентифікується: її підміна буде виявлена
    print("── 2. Шифрування повідомлення у відправника ──")
    print(f"  Відкритий текст: «{body}»")
    packet = encrypt_message(body, phrase, aad)
    print(f"  Зашифрований пакет ({len(packet)} символів Base64):")
    print(wrap(packet))
    packet2 = encrypt_message(body, phrase, aad)
    print(f"  Повторне шифрування того ж тексту: {packet2[:40]}...  (інше — завдяки випадковим солі та nonce)")
    print()

    print("── 3. Лист, що йде через поштовий сервер ──")
    mail = build_email(SENDER, RECIPIENT, subject, "-----BEGIN RB1 MESSAGE-----\n" + packet + "\n-----END RB1 MESSAGE-----")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "encrypted_mail.eml"), "w", encoding="utf-8") as f:
        f.write(mail.as_string())
    for h in ("From", "To", "Subject", "Date"):
        print(f"  {h + ':':<9} {mail[h]}   ← видно серверу")
    print("  Тіло:     -----BEGIN RB1 MESSAGE----- ...   ← серверу видно лише шифротекст")
    print("  Збережено: encrypted_mail.eml")
    print()

    print("── 4. Розшифрування в отримувача ──")
    phrase_b = passphrase_from_personal(RECIPIENT, SENDER, secret)   # той самий ключ на іншому боці
    print(f"  Фраза отримувача збігається: {'✔' if phrase_b == phrase else '✘'}")
    print(f"  Розшифровано: «{decrypt_message(packet, phrase_b, aad)}»")
    print()

    print("── 5. Атаки ──")
    tests = [
        ("Невірне секретне слово", lambda: decrypt_message(packet, passphrase_from_personal(SENDER, RECIPIENT, "kashtan2006"), aad)),
        ("Змінено 1 байт шифротексту", lambda: decrypt_message(flip_byte(packet, 50), phrase_b, aad)),
        ("Підмінено тему листа", lambda: decrypt_message(packet, phrase_b, "Терміново!".encode())),
    ]
    for name, fn in tests:
        try:
            fn()
            print(f"  {name:<30} → розшифровано ✘ (не мало статися)")
        except InvalidTag:
            print(f"  {name:<30} → відхилено: тег автентичності не збігся ✔")
    import time
    t = time.perf_counter(); derive_key(phrase, salt_demo); dt = time.perf_counter() - t
    print(f"  Вартість однієї спроби підбору фрази: {dt * 1000:.0f} мс → ~{1 / dt:.0f} спроб/с на ядро")


def flip_byte(packet_b64: str, pos: int) -> str:
    raw = bytearray(base64.b64decode(packet_b64))
    raw[pos] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


def main():
    ap = argparse.ArgumentParser(description="Email-шифратор AES-256-GCM")
    ap.add_argument("mode", nargs="?", default="demo", choices=["demo", "encrypt", "decrypt"])
    ap.add_argument("text", nargs="?")
    ap.add_argument("-p", "--passphrase")
    a = ap.parse_args()
    if a.mode == "encrypt":
        print(encrypt_message(a.text, a.passphrase))
    elif a.mode == "decrypt":
        print(decrypt_message(a.text, a.passphrase))
    else:
        demo()


if __name__ == "__main__":
    main()
