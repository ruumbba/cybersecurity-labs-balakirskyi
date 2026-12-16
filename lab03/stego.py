"""
Лабораторна робота №3. LSB-стеганографія: приховування тексту в зображенні.
Автор: Балакірський Роман Володимирович, група 6.04.122.010.23.3

Готові бібліотеки стеганографії НЕ використовуються: Pillow лише читає/записує пікселі,
вся логіка вбудовування бітів реалізована вручну.

Формат вбудованих даних (біти пишуться у молодший біт каналів R, G, B по черзі):
    MAGIC "RB" (2 байти) | прапорець шифрування (1 байт) | довжина N (4 байти, big-endian) | N байт повідомлення

Запуск:
    python stego.py demo                                  # повна демонстрація
    python stego.py hide cover.png stego.png "текст" [-k ключ]
    python stego.py extract stego.png [-k ключ]
"""
import argparse
import hashlib
import math
import os
import struct

from PIL import Image

MAGIC = b"RB"                  # маркер початку: ініціали Roman Balakirskyi
HEADER_LEN = len(MAGIC) + 1 + 4

STUDENT_SECRET = "Балакірський Роман Володимирович, 10.10.2006"


# ----------------------------- допоміжні перетворення -----------------------------
def text_to_bits(data: bytes) -> list:
    """b'R' (0x52) -> [0,1,0,1,0,0,1,0] — старший біт першим."""
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def bits_to_bytes(bits: list) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[i:i + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def keystream_xor(data: bytes, key: str) -> bytes:
    """Додаткове шифрування перед приховуванням: XOR з потоком SHA-256(key || лічильник)."""
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(f"{key}|{counter}".encode()).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def pixels(img: Image.Image) -> list:
    """Список пікселів (R, G, B)."""
    raw = img.convert("RGB").tobytes()
    return [tuple(raw[i:i + 3]) for i in range(0, len(raw), 3)]


def capacity_bytes(img: Image.Image) -> int:
    return img.width * img.height * 3 // 8 - HEADER_LEN


# ---------------------------------- основні функції ----------------------------------
def hide_message(cover_path: str, out_path: str, message: str, key: str = None) -> dict:
    img = Image.open(cover_path).convert("RGB")
    payload = message.encode("utf-8")
    if key:
        payload = keystream_xor(payload, key)
    packet = MAGIC + bytes([1 if key else 0]) + struct.pack(">I", len(payload)) + payload
    bits = text_to_bits(packet)
    if len(bits) > img.width * img.height * 3:
        raise ValueError(f"Повідомлення завелике: {len(payload)} Б, ємність {capacity_bytes(img)} Б")

    flat = bytearray(img.tobytes())                  # R,G,B,R,G,B,... по рядках зліва направо
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0b11111110) | bit       # обнуляємо молодший біт і записуємо біт повідомлення
    out = Image.frombytes("RGB", img.size, bytes(flat))
    out.save(out_path, format="PNG")                 # тільки формат без втрат! JPEG знищить LSB
    return {"bits": len(bits), "bytes": len(packet), "capacity": capacity_bytes(img)}


def extract_message(stego_path: str, key: str = None) -> str:
    img = Image.open(stego_path).convert("RGB")
    flat = img.tobytes()

    def read_bytes(start_byte: int, count: int) -> bytes:
        bits = [flat[i] & 1 for i in range(start_byte * 8, (start_byte + count) * 8)]
        return bits_to_bytes(bits)

    header = read_bytes(0, HEADER_LEN)
    if header[:2] != MAGIC:
        raise ValueError("Приховане повідомлення не знайдено (немає маркера RB)")
    encrypted = header[2] == 1
    length = struct.unpack(">I", header[3:7])[0]
    payload = read_bytes(HEADER_LEN, length)
    if encrypted:
        if not key:
            return f"[зашифровано, потрібен ключ] {payload[:24].hex()}..."
        payload = keystream_xor(payload, key)
    return payload.decode("utf-8", errors="replace")


# ------------------------------------- аналіз -------------------------------------
def compare_images(a_path: str, b_path: str, diff_path: str = None) -> dict:
    a = Image.open(a_path).convert("RGB")
    b = Image.open(b_path).convert("RGB")
    pa, pb = pixels(a), pixels(b)
    changed_px = 0
    per_channel = [0, 0, 0]
    max_delta = 0
    mse = 0.0
    diff = Image.new("RGB", a.size)
    diff_px = []
    for x, y in zip(pa, pb):
        d = [abs(x[i] - y[i]) for i in range(3)]
        if any(d):
            changed_px += 1
            diff_px.append((255, 40, 40))
        else:
            diff_px.append((x[0] // 4, x[1] // 4, x[2] // 4))
        for i in range(3):
            if d[i]:
                per_channel[i] += 1
            mse += d[i] ** 2
        max_delta = max(max_delta, *d)
    total = len(pa)
    mse /= total * 3
    psnr = float("inf") if mse == 0 else 10 * math.log10(255 ** 2 / mse)
    if diff_path:
        diff.putdata(diff_px)
        diff.save(diff_path)
    return {"total": total, "changed": changed_px, "pct": 100 * changed_px / total,
            "per_channel": per_channel, "max_delta": max_delta, "mse": mse, "psnr": psnr,
            "size_a": os.path.getsize(a_path), "size_b": os.path.getsize(b_path)}


def lsb_plane(path: str, out_path: str, amplify: bool = True) -> None:
    """Візуалізація молодших бітів каналу R (метод візуальної стегоаналітики)."""
    img = Image.open(path).convert("RGB")
    out = Image.new("L", img.size)
    out.putdata([255 if px[0] & 1 else 0 for px in pixels(img)])
    out.save(out_path)


def chi_square_lsb(path: str, region_px: int = 4000) -> float:
    """Тест χ² (Westfeld–Pfitzmann) на початку зображення: ймовірність наявності LSB-вбудовування.
    Порівнює частоти пар значень (2k, 2k+1): при вбудовуванні вони вирівнюються."""
    img = Image.open(path).convert("RGB")
    flat = img.tobytes()[:region_px * 3]
    hist = [0] * 256
    for v in flat:
        hist[v] += 1
    chi, dof = 0.0, 0
    for k in range(128):
        expected = (hist[2 * k] + hist[2 * k + 1]) / 2
        if expected > 5:
            chi += (hist[2 * k] - expected) ** 2 / expected
            dof += 1
    if dof == 0:
        return 0.0
    # апроксимація p-value через перетворення Вілсона–Гілферті
    z = ((chi / dof) ** (1 / 3) - (1 - 2 / (9 * dof))) / math.sqrt(2 / (9 * dof))
    return 1 - 0.5 * (1 + math.erf(z / math.sqrt(2)))


def make_cover(path: str, w: int = 640, h: int = 427) -> None:
    """Генерує "фото" пейзажу з шумом, щоб не публікувати справжні фотографії."""
    import random
    rnd = random.Random(14358371)     # seed = цифри студентського квитка XA14358371
    img = Image.new("RGB", (w, h))
    px = img.load()
    ridge = [h * 0.55 + 40 * math.sin(x / 70) + 25 * math.sin(x / 23 + 1) for x in range(w)]
    ridge2 = [h * 0.68 + 30 * math.sin(x / 50 + 2) + 12 * math.sin(x / 11) for x in range(w)]
    for y in range(h):
        for x in range(w):
            n = rnd.randint(-6, 6)
            if y < ridge[x]:
                t = y / h
                r, g, b = 255 - 120 * t, 170 + 30 * t, 120 + 120 * t
                d = math.hypot(x - 470, y - 120)
                if d < 45:
                    r, g, b = 255, 236, 180
                elif d < 110:
                    k = (110 - d) / 65
                    r, g, b = r + 40 * k, g + 30 * k, b
            elif y < ridge2[x]:
                r, g, b = 70, 80 + (y - ridge[x]) * 0.4, 110
            else:
                r, g, b = 40 + (y % 7), 90 + (h - y) * 0.2, 50
            px[x, y] = tuple(max(0, min(255, int(c + n))) for c in (r, g, b))
    img.save(path)


def exif_demo(folder: str) -> list:
    """Створює JPEG з EXIF-тегами (як у фото зі смартфона), читає їх і очищує."""
    from PIL.ExifTags import TAGS, GPSTAGS
    src = Image.open(os.path.join(folder, "cover.png")).convert("RGB")
    exif = Image.Exif()
    exif[0x010F] = "Samsung"                 # Make
    exif[0x0110] = "Galaxy A54 5G"           # Model
    exif[0x0132] = "2026:11:28 14:32:07"     # DateTime
    exif[0x013B] = "Roman Balakirskyi"       # Artist
    exif[0x0131] = "A546BXXU5CXK1"           # Software
    gps = {1: "N", 2: (50.0, 27.0, 1.2), 3: "E", 4: (30.0, 31.0, 22.8)}   # приблизно Київ
    exif[0x8825] = gps
    photo = os.path.join(folder, "photo_with_exif.jpg")
    src.save(photo, exif=exif, quality=92)

    lines = []
    read = Image.open(photo).getexif()
    for tag, val in read.items():
        if tag == 0x8825:
            continue
        lines.append(f"  {TAGS.get(tag, tag):<10}: {val}")
    g = read.get_ifd(0x8825)
    if g:
        lat = g[2][0] + g[2][1] / 60 + g[2][2] / 3600
        lon = g[4][0] + g[4][1] / 60 + g[4][2] / 3600
        lines.append(f"  GPS       : {lat:.5f}° {g[1]}, {lon:.5f}° {g[3]}  ← точне місце зйомки!")

    clean = os.path.join(folder, "photo_clean.jpg")
    Image.open(photo).save(clean, quality=92)        # без параметра exif метадані не копіюються
    lines.append(f"  Після очищення: {len(Image.open(clean).getexif())} EXIF-тегів")
    return lines


def demo():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "results")
    os.makedirs(out, exist_ok=True)
    cover = os.path.join(out, "cover.png")
    stego = os.path.join(out, "stego.png")
    stego_enc = os.path.join(out, "stego_encrypted.png")
    if not os.path.exists(cover):
        make_cover(cover)

    message = "Балакірський Роман Володимирович, 10.10.2006"
    print("=" * 72)
    print(" LSB-СТЕГАНОГРАФІЯ  |  власна реалізація без бібліотек стеганографії")
    print("=" * 72)

    print("── Етап 1. Як текст стає бітами ──")
    sample = "Ро"
    for ch in sample:
        enc = ch.encode("utf-8")
        print(f"  '{ch}' → UTF-8 {enc.hex(' ')} → " + " ".join(f"{b:08b}" for b in enc))
    img = Image.open(cover).convert("RGB")
    first = pixels(img)[:3]
    print(f"  Перші 3 пікселі контейнера: {first}")
    bits = text_to_bits(MAGIC)[:9]
    flat = [c for p in first for c in p][:9]
    print("  Заміна молодших бітів (перші 9 каналів, маркер «RB»):")
    for v, b in zip(flat, bits):
        nv = (v & 0xFE) | b
        print(f"    {v:3d} = {v:08b} → біт {b} → {nv:08b} = {nv:3d}  (Δ={nv - v:+d})")
    print()

    print("── Етап 2–3. hide_message() / extract_message() на персональних даних ──")
    info = hide_message(cover, stego, message)
    print(f"  Повідомлення: «{message}»")
    print(f"  Вбудовано {info['bytes']} байт = {info['bits']} біт; ємність контейнера {info['capacity']:,} байт")
    extracted = extract_message(stego)
    print(f"  Витягнуто:    «{extracted}»   цілісність: {'✔' if extracted == message else '✘'}")
    key = "Roman10102006"
    hide_message(cover, stego_enc, message, key=key)
    print(f"  З шифруванням (ключ «{key}»):")
    print(f"    без ключа  → {extract_message(stego_enc)}")
    print(f"    з ключем   → «{extract_message(stego_enc, key)}»")
    try:
        extract_message(cover)
    except ValueError as e:
        print(f"  Оригінал без даних → {e}")
    print()

    print("── Етап 4. Аналіз змін у зображенні ──")
    c = compare_images(cover, stego, os.path.join(out, "diff_map.png"))
    print(f"  Розмір зображення: {img.width}×{img.height} = {c['total']:,} пікселів")
    print(f"  Змінено пікселів: {c['changed']} ({c['pct']:.4f}%)")
    print(f"  Змінено по каналах R/G/B: {c['per_channel'][0]} / {c['per_channel'][1]} / {c['per_channel'][2]}")
    print(f"  Максимальна зміна значення каналу: {c['max_delta']} (з 255)")
    print(f"  MSE = {c['mse']:.6f},  PSNR = {c['psnr']:.1f} дБ  (>40 дБ — оку непомітно)")
    print(f"  Розмір файлу: {c['size_a']:,} Б → {c['size_b']:,} Б")
    lsb_plane(cover, os.path.join(out, "lsb_cover.png"))
    lsb_plane(stego, os.path.join(out, "lsb_stego.png"))
    big = os.path.join(out, "stego_big.png")
    hide_message(cover, big, (message + " | ") * 1000, key="Roman10102006")
    print("  Стегоаналіз χ² (ймовірність вбудовування у перших 4000 пікселях):")
    for name, p in [("cover.png", cover), ("stego.png", stego), ("stego_big.png (75%, шифровані дані)", big)]:
        print(f"    {name:<38} p = {chi_square_lsb(p):.3f}")
    print()

    print("── Аналіз метаданих EXIF ──")
    for line in exif_demo(out):
        print(line)


def main():
    ap = argparse.ArgumentParser(description="LSB-стеганографія")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("demo")
    h = sub.add_parser("hide"); h.add_argument("cover"); h.add_argument("out"); h.add_argument("message"); h.add_argument("-k", "--key")
    e = sub.add_parser("extract"); e.add_argument("stego"); e.add_argument("-k", "--key")
    a = ap.parse_args()
    if a.cmd == "hide":
        print(hide_message(a.cover, a.out, a.message, a.key))
    elif a.cmd == "extract":
        print(extract_message(a.stego, a.key))
    else:
        demo()


if __name__ == "__main__":
    main()
