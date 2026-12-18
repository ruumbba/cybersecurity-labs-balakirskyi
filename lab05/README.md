# ЛР 05. Захищена електронна пошта

Шифратор повідомлень AES-256-GCM, ключ PBKDF2 (200 000 ітерацій) з e-mail учасників і секретного слова, тема листа як AAD, генерація .eml, перевірка атак.

## Встановлення

```bash
pip install -r ../requirements.txt
```

## Запуск

```bash
cd lab05
python email_crypto.py demo
python email_crypto.py encrypt "текст" -p "фраза"
python email_crypto.py decrypt "RB1..." -p "фраза"
```

Повний вивід демонстрації — `demo_output.txt`.

## Скриншоти

![gpg_1.png](screenshots/gpg_1.png)
![gpg_2.png](screenshots/gpg_2.png)
![output_1.png](screenshots/output_1.png)
