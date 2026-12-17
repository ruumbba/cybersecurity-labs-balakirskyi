# ЛР 04. Особистий цифровий підпис

Демонстрація вразливості спрощеної схеми з методички та навчальний RSA-підпис (RSA-1024 над SHA-256) з ключами з персональних даних; ручні Міллер–Рабін і розширений Евклід; тести підробок. Ключі — keys/, документи й підписи — documents/.

## Встановлення

Python 3.10+, сторонні бібліотеки не потрібні.

## Запуск

```bash
cd lab04
python signature.py demo
python signature.py keygen
python signature.py sign documents/resume_Balakirskyi.txt
python signature.py verify documents/resume_Balakirskyi.txt documents/resume_Balakirskyi.txt.sig
```

Повний вивід демонстрації — `demo_output.txt`.

## Скриншоти

![gpg_1.png](screenshots/gpg_1.png)
![gpg_2.png](screenshots/gpg_2.png)
![gpg_full.png](screenshots/gpg_full.png)
![output_1.png](screenshots/output_1.png)
