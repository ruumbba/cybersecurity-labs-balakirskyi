# ЛР 03. Невидимі дані у власних файлах

LSB-стеганографія без бібліотек стеганографії: hide_message()/extract_message(), маркер і довжина, шифрування перед приховуванням, аналіз змін (PSNR, карта відмінностей), χ²-стегоаналіз, аналіз і очищення EXIF. Результати — у папці results/.

## Встановлення

```bash
pip install -r ../requirements.txt
```

## Запуск

```bash
cd lab03
python stego.py demo
python stego.py hide cover.png stego.png "текст" -k ключ
python stego.py extract stego.png -k ключ
```

Повний вивід демонстрації — `demo_output.txt`.

## Скриншоти

![comparison.png](screenshots/comparison.png)
![output_1.png](screenshots/output_1.png)
![output_2.png](screenshots/output_2.png)
