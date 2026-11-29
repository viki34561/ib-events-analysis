# ДЗ № 9: анализ событий информационной безопасности
**Студент:** Поляков М.А. · **Ветка:** <familiya-imya-hw-3>

## Запуск
pip install -r requirements.txt
python analysis.py

## Данные
events.json — 100 событий ИБ за 21–25 августа 2023 г., поля: timestamp, signature.
Загрузка: json.load → pd.DataFrame(data["events"]) (по образцу из темы 3).

## Результаты анализа
- Уникальных типов событий (signature): 9, пропусков нет.
- Распределение практически равномерное: MALWARE-CNC Win.Trojan.Jadtre — 12 событий (12%),
  остальные 8 типов — по 11 событий (11%). Топ-3 типа — 34% событий.
- При укрупнении по категориям сигнатур картина информативнее:
  EXPLOIT — 44%, MALWARE-CNC — 23%, NETBIOS — 22%, INDICATOR-COMPROMISE — 11%.
- Вывод: почти половина трафика — попытки эксплуатации уязвимостей (WebLogic RCE, IIS 6.0,
  Oracle TNS, Win32k EoP), ещё ~23% — активность ВПО (CNC-соединения). Приоритет реагирования:
  патчинг опубликованных сервисов и контроль исходящих соединений к C2.
- События распределены равномерно по времени (1 событие/час), суточных аномалий нет —
  признак синтетического набора данных.

## Файлы
analysis.py, events.json, signature_stats.csv,
signature_distribution.png (основной график), signature_distribution_horizontal.png,
category_distribution.png
