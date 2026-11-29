"""
ДЗ по теме 9 «Python для аналитиков ИБ: API и анализ данных».
Загрузка событий ИБ из events.json в DataFrame, анализ распределения
по типам (поле signature) и визуализация (Seaborn + Matplotlib).

Запуск: python analysis.py
"""
import json
import textwrap

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

DATA_FILE = "events.json"

# ---------- ЭТАП 2. ЗАГРУЗКА ДАННЫХ ИЗ JSON В DATAFRAME ----------
with open(DATA_FILE, "r", encoding="utf-8") as f:
    data = json.load(f)                 # структура {"events": [...]} — как в примере из темы 3

df = pd.DataFrame(data["events"])       # как в примере, но данные берутся из файла
df["timestamp"] = pd.to_datetime(df["timestamp"])

print(f"Загружено событий: {len(df)}")
print(f"Период: {df['timestamp'].min()} — {df['timestamp'].max()}")
print("\nПервые 5 событий:")
print(df.head())
print("\nИнформация о датафрейме:")
df.info()
print("\nПропуски по столбцам:\n", df.isna().sum())

# ---------- АНАЛИЗ РАСПРЕДЕЛЕНИЯ ПО ТИПАМ СОБЫТИЙ ----------
counts = df["signature"].value_counts()
stats = pd.DataFrame({
    "Количество": counts,
    "Доля, %": (counts / len(df) * 100).round(2),
})
stats["Накопленная доля, %"] = stats["Доля, %"].cumsum().round(2)
stats.index.name = "signature"

print(f"\n=== Распределение по типам событий (уникальных типов: {counts.size}) ===")
print(stats.to_string())
stats.to_csv("signature_stats.csv", encoding="utf-8-sig")

print(f"\nСамый частый тип: «{counts.index[0]}» — {counts.iloc[0]} событий "
      f"({counts.iloc[0] / len(df) * 100:.1f}%).")
print(f"Топ-3 типа дают {stats['Доля, %'].head(3).sum():.1f}% событий — "
      f"распределение близкое к равномерному.")

# Дополнительно: укрупнение по категории сигнатуры (первое слово в названии)
df["category"] = df["signature"].str.split().str[0]
cat_counts = df["category"].value_counts()
print("\n=== Распределение по категориям сигнатур ===")
print(pd.DataFrame({"Количество": cat_counts,
                    "Доля, %": (cat_counts / len(df) * 100).round(1)}).to_string())

print("\n=== Количество событий по дням ===")
print(df.groupby(df["timestamp"].dt.date).size().to_string())

# ---------- ЭТАП 3. ВИЗУАЛИЗАЦИЯ ----------
sns.set_theme(style="whitegrid")

# График 1 — основной, как в примере: вертикальные столбцы + поворот подписей на 90°.
# Названия сигнатур длинные, поэтому переносим их по словам, иначе ось нечитаемая.
labels = {s: textwrap.fill(s, 28) for s in counts.index}
df["signature_label"] = df["signature"].map(labels)

plt.figure(figsize=(12, 8))
ax = sns.countplot(
    data=df,
    x="signature_label",
    order=[labels[s] for s in counts.index],   # сортировка по убыванию частоты
    hue="signature_label",                     # hue + legend=False: без FutureWarning в seaborn 0.14
    palette="viridis",
    legend=False,
)
for container in ax.containers:
    ax.bar_label(container, padding=3)
plt.title("Распределение типов событий безопасности")
plt.xlabel("Тип события (signature)")
plt.ylabel("Количество событий")
plt.xticks(rotation=90)
plt.tight_layout()
plt.savefig("signature_distribution.png", dpi=150)
plt.show()

# График 2 — тот же анализ горизонтально: подписи читаются целиком.
plt.figure(figsize=(12, 7))
ax = sns.countplot(data=df, y="signature", order=counts.index,
                   hue="signature", palette="viridis", legend=False)
for container in ax.containers:
    ax.bar_label(container, padding=3)
ax.set_xlim(0, counts.max() * 1.12)
plt.title("Распределение типов событий ИБ по сигнатурам")
plt.xlabel("Количество событий")
plt.ylabel("Тип события (signature)")
plt.tight_layout()
plt.savefig("signature_distribution_horizontal.png", dpi=150)
plt.show()

# График 3 — бонус: распределение по категориям (EXPLOIT / MALWARE-CNC / NETBIOS / ...)
plt.figure(figsize=(8, 5))
ax = sns.barplot(x=cat_counts.index, y=cat_counts.values,
                 hue=cat_counts.index, palette="rocket", legend=False)
for container in ax.containers:
    ax.bar_label(container, padding=3)
plt.title("Распределение событий по категориям сигнатур")
plt.xlabel("Категория")
plt.ylabel("Количество событий")
plt.tight_layout()
plt.savefig("category_distribution.png", dpi=150)
plt.show()

print("\nГотово: signature_stats.csv, signature_distribution.png, "
      "signature_distribution_horizontal.png, category_distribution.png")
