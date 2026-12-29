#!/usr/bin/env python3
"""Tables from results/*.jsonl, as Markdown. Every timing is the median of the case's better run;
the last table says how far apart its two runs were."""
import collections, glob, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINES = [("core-0.8.1", "ядро 0.8.1"), ("next-0.10-classical", "0.10, классика"), ("next-0.10-hybrid", "0.10, гибрид")]
runs = {k: collections.defaultdict(list) for k in ("time", "alloc", "alone")}
for path in sorted(glob.glob(os.path.join(HERE, "results", "*.jsonl"))):
    kind = os.path.basename(path).removesuffix(".jsonl")
    for line in open(path):
        r = json.loads(line)
        runs[kind][r["engine"], r["case"]].append(r)


def size(b):
    return f"{b} Б" if b < 1000 else f"{b / 1000:.1f} КБ" if b < 1e6 else f"{b / 1e6:.2f} МБ"


def ms(r):
    us = min(x["us"] for x in r)
    return f"{us:.0f} мкс" if us < 1000 else f"{us / 1000:.1f} мс"


def table(title, head, rows):
    print(f"\n### {title}\n\n| " + " | ".join(head) + " |\n|" + "---|" * len(head))
    for row in rows:
        print("| " + " | ".join(map(str, row)) + " |")


def cases(kind="time"):
    for tree in ("cold", "warm"):
        for engine, name in ENGINES:
            for leaves in (10, 50, 200, 600):
                got = runs[kind].get((engine, f"ops {leaves} {tree}"))
                if got and "ops" in got[0]:
                    yield f"{name}, {'никто не обновлялся' if tree == 'cold' else 'обновлялся каждый 4-й'}", leaves, got


def ops(title, names):
    table(title, ["Вариант", "Листьев", *names.values()],
          [[n, l, *(ms([g["ops"][k] for g in got]) if k in got[0]["ops"] else "нет" for k in names)] for n, l, got in cases()])


ops("Время: сообщения и хранилище", {"send": "отправить", "receive_first": "принять первое", "receive": "принять", "receive_after_900_lost": "принять после 900 потерянных", "export": "весь снимок", "import": "прочитать снимок", "load_group": "открыть группу"})
ops("Время: состав", {"add1_make": "добавить 1", "add1_confirm": "применить своё", "add1_apply": "участнику", "add1_join": "войти", "remove_make": "удалить", "remove_apply": "удаление участнику", "update_make": "обновить себя", "update_apply": "обновление участнику"})
table("Размер на проводе", ["Вариант", "Листьев", "сообщение 256 Б", "KeyPackage", "коммит +1", "Welcome +1", "Welcome +3", "удаление", "обновление"],
      [[n, l, *(size(got[0]["wire"][k]) if k in got[0]["wire"] else "нет" for k in ("message", "key_package", "add1_commit", "add1_welcome", "add3_welcome", "remove_commit", "update_commit"))] for n, l, got in cases()])
table("Запись на диск за одну операцию", ["Вариант", "Листьев", "снимок целиком", "отправка, по записям", "приём", "приём, говорили 8", "приём, двоично", "чужой коммит", "чужой коммит, двоично"],
      [[n, l, size(got[0]["ops"]["blob"]), *(size(got[0]["writes"][a][b]) for a, b in (("send", "bytes"), ("receive", "bytes"), ("receive_after_8_spoke", "bytes"), ("receive_after_8_spoke", "binary_bytes"), ("add1_apply", "bytes"), ("add1_apply", "binary_bytes")))] for n, l, got in cases()])
rows = []
for (engine, case), got in runs["time"].items():
    if case.startswith("store"):
        g, l, p = case.split()[1:]
        rows.append([dict(ENGINES)[engine], g, l, p, size(got[0]["blob"]), size(got[0]["state"]["binary_bytes"]), size(got[0]["message_writes"]["bytes"]), *(ms([x[k] for x in got]) for k in ("receive", "export", "import"))])
table("Несколько групп на устройстве", ["Вариант", "Групп", "Листьев", "Лишних KeyPackage", "снимок", "он же двоично", "меняется за сообщение", "принять", "весь снимок", "прочитать"], rows)
labels = collections.Counter()
for n, l, got in cases():
    if l == 200:
        print(f"\n{n}, {l}: " + ", ".join(f"{k} {size(v[1])}" for k, v in sorted(got[0]["ops"]["state"]["by_label"].items(), key=lambda x: -x[1][1])[:5]))
if runs["alloc"]:
    names = {"send": "отправка", "receive": "приём", "export": "снимок", "import": "чтение снимка", "add1_make": "добавить 1", "add1_apply": "чужой коммит", "add1_join": "войти"}
    table("Память: пик сверх исходного / аллокаций", ["Вариант", "Листьев", *names.values()],
          [[n, l, *(f"{size(got[0]['ops'][k]['peak'])} / {got[0]['ops'][k]['allocs']}" for k in names)] for n, l, got in cases("alloc")])

if runs["alone"]:
    names = {"receive": "принять", "export": "весь снимок", "add1_make": "добавить 1", "add1_apply": "участнику", "add1_join": "войти", "load_group": "открыть группу"}
    table("Время без соседних процессов", ["Вариант", "Листьев", *names.values()],
          [[n, l, *(ms([g["ops"][k] for g in got]) for k in names)] for n, l, got in cases("alone")])

apart = []
for key, got in runs["time"].items():
    if len(got) == 2:
        a, b = ((g["ops"] if "ops" in g else g) for g in got)
        apart += [(max(a[k]["us"], b[k]["us"]) / min(a[k]["us"], b[k]["us"]) - 1, *key, k) for k in a if isinstance(a[k], dict) and "us" in a[k]]
if apart:
    apart.sort()
    q = lambda p: f"{apart[int((len(apart) - 1) * p)][0]:.0%}"
    print(f"\nДва прогона одного и того же расходятся: медиана {q(.5)}, 90-й процентиль {q(.9)}, хуже всего {q(1)} ({apart[-1][1:]}), сравнений {len(apart)}.")
