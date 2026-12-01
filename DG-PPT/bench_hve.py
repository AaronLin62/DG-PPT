"""
bench_hve.py
============
SHVE 與 ASHVE 的效能比較,兩者都接在 G-PPT 的 tri-DAG 編碼 + k-ary PPT 上(dynamic_gppt_v4)。
兩個方案用完全相同的資料、查詢與參數;每個數字取多次量測的中位數。

  E1 靜態建索引(單層,對應 G-PPT 論文 Fig. 7):N = 512 … 8192,MAX=14、x=2、t=2
  E2 查詢範圍大小:N=4096,範圍 1%、5%、10%、20%
  E3 切段數 x:MAX=12、N=2048,x ∈ {2, 3, 4, 6}(只取 12 的因數,避免問題 A6 丟 bit)
  E4 動態插入(DG-PPT 分層):逐筆插入 N=1000 筆(非 2 的次方,多層同時存在)

量測項目
  build_s       建一層索引的時間(秒)
  index_KB      索引大小 = 節點數 × 密文長度 × 16 bytes(理論值;只算密文,不算樹的指標)
  token_ms      產生一個範圍查詢的全部 token 的時間(毫秒)
  token_S       一個範圍查詢所有 token 的 |S| 總和(伺服器每比對一個節點要 XOR 的位置數)
  token_B       token 大小(bytes)= 每個 token (d0 16 B + d1 32 B + |S| × 2 B) 的總和
  query_ms      伺服器端查詢時間(毫秒,不含 token 產生)
  visited       查詢造訪的節點數
  insert_ms     DG-PPT 平均單筆插入時間;insert_max_ms 為最慢的一筆(含整層重建)

每次查詢都和明文暴力搜尋比對,結果不一致會直接中止。
輸出:印出表格,並寫入 results_hve.csv。
執行:python3 bench_hve.py          (完整,約數分鐘)
      python3 bench_hve.py --quick  (縮小規模,檢查用)
"""
import csv
import random
import statistics
import sys
import time

from BT_DAG import dag_get_BT  # noqa: F401  (確保學長模組在路徑上)
from dynamic_gppt_v4 import DynamicGPPT, bitmap_len, build_layer, gen_token, search_layer
from hve import ASHVE, SHVE

SCHEMES = {"SHVE": SHVE, "ASHVE": ASHVE}
RATIOS = [0.15, 0.70, 0.15]
QUICK = "--quick" in sys.argv
ROWS = []


def count_nodes(node):
    return 1 + sum(count_nodes(c) for c in node.children)


def token_bytes(tokens):
    return sum(16 + len(tk.d1) + 2 * len(tk.S) for tk in tokens)


def make_queries(rnd, MAX, frac, k):
    width = max(1, int((2 ** MAX) * frac))
    qs = []
    for _ in range(k):
        a = rnd.randrange(0, 2 ** MAX - width)
        qs.append((a, a + width - 1))
    return qs


def static_run(name, values, MAX, x, t, queries, reps):
    """建一層索引並查詢;回傳各項指標(中位數)。"""
    n = bitmap_len(MAX, x)
    records = list(enumerate(values))
    builds, root, sch = [], None, None
    for _ in range(reps):
        sch = SCHEMES[name](n, t)
        t0 = time.perf_counter()
        root = build_layer(records, sch, MAX, x, RATIOS)
        builds.append(time.perf_counter() - t0)
    nodes = count_nodes(root)
    tok_t, qry_t, vis, sizes, Ss = [], [], [], [], []
    for q in queries:
        best = None
        for _ in range(3):
            t0 = time.perf_counter()
            toks = gen_token(q, MAX, sch, x)
            dt = time.perf_counter() - t0
            best = dt if best is None else min(best, dt)
        tok_t.append(best)
        best = None
        for _ in range(3):                      # 同一查詢跑 3 次取最快,降低計時雜訊
            out = []
            t0 = time.perf_counter()
            v = search_layer(root, toks, out)
            dt = time.perf_counter() - t0
            best = dt if best is None else min(best, dt)
        qry_t.append(best)
        got = sorted(values[r] for r in out)
        expect = sorted(val for val in values if q[0] <= val <= q[1])
        if got != expect:
            raise SystemExit(f"{name} 查詢 {q} 結果錯誤")
        vis.append(v)
        sizes.append(token_bytes(toks))
        Ss.append(sum(len(tk.S) for tk in toks))
    return {
        "build_s": statistics.median(builds),
        "index_KB": nodes * sch.ct_len * 16 / 1024,
        "nodes": nodes,
        "ct_len": sch.ct_len,
        "token_ms": statistics.median(tok_t) * 1000,
        "token_S": statistics.mean(Ss),
        "token_B": statistics.mean(sizes),
        "query_ms": statistics.median(qry_t) * 1000,
        "visited": statistics.mean(vis),
    }


def emit(exp, param, name, m):
    for k, v in m.items():
        ROWS.append({"experiment": exp, "param": param, "scheme": name, "metric": k, "value": v})


def table(title, exp, params, metrics):
    print(f"\n{title}")
    head = f"  {'參數':>10} | " + " | ".join(f"{mt:>18}" for mt in metrics)
    print(head)
    print("  " + "-" * (len(head) - 2))
    for p in params:
        cells = []
        for mt in metrics:
            vals = {r["scheme"]: r["value"] for r in ROWS
                    if r["experiment"] == exp and r["param"] == p and r["metric"] == mt}
            s, a = vals.get("SHVE"), vals.get("ASHVE")
            ratio = f"{a / s:.2f}x" if s else "-"
            cells.append(f"{s:7.2f}/{a:7.2f} {ratio:>5}")
        print(f"  {str(p):>10} | " + " | ".join(cells))
    print("  (每格:SHVE / ASHVE,最後是 ASHVE ÷ SHVE)")


def e1():
    sizes = [512, 1024, 2048] if QUICK else [512, 1024, 2048, 4096, 8192]
    MAX, x, t = 14, 2, 2
    for N in sizes:
        rnd = random.Random(N)
        values = [rnd.randrange(2 ** MAX) for _ in range(N)]
        qs = make_queries(random.Random(100 + N), MAX, 0.01, 10 if QUICK else 20)
        for name in SCHEMES:
            emit("E1", N, name, static_run(name, values, MAX, x, t, qs, 1 if QUICK else 3))
    table("E1 靜態建索引(MAX=14、x=2、t=2、查詢範圍 1%)", "E1", sizes,
          ["build_s", "index_KB", "token_ms", "query_ms", "visited"])


def e2():
    N, MAX, x, t = (1024 if QUICK else 4096), 14, 2, 2
    rnd = random.Random(7)
    values = [rnd.randrange(2 ** MAX) for _ in range(N)]
    fracs = [0.01, 0.05, 0.10, 0.20]
    for f in fracs:
        qs = make_queries(random.Random(int(f * 1000)), MAX, f, 10 if QUICK else 20)
        for name in SCHEMES:
            emit("E2", f"{int(f * 100)}%", name, static_run(name, values, MAX, x, t, qs, 1))
    table(f"E2 查詢範圍大小(N={N}、MAX=14、x=2、t=2)", "E2", [f"{int(f * 100)}%" for f in fracs],
          ["token_ms", "token_S", "token_B", "query_ms", "visited"])


def e3():
    N, MAX, t = (512 if QUICK else 2048), 12, 2
    rnd = random.Random(11)
    values = [rnd.randrange(2 ** MAX) for _ in range(N)]
    qs = make_queries(random.Random(12), MAX, 0.01, 10 if QUICK else 20)
    xs = [2, 3, 4, 6]
    for x in xs:
        for name in SCHEMES:
            m = static_run(name, values, MAX, x, t, qs, 1 if QUICK else 3)
            emit("E3", f"x={x}", name, m)
    table(f"E3 切段數 x(MAX=12、N={N}、t=2、查詢範圍 1%)", "E3", [f"x={x}" for x in xs],
          ["ct_len", "build_s", "index_KB", "token_ms", "query_ms"])


def e4():
    N, MAX = (300 if QUICK else 1000), 14
    rnd = random.Random(21)
    values = [rnd.randrange(2 ** MAX) for _ in range(N)]
    qs = make_queries(random.Random(22), MAX, 0.01, 10 if QUICK else 20)
    for name in SCHEMES:
        d = DynamicGPPT(MAX=MAX, t=2, x=2, hve=name.lower())
        ins = []
        for v in values:
            t0 = time.perf_counter()
            d.insert(v)
            ins.append(time.perf_counter() - t0)
        qt = []
        for q in qs:
            t0 = time.perf_counter()
            got = d.query_values(q)
            qt.append(time.perf_counter() - t0)
            if got != sorted(v for v in values if q[0] <= v <= q[1]):
                raise SystemExit(f"{name} 動態查詢 {q} 結果錯誤")
        emit("E4", N, name, {
            "insert_ms": statistics.mean(ins) * 1000,
            "insert_max_ms": max(ins) * 1000,
            "query_ms": statistics.median(qt) * 1000,
            "layers": len(d.layers),
        })
    table(f"E4 DG-PPT 動態插入(逐筆插入 N={N}、MAX=14、x=2、t=2;結束時 "
          f"{int(ROWS[-1]['value'])} 層)", "E4", [N],
          ["insert_ms", "insert_max_ms", "query_ms"])


if __name__ == "__main__":
    t_all = time.perf_counter()
    e1()
    e2()
    e3()
    e4()
    with open("results_hve.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["experiment", "param", "scheme", "metric", "value"])
        w.writeheader()
        w.writerows(ROWS)
    print(f"\n全部查詢都與暴力搜尋一致。共 {len(ROWS)} 筆數據寫入 results_hve.csv,"
          f"耗時 {time.perf_counter() - t_all:.0f} 秒。")
