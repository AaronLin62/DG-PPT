"""
test_hve.py
===========
hve.py(SHVE、ASHVE)與 dynamic_gppt_v4.py 的正確性測試。

  H1  隨機 bitmap 與謂詞:Query 結果 = 明文比對結果
  H2  SHVE 的 S = 非 * 位置;ASHVE 的 |S| 一律偶數、額外位置在 [n, n+t)
  H3  密文長度:SHVE = n,ASHVE = n + t
  H4  不同 msk 的 token 與密文互不匹配(DG-PPT 層隔離的基礎)
  D1  DG-PPT v4:隨機插入、刪除、刪除後重新插入、重複值,查詢與暴力搜尋一致
  D2  DG-PPT v4:非 2 的次方、多層同時存在時查詢正確

執行:與學長的 BT_DAG.py、dag_range_decomposition.py、range_query_decomposition_v2.py、AES.py,
以及 ashve_plus.py、hve.py、dynamic_gppt_v2.py、dynamic_gppt_v3.py、dynamic_gppt_v4.py 放同一資料夾
    python3 test_hve.py
"""
import random
import sys

from hve import ASHVE, SHVE
from dynamic_gppt_v4 import DynamicGPPT

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))


def h1(cls):
    rnd = random.Random(1)
    n = 30
    sch = cls(n, 2)
    ctx = sch.begin_build()
    bad = 0
    for _ in range(400):
        x = [rnd.randint(0, 1) for _ in range(n)]
        S1 = rnd.sample(range(n), rnd.randint(1, 8))
        expect = all(x[j] == 1 for j in S1)
        bad += cls.query(sch.gen_key({j: 1 for j in S1}), ctx.enc(x)) != expect
    record(f"H1 正確性({cls.name})", bad == 0, f"400 次,錯誤 {bad} 次")


def h2():
    rnd = random.Random(2)
    n, t = 30, 3
    s, a = SHVE(n), ASHVE(n, t)
    ok_s = ok_a = True
    sizes = set()
    for _ in range(300):
        S1 = sorted(rnd.sample(range(n), rnd.randint(1, 10)))
        ok_s &= SHVE.query is not None and s.gen_key({j: 1 for j in S1}).S == S1
        tk = a.gen_key({j: 1 for j in S1})
        extra = [j for j in tk.S if j >= n]
        sizes.add(len(extra))
        ok_a &= len(tk.S) % 2 == 0 and all(n <= j < n + t for j in extra) \
            and [j for j in tk.S if j < n] == S1
    record("H2 SHVE 的 S = 非 * 位置", ok_s)
    record("H2 ASHVE 的 |S| 一律偶數", ok_a, f"S2 大小出現過:{sorted(sizes)}")


def h3():
    n, t = 30, 2
    ls = len(SHVE(n).begin_build().enc([1] * n).c)
    la = len(ASHVE(n, t).begin_build().enc([1] * n).c)
    record("H3 密文長度", ls == n and la == n + t, f"SHVE {ls}、ASHVE {la}(n={n}、t={t})")


def h4(cls):
    n = 20
    a, b = cls(n, 2), cls(n, 2)
    pred = {0: 1, 3: 1, 7: 1}
    same = cls.query(a.gen_key(pred), a.begin_build().enc([1] * n))
    cross = sum(cls.query(a.gen_key(pred), b.begin_build().enc([1] * n)) for _ in range(200))
    record(f"H4 不同 msk 互不匹配({cls.name})", same and cross == 0, f"不同金鑰 200 次匹配 {cross} 次")


def brute(idx, q):
    return sorted(v for v in idx.live().values() if q[0] <= v <= q[1])


def d1(hve):
    rnd = random.Random(7)
    idx = DynamicGPPT(MAX=8, hve=hve)
    checks = bad = 0
    for _ in range(200):
        op = rnd.random()
        if op < 0.55 or not idx.live():
            idx.insert(rnd.choice([rnd.randrange(256), 42, 42, 200]))
        elif op < 0.75:
            rid = rnd.choice(list(idx.live()))
            val = idx.values[rid]
            idx.delete(rid)
            if rnd.random() < 0.3:
                idx.insert(val)
        else:
            a = rnd.randrange(256)
            q = (a, min(255, a + rnd.randint(0, 60)))
            checks += 1
            bad += idx.query_values(q) != brute(idx, q)
    record(f"D1 DG-PPT 隨機操作與暴力搜尋一致({hve})", bad == 0, f"查詢 {checks} 次,錯誤 {bad} 次")


def d2(hve):
    rnd = random.Random(3)
    ok, detail = True, []
    for n in (37, 100, 203):
        idx = DynamicGPPT(MAX=10, hve=hve)
        for _ in range(n):
            idx.insert(rnd.randrange(1024))
        for _ in range(15):
            a = rnd.randrange(1024)
            q = (a, min(1023, a + rnd.randint(0, 200)))
            ok &= idx.query_values(q) == brute(idx, q)
        detail.append(f"n={n}:層 {sorted(idx.layers)}")
    record(f"D2 非 2 的次方、多層查詢正確({hve})", ok, ";".join(detail))


if __name__ == "__main__":
    for c in (SHVE, ASHVE):
        h1(c)
    h2()
    h3()
    for c in (SHVE, ASHVE):
        h4(c)
    for h in ("shve", "ashve"):
        d1(h)
        d2(h)
    print("\n" + "=" * 60)
    print(f"結果:{sum(RESULTS)}/{len(RESULTS)} 項通過")
    sys.exit(0 if all(RESULTS) else 1)
