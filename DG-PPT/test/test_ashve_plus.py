"""
test_ashve_plus.py
==================
ashve_plus.py 的單元測試,兩種 nonce 模式都跑:
  per_build 【論文 IV-C Eq. (6) 之後的說法】同一次 IndexBuild 共用一個 r
  per_node  【論文 VI-B Theorem 1 證明的說法】每個節點各自取新的 r

  T1  正確性:隨機 bitmap 與隨機謂詞,Query 結果 = 明文比對結果
  T2  |S| 一定是偶數,額外位置只出現在 [n, n+t)
  T3  接上 G-PPT:tri-DAG 編碼 + k-ary PPT(OR 內部節點)+ 範圍查詢,結果 = 暴力搜尋
  T4  不同次加密同一個 bitmap,密文不同(決定性問題已修正)
  T5  同一次建索引內,bitmap 相同的節點密文是否相同(兩種模式的差別)
  T6  沒有 msk 無法窮舉還原 bitmap(對照學長 aes() 的 A1 問題)
  T7  不同 msk 的 token 與密文互不匹配(DG-PPT 層隔離 P2 的基礎)
  C   成本比較(只印出,不判定)

執行方式(需與學長的 AES.py、BT_DAG.py、dag_range_decomposition.py、
range_query_decomposition_v2.py,以及 dynamic_gppt_v2.py 放在同一個資料夾):
    python3 test_ashve_plus.py
"""
import os
import random
import sys
import time

from ashve_plus import ASHVEPlus, F, _encode
from AES import aes
from BT_DAG import dag_get_BT
from dynamic_gppt_v2 import _or, _split, btq_indices

MODES = ("per_build", "per_node")
MODE_NOTE = {"per_build": "論文 IV-C 說法:整次建索引共用 r",
             "per_node": "論文 Theorem 1 證明說法:每節點新 r"}
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))


def bitmap_len(MAX, x):
    s = MAX // x
    return x * (s + 1) * (s + 2) // 2


# ------------------------------------------------------------
# 用 ASHVE+ 建一棵 k-ary PPT(結構同 dynamic_gppt_v2.build_layer)
# ------------------------------------------------------------
class Node:
    __slots__ = ("ct", "children", "val")

    def __init__(self, ct, children=None, val=None):
        self.ct, self.children, self.val = ct, children or [], val


def build_tree(values, scheme, MAX, x, ratios=(0.15, 0.70, 0.15)):
    ctx = scheme.begin_build()                     # 一次 IndexBuild
    values = sorted(values)

    def rec(items):
        if len(items) == 1:
            bt = dag_get_BT(items[0], MAX, x)
            return Node(ctx.enc(bt), val=items[0]), bt
        if len(set(items)) == 1:                   # 全是重複值
            kids = [rec([v]) for v in items]
        else:
            kids = [rec(g) for g in _split(items, list(ratios)) if g]
        bt = _or([b for _, b in kids])
        return Node(ctx.enc(bt), [k for k, _ in kids]), bt

    return rec(values)[0]


def all_nodes(root):
    out, stack = [], [root]
    while stack:
        n = stack.pop()
        out.append(n)
        stack.extend(n.children)
    return out


def search(node, tokens, out):
    if any(ASHVEPlus.query(tk, node.ct) for tk in tokens):
        if node.children:
            for ch in node.children:
                search(ch, tokens, out)
        else:
            out.append(node.val)


def range_tokens(scheme, q, MAX, x):
    return [scheme.gen_key({i: 1 for i in S}) for S in btq_indices(q, MAX, x)]


# ------------------------------------------------------------
# 測試
# ------------------------------------------------------------
def t1_correctness(mode):
    rnd = random.Random(1)
    n, t = 30, 2
    sch = ASHVEPlus(n, t, nonce_mode=mode)
    ctx = sch.begin_build()
    bad = 0
    trials = 400
    for _ in range(trials):
        x = [rnd.randint(0, 1) for _ in range(n)]
        S1 = rnd.sample(range(n), rnd.randint(1, 8))
        pred = {j: 1 for j in S1}
        expect = all(x[j] == 1 for j in S1)
        if ASHVEPlus.query(sch.gen_key(pred), ctx.enc(x)) != expect:
            bad += 1
    record(f"T1 正確性({mode})", bad == 0, f"{trials} 次,錯誤 {bad} 次")


def t2_even(mode):
    rnd = random.Random(2)
    n, t = 30, 3
    sch = ASHVEPlus(n, t, nonce_mode=mode)
    ok, sizes = True, set()
    for _ in range(300):
        S1 = rnd.sample(range(n), rnd.randint(1, 10))
        tok = sch.gen_key({j: 1 for j in S1})
        extra = [j for j in tok.S if j >= n]
        sizes.add(len(extra))
        ok &= len(tok.S) % 2 == 0 and all(n <= j < n + t for j in extra) \
            and sorted(j for j in tok.S if j < n) == sorted(S1)
    record(f"T2 |S| 為偶數({mode})", ok, f"S2 大小出現過:{sorted(sizes)}")


def t3_gppt(mode):
    rnd = random.Random(3)
    MAX, x, t = 8, 2, 2
    sch = ASHVEPlus(bitmap_len(MAX, x), t, nonce_mode=mode)
    data = [rnd.randrange(2 ** MAX) for _ in range(120)] + [77] * 6  # 含重複值
    root = build_tree(data, sch, MAX, x)
    bad = 0
    for _ in range(40):
        a = rnd.randrange(2 ** MAX)
        b = min(2 ** MAX - 1, a + rnd.randint(0, 80))
        got = []
        search(root, range_tokens(sch, (a, b), MAX, x), got)
        if sorted(got) != sorted(v for v in data if a <= v <= b):
            bad += 1
    record(f"T3 接上 G-PPT 的範圍查詢({mode})", bad == 0,
           f"126 筆資料(含 6 筆重複)、40 個查詢,錯誤 {bad} 個")


def t4_randomized(mode):
    sch = ASHVEPlus(20, 2, nonce_mode=mode)
    x = [1, 0] * 10
    c1 = sch.begin_build().enc(x).c
    c2 = sch.begin_build().enc(x).c
    same = sum(a == b for a, b in zip(c1, c2))
    record(f"T4 兩次建索引加密同一 bitmap,密文不同({mode})", same == 0,
           f"{len(c1)} 個位置中相同 {same} 個")


def t5_within_build():
    """同一次建索引內,bitmap 相同的節點(重複值、與子節點相同的內部節點)密文是否相同。"""
    MAX, x, t = 8, 2, 2
    rnd = random.Random(5)
    data = [rnd.randrange(2 ** MAX) for _ in range(60)] + [77] * 5 + [200] * 4
    print("     T5:同一次建索引中,密文完全相同的節點組數")
    out = {}
    for mode in MODES:
        sch = ASHVEPlus(bitmap_len(MAX, x), t, nonce_mode=mode)
        nodes = all_nodes(build_tree(data, sch, MAX, x))
        seen, dup = {}, 0
        for nd in nodes:
            key = b"".join(nd.ct.c)
            if key in seen:
                dup += 1
            seen[key] = True
        out[mode] = (dup, len(nodes))
        print(f"       {mode:9s}【{MODE_NOTE[mode]}】:{dup} 個節點與先前某節點密文相同(共 {len(nodes)} 個節點)")
    record("T5 per_build 會出現相同密文,per_node 不會",
           out["per_build"][0] > 0 and out["per_node"][0] == 0)


def t6_no_bruteforce():
    n, t = 20, 2
    sch = ASHVEPlus(n, t, nonce_mode="per_node")
    x = [random.randint(0, 1) for _ in range(n)]
    ct = sch.enc(x)
    # 攻擊者不知道 msk:就算知道 r,也只能用猜的金鑰算 F,算不出任何一個 c_l
    guess = os.urandom(32)
    mask = F(guess, b"nonce|" + ct.r)
    hits = 0
    for l in range(n):
        for b in (0, 1):
            cand = bytes(p ^ q for p, q in zip(F(guess, _encode(b, l)), mask))
            hits += cand == ct.c[l]
    # 對照學長的 aes():c[i] = aes(bit + i),任何人都能重算
    old_c = [aes(b + i) for i, b in enumerate(x)]
    recovered = [0 if aes(0 + i) == c else 1 for i, c in enumerate(old_c)]
    record("T6 沒有 msk 無法窮舉還原 bitmap", hits == 0 and recovered == x,
           f"ASHVE+ 猜中 {hits}/{n} 位;學長 aes() 還原 {sum(a == b for a, b in zip(recovered, x))}/{n} 位")


def t7_isolation():
    n, t = 20, 2
    a, b = ASHVEPlus(n, t), ASHVEPlus(n, t)          # 兩把不同 msk = 兩個不同的層
    x = [1] * n
    pred = {0: 1, 3: 1, 7: 1}
    same = ASHVEPlus.query(a.gen_key(pred), a.enc(x))
    cross = sum(ASHVEPlus.query(a.gen_key(pred), b.enc(x)) for _ in range(200))
    record("T7 不同 msk 的 token 與密文互不匹配", same and cross == 0,
           f"同金鑰匹配={same};不同金鑰 200 次匹配 {cross} 次")


def cost():
    MAX, x, t = 12, 2, 2
    n = bitmap_len(MAX, x)
    rnd = random.Random(9)
    data = [rnd.randrange(2 ** MAX) for _ in range(512)]
    print(f"\n  C 成本比較(MAX={MAX}、x={x}、t={t}、512 筆資料,只印出不判定)")
    for mode in MODES:
        sch = ASHVEPlus(n, t, nonce_mode=mode)
        t0 = time.perf_counter()
        root = build_tree(data, sch, MAX, x)
        build = time.perf_counter() - t0
        nodes = all_nodes(root)
        distinct_r = len({nd.ct.r for nd in nodes})
        nonce_bytes = distinct_r * 16
        ct_bytes = len(nodes) * (n + t) * 16
        t0 = time.perf_counter()
        for _ in range(10):
            a = rnd.randrange(2 ** MAX - 200)
            search(root, range_tokens(sch, (a, a + 160), MAX, x), [])
        qt = (time.perf_counter() - t0) / 10
        print(f"    {mode:9s}【{MODE_NOTE[mode]}】")
        print(f"      建索引 {build:.2f} s;{len(nodes)} 個節點;不同的 r 有 {distinct_r} 個"
              f"(需存 {nonce_bytes / 1024:.1f} KB,密文本體 {ct_bytes / 1024:.0f} KB);"
              f"平均查詢 {qt * 1000:.1f} ms")


if __name__ == "__main__":
    for m in MODES:
        print(f"\n--- nonce_mode = {m}【{MODE_NOTE[m]}】---")
        t1_correctness(m)
        t2_even(m)
        t3_gppt(m)
        t4_randomized(m)
    print("\n--- 兩種模式的差別與安全性 ---")
    t5_within_build()
    t6_no_bruteforce()
    t7_isolation()
    cost()
    passed = sum(ok for _, ok in RESULTS)
    print("\n" + "=" * 60)
    print(f"結果:{passed}/{len(RESULTS)} 項通過")
    sys.exit(0 if passed == len(RESULTS) else 1)
