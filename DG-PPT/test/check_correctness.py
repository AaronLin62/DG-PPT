"""
check_correctness.py
====================
只檢查學長程式的「功能正確性」:查詢結果是否等於明文暴力搜尋的結果。
aes 只當作測試用的編碼函式,不討論安全性。

  C1 範圍分解:dag_range_decomposition 的前綴是否剛好覆蓋 [a, b](不漏、不多、不重疊)
  C2 G-PPT 靜態流程:buildAdaptiveKaryTree + token_gen_set_s + kary_tree_query
     多組 MAX、x、t、ratios、資料筆數、資料分布、查詢範圍(含邊界情況)
  C3 m 不能被 x 整除時應直接報錯(問題 A6,已修正)
  C4 EPRQ+ 二元樹(BT_tree.bottom_up_merge):資料筆數不是 2 的次方時保留全部資料(問題 R5,已修正)
  C4b EPRQ+ 實際查詢結果 = 暴力搜尋
  C5 其他邊界:t=0、輸入未排序、查詢超出值域、a > b

執行:與學長的模組放同一資料夾,python3 check_correctness.py
"""
import random
import sys
import traceback

from BT_DAG import dag_get_BT
from dag_range_decomposition import dag_range_decomposition
from EPRQ_plus_DAG_new import kary_tree_query, token_gen_set_s
from kary_tree import buildAdaptiveKaryTree

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))


def prefix_range(p, bits):
    core = p.rstrip("*")
    rest = bits - len(core)
    lo = int(core + "0" * rest, 2) if bits else 0
    hi = int(core + "1" * rest, 2) if bits else 0
    return lo, hi


def gppt_query(data, q, MAX, t, x, ratios, root=None):
    root = root or buildAdaptiveKaryTree(data, MAX, t, x, ratios)
    res = set()
    kary_tree_query(root, token_gen_set_s(q, MAX, 20, t, x), res)
    return sorted(v for (_, v) in res)


def brute(data, q):
    return sorted(v for v in data if q[0] <= v <= q[1])


# ------------------------------------------------------------
def c1():
    bad = total = 0
    for bits in (1, 2, 3, 4, 5, 6):
        N = 2 ** bits
        for a in range(N):
            for b in range(a, N):
                total += 1
                covered = []
                for p in dag_range_decomposition((a, b), bits):
                    lo, hi = prefix_range(p, bits)
                    covered += range(lo, hi + 1)
                if sorted(covered) != list(range(a, b + 1)):
                    bad += 1
    record("C1 範圍分解剛好覆蓋 [a, b]", bad == 0, f"bits=1–6 的所有 (a, b) 共 {total} 組,錯誤 {bad} 組")


def c2():
    rnd = random.Random(2026)
    cases = bad = 0
    fails = []
    ratio_sets = [[0.15, 0.70, 0.15], [0.5, 0.5], [1 / 3] * 3, [0.1, 0.8, 0.1], [0.25] * 4]
    for MAX, xs in ((4, (1, 2, 4)), (6, (1, 2, 3)), (8, (2, 4)), (10, (2, 5)), (12, (2, 3, 4, 6))):
        top = 2 ** MAX - 1
        for x in xs:
            for t in (1, 2, 3):
                for ratios in ratio_sets:
                    for n in (1, 2, 3, 7, 37, 100):
                        kind = rnd.choice(["random", "dup", "contig"])
                        if kind == "random":
                            data = sorted(rnd.randrange(top + 1) for _ in range(n))
                        elif kind == "dup":
                            pool = [rnd.randrange(top + 1) for _ in range(max(1, n // 4))]
                            data = sorted(rnd.choice(pool) for _ in range(n))
                        else:
                            s0 = rnd.randrange(max(1, top - n))
                            data = list(range(s0, min(top + 1, s0 + n)))
                        root = buildAdaptiveKaryTree(data, MAX, t, x, ratios)
                        qs = [(0, top), (0, 0), (top, top), (data[0], data[0]), (data[-1], data[-1])]
                        for _ in range(6):
                            a = rnd.randrange(top + 1)
                            qs.append((a, rnd.randrange(a, top + 1)))
                        for q in qs:
                            cases += 1
                            if gppt_query(data, q, MAX, t, x, ratios, root) != brute(data, q):
                                bad += 1
                                if len(fails) < 3:
                                    fails.append((MAX, x, t, ratios, n, q))
    record("C2 G-PPT 靜態查詢 = 暴力搜尋", bad == 0, f"{cases} 個查詢,錯誤 {bad} 個" +
           (f";例:{fails}" if fails else ""))


def c3():
    """修正後:MAX 不能被 x 整除時,編碼與 token 兩端都應該直接丟出 ValueError(不再默默丟 bit)。"""
    MAX, x = 12, 5
    from dag_range_decomposition import dag_get_BTQ_list
    msgs = []
    for name, fn in (("dag_get_BT", lambda: dag_get_BT(1000, MAX, x)),
                     ("dag_get_BTQ_list", lambda: dag_get_BTQ_list((1001, 1001), MAX, x))):
        try:
            fn()
            msgs.append(f"{name} 沒有擋住")
        except ValueError as e:
            msgs.append(f"{name} 擋住:{e}")
    record("C3 MAX 不能被 x 整除時直接報錯(A6 修正)", all("擋住:" in m for m in msgs), ";".join(msgs))


def c4():
    from BT_tree import TreeNode, bottom_up_merge

    def leaves(nd):
        return [nd.val] if nd.left is None else leaves(nd.left) + leaves(nd.right)

    out = []
    ok = True
    for n in (8, 7, 100, 1000):
        lst = []
        for v in range(n):
            nd = TreeNode(v)
            nd.BT = [0]
            nd.c = [0]
            lst.append(nd)
        import BT_tree
        BT_tree.aes = lambda *a: 0        # 只看樹形
        kept = len(leaves(bottom_up_merge(lst)))
        out.append(f"n={n}→保留 {kept}")
        ok &= kept == n
    record("C4 EPRQ+ 二元樹保留全部資料(R5 修正)", ok, ";".join(out))


def c4b():
    """EPRQ+ 實際查詢:buildTree + TokenGen + query,資料筆數不是 2 的次方。"""
    import importlib
    import BT_tree
    importlib.reload(BT_tree)                 # 還原 C4 為了看樹形而替換掉的 aes
    from EPRQ_plus_Tree import TokenGen, query

    def search(node, toks, out):
        if node is None or query(toks, node.c) != "c":
            return
        if node.left is None and node.right is None:
            out.append(node.val)
            return
        search(node.left, toks, out)
        search(node.right, toks, out)

    rnd = random.Random(5)
    MAX, x, t = 8, 2, 2
    bad = total = 0
    for n in (7, 37, 100, 200):
        root = BT_tree.buildTree(n, MAX, t, x)          # 學長的 buildTree:資料是 0..n-1
        data = list(range(n))
        for _ in range(8):
            a = rnd.randrange(n)
            q = (a, min(255, a + rnd.randint(0, 60)))
            got = []
            search(root, TokenGen(q, MAX, 20, t, x), got)
            total += 1
            bad += sorted(got) != brute(data, q)
    record("C4b EPRQ+ 查詢 = 暴力搜尋(n = 7、37、100、200)", bad == 0, f"{total} 個查詢,錯誤 {bad} 個")


def c5():
    data = [3, 9, 9, 14, 20, 31]
    MAX, x, ratios = 6, 2, [0.15, 0.7, 0.15]
    # t = 0
    try:
        gppt_query(data, (0, 10), MAX, 0, x, ratios)
        record("C5a t=0 時給出清楚的錯誤", False, "沒有報錯")
    except ValueError as e:
        record("C5a t=0 時給出清楚的錯誤", "至少要 1" in str(e), str(e))
    # 輸入未排序
    shuffled = [20, 3, 31, 9, 14, 9]
    ok = all(gppt_query(shuffled, q, MAX, 2, x, ratios) == brute(shuffled, q)
             for q in [(0, 10), (9, 9), (10, 30), (0, 63)])
    record("C5b 輸入未排序時結果仍正確", ok)
    # 超出值域與 a > b
    for q, label in (((0, 1000), "上界超出值域"), ((-5, 10), "下界為負"), ((10, 5), "a > b")):
        try:
            got = gppt_query(data, q, MAX, 2, x, ratios)
            record(f"C5c 查詢{label} {q}", got == brute(data, q), f"得到 {got},暴力搜尋 {brute(data, q)}")
        except Exception as e:
            record(f"C5c 查詢{label} {q}", False, f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    for f in (c1, c2, c3, c4, c4b, c5):
        try:
            f()
        except Exception:
            traceback.print_exc()
            record(f.__name__ + " 執行中斷", False)
    print("\n" + "=" * 60)
    print(f"{sum(ok for _, ok in RESULTS)}/{len(RESULTS)} 項通過")