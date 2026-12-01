"""
attack_xor_pairs.py
===================
A9 攻擊:伺服器不用任何金鑰、不用任何 token,從 dynamic_gppt_v4 的密文與樹形還原資料的值。

觀察
  SHVE  :c_l = F(msk, x_l ‖ l)                     本來就是決定性的
  ASHVE :c_l = F(msk, x'_l ‖ l) ⊕ F(msk, id_x)     每格 XOR 同一個 mask
  ASHVE+:c_l = F(msk, x'_l ‖ l) ⊕ F(msk, r)        每格 XOR 同一個 mask
  同一個密文內任兩格相 XOR,mask 就消掉:
      c_j ⊕ c_0 = F(msk, x_j ‖ j) ⊕ F(msk, x_0 ‖ 0)
  這個值只取決於 (x_j, x_0),可以直接跨節點比較。

A1 IND-CPA 區分者:對單一 HVE 方案玩 IND-CPA 遊戲(挑戰密文與參考密文用不同的 id_x / r)。
A2 伺服器還原明文:只用 v4 伺服器端看得到的東西,還原每層每個葉節點的值。

伺服器端只用到(都屬於 L_Stp 或伺服器本來就存的資料):
  - 每層的根節點 info["root"]:節點密文 ct.c、樹的結構(誰是誰的子節點)
  - 公開參數 MAX、x、n,以及公開的編碼方式 dag_get_BT
  不使用 info["scheme"](含 msk,屬於客戶端)、不使用任何 token。

執行
  python3 attack_xor_pairs.py                 # 對 v4 的 shve、ashve 都跑
  python3 attack_xor_pairs.py ashve           # 只跑指定方案
  python3 attack_xor_pairs.py ashve_plus      # 也可以對照 ASHVE+(需要 ashve_plus.py)
"""
import random
import sys
from collections import defaultdict

from BT_DAG import dag_get_BT
from dynamic_gppt_v4 import HVE_CHOICES, DynamicGPPT, bitmap_len
from hve import SCHEMES


def xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def make_scheme(hve: str, n: int, t: int = 2):
    if hve == "ashve_plus":
        from ashve_plus import ASHVEPlus
        return ASHVEPlus(n, t, nonce_mode="per_node")
    return SCHEMES[hve](n, t)


# ------------------------------------------------------------
# A1:IND-CPA 區分者
# ------------------------------------------------------------
def ind_cpa_game(hve: str, trials: int = 200):
    """攻擊者先拿到 Enc(全 0) 當參考,再猜挑戰密文加密的是 m0(全 0)還是 m1(第 1 格是 1)。
    參考與挑戰密文來自同一次建索引的不同節點,所以 ASHVE 的 id_x、ASHVE+ 的 r 都不同,
    直接比較整個密文是猜不出來的;攻擊只比較「第 0 格 ⊕ 第 1 格」。"""
    n = 20
    wins = 0
    for _ in range(trials):
        sch = make_scheme(hve, n)                     # 挑戰者的新金鑰
        ctx = sch.begin_build()
        ref = ctx.enc([0] * n).c                      # 加密 oracle:節點 0
        m0, m1 = [0] * n, [0, 1] + [0] * (n - 2)
        b = random.randrange(2)
        ch = ctx.enc(m1 if b else m0).c               # 挑戰密文:節點 1
        guess = 0 if xor(ch[0], ch[1]) == xor(ref[0], ref[1]) else 1
        wins += guess == b
    return wins, trials


# ------------------------------------------------------------
# A2:伺服器從 v4 的一層還原所有葉節點的值
# ------------------------------------------------------------
def collect(node, leaves, internals):
    if node.is_leaf:
        leaves.append(node)
    else:
        internals.append(node)
        for ch in node.children:
            collect(ch, leaves, internals)


def recover_layer(root, MAX: int, x: int, n: int) -> dict:
    """只用密文與樹形還原葉節點的值。回傳 {rid: 還原的值或 None(有歧義,不猜)}。
    只看前 n 格;ASHVE / ASHVE+ 後面多出的 t 格額外位置用不到。"""
    leaves, internals = [], []
    collect(root, leaves, internals)

    # 步驟 1、2:位置 0 是第一段 tri-DAG 的根,每個節點這一格都是 1,拿來當參考點。
    #           D_j = c_j ⊕ c_0,mask 消掉,只剩「第 j 格是 0 還是 1」的資訊。
    D = {id(v): [xor(v.ct.c[j], v.ct.c[0]) for j in range(n)] for v in leaves + [root]}

    # 步驟 3:每個位置把葉節點依 D_j 分組;根是所有葉的 OR,和根同一組的就是 1。
    known = {}       # (葉節點 id, j) -> bit
    uniform = []     # 所有葉節點同值的位置:看得出大家相同,但不知道是 0 還是 1
    for j in range(n):
        groups = defaultdict(list)
        for v in leaves:
            groups[D[id(v)][j]].append(v)
        if len(groups) == 2:
            one = D[id(root)][j]
            for val, vs in groups.items():
                for v in vs:
                    known[(id(v), j)] = 1 if val == one else 0
        else:
            uniform.append(j)

    # 步驟 4:用公開的編碼表反查。uniform 的位置用「所有葉節點都要找得到合法值」來決定。
    enc = {v: dag_get_BT(v, MAX, x) for v in range(2 ** MAX)}
    decided = [j for j in range(n) if j not in uniform]
    cand = {id(v): [val for val, bt in enc.items()
                    if all(bt[j] == known[(id(v), j)] for j in decided)]
            for v in leaves}
    patterns = None
    for v in leaves:
        ps = {tuple(enc[val][j] for j in uniform) for val in cand[id(v)]}
        patterns = ps if patterns is None else patterns & ps
    out = {}
    for v in leaves:
        vals = [val for val in cand[id(v)]
                if patterns and tuple(enc[val][j] for j in uniform) in patterns]
        out[v.rid] = vals[0] if len(vals) == 1 else None
    return out


def server_recovery(hve: str, N: int, MAX: int = 8, x: int = 2, t: int = 2, seed: int = 0):
    """客戶端插入 N 筆隨機值;伺服器只拿每層的根節點做攻擊,最後再和真值比對。"""
    rnd = random.Random(seed)
    d = DynamicGPPT(MAX=MAX, t=t, x=x, hve=hve)
    for _ in range(N):
        d.insert(rnd.randrange(2 ** MAX))

    n = bitmap_len(MAX, x)                            # 公開參數算得出來,不用看客戶端
    server_view = {i: info["root"] for i, info in d.layers.items()}   # 伺服器只看到這些

    right = total = amb = 0
    for root in server_view.values():
        for rid, guess in recover_layer(root, MAX, x, n).items():
            total += 1
            if guess is None:
                amb += 1
            elif guess == d.values[rid]:              # 只在這裡用客戶端的真值核對
                right += 1
    return right, amb, total, sorted(d.layers)


if __name__ == "__main__":
    targets = sys.argv[1:] or list(SCHEMES)           # 預設:shve、ashve
    for h in targets:
        if h not in HVE_CHOICES:
            sys.exit(f"未知的方案 {h},可用:{HVE_CHOICES}")

    print("A1 IND-CPA 遊戲(攻擊者只比較密文中兩個位置的 XOR)")
    for h in targets:
        w, tr = ind_cpa_game(h)
        print(f"   {h:10s}:猜對 {w}/{tr}(隨機猜約 50%)")

    print("\nA2 伺服器不用金鑰、不用 token,從 v4 的密文與樹形還原葉節點的值")
    for h in targets:
        for N, MAX in ((64, 8), (100, 8), (128, 12), (1000, 8)):
            r, a, tot, layers = server_recovery(h, N, MAX=MAX, seed=N)
            print(f"   {h:10s} N={N:4d} MAX={MAX:2d} 層={layers}:"
                  f"正確還原 {r}/{tot},有歧義不猜 {a},猜錯 {tot - r - a}")