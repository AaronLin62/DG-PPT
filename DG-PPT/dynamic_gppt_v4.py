"""
dynamic_gppt_v4.py
==================
動態 G-PPT(DG-PPT)主線版本,每層可選 SHVE 或 ASHVE 加密。

本檔不依賴 dynamic_gppt_v2.py、dynamic_gppt_v3.py,原本借用的函式都已寫進來:
  來自 v2:_or、_split、btq_indices
  來自 v3:bitmap_len、ServerNode、build_layer、gen_token、match、search_layer、DynamicGPPT

需要的檔案
  本專案:hve.py(SHVE、ASHVE;它再用到 ashve_plus.py 的共用元件 F、Sym)
  學長的:BT_DAG.py(dag_get_BT)、dag_range_decomposition.py
          (這兩個檔再用到 range_query_decomposition_v2.py 與 AES.py)

用法
    idx = DynamicGPPT(MAX=8, t=2, x=2, hve="ashve")   # 或 hve="shve"
    rid = idx.insert(42)
    idx.delete(rid)
    idx.query_values((0, 120))

  hve="shve"   每層用 SHVE(Lai et al.):密文長度 n,token 只含非 * 位置
  hve="ashve"  每層用 ASHVE(EPRQ):密文長度 n + t,token 另加 S2 使 |S| 為偶數
  hve="ashve_plus" 仍可用(G-PPT 的 ASHVE+,per_node nonce),僅供對照

設計(與 v3 相同)
  - 分層索引(binary counter):第 i 層最多 2^i 筆,插入時從第 0 層往上合併到第一個空層並重建
  - 每層一棵 k-ary PPT:資料依值排序、依 ratios 分組,內部節點 bitmap = 子節點的 OR
  - 每層的 msk = HMAC-SHA256(master, "layer|" ‖ uid),合併後換新
  - 刪除:lazy deletion,只在客戶端標記,下次合併時才真正移除
"""
import hashlib
import hmac
import os
from typing import Dict, List, Optional, Set, Tuple

from BT_DAG import dag_get_BT
from dag_range_decomposition import dag_range_decomposition
from hve import SCHEMES

HVE_CHOICES = (*SCHEMES, "ashve_plus")   # ("shve", "ashve", "ashve_plus")


# ------------------------------------------------------------
# 編碼與分組的輔助函式(原本在 v2)
# ------------------------------------------------------------
def bitmap_len(MAX: int, x: int) -> int:
    """額外位置之前的 bitmap 長度 L0 = x·(s+1)(s+2)/2,s = MAX / x。"""
    s = MAX // x
    return x * (s + 1) * (s + 2) // 2


def _or(bts: List[List[int]]) -> List[int]:
    """多個 bitmap 逐位 OR(內部節點的 bitmap)。"""
    out = [0] * len(bts[0])
    for bt in bts:
        for i, b in enumerate(bt):
            out[i] |= b
    return out


def _split(items: list, ratios: List[float]) -> List[list]:
    """依 ratios 把已排序的資料切成 k 組(最後一組拿剩下的全部;每組至少 1 筆)。"""
    total, start, groups = len(items), 0, []
    for i, r in enumerate(ratios):
        cnt = (total - start) if i == len(ratios) - 1 else max(1, int(total * r))
        end = min(start + cnt, total)
        if end > start:
            groups.append(items[start:end])
        start = end
    return groups


def btq_indices(q: Tuple[int, int], MAX: int, x: int) -> List[List[int]]:
    """把查詢範圍 q 拆成最小前綴覆蓋;每個前綴回傳 bitmap 中「應為 1」的位置(含各段的 root)。
    輸出與學長的 dag_get_BTQ_list 相同,但用 dag_range_decomposition(成本約 O(MAX))
    取代 gettoken(成本 O(2^MAX))。"""
    s = MAX // x
    seg = (s + 1) * (s + 2) // 2
    out = []
    for tok in dag_range_decomposition(q, MAX):
        S, offset = [], 0
        for i in range(x):
            S.append(offset)                      # 每段的 root 一定是 1
            lvl = pos = 0
            for bit in tok[s * i:s * (i + 1)]:
                if bit != "*":
                    lvl += 1
                    if bit == "1":
                        pos += 1
                    S.append(offset + lvl * (lvl + 1) // 2 + pos)
            offset += seg
        out.append(S)
    return out


# ------------------------------------------------------------
# 伺服器端資料結構:只有密文、結構、rid
# ------------------------------------------------------------
class ServerNode:
    __slots__ = ("ct", "children", "rid")

    def __init__(self):
        self.ct = None                              # Ciphertext
        self.children: List["ServerNode"] = []
        self.rid: Optional[int] = None              # 只有葉節點有

    @property
    def is_leaf(self) -> bool:
        return self.rid is not None


def build_layer(records: List[Tuple[int, int]], scheme, MAX: int, x: int,
                ratios: List[float]) -> ServerNode:
    """records: [(rid, value)]。建一層 k-ary PPT,每個節點用 scheme 加密。
    整層是一次 IndexBuild(ASHVE 的 id_x 在這次建層中唯一)。"""
    ctx = scheme.begin_build()
    records = sorted(records, key=lambda r: (r[1], r[0]))   # 依值排序,剪枝才有效

    def leaf(rid: int, val: int):
        bt = dag_get_BT(val, MAX, x)                 # 額外位置由 HVE 內部補上
        node = ServerNode()
        node.rid = rid
        node.ct = ctx.enc(bt)
        return node, bt

    def rec(items):
        if len(items) == 1:
            return leaf(*items[0])
        if len({v for _, v in items}) == 1:          # 全是重複值:掛在同一個內部節點下
            kids = [leaf(*it) for it in items]
        else:
            kids = [rec(g) for g in _split(items, ratios) if g]
        node = ServerNode()
        bt = _or([b for _, b in kids])
        node.ct = ctx.enc(bt)
        node.children = [n for n, _ in kids]
        return node, bt

    return rec(records)[0]


# ------------------------------------------------------------
# Token 與查詢
# ------------------------------------------------------------
def gen_token(q: Tuple[int, int], MAX: int, scheme, x: int) -> list:
    """覆蓋 q 的每個前綴各產生一個 token(謂詞:這些位置都是 1)。"""
    return [scheme.gen_key({i: 1 for i in S}) for S in btq_indices(q, MAX, x)]


def match(ct, tokens: list) -> bool:
    """任一 token 匹配即為匹配。SHVE、ASHVE、ASHVE+ 的 Query 演算法相同:
    K' = ⊕_{j∈S} c_j ⊕ d0,再檢查 Sym.Dec(K', d1) 是否為 0…0。"""
    return any(SCHEMES["shve"].query(tk, ct) for tk in tokens)


def search_layer(node: ServerNode, tokens: list, out: List[int]) -> int:
    """從 node 往下查詢;回傳造訪的節點數,匹配的葉節點把 rid 放進 out。"""
    visited = 1
    if match(node.ct, tokens):
        if node.is_leaf:
            out.append(node.rid)
        else:
            for ch in node.children:
                visited += search_layer(ch, tokens, out)
    return visited


# ------------------------------------------------------------
# 客戶端:分層索引管理
# ------------------------------------------------------------
class DynamicGPPT:
    def __init__(self, MAX=8, t=2, x=2, ratios=None, hve="ashve"):
        if MAX % x != 0:
            raise ValueError("MAX 必須能被 x 整除(否則會丟 bit,問題 A6)")
        if hve not in HVE_CHOICES:
            raise ValueError(f"hve 必須是 {HVE_CHOICES}")
        if hve != "shve" and t < 1:
            raise ValueError("ASHVE / ASHVE+ 的 t 至少要 1")
        self.MAX, self.t, self.x = MAX, t, x
        self.ratios = ratios or [0.15, 0.70, 0.15]
        self.hve = hve
        self.n = bitmap_len(MAX, x)
        self._master = os.urandom(32)
        self._uid = 0
        self._next_rid = 0
        # ---- 客戶端狀態(O(n))----
        self.values: Dict[int, int] = {}
        self.deleted: Set[int] = set()
        # ---- 伺服器端(模擬)----
        # layers[i] = {"root": 伺服器端根節點, "scheme": 該層的 HVE(含 msk,屬於客戶端), "rids": [...]}
        self.layers: Dict[int, dict] = {}
        self.stats = {"merges": 0, "layer_builds": 0, "visited": 0}

    def _layer_scheme(self, uid: int):
        """層的 msk = HMAC-SHA256(master, "layer|" ‖ uid),完整 32 bytes。"""
        msk = hmac.new(self._master, b"layer|" + str(uid).encode(), hashlib.sha256).digest()
        if self.hve == "ashve_plus":
            from ashve_plus import ASHVEPlus           # 只在選用 ASHVE+ 時才需要
            return ASHVEPlus(self.n, self.t, msk=msk, nonce_mode="per_node")
        return SCHEMES[self.hve](self.n, self.t, msk=msk)

    def insert(self, val: int) -> int:
        if not 0 <= val < 2 ** self.MAX:
            raise ValueError(f"值必須在 [0, {2 ** self.MAX - 1}]")
        rid = self._next_rid
        self._next_rid += 1
        self.values[rid] = val
        pending, i = [rid], 0
        while i in self.layers:                        # binary counter:往上找空層,沿途合併
            pending = self.layers.pop(i)["rids"] + pending
            self.stats["merges"] += 1
            i += 1
        pending = [r for r in pending if r not in self.deleted]   # 合併時才真正移除已刪除資料
        self._build(i, pending)
        return rid

    def _build(self, layer_id: int, rids: List[int]):
        if not rids:
            return
        self._uid += 1
        scheme = self._layer_scheme(self._uid)
        root = build_layer([(r, self.values[r]) for r in rids], scheme,
                           self.MAX, self.x, self.ratios)
        self.layers[layer_id] = {"root": root, "scheme": scheme, "rids": list(rids)}
        self.stats["layer_builds"] += 1

    def delete(self, rid: int) -> None:
        """Lazy deletion:只在客戶端標記;下次合併時才從索引中消失。"""
        if rid in self.values:
            self.deleted.add(rid)

    def query(self, q: Tuple[int, int]) -> Set[int]:
        """回傳符合範圍 q 的 rid(已排除刪除的)。"""
        found: List[int] = []
        for info in self.layers.values():
            tokens = gen_token(q, self.MAX, info["scheme"], self.x)
            self.stats["visited"] += search_layer(info["root"], tokens, found)
        return {r for r in found if r not in self.deleted}

    def query_values(self, q) -> List[int]:
        return sorted(self.values[r] for r in self.query(q))

    def live(self) -> Dict[int, int]:
        return {r: v for r, v in self.values.items() if r not in self.deleted}