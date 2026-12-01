"""
hve.py
======
SHVE 與 ASHVE 的實作,依 EPRQ 論文(Liang et al., IEEE TIFS 2024)Section III-C 與
Section V-A-1 的定義。介面與 ashve_plus.py 的 ASHVEPlus 相同,可直接接進 DG-PPT:
    scheme.begin_build()  → ctx;ctx.enc(bitmap) → Ciphertext
    scheme.gen_key(pred)  → Token
    Scheme.query(tok, ct) → bool

ASHVE+(G-PPT Definition 3)是實驗室正在做的部分,這裡不使用(仍保留在 ashve_plus.py)。

SHVE(Lai et al. CCS 2018;EPRQ 論文 III-C 的寫法)
-------------------------------------------------
  Setup  : msk ← {0,1}^λ
  KeyGen : S = {l | v_l ≠ *};取隨機 K
           d0 = ⊕_{l∈S} F0(msk, v_l ‖ l) ⊕ K;d1 = Sym.Enc(K, 0…0);輸出 (d0, d1, S)
  Enc    : c_l = F0(msk, x_l ‖ l),l ∈ [m]
  Query  : K' = ⊕_{l∈S} c_l ⊕ d0;Sym.Dec(K', d1) = 0…0 則匹配
  特性   : 密文長度 m;token 的 |S| 就是非 * 位置數(論文指出會洩漏編碼長度)。

ASHVE(EPRQ 論文 V-A-1)
-----------------------
  Setup  : msk ← {0,1}^λ;額外位置數 t;雜湊 H: {0,1}* → {0,1}(輸出 1 個 bit)
  KeyGen : S1 = 非 * 位置;d0' = ⊕_{l∈S1} F(msk, v_l ‖ l) ⊕ K;d1 = Sym.Enc(K, 0…0)
           從 [1, t] 隨機選 S2,使 |S1 ∪ S2| 為偶數
           d0'' = ⊕_{j∈S2} F(msk, H(j) ‖ (j + m));d0 = d0' ⊕ d0'';S = S1 ∪ {j + m}
  Enc    : x' = (x_1, …, x_m, H(1), …, H(t))
           c_l = F(msk, x'[l] ‖ l) ⊕ F(msk, id_x),l ∈ [m + t]
  Query  : 同 SHVE;|S| 為偶數,所以 F(msk, id_x) 被 XOR 偶數次而抵消
  特性   : 密文長度 m + t;token 多了 S2 的額外位置,用來遮掩 |S1|。

id_x 的取法
-----------
論文只寫「F(msk, id_x)」。DG-PPT 裡每一層用自己的 msk,所以 id 只需在同一次建層中唯一:
這裡用建層時的節點流水號(BuildContext 內的計數器)。

位置編號
--------
論文的位置從 1 開始;這裡從 0 開始,bitmap 位置 0…m−1,額外位置 m…m+t−1。
這只是編號方式,不影響運算。

安全性備註(不在本次效能比較範圍,詳見筆記 A9)
------------------------------------------------
SHVE 的密文每個位置是決定性的;ASHVE 同一密文的每個位置 XOR 同一個 F(msk, id_x),
任兩個位置相 XOR 就會消掉。兩者都會讓伺服器看出「各節點在每個位置的 bit 是否相同」。
"""
import hashlib
import os
import secrets
from typing import Dict, List, Optional, Sequence

from ashve_plus import (ZERO, Ciphertext, Token, F, _encode, _xor, sym_dec,
                        sym_enc)

NO_NONCE = b""  # SHVE / ASHVE 的密文不帶 nonce;沿用 Ciphertext 結構時 r 填空


def H_bit(j: int) -> int:
    """EPRQ 的 H: {0,1}* → {0,1}:額外位置 j 的值(1 個 bit)。"""
    return hashlib.sha256(b"ASHVE-extra|" + str(j).encode()).digest()[0] & 1


# ------------------------------------------------------------
# SHVE
# ------------------------------------------------------------
class SHVE:
    name = "SHVE"

    def __init__(self, n: int, t: int = 0, msk: Optional[bytes] = None):
        """n:bitmap 長度。t 不使用(保留參數,讓介面與 ASHVE 一致)。"""
        self.n = n
        self.t = 0
        self.msk = msk if msk is not None else os.urandom(32)   # Setup

    @property
    def ct_len(self) -> int:
        return self.n

    def enc(self, x: Sequence[int], node_id: Optional[int] = None) -> Ciphertext:
        if len(x) != self.n:
            raise ValueError(f"bitmap 長度應為 {self.n},實際 {len(x)}")
        c = [F(self.msk, _encode(v, l)) for l, v in enumerate(x)]  # c_l = F0(msk, x_l ‖ l)
        return Ciphertext(NO_NONCE, c)

    def begin_build(self) -> "BuildContext":
        return BuildContext(self)

    def gen_key(self, pred: Dict[int, int]) -> Token:
        S = sorted(pred)
        if any(not 0 <= j < self.n for j in S):
            raise ValueError("S 的位置超出 bitmap 範圍")
        K = os.urandom(len(ZERO))
        d0 = K
        for j in S:
            d0 = _xor(d0, F(self.msk, _encode(pred[j], j)))
        return Token(d0, sym_enc(K, ZERO), S)

    @staticmethod
    def query(tok: Token, ct: Ciphertext) -> bool:
        K = tok.d0
        for j in tok.S:
            K = _xor(K, ct.c[j])
        return sym_dec(K, tok.d1) == ZERO


# ------------------------------------------------------------
# ASHVE
# ------------------------------------------------------------
class ASHVE(SHVE):
    name = "ASHVE"

    def __init__(self, n: int, t: int, msk: Optional[bytes] = None):
        if t < 1:
            raise ValueError("t 至少要 1,才能把奇數的 |S1| 補成偶數")
        super().__init__(n, 0, msk)
        self.t = t
        self._extra = [H_bit(j) for j in range(1, t + 1)]       # H(1)…H(t)

    @property
    def ct_len(self) -> int:
        return self.n + self.t

    def enc(self, x: Sequence[int], node_id: Optional[int] = None) -> Ciphertext:
        if len(x) != self.n:
            raise ValueError(f"bitmap 長度應為 {self.n},實際 {len(x)}")
        if node_id is None:
            raise ValueError("ASHVE.Enc 需要 id_x")
        mask = F(self.msk, b"id|" + str(node_id).encode())      # F(msk, id_x)
        x_ext = list(x) + self._extra                            # x' = (x, H(1), …, H(t))
        c = [_xor(F(self.msk, _encode(v, l)), mask) for l, v in enumerate(x_ext)]
        return Ciphertext(NO_NONCE, c)

    def gen_key(self, pred: Dict[int, int]) -> Token:
        S1 = sorted(pred)
        if any(not 0 <= j < self.n for j in S1):
            raise ValueError("S1 的位置超出 bitmap 範圍")
        K = os.urandom(len(ZERO))
        d0 = K
        for j in S1:                                             # d0'
            d0 = _xor(d0, F(self.msk, _encode(pred[j], j)))
        d1 = sym_enc(K, ZERO)
        S2 = self._pick_S2(len(S1))
        for j in S2:                                             # d0'' (位置 j-1+n,即論文的 j+m)
            d0 = _xor(d0, F(self.msk, _encode(self._extra[j - 1], j - 1 + self.n)))
        return Token(d0, d1, S1 + [j - 1 + self.n for j in S2])

    def _pick_S2(self, size_S1: int) -> List[int]:
        """從 [1, t] 隨機選 S2,使 |S1 ∪ S2| 為偶數(在所有合格子集中均勻選)。"""
        cands = [m for m in range(1 << self.t)
                 if (size_S1 + bin(m).count("1")) % 2 == 0]
        m = secrets.choice(cands)
        return [j + 1 for j in range(self.t) if m >> j & 1]


class BuildContext:
    """一次建索引:替每個節點配一個在本次建索引中唯一的 id(ASHVE 的 id_x)。"""

    def __init__(self, scheme: SHVE):
        self.scheme = scheme
        self._next_id = 0

    def enc(self, x: Sequence[int]) -> Ciphertext:
        node_id = self._next_id
        self._next_id += 1
        return self.scheme.enc(x, node_id=node_id)


SCHEMES = {"shve": SHVE, "ashve": ASHVE}
