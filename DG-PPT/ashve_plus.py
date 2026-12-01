"""
ashve_plus.py
=============
G-PPT 論文 Definition 3 的 ASHVE+(Additional Symmetric-key Hidden Vector
Encryption, plus)實作。用來取代學長程式裡的 aes() 與 key_trap 寫法。

和學長程式的差別
----------------
                     學長程式                      本檔
  PRF F              aes(),AES 金鑰是公開的範例金鑰    HMAC-SHA256(msk, ·),msk 是 32 bytes 祕密金鑰
  密文               c[i] = aes(bit + i)            c_l = F(msk, x'[l] ‖ l) ⊕ F(msk, r)
  nonce r            沒有                           有,兩種模式(見下)
  運算               整數加減                        XOR
  額外位置的值        i % 2                          H(j)
  S2                 固定加 1 個                     隨機選,使 |S1 ∪ S2| 為偶數
  d1                 aes(0, key_trap)               Sym.Enc(K, 0…0)

兩種 nonce 模式(對應問題 A5:論文前後說法不一致,等學長回覆)
--------------------------------------------------------------
  nonce_mode="per_build"  【論文 IV-C(ASHVE+ 小節,Eq. (6) 之後,藍字新增)的說法】
      同一次 IndexBuild 的所有節點共用同一個 r;
      原文:"all nodes encrypted during a single IndexBuild execution share the same r"。
      後果:同一次建索引內,bitmap 相同的節點密文也相同
      (例如重複值的葉節點、bitmap 與子節點一樣的內部節點)。

  nonce_mode="per_node"   【論文 VI-B Theorem 1(Data Privacy)證明的說法】
      每個節點加密時各自取新的 r;
      原文:"each invocation of ASHVE+.Enc(SK, idx) samples a fresh nonce r"。
      後果:每個密文都不同;代價是每個節點多存一個 r。

為什麼 r 不影響查詢正確性
-------------------------
Query 時 K' = ⊕_{j∈S} c_j ⊕ d0,其中每個 c_j 都帶一個 F(msk, r)。
|S| 一定是偶數,所以 F(msk, r) 被 XOR 偶數次,互相抵消(a ⊕ a = 0)。
這也是運算必須改成 XOR 的原因:學長程式用整數加減,偶數個 F(r) 不會抵消。

簡化之處:論文的 r 長度是 λ + log λ bits,這裡取 128 bits;PRF 用 HMAC-SHA256,
Sym 用「iv ‖ (m ⊕ F(K, iv))」,都是標準的 IND-CPA 構造。
只用 Python 標準函式庫。這是教學與實驗用的實作,沒有經過安全審查。
"""
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

LAMBDA_BYTES = 16          # 安全參數 λ = 128 bits:PRF 輸出、nonce、K 的長度
NONCE_MODES = ("per_node", "per_build")


# ------------------------------------------------------------
# 基本元件:PRF F、雜湊 H、對稱加密 Sym
# ------------------------------------------------------------
def _xor(a: bytes, b: bytes) -> bytes:
    # 用整數 XOR 一次處理整個字串(比逐 byte 的 Python 迴圈快很多,結果相同)
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def F(key: bytes, data: bytes) -> bytes:
    """PRF:HMAC-SHA256 截成 λ bits。"""
    return hmac.new(key, data, hashlib.sha256).digest()[:LAMBDA_BYTES]


def H(j: int) -> bytes:
    """論文的雜湊 H,用來產生額外位置的值 H(1)…H(t)。"""
    return hashlib.sha256(b"ASHVE+-extra|" + str(j).encode()).digest()[:LAMBDA_BYTES]


def _encode(value, pos: int) -> bytes:
    """把「值 ‖ 位置」編成 PRF 的輸入。value 是 bitmap 的 0/1,或額外位置的 H(j)。"""
    v = value if isinstance(value, bytes) else b"b" + str(value).encode()
    return b"v|" + v + b"|p|" + str(pos).encode()


def sym_enc(K: bytes, m: bytes) -> bytes:
    """Sym.Enc:以 PRF 做的 IND-CPA 對稱加密,iv ‖ (m ⊕ F(K, iv))。"""
    iv = os.urandom(LAMBDA_BYTES)
    return iv + _xor(m, F(K, b"sym|" + iv))


def sym_dec(K: bytes, ct: bytes) -> bytes:
    iv, body = ct[:LAMBDA_BYTES], ct[LAMBDA_BYTES:]
    return _xor(body, F(K, b"sym|" + iv))


ZERO = bytes(LAMBDA_BYTES)  # 論文的 0…0


# ------------------------------------------------------------
# 資料結構
# ------------------------------------------------------------
@dataclass
class Ciphertext:
    r: bytes                # nonce
    c: List[bytes]          # c_l,長度 n + t


@dataclass
class Token:
    d0: bytes
    d1: bytes
    S: List[int]            # 要檢查的位置(S1 ∪ {j+n | j∈S2}),伺服器看得到


# ------------------------------------------------------------
# ASHVE+
# ------------------------------------------------------------
class ASHVEPlus:
    """
    n:bitmap 長度(不含額外位置);t:額外位置數。
    msk:主金鑰;不給就隨機產生(Setup)。
    nonce_mode:"per_node" 或 "per_build",見檔頭說明。
    """

    def __init__(self, n: int, t: int, msk: Optional[bytes] = None,
                 nonce_mode: str = "per_node"):
        if nonce_mode not in NONCE_MODES:
            raise ValueError(f"nonce_mode 必須是 {NONCE_MODES}")
        if t < 1:
            raise ValueError("t 至少要 1,才能把奇數的 |S1| 補成偶數")
        self.n, self.t = n, t
        self.msk = msk if msk is not None else os.urandom(32)   # Setup
        self.nonce_mode = nonce_mode
        self._extra = [H(j) for j in range(1, t + 1)]            # H(1)…H(t)

    # ---------------- Enc ----------------
    def enc(self, x: Sequence[int], r: Optional[bytes] = None) -> Ciphertext:
        """加密一個 bitmap x(長度 n)。r 不給就取新的 nonce。"""
        if len(x) != self.n:
            raise ValueError(f"bitmap 長度應為 {self.n},實際 {len(x)}")
        r = r if r is not None else os.urandom(LAMBDA_BYTES)
        mask = F(self.msk, b"nonce|" + r)                        # F(msk, r)
        x_ext = list(x) + self._extra                            # x' = (x, H(1), …, H(t))
        c = [_xor(F(self.msk, _encode(v, l)), mask) for l, v in enumerate(x_ext)]
        return Ciphertext(r, c)

    def begin_build(self) -> "BuildContext":
        """開始一次 IndexBuild。用回傳的 ctx.enc() 加密這次建索引的每個節點,
        nonce 依 nonce_mode 決定要共用還是每次新取。"""
        return BuildContext(self)

    # ---------------- GenKey ----------------
    def gen_key(self, pred: Dict[int, int]) -> Token:
        """pred:{位置: 期望值},即謂詞向量 σ 中不是 * 的位置(S1)。
        G-PPT 的查詢裡期望值都是 1。"""
        S1 = sorted(pred)
        if any(not 0 <= j < self.n for j in S1):
            raise ValueError("S1 的位置超出 bitmap 範圍")
        K = os.urandom(LAMBDA_BYTES)
        d0 = K
        for j in S1:                                             # d0' = ⊕ F(msk, σ_j ‖ j) ⊕ K
            d0 = _xor(d0, F(self.msk, _encode(pred[j], j)))
        d1 = sym_enc(K, ZERO)                                    # d1 = Sym.Enc(K, 0…0)

        S2 = self._pick_S2(len(S1))                              # 使 |S1 ∪ S2| 為偶數
        for j in S2:                                             # d0'' = ⊕ F(msk, H(j) ‖ (j+n))
            d0 = _xor(d0, F(self.msk, _encode(self._extra[j - 1], j - 1 + self.n)))
        S = S1 + [j - 1 + self.n for j in S2]
        return Token(d0, d1, S)

    def _pick_S2(self, size_S1: int) -> List[int]:
        """從 [t] 中隨機選一個子集 S2,使 size_S1 + |S2| 為偶數(在所有合格子集中均勻選)。"""
        candidates = [m for m in range(1 << self.t)
                      if (size_S1 + bin(m).count("1")) % 2 == 0]
        m = secrets.choice(candidates)
        return [j + 1 for j in range(self.t) if m >> j & 1]

    # ---------------- Query ----------------
    @staticmethod
    def query(tok: Token, ct: Ciphertext) -> bool:
        """伺服器端執行:K' = ⊕_{j∈S} c_j ⊕ d0;若 Sym.Dec(K', d1) = 0…0 則匹配。
        F(msk, r) 被 XOR 了 |S| 次(偶數),所以抵消。"""
        K = tok.d0
        for j in tok.S:
            K = _xor(K, ct.c[j])
        return sym_dec(K, tok.d1) == ZERO


class BuildContext:
    """一次 IndexBuild 的 nonce 管理。"""

    def __init__(self, scheme: ASHVEPlus):
        self.scheme = scheme
        if scheme.nonce_mode == "per_build":
            # 【per_build:論文 IV-C 的說法】整次建索引只取一個 r,所有節點共用
            self._shared_r = os.urandom(LAMBDA_BYTES)
        else:
            self._shared_r = None

    def enc(self, x: Sequence[int]) -> Ciphertext:
        if self.scheme.nonce_mode == "per_build":
            # 【per_build】用同一個 r
            return self.scheme.enc(x, r=self._shared_r)
        # 【per_node:論文 Theorem 1 證明的說法】每個節點取新的 r
        return self.scheme.enc(x, r=None)
