"""
dynamic_gppt_v4.py
==================
動態 G-PPT,加密方式可選 SHVE 或 ASHVE。

和 v3 的差別:只有「每層用哪一種 HVE 加密」不同,其餘(分層方式、lazy deletion、
排序建樹、tri-DAG 編碼、範圍分解、查詢)完全沿用 dynamic_gppt_v3.py。

    DynamicGPPT(MAX=8, t=2, x=2, hve="ashve")   # 或 hve="shve"

  hve="shve"   每層用 SHVE(Lai et al.):密文長度 n,token 只含非 * 位置
  hve="ashve"  每層用 ASHVE(EPRQ):密文長度 n + t,token 另加 S2 使 |S| 為偶數
  (hve="ashve_plus" 仍可用,僅供對照,不在本次比較範圍)

每層的 msk = HMAC-SHA256(master, "layer|" ‖ uid),與 v3 相同。
"""
import hashlib
import hmac

import dynamic_gppt_v3 as v3
from ashve_plus import ASHVEPlus
from hve import SCHEMES

# 直接沿用 v3 的伺服器端函式(它們只呼叫 scheme.begin_build / gen_key / query,
# 三種 HVE 的 Query 演算法相同:K' = ⊕ c_j ⊕ d0,再 Sym.Dec)
build_layer = v3.build_layer
gen_token = v3.gen_token
search_layer = v3.search_layer
bitmap_len = v3.bitmap_len


class DynamicGPPT(v3.DynamicGPPT):
    def __init__(self, MAX=8, t=2, x=2, ratios=None, hve="ashve"):
        if hve not in (*SCHEMES, "ashve_plus"):
            raise ValueError(f"hve 必須是 {(*SCHEMES, 'ashve_plus')}")
        super().__init__(MAX=MAX, t=t, x=x, ratios=ratios, nonce_mode="per_node")
        self.hve = hve

    def _layer_scheme(self, uid: int):
        msk = hmac.new(self._master, b"layer|" + str(uid).encode(), hashlib.sha256).digest()
        if self.hve == "ashve_plus":
            return ASHVEPlus(self.n, self.t, msk=msk, nonce_mode="per_node")
        return SCHEMES[self.hve](self.n, self.t, msk=msk)
