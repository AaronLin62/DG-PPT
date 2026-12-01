# DG-PPT:動態 G-PPT 加密範圍查詢(研究原型)

在 G-PPT(k-ary PPT 樹 + tri-DAG 編碼)的加密範圍查詢方案上加入**插入與刪除**。做法是分層索引,每層使用獨立的金鑰。

這是大學部專題的研究原型,重點在**功能正確性**和**安全性分析**,不是可上線的實作。使用前請先看 [安全性提醒](#安全性提醒)。

---

## 目錄

- [環境需求](#環境需求)
- [快速開始](#快速開始)
- [檔案說明](#檔案說明)
- [運作方式](#運作方式)
- [執行測試與實驗](#執行測試與實驗)
- [SHVE 與 ASHVE 的效能比較](#shve-與-ashve-的效能比較)
- [對原始程式的修正](#對原始程式的修正)
- [安全性提醒](#安全性提醒)
- [已知限制與待辦](#已知限制與待辦)
- [參考文獻](#參考文獻)

---

## 環境需求

- Python 3.9 以上(開發時使用 3.13)
- 主程式只用到標準函式庫,不需要另外安裝套件
- 只有畫圖的 `plot_hve.py` 需要 `matplotlib`:

```bash
pip install matplotlib
```

所有 `.py` 檔都放在**同一個資料夾**,在該資料夾裡執行即可。

---

## 快速開始

```python
from dynamic_gppt_v4 import DynamicGPPT

idx = DynamicGPPT(MAX=8, t=2, x=2, hve="ashve")   # 值域 [0, 255];hve 可選 "shve" 或 "ashve"

for v in [3, 9, 6, 12, 7]:
    idx.insert(v)                 # 回傳這筆資料的 rid(0, 1, 2, ...)

print(idx.query_values((5, 10)))  # [6, 7, 9]
idx.delete(1)                     # 刪掉 rid 1(值 9)
print(idx.query_values((5, 10)))  # [6, 7]
```

| 參數 | 意義 | 限制 |
|---|---|---|
| `MAX` | 值的位元數,值域是 `[0, 2^MAX − 1]` | 必須能被 `x` 整除 |
| `x` | 把值切成幾段做 tri-DAG 編碼 | `MAX % x == 0` |
| `t` | ASHVE 的額外位置數 | 用 ASHVE 時 `t ≥ 1` |
| `ratios` | 建樹時每個節點的分組比例 | 預設 `[0.15, 0.70, 0.15]` |
| `hve` | 每層用的加密方案 | `"shve"`、`"ashve"`(預設)、`"ashve_plus"`(僅供對照) |

參數不合法時,例如 `MAX % x ≠ 0`,或值超出值域,會直接丟出 `ValueError`。

---

## 檔案說明

### 主程式(DG-PPT v4)

| 檔案 | 內容 |
|---|---|
| `dynamic_gppt_v4.py` | **主程式**。分層索引、建樹、產生 token、搜尋、插入與刪除。不依賴 v2、v3 |
| `hve.py` | SHVE(Lai et al. CCS 2018)與 ASHVE(EPRQ)的實作 |
| `ashve_plus.py(已棄用)` | ASHVE+(G-PPT Definition 3)。也提供 `hve.py` 用到的共用元件:PRF `F`、`sym_enc`/`sym_dec`、`Ciphertext`、`Token` |

### 原始 G-PPT 的程式(已修正)

| 檔案 | 內容 | v4 是否需要 |
|---|---|---|
| `BT_DAG.py` | `dag_get_BT`:把值編成 tri-DAG bitmap | ✅ |
| `dag_range_decomposition.py` | 把查詢範圍拆成最少個前綴 | ✅ |
| `range_query_decomposition_v2.py` | 原版的 `gettoken`;`BT_DAG.py` 會 import | ✅(間接) |
| `AES.py` | 原版用來模擬加密的 AES。**只是測試用**,不提供安全性 | ✅(間接) |
| `kary_tree.py` | G-PPT 靜態版的 k-ary 樹 | — |
| `EPRQ_plus_DAG_new.py` | G-PPT 靜態版的 token 與查詢 | — |
| `BT_tree.py`、`EPRQ_plus_Tree.py` | EPRQ+ 的二元樹版本(比較對象) | — |

**執行 v4 最少需要 7 個檔案**:`dynamic_gppt_v4.py`、`hve.py`、`ashve_plus.py`、`BT_DAG.py`、`dag_range_decomposition.py`、`range_query_decomposition_v2.py`、`AES.py`。

### 測試、實驗與攻擊示範

| 檔案 | 內容 | 執行時間 |
|---|---|---|
| `test_hve.py` | **v4 的測試**:SHVE、ASHVE 單獨的正確性(H1–H4),以及 v4 的插入、刪除、多層查詢和暴力搜尋比對(D1–D2) | 數秒 |
| `check_correctness.py` | 原始 G-PPT 程式的正確性檢查(C1–C5,見[下方](#對原始程式的修正)) | 約 7 分鐘 |
| `test_decomposition_equiv.py` | `dag_range_decomposition` 和原版 `gettoken` 的輸出是否相同,以及速度比較 | 數秒 |
| `bench_hve.py` | SHVE 與 ASHVE 的效能比較(E1–E4),輸出 `results_hve.csv` | 完整版數分鐘;`--quick` 約 10 秒 |
| `plot_hve.py` | 讀 `results_hve.csv`,畫出 `hve_compare.png` | 數秒 |
| `attack_xor_pairs.py` | A9 攻擊示範:伺服器不用金鑰、不用 token,還原 v4 每一層的資料值 | 約 3 秒 |

### 舊版(保留作為紀錄)

| 檔案 | 內容 |
|---|---|
| `dynamic_gppt_v2.py`、`test_dynamic_v2.py`、`test_leakage.py` | v2:第一版分層索引,沿用 AES 模擬加密,以及洩漏檢查 |
| `dynamic_gppt_v3.py`、`test_dynamic_v3.py`、`test_ashve_plus.py`、`test_leakage_v3.py` | v3:改用 ASHVE+。A9 攻擊就是在這一版發現的 |

主線是 v4;v2、v3 不再更新。

---

## 運作方式

### 1. 編碼:值 → bitmap

一個 `MAX` bit 的值切成 `x` 段,每段 `s = MAX/x` bit,用 tri-DAG 編碼。第 `l` 層的第 `p` 個節點,位置是 `l(l+1)/2 + p`,其中 `p` 是前 `l` 個 bit 裡 1 的個數。每段有 `(s+1)(s+2)/2` 格,所以 bitmap 長度 `n = x·(s+1)(s+2)/2`。

例:`MAX=4, x=2` 時 `n = 12`,值 `6 = 01|10` 編成 `[1,1,0,0,1,0, 1,0,1,0,1,0]`。

### 2. 建索引:一層 = 一棵加密的 k-ary 樹

資料依值排序,再依 `ratios` 遞迴分組。葉節點存資料的 bitmap;內部節點存所有子節點 bitmap 的 OR。每個節點的 bitmap 用該層的 SHVE 或 ASHVE 加密。

內部節點是 OR,所以只要有子節點符合查詢,父節點一定也符合。剪枝因此不會漏掉答案。

### 3. 查詢

1. `dag_range_decomposition` 把範圍拆成最少個前綴,例如 `[5,10]` → `0101, 011*, 100*, 1010`。
2. 每個前綴轉成「哪些位置必須是 1」,各產生一個 token。
3. 伺服器從每層的根往下搜尋。節點不匹配就跳過整棵子樹;匹配的葉節點就把 rid 放進結果。

### 4. 動態化:分層索引(二進位計數器)

- 第 `i` 層最多放 `2^i` 筆資料。
- **插入**:從第 0 層往上,把有資料的層合併進來,直到遇到第一個空層,再重建成那一層。每筆資料均攤 O(log N) 次重建。
- **金鑰**:每次建層都換新金鑰,`msk = HMAC-SHA256(master, "layer|" ‖ uid)`,所以舊 token 對新層無效。
- **刪除**:lazy deletion。客戶端先標記,伺服器不動;下次合併到那一層時才真正移除。查詢結果由客戶端濾掉已刪除的 rid。

依序插入 3、9、6、12、7 時,各層的變化:

```
插入 rid0 → {0:[0]}
插入 rid1 → {1:[0,1]}            第 0 層併入第 1 層
插入 rid2 → {0:[2], 1:[0,1]}
插入 rid3 → {2:[0,1,2,3]}        第 0、1 層一起併入第 2 層
插入 rid4 → {0:[4], 2:[0,1,2,3]}
```

### 5. SHVE 與 ASHVE

| | SHVE | ASHVE |
|---|---|---|
| 密文第 `l` 格 | `F(msk, x_l ‖ l)` | `F(msk, x'_l ‖ l) ⊕ F(msk, id_x)` |
| 密文長度 | `n` | `n + t`(多 `t` 格固定值 `H(1..t)`) |
| token | `d0 = ⊕F(msk, v_j ‖ j) ⊕ K`,`d1 = Sym.Enc(K, 0)` | 同左,再補上 `S2` 讓 `|S|` 是偶數,mask 才會消掉 |
| 查詢 | `K' = ⊕_{j∈S} c_j ⊕ d0`,`Sym.Dec(K', d1) = 0` 就匹配 | 同左 |

要接新的加密方案,只要實作 `begin_build`、`enc`、`gen_key`、`query` 這 4 個介面,再加進 `hve.py` 的 `SCHEMES`。

---

## 執行測試與實驗

```bash
python3 test_hve.py                    # v4 測試,預期「結果:11/11 項通過」
python3 test_decomposition_equiv.py    # 範圍分解與原版 gettoken 一致性
python3 check_correctness.py           # 原始 G-PPT 正確性檢查,約 7 分鐘,預期 10/10

python3 bench_hve.py --quick           # 快速確認實驗程式能跑
python3 bench_hve.py                   # 完整實驗,輸出 results_hve.csv
python3 plot_hve.py                    # 畫圖,輸出 hve_compare.png

python3 attack_xor_pairs.py            # A9 攻擊,對 shve、ashve
python3 attack_xor_pairs.py ashve_plus # 也可以對 ASHVE+
```

`bench_hve.py` 的四組實驗:

| 實驗 | 內容 | 參數 |
|---|---|---|
| E1 | 建一層靜態索引 | N = 512 – 8192,MAX=14,x=2,t=2 |
| E2 | 查詢範圍大小 | N=4096,範圍佔值域 1%、5%、10%、20% |
| E3 | 切段數 x | MAX=12,N=2048,x = 2、3、4、6 |
| E4 | DG-PPT 逐筆插入 | N=1000(同時有多層) |

---

## SHVE 與 ASHVE 的效能比較

`bench_hve.py` 完整版的結果(Python 實作,時間只適合拿來相對比較):

| 項目 | SHVE | ASHVE | ASHVE ÷ SHVE |
|---|---|---|---|
| 建索引時間(E1,N=8192) | 1.94 s | 2.39 s | 約 1.2 倍 |
| 索引大小(E1,N=8192) | 15,406 KB | 15,834 KB | 多約 3% |
| 每個 token 的平均 \|S\|(E1,N=8192) | 90.7 | 97.8 | 多出補偶數的位置 |
| 查詢時間(E1,N=8192) | 5.43 ms | 5.67 ms | 在誤差範圍內 |
| 平均每筆插入(E4,N=1000) | 1.29 ms | 1.58 ms | 約 1.2 倍 |
| 最壞單次插入(E4,N=1000) | 130 ms | 163 ms | 合併所有層的那一次 |

兩者造訪的節點數相同(N=8192 時都是 220 個),所以查詢成本的差別只來自每次比對多 XOR 幾格。

---

## 對原始程式的修正

修正處都在程式碼中以 `[修正 ...]` 註解標示。

| 編號 | 檔案 | 問題 | 修正 |
|---|---|---|---|
| R5 | `BT_tree.py` | `bottom_up_merge` 在節點數是奇數時,會丟掉最後一個節點。例如 n=1000 時只剩 512 筆,查詢就漏掉資料 | 奇數時把最後一個節點直接帶到上一層 |
| A6 | `BT_DAG.py`(`dag_get_BT`)、`dag_range_decomposition.py`(`dag_get_BTQ_list`) | `MAX` 不能被 `x` 整除時,最後幾個 bit 沒被編碼,不同的值會得到相同的 bitmap。例如 `bits=12, x=5` 時 1000 和 1003 相同 | 直接丟出 `ValueError` |
| t=0 | `EPRQ_plus_DAG_new.py`(`token_gen_set_s`) | `t=0` 時在 `random.randint(0, -1)` 當掉 | `t < 1` 時丟出明確的 `ValueError` |

`check_correctness.py` 的檢查項目(修正後 10/10 通過):

- **C1**:範圍分解剛好覆蓋 `[a, b]`,共 2793 組範圍,並和原版 `gettoken` 一致
- **C2**:G-PPT 靜態流程的查詢結果等於暴力搜尋,共 13,860 個查詢,0 錯誤
- **C3**:A6 的情況會報錯
- **C4、C4b**:EPRQ+ 的樹在資料筆數不是 2 的次方時保留全部資料,查詢結果正確(修正前錯 22/32)
- **C5**:邊界情況:輸入未排序、查詢超出值域、`a > b` 等

**受 R5 影響的實驗**:資料筆數不是 2 的次方(n=2000)的實驗,包括 `benchmark_query_range`、`benchmark_qrange_small_token`、`benchmark_qrange_large_token`、`benchmark_dist_query_time`、`benchmark_dist_index_build`、`benchmark_dist_split_binary`,建議用修正版重跑。資料筆數是 2 的次方的實驗不受影響。

---

## 安全性提醒

> ⚠️ **目前的加密不安全,請不要用在真實資料上。**

**A9 攻擊**:SHVE、ASHVE、ASHVE+ 用在 PPT 樹上時,伺服器**不需要金鑰,也不需要任何 token**,就能還原所有資料的值。`attack_xor_pairs.py` 實測:IND-CPA 區分者猜對 200/200;對 v4 的 SHVE、ASHVE、ASHVE+,N 從 64 到 1000 全部正確還原。

原因:ASHVE 和 ASHVE+ 在同一個密文的每一格都 XOR 同一個 mask。所以任選兩格做 XOR,mask 就消掉了:

```
c_j ⊕ c_0 = F(msk, x_j ‖ j) ⊕ F(msk, x_0 ‖ 0)
```

這個值只取決於那兩格的 bit。所以同一層裡,同一位置 bit 相同的節點,這個值也一樣。再利用「位置 0 永遠是 1」和「根節點是所有葉的 OR」,就能判斷每一位是 0 還是 1。SHVE 本來就是決定性加密,連這一步 XOR 都不用做。

和原論文的關係:
- Lai et al. 的 SHVE 只證明**單一密文**的安全性,HXT 也只用一個 SHVE 密文。
- EPRQ、G-PPT 和本專題在同一把金鑰下加密了很多個有關聯的密文,超出了這個保證的範圍。
- EPRQ 想用 mask 補上這一點,但它的 IND-CPA 證明沒有考慮同一密文內兩格 XOR 的情況。

修正需要新的密碼構造,例如改用 pairing 或群上的 HVE。依指導教授的指示,這部分暫緩,由實驗室進行中的 ASHVE+ 工作處理。

**就算 HVE 修好了,下面這些洩漏仍然存在**,因為它們來自樹的結構:
- **L1**:token 的位置集合 `S` 是明文,會透露查詢範圍的前綴結構。
- **L3**:葉節點由左到右就是值的順序,所以會洩漏順序。這也讓 forward privacy 不成立。
- **L4**:合併時消失的 rid,等於告訴伺服器哪些資料被刪除了。backward privacy 最多接近 Type-III,而且沒有證明。

另外,`AES.py` 只是原版用來模擬加密的測試程式,不提供任何安全性。

---

## 已知限制與待辦

- [ ] **B4 最壞單次插入**:插入第 2^k 筆時要合併、重建所有層,成本約等於整棵重建一次。目前只有均攤成本是 O(log N)。
- [ ] **B5 刪除過多**:已刪除的資料在合併之前,仍然留在伺服器上,而且查詢時會被比對到。目前沒有「刪除比例過高就重建」的機制。
- [ ] `bench_dynamic.py`:和「每次整棵重建的靜態 G-PPT」比較插入成本,並量測最壞延遲與多層查詢的成本。
- [ ] A9 的修正與正式的安全定義(暫緩)。
- [ ] 用修正版重跑受 R5 影響的 6 支實驗。

---

## 參考文獻

- **EPRQ**:Y. Liang, J. Ma, Y. Miao, et al., "Efficient and Privacy-Preserving Encode-Based Range Query over Encrypted Cloud Data," *IEEE TIFS*, 2024。原始 C++ 程式碼:[LYRdou/EPRQ](https://github.com/LYRdou/EPRQ)
- **SHVE**:S. Lai, S. Patranabis, A. Sakzad, et al., "Result Pattern Hiding Searchable Encryption for Conjunctive Queries," *ACM CCS*, 2018。[ePrint 2018/1168](https://eprint.iacr.org/2018/1168)
- **G-PPT**:學長的論文(送審中)
- **RSSE、forward / backward privacy**:J. Wang and S. S. M. Chow, "Forward and Backward-Secure Range-Searchable Symmetric Encryption," *PoPETs*, 2022
- R. Bost, B. Minaud, O. Ohrimenko, "Forward and Backward Private Searchable Encryption from Constrained Cryptographic Primitives," *ACM CCS*, 2017
