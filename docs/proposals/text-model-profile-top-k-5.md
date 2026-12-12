# 登记参数变更说明：现役文字模型画像 `required_top_k` / `compared_top_k` 调整为 `5`

> **执行状态：暂不执行（DO NOT EXECUTE YET）**
>
> **前置门禁**：必须等待主导方完成 `tools/workerverifycalibration` 区分能力与检出测试实验（整合版 V1.6 §5.4、§9.1、§11「未验证项 2」），确认 `logprobs` 从前 20 个降至前 5 个后换小模型至少 95% 样本落在容差线之外（进入复议区或硬拒）且诚实样本尾部外推落入硬拒的概率 ≤ $10^{-6}$，并得出 `k = 5` 对应的标定阈值 `verification_thresholds` 后，方可发起链上新版本画像登记交易。

---

## 1. 背景与目标

根据《TrueOpen V1 协议与性能方案（整合版 V1.6，定稿）》§4.4 与 §9.1：
1. **代码侧保持从链上画像动态读取**：`cortex` 本地推理适配层（`internal/modelservice/local.go:948-969`）在解析链上模型画像快照 `CurrentProfileSnapshot` 时，直接读取 `required_top_k` 与 `verification_profile.metrics.compared_top_k`（非本地硬编码配置），并将其注入请求本地 vLLM 的 `logprobs` / `top_logprobs` / `prompt_logprobs` 参数。
2. **引擎侧实测损耗依据（V1.6 §9.1）**：
   - 取前 20 个 `logprobs`（现役测试网画像 `required_top_k = 20`）时，9B 模型在并发 32 档位相对直连慢 **29%**，超出「相对直连总损耗 ≤10%」的上线红线。
   - 改为取前 **5** 个 `logprobs`（外加每个输出 token 自身概率，由 `cortex` 的 `completionTopK` 在采样 token 跌出前 5 时保留前 4 + 自身 token，见 `internal/modelservice/local_topk.go:104-168`）时，实测 9B 各并发档仅慢约 **2%**，27B 仅慢 **1%～3.5%**。
   - 同时，`WORKER_VALUE_OPENING`（`worker_values`）每 token 叶子携带的 `TopLogprob` 条目数从 20 降至 5，核验材料体积与传输开销下降约 **70%+**；下游返回用户的流式响应已在 `cortex` 侧剥离 `logprobs` 字段（D4 第 3 项），不再占用用户链路带宽。

---

## 2. 链上规则约束：不可原地修改，必须递增 `profile_version`

链上 `x/hub`（Keeper）**不支持原地修改已登记的模型画像**（参见 `internal/modelservice/local.go:148-159` 与 `internal/modelregistry/current_registration.go:66-99`）：
- 修改任何画像参数都必须生成新版本离线 `manifest.json`（托管至新的不可变 `manifest_uri`，计算新的 `manifest_hash`），并由该模型的登记提案人（`ModelState.proposer_address`）广播 **`hub.v1.MsgRegisterModelProfile`**（`txclient.MsgRegisterModelProfile`）。
- `profile_version` 必须严格等于当前链上 `latest_profile_version + 1`（即 `previous_profile_version = N`，新登记 `profile_version = N + 1`）。
- **硬性一致性约束（Fail-Closed）**：`internal/modelservice/local.go:948-959` 强制要求：
  ```text
  profile.required_top_k == profile.verification_profile.metrics.compared_top_k
  ```
  若只改其中一个字段而不改另一个，`cortex` 矿工与核验者会直接拒绝执行该画像（`resolved model profile required_top_k X does not match compared_top_k Y`）。因此两个字段**必须同步改为 `5`**。

---

## 3. 涉及的现役文字模型范围

上线前需对所有现役 `CAUSAL_LM_PREFILL_LOGPROBS_V1` 文字模型登记新画像版本（可通过 `cortexctl model available --rpc <CHAIN_RPC>` 查询链上实时 `model_id` 与 `latest_profile_version`）：

| 模型规格 | HuggingFace `repo_id` 示例 | 现役 `runtime_class` | 当前 `profile_version` | 目标 `profile_version` | `required_top_k` 变更 | `compared_top_k` 变更 |
|---|---|---|---|---|---|---|
| 27B FP8（测试网现役基线，见 `internal/modelmanifest/testdata/testnet_qwen3.8-27b-fp8.manifest.json`） | `Qwen/Qwen3.8-27B-FP8`（`model_id`: `0x82abb29ab60206d5d5296f7f91b06676b8bfdab874d3bef364f800ab40ec67a9`） | `CAUSAL_LM_PREFILL_LOGPROBS_V1` | `N`（现值 `1`） | `N + 1`（`2`） | `20` → **`5`** | `20` → **`5`** |
| 9B 文字模型（压测与上线主力规格，V1.6 §9.1/§9.2） | 链上已登记的 9B 文字模型（如 `Qwen/Qwen3.8-9B` / `Qwen/Qwen3.5-9B` 系列对应 `model_id`） | `CAUSAL_LM_PREFILL_LOGPROBS_V1` | `N` | `N + 1` | `20`（或 `16`）→ **`5`** | `20`（或 `16`）→ **`5`** |

---

## 4. 具体变更字段清单

### 4.1 离线模型清单文件（`manifest.json`，`manifest_version: 4` / `CurrentManifest`）

基于原版本 `vN` 的 `manifest.json`，仅变更以下字段（模型权重分片哈希 `artifacts`、`tokenizer_hash`、`output_decoding` 等保持不变）：

| JSON 路径 | 变更前（以 27B v1 为例） | 变更后（v2） | 说明 |
|---|---|---|---|
| `identity.previous_profile_version` | `0`（或 `N - 1`） | `N`（如 `1`） | 指向当前链上最新画像版本 |
| `identity.profile_version` | `N`（如 `1`） | `N + 1`（如 `2`） | 严格递增 `+1` |
| `runtime_requirements.required_top_k` | `20` | **`5`** | 矿工推理 `logprobs`/`top_logprobs` 与核验者重算 `prompt_logprobs` 请求宽度 |
| `verification_profile.metrics.compared_top_k` | `20` | **`5`** | 链上指标聚合与 `WORKER_VALUE_OPENING` 叶子比对宽度，必须与 `required_top_k` 相等 |
| `verification_thresholds.*` | `k = 20` 标定值（如 `pass_topk_jaccard_mean_min: 865000`, `pass_union_js_p99_max: 100000` 等） | **`k = 5` 实验标定值** | **待 `workerverifycalibration` 实验填入**：Top-5 的 Jaccard 与 Union-JS 统计分布与 Top-20 不同，不可盲目沿用 `k = 20` 阈值 |

生成新清单后，将其发布到新的不可变 HTTPS / IPFS 地址（例如 `https://models.trueopen.ai/manifests/<repo>/v2.json`），并计算其 canonical SHA-256 得到新的 `manifest_hash`。

### 4.2 链上登记交易：`hub.v1.MsgRegisterModelProfile`

交易消息类型：`/trueopen.hub.v1.MsgRegisterModelProfile`（`cortex` 内对应 `txclient.MsgRegisterModelProfile` / `txclient.RegisterModelProfileMessage`，见 `internal/modelregistry/current_registration.go:82-93`）：

```json
{
  "proposer_address": "<ModelState.proposer_address>",
  "profile": {
    "source": { "...": "与 vN 完全一致（provider/repo_id/revision/source_uri 不变）" },
    "model_id": "0x82abb29ab60206d5d5296f7f91b06676b8bfdab874d3bef364f800ab40ec67a9",
    "profile_version": 2,
    "manifest_hash": "<新 v2 manifest 的 SHA-256 32字节 hex>",
    "manifest_uri": "https://<models-host>/manifests/qwen3.8-27b-fp8/v2.json",
    "tokenizer_hash": "0x99c90d1dced7bb464b9affb50af2c377fe6e8d9363b5b71a27658db1b7182ace",
    "runtime_class": "CAUSAL_LM_PREFILL_LOGPROBS_V1",
    "required_top_k": 5,
    "task_types": ["TASK_TYPE_TEXT_GENERATION", "TASK_TYPE_CHAT"],
    "generation_type": "GENERATION_TYPE_SAMPLED",
    "verification_profile": {
      "verification_profile_id": 1,
      "judgment_function_version": "PREFILL_GENERATED_TOKEN_METRICS_V1",
      "verification_mode": "VERIFICATION_MODE_SINGLE_SAMPLE",
      "token_scope": "TOKEN_SCOPE_ALL_GENERATED_OUTPUT_TOKENS",
      "include_generated_special_tokens": true,
      "require_output_token_ids": true,
      "require_finish_reason": true,
      "metrics": {
        "compare_logprob_diff": true,
        "compare_rank_delta": true,
        "compare_topk_jaccard": true,
        "compare_union_js": true,
        "compared_top_k": 5,
        "numeric_scale": "NUMERIC_SCALE_FP_1E6"
      },
      "canonical_encoding_version": "CANONICAL_OUTPUT_TEXT_V1",
      "evidence_schema_hash": "<keepercontract.EvidenceSchemaHash 自动派生>",
      "metric_aggregate_proof_version": "PREFILL_METRIC_AGGREGATE_PROOF_V1",
      "evidence_schema": { "...": "WorkerEvidenceSchemaV3 保持不变" }
    },
    "verification_thresholds": {
      "pass_min_finite_count": 6,
      "pass_max_missing_compared_count": 0,
      "pass_mean_abs_logprob_diff_max": "<待 k=5 标定填入>",
      "pass_abs_logprob_diff_p95_max": "<待 k=5 标定填入>",
      "pass_abs_logprob_diff_p99_max": "<待 k=5 标定填入>",
      "pass_rank_delta_nonzero_rate_max": "<待 k=5 标定填入>",
      "pass_topk_jaccard_mean_min": "<待 k=5 标定填入>",
      "pass_union_js_p99_max": "<待 k=5 标定填入>",
      "reject_mean_abs_logprob_diff_min": "<待 k=5 标定填入>",
      "reject_abs_logprob_diff_p95_min": "<待 k=5 标定填入>",
      "reject_abs_logprob_diff_p99_min": "<待 k=5 标定填入>",
      "reject_rank_delta_nonzero_rate_min": "<待 k=5 标定填入>",
      "reject_topk_jaccard_mean_max": "<待 k=5 标定填入>",
      "reject_union_js_p99_min": "<待 k=5 标定填入>"
    },
    "pricing_profile": { "...": "沿用或按治理决议更新" },
    "timeout_bootstrap_profile": { "...": "沿用现值" },
    "registration_fee": { "denom": "utrueopen", "amount": "<当前链参数 profile_registration_fee>" }
  }
}
```

### 4.3 标准登记验证与提交流程（待门禁放行后执行）

1. **本地 Dry-Run 校验签名摘要与投影合法性**：
   通过 `cortexctl`（对应 `adminapi` `ModelRegisterRequest{DryRun: true}` / `Registry.RegisterCurrent`）校验 `ValidateCurrentManifest`、`EvidenceSchemaHash` 及 `ModelRegistrationDigest` 无误。
2. **链上广播 `MsgRegisterModelProfile`**：
   使用模型 `proposer_address` 私钥提交交易，等待区块确认。
3. **矿工 / 核验者支持版本更新与自动生效**：
   - `cortex` 按 `<model_id>@<profile_version>` 粒度独立缓存画像（`internal/modelservice/local.go:146-160`）：
     - **在途旧单平滑收尾**：切换瞬间仍在执行或等待核验的 `profile_version = N` 订单，矿工与核验者继续使用 `k = 20` 完成回执与重算比对，**零断流、零误判**。
     - **新单立即生效**：调度节点按新版本 `profile_version = N + 1` 签发的新单自动按 `required_top_k = 5` 请求引擎与构建 `worker_values` 承诺。
   - **vLLM 进程无需重启**：现役矿工与核验者启动 vLLM 时已配置 `--logprobs-mode raw_logprobs --max-logprobs 20`（`CORTEX_DEPLOY_FOR_AI.md:679-680`）。因 `--max-logprobs` 是上限检查（`20 >= 5`），画像降为 `5` 后现有 vLLM 实例无需改参或重启即可直接服务 `v(N+1)`。

---

## 5. 执行前置条件（Gate Checklist）

在以下全部条件满足前，**严禁在测试网或主网执行本变更**：

- [ ] 主导方使用 `cortex/tools/workerverifycalibration` 完成 `top_k = 5` 标定与区分能力实验（`BOARD.md:41`、整合版 V1.6 §11「未验证项 2」）。
- [ ] 通过整合版 V1.6 §5.4 检出测试红线：换小模型至少 **95%** 样本落在**容差线**之外（进复议区或硬拒），达不到的模型不得上线；低一档精度 / 近邻模型报告落在硬拒、复议区和容差以内的比例，落在容差以内超过 5% 的记入模型残余风险清单并披露。
- [ ] 通过整合版 V1.6 §5.4 诚实误罚率红线：诚实标定集（含长短上下文、多语种、代码、结构化输出/工具调用分层抽样）尾部外推落入硬拒区概率 $\le 10^{-6}$，且硬拒线不低于诚实最大偏差的 3 倍。
- [ ] 导出最终定稿的 `k = 5` `verification_thresholds` 14 个阈值整数（`FP_1E6` 定点标度）并经主导方审核签字。
