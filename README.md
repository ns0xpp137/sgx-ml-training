# Confidential Machine Learning Training inside Intel SGX Enclaves

**A systematic study of classical and modern ML algorithms — from Logistic Regression to Liquid Neural Networks — implemented from scratch in C++ inside Intel SGX trusted execution environments.**

> 在 Intel SGX 可信执行环境内从零实现的机器学习训练系统 — 从经典分类器到现代连续时间循环神经网络的完整算法谱系研究。

[![MSc Dissertation](https://img.shields.io/badge/MSc%20Dissertation-University%20of%20Leeds-blue)](https://www.leeds.ac.uk/)
[![Status](https://img.shields.io/badge/Manuscript-in%20preparation-orange)]()
[![SGX SDK](https://img.shields.io/badge/Intel%20SGX-2.28.100.1-green)](https://github.com/intel/linux-sgx)
[![Language](https://img.shields.io/badge/C%2B%2B-Enclave%20%26%20App-blue)]()

---

## Table of Contents · 目录

- [Motivation 研究动机](#motivation--研究动机)
- [Key Contributions 核心贡献](#key-contributions--核心贡献)
- [System Architecture 系统架构](#system-architecture--系统架构)
- [Algorithms Implemented 实现的算法](#algorithms-implemented--实现的算法)
- [Experimental Results 实验结果](#experimental-results--实验结果)
- [Key Findings 关键发现](#key-findings--关键发现)
- [Repository Structure 仓库结构](#repository-structure--仓库结构)
- [Limitations 局限性](#limitations--局限性)
- [Future Work 未来工作](#future-work--未来工作)
- [Citation 引用](#citation--引用)
- [Contact 联系方式](#contact--联系方式)

---

## Motivation · 研究动机

**EN.** Modern privacy-preserving machine learning faces a fundamental tension: deep learning frameworks such as PyTorch are designed for high-performance GPU computation, while Trusted Execution Environments (TEEs) like Intel SGX impose strict memory (128 MB EPC) and system-call constraints. As a result, *no production-grade ML framework runs natively inside an SGX enclave*. This project asks a fundamental question:

> *Can a complete spectrum of ML algorithms — from linear models to continuous-time recurrent neural networks — be trained from scratch inside an SGX enclave with acceptable performance and accuracy?*

**中.** 现代隐私保护机器学习面临一个根本张力：PyTorch 等深度学习框架为高性能 GPU 计算而设计，而 Intel SGX 等可信执行环境（TEE）有严格的内存（128 MB EPC）和系统调用限制。因此，**没有任何生产级 ML 框架能在 SGX Enclave 内原生运行**。本项目探讨一个根本问题：

> **能否在 SGX Enclave 内从零实现完整的机器学习算法谱系——从线性模型到连续时间循环神经网络——并达到可接受的性能与精度？**

---

## Key Contributions · 核心贡献

1. **First in-enclave implementation of LNN/CfC training.** Complete BPTT through RK4 ODE solvers and closed-form continuous-time updates, written entirely in C++ within the enclave.
   *首次在 SGX 内完整实现 LNN/CfC 训练（含 BPTT 通过 RK4 ODE 求解器和闭式连续时间更新）。*

2. **Systematic performance characterization** of 9 algorithms across 3 algorithm classes (linear, ensemble, recurrent neural).
   *对 9 种算法在 3 类算法族中的系统性性能特征研究。*

3. **Reproducible RUL prediction at near-PyTorch accuracy.** RMSE 13.72 on NASA C-MAPSS turbofan dataset, within 3.2% of PyTorch's full-featured CfC implementation (RMSE 13.30).
   *在 NASA C-MAPSS 涡扇引擎剩余寿命预测任务上达到 RMSE 13.72，仅比 PyTorch 完整版 CfC（13.30）差 3.2%。*

4. **Discovery of overhead patterns.** SGX overhead scales with algorithm *memory access density*, not with sample count — Random Forest exhibits ~0% overhead while LNN/CfC reach +50–68%.
   *发现 SGX overhead 与算法的内存访问密度正相关，与样本数无关。*

5. **Counter-intuitive finding on model scaling.** Within the EPC-constrained training budget, *smaller models generalize better*: enlarging CfC from hidden=32 to hidden=64 degraded RMSE from 13.72 to 16.33 (with or without dropout).
   *反直觉发现：在 SGX 受限训练预算下，小模型反而泛化更好。*

---

## System Architecture · 系统架构

### Logical View · 逻辑视图

```
┌─────────────────────────────────────────────────────────────┐
│              UNTRUSTED HOST (Windows 11, Ring 3)            │
│                                                             │
│  ┌────────────────────────────────────────────────────┐    │
│  │            App.exe (Untrusted Application)         │    │
│  │  ┌──────────────────┐  ┌──────────────────────┐    │    │
│  │  │  Data Loader     │  │  Baseline Reference  │    │    │
│  │  │  - Pima CSV      │  │  - Same algorithms   │    │    │
│  │  │  - ECG synth     │  │    in plain C++      │    │    │
│  │  │  - C-MAPSS .bin  │  │    (no enclave)      │    │    │
│  │  └─────────┬────────┘  └──────────────────────┘    │    │
│  │            │                                       │    │
│  └────────────┼───────────────────────────────────────┘    │
│               │ ECALL / OCALL (EDL interface)              │
│               ▼                                            │
│  ════════════════════════════════════════════════════      │
│  ┌────────────────────────────────────────────────────┐    │
│  │     Enclave.signed.dll (Trusted Enclave)          │    │
│  │     ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━      │    │
│  │     Encrypted Page Cache (EPC) ~64 MB              │    │
│  │  ┌──────────────────────────────────────────┐      │    │
│  │  │  Classical ML            │ Recurrent NN  │      │    │
│  │  │  ─────────────           │ ──────────────│      │    │
│  │  │  • Logistic Reg          │ • LSTM (4-gate│      │    │
│  │  │  • Random Forest         │   + Adam)     │      │    │
│  │  │  • MLP (1 hidden layer)  │ • LNN v1-v3   │      │    │
│  │  │                          │   (RK4+BPTT)  │      │    │
│  │  │  Remote Attestation      │ • CfC closed- │      │    │
│  │  │  • MRENCLAVE generation  │   form + Adam │      │    │
│  │  │  • sgx_report_t          │ • CfC + MLP   │      │    │
│  │  │                          │   Backbone    │      │    │
│  │  └──────────────────────────────────────────┘      │    │
│  └────────────────────────────────────────────────────┘    │
│  ════════════════════════════════════════════════════      │
└─────────────────────────────────────────────────────────────┘
```

### Build Toolchain · 构建工具链

| Component | Version |
|-----------|---------|
| Intel SGX SDK | 2.28.100.1 |
| SGX PSW | 2.28.100.1 |
| Visual Studio | 2022 |
| Hardware | Intel Core i7-10750H (SGX enabled in BIOS) |
| Enclave Heap | 64 MB (HeapMaxSize = 0x4000000) |
| Code signing | OpenSSL RSA private key |

---

## Algorithms Implemented · 实现的算法

| # | Algorithm | Type | LoC | Key Components | 简介 |
|---|-----------|------|-----|----------------|------|
| 1 | Logistic Regression | Linear | ~100 | Batch GD, L2 reg, saturated sigmoid | 线性二分类 |
| 2 | Random Forest | Ensemble | ~300 | 100 trees, Gini split, exhaustive search | 决策树集成 |
| 3 | MLP | Shallow NN | ~150 | 1 hidden layer, ReLU + sigmoid, BP | 单隐藏层神经网络 |
| 4 | LNN v1 (Euler) | Continuous-time RNN | ~150 | Discretized LTC approximation | 简化 LTC |
| 5 | LNN v2 (RK4) | Continuous-time RNN | ~250 | RK4 + input-dependent τ | 输入依赖时间常数 |
| 6 | LNN v3 (RK4 + BPTT) | Continuous-time RNN | ~450 | Complete BPTT through RK4 + Xavier init | 完整 BPTT |
| 7 | CfC (closed-form) | Continuous-time RNN | ~350 | Closed-form update, no ODE solver | 闭式连续时间网络 |
| 8 | CfC + Backbone | Continuous-time RNN | ~550 | 2-layer MLP backbone + dropout | 带 backbone 的 CfC |
| 9 | LSTM | Gated RNN | ~500 | Full 4-gate LSTM + Adam optimizer + mini-batch BPTT | 完整 LSTM |

**Total: ~4,700 lines of C++ across `Enclave.cpp` and `App.cpp`.**

---

## Experimental Results · 实验结果

### Task 1: Binary Classification — Pima Indians Diabetes

768 samples × 8 static features. 10 runs averaged.

| Algorithm | SGX (ms) | Baseline (ms) | Overhead | Accuracy |
|-----------|---------:|--------------:|---------:|---------:|
| Logistic Regression | 147.3 | 103.0 | **+43.5%** | 73.38% |
| Random Forest | ~300 | ~310 | **−0.9%** | 71.43% |
| MLP (h=16) | 356.2 | 292.2 | **+21.9%** | 73.38% |
| LNN v1 (Euler) | 1025.5 | 637.0 | **+61.0%** | 73.38% |
| LNN v3 (RK4+BPTT) | 5688.6 | 3386.1 | **+68.0%** | 72.08% |
| CfC (closed-form) | 2391.8 | 1453.9 | **+64.5%** | 72.73% |

### Task 2: Time-Series Classification — Synthetic ECG Arrhythmia

1,000 samples × 32 time steps. LNN exploits temporal structure.

| Algorithm | SGX (ms) | Baseline (ms) | Overhead | Accuracy |
|-----------|---------:|--------------:|---------:|---------:|
| **LNN v3** | 8190 | 5438 | +50.6% | **80.00%** ⭐ |
| MLP | 294 | 238 | +23.6% | 63.50% |

**+16.5 percentage points** accuracy gap demonstrates LNN's temporal modelling advantage.

### Task 3: Time-Series Regression — NASA C-MAPSS Turbofan RUL

13,818 training × 30 time steps × 14 sensors. SGX trains with Adam + mini-batch.

| Configuration | RMSE | Train (s) | Inference (s) | Notes |
|--------------|-----:|----------:|--------------:|-------|
| PyTorch LSTM (h=128) | 14.46 | 15.3 | 0.07 | external baseline |
| PyTorch CfC full (h=128, backbone, mixed_mem) | 13.30 | 524 | 2.10 | external baseline |
| PyTorch CfC discrete | 42.52 | 148 | 1.25 | external |
| PyTorch LTC | 18.95 | 685 | 7.14 | external |
| **SGX LSTM (h=32, Adam)** | 15.13 | 482 | 2.55 | this work |
| **🌟 SGX CfC (h=32, Adam)** | **13.72** | **184** | **1.13** | **best in-enclave** |
| SGX CfC+Backbone (h=32) | 14.41 | 388 | — | underfit |
| SGX CfC+Backbone (h=64, no dropout) | 16.33 | 2092 | — | overfit |
| SGX CfC+Backbone (h=64, dropout=0.2) | 16.40 | 2263 | — | dropout ineffective |

**Within 3.2% of PyTorch's full-featured CfC** — yet trained entirely inside the enclave, with parameters never leaving encrypted memory.

### Memory & Complexity Studies · 内存与复杂度研究

- **EPC memory limit:** ~40 MB usable on this hardware (configured 64 MB heap).
- **Overhead correlates with feature count, not sample count** — confirmed across 12 (data size × feature count) configurations.

### Remote Attestation · 远程认证

Successfully generated `MRENCLAVE` (32 bytes SHA-256) and `sgx_report_t` (432 bytes) verifying the enclave's identity. Re-signing the enclave produces a deterministically different MRENCLAVE, confirming attestation integrity.

---

## Key Findings · 关键发现

### Finding 1 · SGX overhead ∝ memory access density

```
RF (sparse branching):     ~0%    ████
MLP (single matmul):       +22%   ██████████
LR (dense gradient):       +44%   ████████████████████
CfC (recurrent + closed):  +48–64%████████████████████████████
LNN (recurrent + ODE):     +50–68%██████████████████████████████
```

EPC encryption overhead dominates when an algorithm makes many memory accesses per arithmetic operation.

### Finding 2 · CfC closed-form is the SGX sweet spot

At identical `hidden_size=32`, **CfC trains 2.6× faster than LSTM** within the enclave (184 s vs 482 s) while achieving *lower* RMSE (13.72 vs 15.13). The closed-form recurrence replaces 4 gate computations with 2, reducing both compute and EPC accesses.

### Finding 3 · LNN's temporal advantage is task-specific

On *static* tabular data (Pima Diabetes), LNN matches LR/MLP at ~73%. On *temporal* data (synthetic ECG), LNN beats MLP by +16.5 percentage points (80.00% vs 63.50%) — validating the theoretical claim that continuous-time dynamics capture sequential dependencies that feedforward networks cannot.

### Finding 4 · Larger models overfit in SGX — counter to GPU intuition

Increasing CfC+Backbone from `h=32` to `h=64` (~6× parameter growth) increased RMSE from 13.72 to 16.33. Dropout regularization (rate 0.2) did not help (16.40). In the EPC-bounded training regime where every parameter costs encryption overhead and limits iteration count, *architectural parsimony is not just preferable — it is essential*.

### Finding 5 · SGX-resident CfC approaches PyTorch's full implementation

Despite using 4× fewer hidden units, no MLP backbone, and no mixed-memory augmentation, our SGX CfC trails PyTorch's full-featured CfC by only 3.2% RMSE (13.72 vs 13.30) — demonstrating that the closed-form continuous-time formulation is uniquely well-suited to constrained TEE environments.

---

## Repository Structure · 仓库结构

```
sgx-ml-training/
├── README.md                          ← this file
├── docs/
│   ├── architecture.md                ← detailed system design
│   ├── threat-model.md                ← security analysis
│   └── algorithm-notes.md             ← LNN/CfC math derivations
├── results/                           ← reproducibility artefacts
│   ├── pima_diabetes_10runs.csv
│   ├── ecg_lnn_vs_mlp.csv
│   ├── cmapss_lstm_curve.csv
│   ├── cmapss_cfc_curve.csv
│   ├── cmapss_cfc_backbone_curve.csv
│   ├── memory_stress_results.csv
│   ├── complexity_stress_results.csv
│   └── rf_parameter_sweep.csv
├── figures/                           ← all plots from results
│   ├── fig1_overhead_by_algorithm.png
│   ├── fig2_cmapss_loss_curves.png
│   ├── fig3_overhead_vs_features.png
│   └── fig4_lnn_vs_mlp_ecg.png
├── enclave/                           ← (private — available on request)
│   ├── Enclave.cpp
│   ├── Enclave.edl
│   └── Enclave.config.xml
├── app/                               ← (private — available on request)
│   └── App.cpp
└── attestation/
    ├── sample_mrenclave.txt
    └── sample_report.bin
```

> **Note on source code availability.** Out of consideration for the upcoming publication, the full source of `Enclave.cpp` and `App.cpp` is not publicly released at this stage. Code is **available upon request** for academic review or recruiter validation. After publication, the full implementation will be open-sourced.
>
> **关于源码开放说明。** 鉴于论文尚未正式发表，`Enclave.cpp` 与 `App.cpp` 完整源码暂不公开。如有学术评审或招聘需要，**可邮件索取代码**。论文发表后将完整开源。

---

## Limitations · 局限性

We are transparent about the boundaries of this work:

1. **Simplified LNN.** Our LNN/CfC implementations approximate (rather than exactly replicate) the formulations in Hasani et al. (Nature Machine Intelligence, 2022). The full PyTorch `ncps.CfC` library uses MLP backbones, mixed-memory LSTM augmentation, and adaptive learning rate scheduling — components that have measurable but not transformative impact on accuracy in our setting.
   *LNN/CfC 实现是 Hasani 等原始论文的近似简化版，未实现 backbone、mixed memory 等高级特性。*

2. **Single hardware platform.** All experiments run on Intel i7-10750H (client SGX, max EPC ~128 MB). Server-class Xeon SGX2 with larger EPCs may exhibit different overhead profiles.
   *实验仅在一种硬件上完成。*

3. **No side-channel attack analysis.** While we report performance and accuracy, we do not currently provide a formal evaluation of cache-timing or page-access side-channels against our implementations.
   *尚未提供侧信道攻击分析。*

4. **Synthetic ECG data.** The time-series classification task uses synthetic waveforms designed to test temporal modelling capability, not real clinical ECG recordings.
   *ECG 实验使用合成数据，非真实临床数据。*

---

## Future Work · 未来工作

- [ ] Real medical time-series (PhysioNet MIT-BIH Arrhythmia Database)
- [ ] Mixed-memory CfC augmentation
- [ ] Side-channel attack & defence analysis on EPC access patterns
- [ ] Adaptive-step ODE solver (Dormand–Prince) inside the enclave
- [ ] Comparison with LibOS-based approaches (Gramine-SGX, Occlum)
- [ ] Extending to Intel TDX and AMD SEV-SNP

---

## Citation · 引用

If you find this work useful, you may cite it as:

```bibtex
@misc{zhao2026sgxml,
  author       = {Zhao, Yuzhe},
  title        = {Confidential Machine Learning Training inside Intel SGX Enclaves:
                  A Systematic Study from Linear Models to Liquid Neural Networks},
  year         = {2026},
  howpublished = {MSc Dissertation, University of Leeds.
                  Manuscript in preparation.},
  note         = {Code available upon request.}
}
```

---

## Contact · 联系方式

- **Author:** Yuzhe Zhao
- **Affiliation:** MSc Advanced Computer Science, University of Leeds (2025–2026)
- **Supervisor:** James Dyer
- **Email:** *rrlg0345@leeds.ac.uk*
- **LinkedIn:** https://www.linkedin.com/in/yuzhe-zhao-12869041a/**

---

## Acknowledgements · 致谢

This work was conducted as part of the MSc dissertation at the **School of Computing, University of Leeds**, under the supervision of James Dyer. We acknowledge the public availability of the NASA C-MAPSS turbofan dataset and the Pima Indians Diabetes dataset (UCI ML Repository) used in our experiments.

---

*Last updated: 2026-06-28*
