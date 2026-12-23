# Channel-Matched Layer 2 Experiment (Status: Ready for Colab T4 Training)

- **Pre-registration:** [docs/prereg.md](prereg.md) (`2026-12-19`)
- **Dataset builder:** `scripts/build_l2_channel_data.py`
- **Dataset outputs:** `data/l2_channel/{train,calibration,validation,external_benign_eval}.csv` + `data/l2_channel/provenance.json`
- **Colab notebook (not yet run):** `notebooks/train_l2_channel_colab.ipynb`
- **Local evaluator & Step 5 gate:** `scripts/eval_l2_channel.py`
- **Default safety config:** `enable_classifier` in `config/default.yaml` remains **`false`**.

## How to Run (Free Colab T4)
1. Upload `train.csv`, `calibration.csv`, `validation.csv`, and `provenance.json` from `data/l2_channel/` to Google Drive folder `MyDrive/l2_channel_data/`.
2. Open `notebooks/train_l2_channel_colab.ipynb` in Google Colab, select **T4 GPU**, and run all cells (~15–25 min for 4 epochs; checkpoints saved every epoch to `MyDrive/l2_channel_out/checkpoints/`).
3. Download `MyDrive/l2_channel_out/final_model/` and `metrics.json` into local `models/l2_channel/` (gitignored).
4. Run locally:
   ```bash
   python scripts/eval_l2_channel.py
   ```
   This scores all held-out tool outputs (v1, v2, InjecAgent 200/300, AgentDojo) plus `external_benign_eval.csv`, runs the paired McNemar test against `results/scores_L2_inputs.jsonl`, and writes `results/l2_channel_eval.json` and `results/l2_channel_eval.md` with the mechanical `"met"` / `"not met"` verdict.
