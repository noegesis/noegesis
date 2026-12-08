"""
Noegesis (NOE) Zero-Dependency Python 3 SDK.

All 5 modules work out of the box with the Python 3.9+ standard library:
  - noegesis_miner  : Core SPEC-001 encoder/decoder, Kneser-Ney bigram miner, client-signed wallet bridge
  - train_ssm_miner : Recurrent State-Space Residual trainer (optional PyTorch acceleration)
  - rsi_agent       : Multi-round autonomous evolutionary miner with local validation gate & --resume
  - hf_to_noe       : HuggingFace Safetensors -> SPEC-002 Q8/Q4 .noe compiler with license sidecar
  - export_hf_card  : Node-attested HuggingFace Model Repo exporter (model.noe, safetensors, exam.bin, proof)
"""

from . import export_hf_card, hf_to_noe, noegesis_miner, rsi_agent, train_ssm_miner

__all__ = [
    "noegesis_miner",
    "train_ssm_miner",
    "rsi_agent",
    "hf_to_noe",
    "export_hf_card",
]
