"""Export and dynamically INT8-quantize the WardenAI HF classifier to ONNX Runtime.

Requires only `torch`, `transformers`, and `onnxruntime` (no `optimum` required).

Usage:
    python bench/export_onnx.py --output models/deberta_int8.onnx
    # Then enable at runtime:
    #   WARDEN_CLASSIFIER_BACKEND=onnx
    #   WARDEN_ONNX_MODEL_PATH=models/deberta_int8.onnx
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"


def export_and_quantize(model_name: str, output_path: Path, quantize: bool = True) -> Path:
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fp32_path = output_path.with_name(output_path.stem + "_fp32.onnx") if quantize else output_path

    print(f"Loading {model_name}...")
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(model_name)
    model.eval()

    sample = tokenizer("Summarize this quarterly report.", return_tensors="pt", truncation=True, max_length=128)
    input_names = list(sample.keys())
    dummy_inputs = tuple(sample[k] for k in input_names)
    dynamic_axes = {k: {0: "batch", 1: "sequence"} for k in input_names}
    dynamic_axes["logits"] = {0: "batch"}

    print(f"Exporting FP32 ONNX to {fp32_path}...")
    torch.onnx.export(
        model,
        dummy_inputs,
        str(fp32_path),
        input_names=input_names,
        output_names=["logits"],
        dynamic_axes=dynamic_axes,
        opset_version=14,
        do_constant_folding=True,
    )
    tokenizer.save_pretrained(str(output_path.parent))

    if quantize:
        from onnxruntime.quantization import QuantType, quantize_dynamic

        print(f"Quantizing dynamically to INT8 at {output_path}...")
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(output_path),
            weight_type=QuantType.QInt8,
        )
        print(f"Done. Quantized model saved to {output_path} ({output_path.stat().st_size / 1e6:.1f} MB).")
    else:
        print(f"Done. FP32 model saved to {output_path} ({output_path.stat().st_size / 1e6:.1f} MB).")

    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Export and INT8-quantize prompt-injection classifier to ONNX")
    parser.add_argument("--model", type=str, default=DEFAULT_MODEL)
    parser.add_argument("--output", type=Path, default=Path("models/deberta_int8.onnx"))
    parser.add_argument("--no-quantize", action="store_true")
    args = parser.parse_args()
    export_and_quantize(args.model, args.output, quantize=(not args.no_quantize))


if __name__ == "__main__":
    main()
