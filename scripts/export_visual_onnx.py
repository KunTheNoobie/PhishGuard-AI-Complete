"""
Export the YOLOv8n logo detector (visual_identity/models/best.pt) to ONNX.

    python scripts/export_visual_onnx.py

Writes visual_identity/models/best.onnx (about 12 MB) with a dynamic input size, so ONNX
Runtime receives the same minimum-rectangle input Ultralytics gives best.pt and the
detections match exactly.  Needs: pip install onnx onnxslim (export only).
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "visual_identity" / "models" / "best.pt"


def main() -> int:
    from ultralytics import YOLO

    exported = Path(YOLO(str(SOURCE)).export(format="onnx", imgsz=960, opset=17, simplify=True, dynamic=True))
    target = SOURCE.with_suffix(".onnx")
    if exported.resolve() != target.resolve():
        shutil.move(str(exported), target)
    print(f"Wrote {target} ({target.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
