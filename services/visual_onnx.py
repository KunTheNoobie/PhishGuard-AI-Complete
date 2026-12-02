"""
YOLOv8n logo detection with ONNX Runtime instead of PyTorch + Ultralytics.

Cheon Jie Han's trained detector (visual_identity/models/best.pt) is exported once to
``best.onnx`` (scripts/export_visual_onnx.py).  Running the exported graph with
``onnxruntime`` needs only NumPy and Pillow, so the logo check fits beside the BERT
model on a small cloud instance (the PyTorch + Ultralytics stack it replaces needs
several hundred megabytes more memory).

Pre- and post-processing follow Ultralytics' detect pipeline: letterbox to a square
input with grey (114) padding, RGB scaled to 0-1, then confidence filtering,
per-class non-maximum suppression (IoU 0.7) and rescaling to the original image.
"""

from __future__ import annotations

import ast
import threading
from pathlib import Path
from typing import Any, Final

import numpy as np

_PAD_VALUE: Final[int] = 114
_NMS_IOU: Final[float] = 0.7
_MAX_DETECTIONS: Final[int] = 300
_STRIDE: Final[int] = 32


def _letterbox(image: Any, size: int, rect: bool) -> tuple[np.ndarray, float, tuple[int, int]]:
    """Resize keeping the aspect ratio, then pad with grey (centred).

    ``rect=True`` pads only up to the next multiple of 32 on the short side, exactly as
    Ultralytics does for ``.pt`` and dynamic-shape models; ``rect=False`` pads to a square.
    """
    width, height = image.size
    gain = min(size / height, size / width)
    new_w, new_h = round(width * gain), round(height * gain)
    pad_w, pad_h = size - new_w, size - new_h
    if rect:
        pad_w, pad_h = pad_w % _STRIDE, pad_h % _STRIDE
    pad_w, pad_h = pad_w / 2, pad_h / 2
    top, bottom = round(pad_h - 0.1), round(pad_h + 0.1)
    left, right = round(pad_w - 0.1), round(pad_w + 0.1)
    rgb = np.asarray(image.convert("RGB"))
    if (new_w, new_h) != (width, height):
        try:  # OpenCV matches Ultralytics' resize exactly; Pillow is the fallback
            import cv2

            rgb = cv2.resize(rgb, (new_w, new_h), interpolation=cv2.INTER_LINEAR)
        except ImportError:
            from PIL import Image

            rgb = np.asarray(Image.fromarray(rgb).resize((new_w, new_h), Image.BILINEAR))
    canvas = np.full((new_h + top + bottom, new_w + left + right, 3), _PAD_VALUE, dtype=np.uint8)
    canvas[top:top + new_h, left:left + new_w] = rgb
    return canvas, gain, (left, top)


def _nms(boxes: np.ndarray, scores: np.ndarray, iou_threshold: float) -> list[int]:
    """Greedy non-maximum suppression on xyxy boxes; returns kept indices."""
    x1, y1, x2, y2 = boxes.T
    areas = (x2 - x1).clip(0) * (y2 - y1).clip(0)
    order = scores.argsort()[::-1]
    keep: list[int] = []
    while order.size:
        i = int(order[0])
        keep.append(i)
        xx1, yy1 = np.maximum(x1[i], x1[order[1:]]), np.maximum(y1[i], y1[order[1:]])
        xx2, yy2 = np.minimum(x2[i], x2[order[1:]]), np.minimum(y2[i], y2[order[1:]])
        inter = (xx2 - xx1).clip(0) * (yy2 - yy1).clip(0)
        iou = inter / (areas[i] + areas[order[1:]] - inter + 1e-9)
        order = order[1:][iou <= iou_threshold]
    return keep


class OnnxYoloDetector:
    """Loads ``best.onnx`` once and returns (class_id, confidence, xyxy) detections."""

    def __init__(self, model_file: str | Path, image_size: int = 960) -> None:
        import onnxruntime as ort

        options = ort.SessionOptions()
        options.intra_op_num_threads = 1          # predictable memory on a 1-CPU instance
        options.enable_mem_pattern = False
        self._session = ort.InferenceSession(str(model_file), sess_options=options,
                                             providers=["CPUExecutionProvider"])
        model_input = self._session.get_inputs()[0]
        self._input = model_input.name
        self._size = image_size
        # A dynamic-shape export (height/width are named, not fixed) accepts the same
        # minimum-rectangle input that Ultralytics feeds the original .pt model.
        self._rect = not all(isinstance(dim, int) for dim in model_input.shape[2:])
        meta = self._session.get_modelmeta().custom_metadata_map
        self.names: dict[int, str] = ast.literal_eval(meta["names"]) if "names" in meta else {}
        self._lock = threading.Lock()

    def predict(self, image: Any, conf: float) -> list[tuple[int, float, list[float]]]:
        canvas, gain, (left, top) = _letterbox(image, self._size, self._rect)
        blob = canvas.transpose(2, 0, 1)[None].astype(np.float32) / 255.0
        with self._lock:
            (raw,) = self._session.run(None, {self._input: blob})
        preds = raw[0].T                                   # (anchors, 4 + classes)
        class_scores = preds[:, 4:]
        class_ids = class_scores.argmax(axis=1)
        scores = class_scores[np.arange(len(class_ids)), class_ids]
        mask = scores > conf
        if not mask.any():
            return []
        cx, cy, w, h = preds[mask, :4].T
        boxes = np.stack([cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2], axis=1)
        scores, class_ids = scores[mask], class_ids[mask]
        # Per-class NMS: offset boxes by class so different classes never suppress each other.
        offset = class_ids[:, None].astype(np.float32) * 7680.0
        keep = _nms(boxes + offset, scores, _NMS_IOU)[:_MAX_DETECTIONS]
        width, height = image.size
        results: list[tuple[int, float, list[float]]] = []
        for i in keep:
            x1, y1, x2, y2 = boxes[i]
            x1, x2 = ((x1 - left) / gain).clip(0, width), ((x2 - left) / gain).clip(0, width)
            y1, y2 = ((y1 - top) / gain).clip(0, height), ((y2 - top) / gain).clip(0, height)
            results.append((int(class_ids[i]), float(scores[i]), [float(x1), float(y1), float(x2), float(y2)]))
        return results
