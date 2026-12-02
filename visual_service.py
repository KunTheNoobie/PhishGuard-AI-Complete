"""
PhishGuard-AI — stand-alone YOLOv8n logo-detector service (Module 2 model, ONNX Runtime).
==========================================================================================

Runs Cheon Jie Han's trained logo detector (visual_identity/models/best.onnx) without
PyTorch or Ultralytics, so it fits comfortably in a second free 512 MB cloud instance.
The main backend calls it when PHISHGUARD_VISUAL_REMOTE_URL points here.

Endpoints
---------
``GET  /health``                  liveness probe (no key)
``POST /api/v1/visual-predict``   {"screenshot": base64 or data URL, "confidence": 0.85}
                                  -> {"detections": [{"class_id", "label", "confidence", "bbox"}]}
                                  Requires ``Authorization: Bearer <key>`` (PHISHGUARD_VISUAL_REMOTE_KEY,
                                  else PHISHGUARD_API_KEY, the same key the backend sends).

Run locally:  uvicorn visual_service:app --port 8100
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Final

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from core.config import VISUAL_CONFIDENCE_THRESHOLD, VISUAL_IMAGE_SIZE, VISUAL_ONNX_PATH, VISUAL_REMOTE_KEY
from services.visual_detector import _CLASS_TO_BRAND, _decode_screenshot
from services.visual_onnx import OnnxYoloDetector

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(name)-24s | %(message)s",
                    stream=sys.stdout, force=True)
logger: Final[logging.Logger] = logging.getLogger("phishguard.visual_service")
LABELS: Final[list[str]] = list(_CLASS_TO_BRAND)
SERVICE_KEY: Final[str] = os.getenv("PHISHGUARD_VISUAL_SERVICE_KEY", "") or VISUAL_REMOTE_KEY


class VisualPredictRequest(BaseModel):
    screenshot: str = Field(..., min_length=16, max_length=20_000_000, description="Base64 image or data URL")
    confidence: float = Field(VISUAL_CONFIDENCE_THRESHOLD, ge=0.05, le=0.99)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    model_file = Path(VISUAL_ONNX_PATH)
    if not model_file.is_absolute():
        model_file = Path(__file__).resolve().parent / model_file
    app.state.detector = OnnxYoloDetector(model_file, VISUAL_IMAGE_SIZE)
    if app.state.detector.names != dict(enumerate(LABELS)):
        raise RuntimeError("best.onnx class IDs do not match the 29-bank label order.")
    logger.info("YOLOv8n logo detector ready (ONNX Runtime, %d classes)", len(LABELS))
    yield


app = FastAPI(title="PhishGuard-AI Logo Detector", version="4.2.0", lifespan=lifespan,
              docs_url="/docs", redoc_url=None)


@app.get("/health")
async def health(request: Request) -> dict[str, Any]:
    return {"status": "healthy", "service": "PhishGuard-AI logo detector", "backend": "onnx",
            "model_loaded": getattr(request.app.state, "detector", None) is not None, "classes": len(LABELS)}


@app.post("/api/v1/visual-predict")
async def visual_predict(payload: VisualPredictRequest, request: Request,
                         authorization: str = Header(default="")) -> dict[str, Any]:
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token.encode(), SERVICE_KEY.encode()):
        raise HTTPException(401, {"error": "UNAUTHORIZED", "message": "A valid Bearer key is required."})
    try:
        image = _decode_screenshot(payload.screenshot)
    except ValueError as exc:
        raise HTTPException(422, {"error": "BAD_IMAGE", "message": str(exc)}) from exc
    started = time.perf_counter()
    raw = await asyncio.to_thread(request.app.state.detector.predict, image, payload.confidence)
    return {
        "model": "yolov8n-onnx",
        "detections": [
            {"class_id": c, "label": LABELS[c], "confidence": round(s, 4), "bbox": [round(v, 2) for v in box]}
            for c, s, box in raw
        ],
        "latency_ms": round((time.perf_counter() - started) * 1000, 1),
    }
