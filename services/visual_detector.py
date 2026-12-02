from __future__ import annotations

import base64
import io
import logging
import os
import threading
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

from core.brands import BRANDS
from core.config import (
    ALL_TRUSTED_DOMAINS,
    VISUAL_BACKEND,
    VISUAL_CONFIDENCE_THRESHOLD,
    VISUAL_IMAGE_SIZE,
    VISUAL_MODEL_PATH,
    VISUAL_ONNX_PATH,
    VISUAL_REMOTE_KEY,
    VISUAL_REMOTE_TIMEOUT_SECONDS,
    VISUAL_REMOTE_URL,
)
from schemas.visual import BoundingBox, DetectedLogo, VisualAnalyzeResponse

logger: Final[logging.Logger] = logging.getLogger("phishguard.visual_detector")

# In model class-ID order. Registry names can differ from the displayed YOLO label.
_CLASS_TO_BRAND: Final[dict[str, str]] = {
    "Maybank": "Maybank",
    "CIMB": "CIMB Bank",
    "Public Bank": "Public Bank",
    "RHB": "RHB Bank",
    "Hong Leong Bank": "Hong Leong Bank",
    "AmBank": "AmBank",
    "Bank Islam": "Bank Islam",
    "Bank Rakyat": "Bank Rakyat",
    "BSN": "BSN",
    "Alliance Bank": "Alliance Bank",
    "Affin Bank": "Affin Bank",
    "UOB Malaysia": "UOB Malaysia",
    "OCBC Malaysia": "OCBC Malaysia",
    "HSBC Malaysia": "HSBC Malaysia",
    "Standard Chartered Malaysia": "Standard Chartered Malaysia",
    "Citibank Malaysia": "Citibank Malaysia",
    "Agrobank": "Agrobank",
    "Bank Muamalat": "Bank Muamalat",
    "MBSB Bank": "MBSB Bank",
    "GXBank": "GXBank",
    "AEON Bank": "AEON Bank",
    "Boost Bank": "Boost Bank",
    "KAF Digital Bank": "KAF Digital Bank",
    "Chase": "Chase",
    "Bank of America": "Bank of America",
    "Wells Fargo": "Wells Fargo",
    "Barclays": "Barclays",
    "DBS": "DBS / POSB",
    "POSB": "DBS / POSB",
}
SUPPORTED_BRANDS: Final[set[str]] = set(_CLASS_TO_BRAND)
AUTHORIZED_DOMAINS: Final[dict[str, list[str]]] = {
    cls: list(BRANDS[brand]["domains"]) for cls, brand in _CLASS_TO_BRAND.items()
}

BRAND_ALIASES: Final[dict[str, str]] = {
    **{label.lower(): label for label in SUPPORTED_BRANDS},
    **{registry.lower(): label for label, registry in _CLASS_TO_BRAND.items()
       if registry != "DBS / POSB"},
    "maybank": "Maybank",
    "cimb": "CIMB",
    "publicbank": "Public Bank",
    "public bank": "Public Bank",
    "public_bank": "Public Bank",
    "rhb": "RHB",
    "hongleongbank": "Hong Leong Bank",
    "hong leong bank": "Hong Leong Bank",
    "hong_leong_bank": "Hong Leong Bank",
}

_PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
_YOLO_CONFIG_DIR: Final[Path] = _PROJECT_ROOT / "visual_identity" / ".ultralytics"
_OFFICIAL_DOMAIN_MISMATCH_THRESHOLD: Final[float] = 0.95
_MAX_SCREENSHOT_PIXELS: Final[int] = 25_000_000


def _decode_screenshot(screenshot: str):
    try:
        from PIL import Image, UnidentifiedImageError
    except ImportError as exc:
        raise RuntimeError("Pillow is required for screenshot decoding.") from exc

    if "," in screenshot and screenshot.lower().startswith("data:"):
        screenshot = screenshot.split(",", 1)[1]

    try:
        image_bytes = base64.b64decode(screenshot, validate=True)
    except ValueError as exc:
        raise ValueError("Screenshot must be a valid base64 image or data URL.") from exc

    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            if image.width * image.height > _MAX_SCREENSHOT_PIXELS:
                raise ValueError(
                    f"Screenshot is too large; maximum decoded size is {_MAX_SCREENSHOT_PIXELS:,} pixels."
                )
            image.load()
            return image.convert("RGB")
    except ValueError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Screenshot data is not a supported image.") from exc


def _normalize_brand(label: str) -> str | None:
    normalized = label.strip().lower().replace("-", " ").replace("_", " ")
    compact = normalized.replace(" ", "")

    if label in SUPPORTED_BRANDS:
        return label

    for alias, brand in BRAND_ALIASES.items():
        alias_normalized = alias.lower().replace("_", " ")
        if normalized == alias_normalized or compact == alias_normalized.replace(" ", ""):
            return brand

    return None


def _hostname(url: str) -> str:
    parsed = urlparse(url)
    return (parsed.hostname or "").lower()


def _domain_matches(host: str, allowed_domains: list[str]) -> bool:
    for domain in allowed_domains:
        domain = domain.lower()
        if host == domain or host.endswith(f".{domain}"):
            return True
    return False


def _official_brand_for_host(host: str) -> str | None:
    for brand, domains in AUTHORIZED_DOMAINS.items():
        if _domain_matches(host, domains):
            return brand
    return None


def _resolve(path: str) -> Path:
    file = Path(path).expanduser()
    return (file if file.is_absolute() else _PROJECT_ROOT / file).resolve()


class _RemoteDetector:
    """Calls the stand-alone logo-detector service (visual_service.py) over HTTPS."""

    def __init__(self, base_url: str, api_key: str, timeout: float) -> None:
        self._url = f"{base_url}/api/v1/visual-predict"
        self._headers = {"Authorization": f"Bearer {api_key}"}
        self._timeout = timeout

    def predict(self, screenshot: str, conf: float) -> list[tuple[int, float, list[float]]]:
        import httpx

        response = httpx.post(self._url, json={"screenshot": screenshot, "confidence": conf},
                              headers=self._headers, timeout=self._timeout)
        response.raise_for_status()
        detections = []
        for item in response.json()["detections"]:
            class_id = int(item["class_id"])
            if not 0 <= class_id < len(_CLASS_TO_BRAND):
                raise ValueError(f"remote detector returned unknown class id {class_id}")
            detections.append((class_id, float(item["confidence"]), [float(v) for v in item["bbox"]]))
        return detections


class VisualLogoDetector:
    """Thin YOLOv8 wrapper for Cheon's visual identity module.

    The same trained detector can run three ways (``backend``): ``onnx`` (best.onnx with
    ONNX Runtime, the default when available), ``torch`` (best.pt with Ultralytics) or
    ``remote`` (a separate logo-detector service named by PHISHGUARD_VISUAL_REMOTE_URL).
    """

    def __init__(
        self,
        model_path: str = VISUAL_MODEL_PATH,
        confidence_threshold: float = VISUAL_CONFIDENCE_THRESHOLD,
        backend: str = VISUAL_BACKEND,
        onnx_path: str = VISUAL_ONNX_PATH,
        remote_url: str = VISUAL_REMOTE_URL,
    ) -> None:
        self._model_path = model_path
        self._confidence_threshold = confidence_threshold
        self._requested_backend = backend
        self._onnx_path = onnx_path
        self._remote_url = remote_url
        self.backend: str | None = None
        self._model: Any | None = None
        self._load_error: str | None = None
        self._load_lock = threading.Lock()
        self._inference_lock = threading.Lock()

    def _load_onnx(self):
        """Load best.onnx with ONNX Runtime; returns None (and records why) when not possible."""
        model_file = _resolve(self._onnx_path)
        if not model_file.exists():
            self._load_error = f"ONNX logo model not found at {model_file}. Run scripts/export_visual_onnx.py."
            return None
        try:
            from services.visual_onnx import OnnxYoloDetector
        except ImportError:
            self._load_error = "onnxruntime is not installed. Run pip install -r requirements.txt."
            return None
        try:
            model = OnnxYoloDetector(model_file, VISUAL_IMAGE_SIZE)
        except ImportError:
            self._load_error = "onnxruntime is not installed. Run pip install -r requirements.txt."
            return None
        if model.names != dict(enumerate(_CLASS_TO_BRAND)):
            self._load_error = "best.onnx class IDs do not match the configured 29-bank model."
            logger.error(self._load_error)
            return None
        self._model, self.backend, self._load_error = model, "onnx", None
        logger.info("Loaded visual YOLO model (ONNX Runtime) from %s", model_file)
        return model

    def _load_model(self):
        if self._model is not None:
            return self._model

        with self._load_lock:
            if self._model is not None:
                return self._model

            if self._remote_url:
                self._model = _RemoteDetector(self._remote_url, VISUAL_REMOTE_KEY, VISUAL_REMOTE_TIMEOUT_SECONDS)
                self.backend, self._load_error = "remote", None
                logger.info("Logo detection is delegated to %s", self._remote_url)
                return self._model
            if self._requested_backend == "remote":
                # Never fall back to a local model here: on a 512 MB instance that could run out of memory.
                self._load_error = "PHISHGUARD_VISUAL_REMOTE_URL is not set, so the remote logo detector is not connected."
                logger.warning(self._load_error)
                return None

            if self._requested_backend in ("auto", "onnx"):
                if self._load_onnx() is not None:
                    return self._model
                if self._requested_backend == "onnx":
                    logger.warning(self._load_error)
                    return None
                logger.info("ONNX logo model unavailable (%s); using best.pt.", self._load_error)

            model_file = Path(self._model_path).expanduser()
            if not model_file.is_absolute():
                model_file = _PROJECT_ROOT / model_file
            model_file = model_file.resolve()

            if not model_file.exists():
                self._load_error = (
                    f"Visual model not found at {model_file}. "
                    "Train YOLOv8 and copy best.pt to visual_identity/models/best.pt."
                )
                logger.warning(self._load_error)
                return None

            try:
                os.environ.setdefault("YOLO_CONFIG_DIR", str(_YOLO_CONFIG_DIR))
                from ultralytics import YOLO
            except ImportError:
                self._load_error = "ultralytics is not installed. Run pip install -r requirements.txt."
                logger.warning(self._load_error)
                return None

            model = YOLO(str(model_file))
            expected_names = dict(enumerate(_CLASS_TO_BRAND))
            if model.names != expected_names:
                self._load_error = (
                    "Visual model class IDs do not match the configured 29-bank model. "
                    "Use the matching best.pt and visual class configuration."
                )
                logger.error(self._load_error)
                return None
            self._model = model
            self.backend = "torch"
            from services.nlp_engine import release_memory

            release_memory()
            self._load_error = None
            logger.info("Loaded visual YOLO model from %s", model_file)
            return self._model

    def detect(self, screenshot: str) -> tuple[list[DetectedLogo], str | None]:
        model = self._load_model()
        if model is None:
            return [], self._load_error

        image = _decode_screenshot(screenshot)
        if self.backend == "remote":
            try:
                raw = model.predict(screenshot, self._confidence_threshold)
            except Exception as exc:  # network, HTTP or payload error: report, never crash a verdict
                logger.warning("Remote logo detector failed: %s", exc)
                return [], f"remote logo detector unavailable ({type(exc).__name__})"
        elif self.backend == "onnx":
            raw = model.predict(image, self._confidence_threshold)
        else:
            import torch

            with self._inference_lock, torch.inference_mode():
                results = model.predict(
                    source=image,
                    conf=self._confidence_threshold,
                    imgsz=VISUAL_IMAGE_SIZE,
                    verbose=False,
                    device="cpu",
                )
            raw = [
                (int(box.cls[0].item()), float(box.conf[0].item()), [float(v) for v in box.xyxy[0].tolist()])
                for result in results if result.boxes is not None for box in result.boxes
            ]

        labels = list(_CLASS_TO_BRAND)
        detections: list[DetectedLogo] = []
        for class_id, confidence, (x1, y1, x2, y2) in raw:
            brand = _normalize_brand(labels[class_id]) if 0 <= class_id < len(labels) else None
            if not brand:
                continue
            detections.append(
                DetectedLogo(
                    brand=brand,
                    confidence=round(confidence, 4),
                    bbox=BoundingBox(x1=round(x1, 2), y1=round(y1, 2), x2=round(x2, 2), y2=round(y2, 2)),
                )
            )

        return detections, None


def evaluate_logo_domain(
    current_url: str,
    detections: list[DetectedLogo],
    detector_warning: str | None = None,
) -> VisualAnalyzeResponse:
    if detector_warning:
        raise RuntimeError(detector_warning)

    if not detections:
        return VisualAnalyzeResponse(
            detected_logos=[],
            risk_level="safe",
            reason="No supported bank logo was detected in the screenshot.",
        )

    host = _hostname(current_url)
    
    # ── Global Safe Domain Check ──
    # If the user is on a massively popular platform (e.g. WhatsApp, Instagram, Google),
    # bypass the visual checks. YOLOv8 can hallucinate logos in random user content,
    # and these major platforms are definitively not phishing hosting sites.
    for safe_domain in ALL_TRUSTED_DOMAINS:
        if host == safe_domain or host.endswith(f".{safe_domain}"):
            return VisualAnalyzeResponse(
                detected_logos=detections,
                risk_level="safe",
                reason=f"Platform '{safe_domain}' is a globally trusted domain. Any logo detections are treated as user-generated content or model noise.",
            )

    official_brand = _official_brand_for_host(host)

    if official_brand:
        matching_detections = [
            detection for detection in detections
            if _CLASS_TO_BRAND.get(detection.brand) == _CLASS_TO_BRAND[official_brand]
        ]
        cross_brand_detections = [
            detection for detection in detections
            if _CLASS_TO_BRAND.get(detection.brand) != _CLASS_TO_BRAND[official_brand]
        ]

        if matching_detections:
            return VisualAnalyzeResponse(
                detected_logos=matching_detections,
                risk_level="safe",
                reason=(
                    f"Detected {official_brand} logo and the current domain "
                    f"'{host}' is an authorised {official_brand} domain."
                ),
            )

        strongest_cross_brand = max(
            cross_brand_detections,
            key=lambda item: item.confidence,
            default=None,
        )
        if (
            strongest_cross_brand is None
            or strongest_cross_brand.confidence < _OFFICIAL_DOMAIN_MISMATCH_THRESHOLD
        ):
            return VisualAnalyzeResponse(
                detected_logos=[],
                risk_level="safe",
                reason=(
                    f"The current domain '{host}' is an authorised {official_brand} "
                    "domain. Cross-brand logo detections below the manual-review "
                    "threshold were treated as visual-model noise."
                ),
            )

        return VisualAnalyzeResponse(
            detected_logos=cross_brand_detections,
            risk_level="suspicious",
            reason=(
                f"The current domain '{host}' is an authorised {official_brand} "
                f"domain, but a high-confidence {strongest_cross_brand.brand} logo "
                "was detected. Please manually review this screenshot."
            ),
        )

    mismatches: list[DetectedLogo] = []

    for detection in detections:
        allowed_domains = AUTHORIZED_DOMAINS.get(detection.brand, [])
        if not _domain_matches(host, allowed_domains):
            mismatches.append(detection)

    if not mismatches:
        brands = ", ".join(sorted({detection.brand for detection in detections}))
        return VisualAnalyzeResponse(
            detected_logos=detections,
            risk_level="safe",
            reason=f"Detected {brands} logo and the current domain matches an authorised domain.",
        )

    strongest = max(mismatches, key=lambda item: item.confidence)
    allowed = ", ".join(AUTHORIZED_DOMAINS.get(strongest.brand, []))
    risk_level = "dangerous" if strongest.confidence >= 0.85 else "suspicious"
    return VisualAnalyzeResponse(
        detected_logos=detections,
        risk_level=risk_level,
        reason=(
            f"{strongest.brand} logo detected but the URL domain '{host or current_url}' "
            f"does not match an authorised {strongest.brand} domain ({allowed})."
        ),
    )
