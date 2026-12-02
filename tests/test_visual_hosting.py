"""
Logo-detector hosting options: ONNX pre/post-processing, the remote client and visual_service.py.

No model weights and no onnxruntime are needed: the ONNX session and the remote service are faked.
"""

from __future__ import annotations

import base64
import io

import numpy as np
import pytest
from httpx import ASGITransport, AsyncClient
from PIL import Image

from services import visual_detector as visual
from services.visual_onnx import _letterbox, _nms


def _png_b64(width: int = 64, height: int = 48) -> str:
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), (200, 30, 30)).save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()


@pytest.mark.parametrize("size", [(1366, 768), (768, 1366), (960, 960), (500, 300), (1920, 1080)])
def test_letterbox_matches_ultralytics_minimum_rectangle(size):
    cv2 = pytest.importorskip("cv2")
    from ultralytics.data.augment import LetterBox

    rng = np.random.default_rng(0)
    rgb = rng.integers(0, 255, (size[1], size[0], 3), dtype=np.uint8)
    expected = LetterBox(960, auto=True, stride=32)(image=rgb[..., ::-1].copy())[..., ::-1]  # Ultralytics works in BGR
    actual, _, _ = _letterbox(Image.fromarray(rgb), 960, rect=True)
    assert actual.shape == expected.shape
    assert np.array_equal(actual, expected)


def test_nms_keeps_best_box_and_separate_objects():
    boxes = np.array([[0, 0, 10, 10], [1, 1, 10, 10], [50, 50, 60, 60]], dtype=np.float32)
    scores = np.array([0.9, 0.8, 0.7], dtype=np.float32)
    assert _nms(boxes, scores, 0.7) == [0, 2]


def test_remote_backend_maps_detections(monkeypatch):
    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"detections": [{"class_id": 19, "confidence": 0.9771, "bbox": [10.123, 20.0, 30.0, 40.0]}]}

    calls = {}

    def fake_post(url, json, headers, timeout):
        calls.update(url=url, auth=headers["Authorization"], confidence=json["confidence"])
        return Response()

    monkeypatch.setattr("httpx.post", fake_post)
    detector = visual.VisualLogoDetector(remote_url="https://logo.example")
    detections, warning = detector.detect(_png_b64())
    assert warning is None and detector.backend == "remote"
    assert calls["url"] == "https://logo.example/api/v1/visual-predict" and calls["auth"].startswith("Bearer ")
    assert [(d.brand, d.confidence, d.bbox.x1) for d in detections] == [("GXBank", 0.9771, 10.12)]


def test_remote_backend_failure_is_reported_not_raised(monkeypatch):
    def broken_post(*args, **kwargs):
        raise ConnectionError("down")

    monkeypatch.setattr("httpx.post", broken_post)
    detections, warning = visual.VisualLogoDetector(remote_url="https://logo.example").detect(_png_b64())
    assert detections == [] and "remote logo detector unavailable" in warning


def test_remote_backend_without_url_never_loads_a_local_model():
    detector = visual.VisualLogoDetector(backend="remote", remote_url="")
    detections, warning = detector.detect(_png_b64())
    assert detections == [] and "PHISHGUARD_VISUAL_REMOTE_URL" in warning
    assert detector._model is None and detector.backend is None


@pytest.mark.asyncio
async def test_visual_service_requires_key_and_returns_labelled_detections():
    import visual_service

    class FakeOnnx:
        def predict(self, image, conf):
            assert image.size == (64, 48) and conf == 0.85
            return [(19, 0.97712, [1.0, 2.0, 3.004, 4.0])]

    visual_service.app.state.detector = FakeOnnx()
    async with AsyncClient(transport=ASGITransport(app=visual_service.app), base_url="http://visual") as client:
        assert (await client.get("/health")).json()["model_loaded"] is True
        body = {"screenshot": _png_b64()}
        assert (await client.post("/api/v1/visual-predict", json=body)).status_code == 401
        response = await client.post("/api/v1/visual-predict", json=body,
                                     headers={"Authorization": f"Bearer {visual_service.SERVICE_KEY}"})
    assert response.status_code == 200
    assert response.json()["detections"] == [
        {"class_id": 19, "label": "GXBank", "confidence": 0.9771, "bbox": [1.0, 2.0, 3.0, 4.0]}]
