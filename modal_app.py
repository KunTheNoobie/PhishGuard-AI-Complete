"""
PhishGuard-AI on Modal: Module 1 (BERT) and Module 2 (YOLOv8n) in one 2 GB container.
=======================================================================================

Modal's free Starter plan includes monthly compute credits and needs no paid plan.
The container scales to zero when idle, so a demonstration only uses a few cents of credit.

Deploy (from the PhishGuard-AI-Complete folder, with the real model weights present):

    pip install modal
    modal setup                 # opens the browser once to sign in
    modal deploy modal_app.py

Modal prints the permanent HTTPS address, for example
https://<your-workspace>--phishguard-ai-fastapi-app.modal.run
(dashboard at /dashboard/, health check at /health).
Optional: set PHISHGUARD_PUBLIC_URL to that address before deploying, so it is also added
to the CORS allow-list.
"""

from __future__ import annotations

import os

import modal

APP_DIR = "/app"
PUBLIC_URL = os.environ.get("PHISHGUARD_PUBLIC_URL", "").rstrip("/")

image = (
    modal.Image.debian_slim(python_version="3.11")
    .apt_install("libgl1", "libglib2.0-0", "libzbar0")
    .pip_install("torch", extra_index_url="https://download.pytorch.org/whl/cpu")
    .pip_install_from_requirements("requirements.txt")
    .env({
        "PHISHGUARD_DB_PATH": "/tmp/phishguard.db",
        "PHISHGUARD_ENABLE_SEMANTIC": "true",
        "PHISHGUARD_ENABLE_VISUAL": "true",
        "PHISHGUARD_VISUAL_BACKEND": "onnx",          # identical detections to best.pt, less memory
        "PHISHGUARD_API_KEY": "12345678",             # demonstration keys, as on Render
        "PHISHGUARD_ADMIN_KEY": "12345678",
        "PHISHGUARD_CORS_ORIGINS": ",".join(filter(None, [
            "http://127.0.0.1:8000", "http://localhost:8000",
            "https://phishguard-ai-backend-j74v.onrender.com", PUBLIC_URL])),
        "YOLO_CONFIG_DIR": "/tmp/ultralytics",
        "MALLOC_ARENA_MAX": "2",
    })
    .add_local_dir(
        ".", APP_DIR, copy=True,
        ignore=["venv", ".git", "**/__pycache__", "phishguard.db*", "*.db", "*.db-*",
                "phishguard_custom_model/checkpoint-*", "visual_identity/data", "visual_identity/runs",
                "evaluation", "report", "tests", ".pytest_cache", "chrome_extension"],
    )
    # Same build steps as the Dockerfile: real weights if LFS pointers were cloned, then the int8 BERT.
    .run_commands(f"cd {APP_DIR} && python scripts/fetch_lfs_weights.py && "
                  "python scripts/quantize_bert.py phishguard_custom_model")
    .workdir(APP_DIR)
)

app = modal.App("phishguard-ai", image=image)


@app.function(memory=2048, cpu=1.0, timeout=600, scaledown_window=300, min_containers=0, max_containers=1)
@modal.concurrent(max_inputs=20)
@modal.asgi_app()
def fastapi_app():
    """Import and return the FastAPI app inside the Modal container."""
    import sys

    sys.path.insert(0, APP_DIR)
    os.chdir(APP_DIR)
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    from main import app as phishguard

    # Modal terminates HTTPS in front of the container: trust X-Forwarded-Proto so the
    # dashboard's session cookie is marked Secure and HSTS is sent, exactly as on Render.
    return ProxyHeadersMiddleware(phishguard, trusted_hosts="*")
