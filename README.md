# KYX Legit AI 1.0.0
Authored by Hassan Terry aka Wizard of Hahz. Separate private API for KYXBNB. Screening only; not a universally trained sneaker authenticator.

## Setup
Python 3.11/3.12, FFmpeg for video, HTTPS reverse proxy, persistent private filesystem. Install requirements.txt (base API) or requirements-ai.txt for optional Anomalib CPU/GPU inference. Dockerfile builds base API only.
```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export KYX_DATA=/private/kyx-data
mkdir -p "$KYX_DATA"
chmod 700 "$KYX_DATA"
python -c 'import secrets,hashlib; k=secrets.token_urlsafe(48); print("KEY:",k); print("HASH:",hashlib.sha256(k.encode()).hexdigest())'
export KYX_KEYS='{"REPLACE_WITH_HASH":{"daily":100,"admin":true,"frontier":false}}'
uvicorn main:app --host 127.0.0.1 --port 8000
```
Give WordPress the raw KEY only; server stores SHA256 keys via env, define separate key/config per license customer (daily quota, reference admin flag, optional frontier). Rotate keys and use TLS. SQLite tracks per-key UTC daily calls. No self-service billing/tenant-isolated reference datasets: deploy separate instances per customer until tenant isolation, commercial contracts, monitoring and billing are built. Put body size limit (30 MB), rate limit, CPU and memory constraints on ingress; media decoding and inference are resource-intensive.

## Endpoints
GET /health has no secrets. POST /v1/scan Bearer key JSON {"sku":"SKU","media":"BASE64","mime":"image/jpeg","authorized":true,"baseline":"OPTIONAL BASE64","use_frontier":false}; max 20 MB decoded; samples first 30 seconds video at 3-second intervals (up to 10 frames; anomaly on first three). Baseline must use same MIME. dHash scores are visual-reference distances, NOT authenticity, damage measurements or same-pair verification. Anomalib validated model can flag anomalies; result never sets verified true.
POST /v1/reference same schema, authorized admin key and actual expert-authenticated image; adds JPEG under SHA256-normalized SKU directory. Does not train automatically. Only lawful reference images. POST /v1/qr {"url":"https://..."} returns PNG base64. POST /v1/scan-url {"sku":"...","url":"https://www.tiktok.com/@user/video/123","authorized":true} requires your own approved connector set KYX_MEDIA_ACCESS_URL and KYX_MEDIA_ACCESS_KEY. Connector POST {"url":"..."} must verify rights/access and return raw image or video with correct Content-Type; no redirects, no scraping implementation included. If not available use upload.
Optional frontier: set ANTHROPIC_API_KEY and KYX_FRONTIER_MODEL to a current vision-capable model ID accessible in your account; key config frontier=true, WP checkbox on. Sends first image to external API, observations only, no authenticity claim. Verify contractual and data processing rights before enabling.

## Anomalib & training
Install requirements-ai.txt and compatible PyTorch/CUDA. PatchCore uses pretrained visual features; model weights and datasets are NOT bundled. Arrange authentic reference photos and independent counterfeit holdout sets by SKU and capture angle/lighting. Train with anomalib Folder datamodule, fit Patchcore via CLI/API, test on unseen authentic batches and high-quality replicas. See https://anomalib.readthedocs.io/en/latest/ and https://github.com/open-edge-platform/anomalib. Export trusted checkpoint to KYX_MODELS (default ./models) as SHA256 of stripped upper-case SKU + .ckpt, with matching .json {"validated":true,"threshold":0.65} (illustrative threshold ONLY; derive from held-out data). Never load untrusted checkpoints. Code attempts Engine.predict with PredictDataset; this optional GPU path is not integration-tested here. If missing/invalid model, returns insufficient_evidence. Model per SKU isn't enough for production: standardize angles and evaluate classifiers, precision/recall, uncertainty and demographic/local lighting conditions. No DINOv3 weights or guarantee of fake detection. No trained checkpoint included.
 
## Tests
python -m unittest discover -s tests -v
Tested base API via TestClient (auth, consent, reference storage, fail-closed with missing model, malformed media). Optional FFmpeg, QR, GPU and provider integrations need staging validation. Data stays in references folder; scan images are transient, model inference framework may create local prediction artifacts; configure secure temp/work directories and purge. Rotate secrets, set retention dates; no cross-site sharing without rights.
