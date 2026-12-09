# Live demo image: Mosquitto broker, Layer 1 receiver, signing sensors, replay and dashboard.
FROM python:3.14-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends mosquitto \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 demo

WORKDIR /app
COPY requirements.txt requirements-detector.txt requirements-wegenernet.txt requirements-dashboard.txt ./
# notebook-only packages are left out of the image
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && grep -vE '^(matplotlib|ipykernel|nbformat|nbclient|httpx)' requirements-detector.txt > /tmp/detector.txt \
 && grep -vE '^httpx' requirements-dashboard.txt > /tmp/dashboard.txt \
 && pip install --no-cache-dir -r /tmp/detector.txt -r requirements-wegenernet.txt -r /tmp/dashboard.txt

COPY . .
RUN mkdir -p /app/data /bundle /out /pack && chown demo:demo /app/data /bundle /out
USER demo
ENV PYTHONUNBUFFERED=1
