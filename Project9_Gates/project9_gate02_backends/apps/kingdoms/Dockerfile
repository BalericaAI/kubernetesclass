# Supply the instructor-reviewed Python 3.12 slim image by immutable digest.
ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && python -m pip check
COPY kingdoms/ ./kingdoms/
USER 65532:65532
ENTRYPOINT ["python", "-m", "kingdoms.main"]
