# Build context is the project root, using this Dockerfile-specific .dockerignore.
ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY apps/pep/requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && python -m pip check
COPY apps/pep/pep/ ./pep/
COPY requirements/routes.json ./routes.json
USER 65532:65532
ENTRYPOINT ["python", "-m", "pep.main"]
