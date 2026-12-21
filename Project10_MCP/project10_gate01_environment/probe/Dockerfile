# Supply approved digest and exact reviewed SDK version at build time.
ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}
ARG GOOGLE_GENAI_VERSION
RUN test -n "$GOOGLE_GENAI_VERSION" && pip install --no-cache-dir "google-genai==$GOOGLE_GENAI_VERSION"
COPY probe.py /app/probe.py
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
ENTRYPOINT ["python", "/app/probe.py"]
