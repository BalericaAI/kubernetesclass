# Supply an approved Python 3.12 base digest.
ARG PYTHON_BASE
FROM ${PYTHON_BASE}
WORKDIR /app
COPY requirements.lock.txt requirements.lock.txt
RUN pip install --no-cache-dir -r requirements.lock.txt && pip check
COPY src/ /app/src/
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 HOME=/tmp XDG_DATA_HOME=/tmp/data XDG_CACHE_HOME=/tmp/cache CREWAI_DISABLE_TELEMETRY=true OTEL_SDK_DISABLED=true
USER 10001:10001
ENTRYPOINT ["python","-m","p10_intel.cli"]
