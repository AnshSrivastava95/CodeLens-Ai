FROM node:24-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MALLOC_ARENA_MAX=2 CODELENS_ENV=production
WORKDIR /app
COPY requirements-deploy.txt ./
RUN pip install --no-cache-dir -r requirements-deploy.txt
COPY backend/ backend/
COPY security-engine/ security-engine/
COPY ml-engine/codelens_ml/ ml-engine/codelens_ml/
COPY ml-engine/reports/ ml-engine/reports/
COPY ml-engine/data/processed/ ml-engine/data/processed/
COPY deploy/models/ ml-engine/models/
COPY --from=web /web/dist frontend/dist
RUN useradd --system --no-create-home codelens
USER codelens
EXPOSE 10000
CMD ["sh", "-c", "exec python -m uvicorn app.main:create_app --factory --app-dir backend --host 0.0.0.0 --port ${PORT:-10000} --no-access-log --no-server-header"]
