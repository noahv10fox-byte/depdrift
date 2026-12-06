FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY depdrift ./depdrift
RUN pip install --no-cache-dir .

ENTRYPOINT ["depdrift"]
CMD ["scan", "."]
