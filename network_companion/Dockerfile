FROM python:3.12-alpine
WORKDIR /app
COPY --chmod=644 companion.py /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/health', timeout=2).close()"]
CMD ["python", "/app/companion.py"]
