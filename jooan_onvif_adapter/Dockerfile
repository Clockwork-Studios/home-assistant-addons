FROM python:3.12-alpine
WORKDIR /app
COPY adapter.py run.py /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18899/health', timeout=2).close()"]
CMD ["python", "/app/run.py"]
