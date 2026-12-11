FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 教材用の初期ファイル（架空の本人確認書類の画像）を名前付きボリュームの初期値として置く
COPY seed_uploads.py /opt/lab/seed_uploads.py
RUN useradd --uid 10101 --no-create-home --shell /usr/sbin/nologin labapp \
    && python /opt/lab/seed_uploads.py /data/uploads \
    && chown -R 10101:10101 /data/uploads

COPY *.py ./
USER 10101

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
