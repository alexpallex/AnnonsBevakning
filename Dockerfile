FROM python:3.13-slim
WORKDIR /app
RUN python -m pip install --no-cache-dir 'psycopg[binary]>=3.2,<4'
COPY bevakare.py index.html ./
ENV PORT=8764 PYTHONUNBUFFERED=1
EXPOSE 8764
CMD ["python", "bevakare.py"]
